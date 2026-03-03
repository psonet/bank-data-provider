//! Snapshot diff logic for delta sync.
//!
//! Provides diff algorithms for detecting Added, Modified, and Removed
//! changes between syncs. Content hashing is pre-computed on the
//! `Transaction` struct at the integration boundary
//! (`Transaction::content_hash` field).

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use bdp_core::integration::transaction::{Hash, Snapshot, Transaction, TransactionChange};

/// Diff a previous snapshot against a current set of transactions.
///
/// The previous snapshot contains only opaque content hashes — no
/// PII or PFI data.  Transaction data is processed in-flight during
/// the diff but never stored.
///
/// Returns the list of changes and a new snapshot containing only the
/// hashes of current mutable transactions.
///
/// Logic (per RFC-0002):
/// 1. For each previous snapshot entry, check if the ID exists in the
///    current fetch — detect Modified and Removed.
/// 2. For each current transaction not in the previous snapshot — Added.
/// 3. Build new snapshot from current mutable transactions (hash only).
pub fn diff(
    previous: &Snapshot,
    current_transactions: &[Transaction],
) -> (Vec<TransactionChange>, Snapshot) {
    let mut new_snapshot = Snapshot::new();
    let mut changes = Vec::new();

    // Index current fetch by ID for O(1) lookup
    let current_by_id: HashMap<&str, (&Transaction, Hash)> = current_transactions
        .iter()
        .map(|tx| (tx.id.as_str(), (tx, tx.content_hash)))
        .collect();

    // Step 1: Check each previous mutable ID against current fetch.
    // This detects MODIFIED and REMOVED.
    for (prev_id, prev_hash) in previous.iter() {
        match current_by_id.get(prev_id.as_str()) {
            Some((tx, curr_hash)) if *curr_hash != *prev_hash => {
                // Hash changed — content was modified.
                changes.push(TransactionChange::Modified((*tx).clone()));
            }
            None => {
                // ID absent from current fetch — transaction was removed.
                changes.push(TransactionChange::Removed {
                    id: prev_id.clone(),
                    id_hash: Sha256::digest(prev_id.as_bytes()).into(),
                });
            }
            Some(_) => {} // Unchanged
        }
    }

    // Step 2: Find new transactions (IDs not in previous snapshot).
    for tx in current_transactions {
        if !previous.contains_key(&tx.id) {
            changes.push(TransactionChange::Added(tx.clone()));
        }
        // Only mutable transactions go into the new snapshot (hash only).
        if tx.is_mutable {
            new_snapshot.insert(tx.id.clone(), tx.content_hash);
        }
    }

    (changes, new_snapshot)
}

/// Incrementally diff a page of transactions against the previous snapshot.
///
/// Unlike [`diff()`] which processes all transactions at once, this function
/// processes a single page and emits only `Added` and `Modified` changes.
/// `Removed` changes cannot be determined until all pages are processed —
/// use [`diff_removed()`] after the final page.
///
/// The caller maintains `seen_ids` and `new_snapshot` across pages:
/// - `seen_ids`: tracks which previous-snapshot IDs have been encountered.
/// - `new_snapshot`: built incrementally from mutable transactions.
///
/// After the final page, any ID in `previous` that is **not** in `seen_ids`
/// is a `Removed` transaction.
pub fn diff_page(
    previous: &Snapshot,
    page_transactions: Vec<Transaction>,
    seen_ids: &mut HashSet<String>,
    new_snapshot: &mut Snapshot,
) -> Vec<TransactionChange> {
    let mut changes = Vec::new();

    for tx in page_transactions {
        // Mark this ID as seen across all pages
        seen_ids.insert(tx.id.clone());

        // Check previous snapshot for Added vs Modified vs unchanged
        match previous.get(&tx.id) {
            None => {
                if tx.is_mutable {
                    new_snapshot.insert(tx.id.clone(), tx.content_hash);
                }
                changes.push(TransactionChange::Added(tx));
            }
            Some(prev_hash) if *prev_hash != tx.content_hash => {
                if tx.is_mutable {
                    new_snapshot.insert(tx.id.clone(), tx.content_hash);
                }
                changes.push(TransactionChange::Modified(tx));
            }
            Some(_) => {
                // Unchanged — still need to update snapshot for mutable txns
                if tx.is_mutable {
                    new_snapshot.insert(tx.id.clone(), tx.content_hash);
                }
            }
        }
    }

    changes
}

/// Compute `Removed` changes after all pages have been processed.
///
/// Any ID in the previous snapshot that was never seen across all pages
/// is a removed transaction. Only the transaction ID is available —
/// the snapshot stores hashes, not full transaction data.
///
/// Call this once after the final page of [`diff_page()`].
pub fn diff_removed(previous: &Snapshot, seen_ids: &HashSet<String>) -> Vec<TransactionChange> {
    previous
        .keys()
        .filter(|id| !seen_ids.contains(id.as_str()))
        .map(|id| TransactionChange::Removed {
            id: id.clone(),
            id_hash: Sha256::digest(id.as_bytes()).into(),
        })
        .collect()
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_core::integration::transaction::TransactionStatus;
    use bdp_core::integration::types::{Currency, Money};
    use chrono::{DateTime, TimeZone, Utc};

    /// Default initiation date for test transactions.
    fn default_initiation() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
            .single()
            .unwrap()
    }

    /// Default settlement date for test transactions.
    fn default_settlement() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 1, 15, 14, 0, 0)
            .single()
            .unwrap()
    }

    fn make_tx(id: &str, name: &str, amount_base: u64, is_mutable: bool) -> Transaction {
        Transaction::new(
            id.to_string(),
            "BCEELU21".to_string(),
            Money {
                currency: Currency::Euro,
                base: amount_base,
                atto: 0,
            },
            Some(default_initiation()),
            Some(default_settlement()),
            name.to_string(),
            TransactionStatus::TransactionStatusPosted,
            false,
            is_mutable,
        )
    }

    // ── Content Hash Tests ──────────────────────────────────────────────

    #[test]
    fn test_content_hash_deterministic() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = make_tx("tx-1", "Coffee", 5, false);
        assert_eq!(
            tx1.content_hash, tx2.content_hash,
            "Same inputs must produce same hash"
        );
    }

    #[test]
    fn test_content_hash_different_id() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = make_tx("tx-2", "Coffee", 5, false);
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_name() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = make_tx("tx-1", "Tea", 5, false);
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_amount() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = make_tx("tx-1", "Coffee", 10, false);
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_bic() {
        let tx1 = Transaction::new(
            "tx-1".into(),
            "BCEELU21".into(),
            Money {
                currency: Currency::Euro,
                base: 5,
                atto: 0,
            },
            Some(default_initiation()),
            Some(default_settlement()),
            "Coffee".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        let tx2 = Transaction::new(
            "tx-1".into(),
            "DEUTDEFF".into(),
            Money {
                currency: Currency::Euro,
                base: 5,
                atto: 0,
            },
            Some(default_initiation()),
            Some(default_settlement()),
            "Coffee".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_status() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = Transaction::new(
            "tx-1".into(),
            "BCEELU21".into(),
            Money {
                currency: Currency::Euro,
                base: 5,
                atto: 0,
            },
            Some(default_initiation()),
            Some(default_settlement()),
            "Coffee".into(),
            TransactionStatus::TransactionStatusPending,
            false,
            false,
        );
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_dates() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = Transaction::new(
            "tx-1".into(),
            "BCEELU21".into(),
            Money {
                currency: Currency::Euro,
                base: 5,
                atto: 0,
            },
            None,
            Some(default_settlement()),
            "Coffee".into(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_different_is_spending() {
        let tx1 = make_tx("tx-1", "Coffee", 5, false);
        let tx2 = Transaction::new(
            "tx-1".into(),
            "BCEELU21".into(),
            Money {
                currency: Currency::Euro,
                base: 5,
                atto: 0,
            },
            Some(default_initiation()),
            Some(default_settlement()),
            "Coffee".into(),
            TransactionStatus::TransactionStatusPosted,
            true,
            false,
        );
        assert_ne!(tx1.content_hash, tx2.content_hash);
    }

    #[test]
    fn test_content_hash_ignores_is_mutable() {
        let tx1 = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-1", "Coffee", 5, false);
        assert_eq!(
            tx1.content_hash, tx2.content_hash,
            "is_mutable should not affect content hash"
        );
    }

    // ── Diff Tests ──────────────────────────────────────────────────────

    #[test]
    fn test_diff_initial_sync_all_added() {
        let previous = Snapshot::new();
        let txs = vec![
            make_tx("tx-1", "Coffee", 5, true),
            make_tx("tx-2", "Lunch", 15, false),
        ];

        let (changes, new_snapshot) = diff(&previous, &txs);

        assert_eq!(changes.len(), 2);
        assert!(changes
            .iter()
            .all(|c| matches!(c, TransactionChange::Added(_))));
        assert_eq!(new_snapshot.len(), 1);
        assert!(new_snapshot.contains_key("tx-1"));
    }

    #[test]
    fn test_diff_empty_current_all_removed() {
        let mut previous = Snapshot::new();
        let tx1 = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        previous.insert("tx-1".to_string(), tx1.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let (changes, new_snapshot) = diff(&previous, &[]);

        assert_eq!(changes.len(), 2);
        assert!(changes
            .iter()
            .all(|c| matches!(c, TransactionChange::Removed { .. })));
        assert!(new_snapshot.is_empty());
    }

    #[test]
    fn test_diff_unchanged_no_changes() {
        let tx = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx.content_hash);

        let (changes, new_snapshot) = diff(&previous, &[tx]);

        assert!(
            changes.is_empty(),
            "Unchanged transactions should not emit changes"
        );
        assert_eq!(new_snapshot.len(), 1);
    }

    #[test]
    fn test_diff_mixed_changes() {
        let tx1_old = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx1_old.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let tx1_new = make_tx("tx-1", "Coffee", 10, true);
        let tx3 = make_tx("tx-3", "Dinner", 25, false);

        let (changes, new_snapshot) = diff(&previous, &[tx1_new, tx3]);

        let modified_count = changes
            .iter()
            .filter(|c| matches!(c, TransactionChange::Modified { .. }))
            .count();
        let removed_count = changes
            .iter()
            .filter(|c| matches!(c, TransactionChange::Removed { .. }))
            .count();
        let added_count = changes
            .iter()
            .filter(|c| matches!(c, TransactionChange::Added(_)))
            .count();

        assert_eq!(modified_count, 1, "tx-1 should be Modified");
        assert_eq!(removed_count, 1, "tx-2 should be Removed");
        assert_eq!(added_count, 1, "tx-3 should be Added");

        assert_eq!(new_snapshot.len(), 1);
        assert!(new_snapshot.contains_key("tx-1"));
        assert!(
            !new_snapshot.contains_key("tx-3"),
            "Immutable tx-3 should not be in snapshot"
        );
    }

    #[test]
    fn test_diff_mutable_to_immutable_transition() {
        let tx1_old = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx1_old.content_hash);

        let tx1_now = make_tx("tx-1", "Coffee", 5, false);

        let (changes, new_snapshot) = diff(&previous, &[tx1_now]);

        assert!(changes.is_empty());
        assert!(
            new_snapshot.is_empty(),
            "Immutable transaction should not be in snapshot"
        );
    }

    #[test]
    fn test_diff_modified_carries_current_only() {
        let tx_old = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx_old.content_hash);

        let tx_new = make_tx("tx-1", "Coffee Updated", 10, true);

        let (changes, _) = diff(&previous, &[tx_new.clone()]);

        assert_eq!(changes.len(), 1);
        match &changes[0] {
            TransactionChange::Modified(current) => {
                assert_eq!(current.id, "tx-1");
                assert_eq!(current.name, "Coffee Updated");
                assert_eq!(current.amount.base, 10);
            }
            other => panic!("Expected Modified, got {:?}", other),
        }
    }

    #[test]
    fn test_diff_removed_carries_id_only() {
        let tx = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx.content_hash);

        let (changes, _) = diff(&previous, &[]);

        assert_eq!(changes.len(), 1);
        match &changes[0] {
            TransactionChange::Removed { id, .. } => {
                assert_eq!(id, "tx-1");
            }
            other => panic!("Expected Removed, got {:?}", other),
        }
    }

    // ── Streaming Diff Tests ─────────────────────────────────────────────

    #[test]
    fn test_diff_page_initial_sync_all_added() {
        let previous = Snapshot::new();
        let mut seen_ids = HashSet::new();
        let mut new_snapshot = Snapshot::new();

        let txs = vec![
            make_tx("tx-1", "Coffee", 5, true),
            make_tx("tx-2", "Lunch", 15, false),
        ];

        let changes = diff_page(&previous, txs, &mut seen_ids, &mut new_snapshot);

        assert_eq!(changes.len(), 2);
        assert!(changes
            .iter()
            .all(|c| matches!(c, TransactionChange::Added(_))));
        assert_eq!(new_snapshot.len(), 1);
        assert!(new_snapshot.contains_key("tx-1"));
        assert_eq!(seen_ids.len(), 2);
    }

    #[test]
    fn test_diff_page_detects_modified() {
        let tx_old = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx_old.content_hash);

        let mut seen_ids = HashSet::new();
        let mut new_snapshot = Snapshot::new();

        let tx_new = make_tx("tx-1", "Coffee Updated", 10, true);
        let changes = diff_page(&previous, vec![tx_new], &mut seen_ids, &mut new_snapshot);

        assert_eq!(changes.len(), 1);
        assert!(
            matches!(&changes[0], TransactionChange::Modified(tx) if tx.name == "Coffee Updated")
        );
    }

    #[test]
    fn test_diff_page_unchanged_no_changes() {
        let tx = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx.content_hash);

        let mut seen_ids = HashSet::new();
        let mut new_snapshot = Snapshot::new();

        let changes = diff_page(&previous, vec![tx], &mut seen_ids, &mut new_snapshot);

        assert!(changes.is_empty());
        assert_eq!(seen_ids.len(), 1);
        assert_eq!(new_snapshot.len(), 1);
    }

    #[test]
    fn test_diff_removed_finds_absent_ids() {
        let mut previous = Snapshot::new();
        let tx1 = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        previous.insert("tx-1".to_string(), tx1.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let mut seen_ids = HashSet::new();
        seen_ids.insert("tx-1".to_string());

        let removed = diff_removed(&previous, &seen_ids);

        assert_eq!(removed.len(), 1);
        match &removed[0] {
            TransactionChange::Removed { id, .. } => assert_eq!(id, "tx-2"),
            other => panic!("Expected Removed, got {:?}", other),
        }
    }

    #[test]
    fn test_diff_removed_empty_when_all_seen() {
        let mut previous = Snapshot::new();
        let tx = make_tx("tx-1", "Coffee", 5, true);
        previous.insert("tx-1".to_string(), tx.content_hash);

        let mut seen_ids = HashSet::new();
        seen_ids.insert("tx-1".to_string());

        let removed = diff_removed(&previous, &seen_ids);
        assert!(removed.is_empty());
    }

    #[test]
    fn test_diff_page_multi_page_streaming() {
        let tx1_old = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx1_old.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let mut seen_ids = HashSet::new();
        let mut new_snapshot = Snapshot::new();

        // Page 1: tx-1 modified, tx-3 added
        let tx1_new = make_tx("tx-1", "Coffee", 10, true);
        let tx3 = make_tx("tx-3", "Dinner", 25, true);
        let page1_changes = diff_page(
            &previous,
            vec![tx1_new, tx3],
            &mut seen_ids,
            &mut new_snapshot,
        );

        assert_eq!(page1_changes.len(), 2);
        assert!(page1_changes
            .iter()
            .any(|c| matches!(c, TransactionChange::Modified(_))));
        assert!(page1_changes
            .iter()
            .any(|c| matches!(c, TransactionChange::Added(_))));

        // Page 2: tx-4 added (immutable)
        let tx4 = make_tx("tx-4", "Groceries", 50, false);
        let page2_changes = diff_page(&previous, vec![tx4], &mut seen_ids, &mut new_snapshot);

        assert_eq!(page2_changes.len(), 1);
        assert!(matches!(&page2_changes[0], TransactionChange::Added(_)));

        // After all pages: tx-2 was never seen → Removed
        let removed = diff_removed(&previous, &seen_ids);
        assert_eq!(removed.len(), 1);
        match &removed[0] {
            TransactionChange::Removed { id, .. } => assert_eq!(id, "tx-2"),
            other => panic!("Expected Removed, got {:?}", other),
        }

        assert_eq!(new_snapshot.len(), 2);
        assert!(new_snapshot.contains_key("tx-1"));
        assert!(new_snapshot.contains_key("tx-3"));
        assert!(!new_snapshot.contains_key("tx-4"));
    }

    // ── Equivalence Tests: diff() vs diff_page() + diff_removed() ───────

    fn streaming_diff_all(
        previous: &Snapshot,
        all_transactions: Vec<Transaction>,
    ) -> (Vec<TransactionChange>, Snapshot) {
        let mut seen_ids = HashSet::new();
        let mut new_snapshot = Snapshot::new();
        let mut changes = diff_page(previous, all_transactions, &mut seen_ids, &mut new_snapshot);
        changes.extend(diff_removed(previous, &seen_ids));
        (changes, new_snapshot)
    }

    fn normalize_changes(changes: &[TransactionChange]) -> Vec<(u8, String)> {
        let mut v: Vec<(u8, String)> = changes
            .iter()
            .map(|c| match c {
                TransactionChange::Added(tx) => (0, tx.id.clone()),
                TransactionChange::Modified(tx) => (1, tx.id.clone()),
                TransactionChange::Removed { id, .. } => (2, id.clone()),
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn test_equivalence_initial_sync() {
        let previous = Snapshot::new();
        let txs = vec![
            make_tx("tx-1", "Coffee", 5, true),
            make_tx("tx-2", "Lunch", 15, false),
        ];

        let (batch_changes, batch_snap) = diff(&previous, &txs);
        let (stream_changes, stream_snap) = streaming_diff_all(&previous, txs);

        assert_eq!(
            normalize_changes(&batch_changes),
            normalize_changes(&stream_changes)
        );
        assert_eq!(batch_snap, stream_snap);
    }

    #[test]
    fn test_equivalence_all_removed() {
        let mut previous = Snapshot::new();
        let tx1 = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        previous.insert("tx-1".to_string(), tx1.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let (batch_changes, batch_snap) = diff(&previous, &[]);
        let (stream_changes, stream_snap) = streaming_diff_all(&previous, vec![]);

        assert_eq!(
            normalize_changes(&batch_changes),
            normalize_changes(&stream_changes)
        );
        assert_eq!(batch_snap, stream_snap);
    }

    #[test]
    fn test_equivalence_mixed_changes() {
        let tx1_old = make_tx("tx-1", "Coffee", 5, true);
        let tx2 = make_tx("tx-2", "Lunch", 15, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx1_old.content_hash);
        previous.insert("tx-2".to_string(), tx2.content_hash);

        let tx1_new = make_tx("tx-1", "Coffee", 10, true);
        let tx3 = make_tx("tx-3", "Dinner", 25, false);

        let current = vec![tx1_new, tx3];
        let (batch_changes, batch_snap) = diff(&previous, &current);
        let (stream_changes, stream_snap) = streaming_diff_all(&previous, current);

        assert_eq!(
            normalize_changes(&batch_changes),
            normalize_changes(&stream_changes)
        );
        assert_eq!(batch_snap, stream_snap);
    }

    #[test]
    fn test_equivalence_mutable_to_immutable() {
        let tx1_old = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx1_old.content_hash);

        let tx1_now = make_tx("tx-1", "Coffee", 5, false);

        let (batch_changes, batch_snap) = diff(&previous, &[tx1_now.clone()]);
        let (stream_changes, stream_snap) = streaming_diff_all(&previous, vec![tx1_now]);

        assert_eq!(
            normalize_changes(&batch_changes),
            normalize_changes(&stream_changes)
        );
        assert_eq!(batch_snap, stream_snap);
    }

    #[test]
    fn test_equivalence_unchanged() {
        let tx = make_tx("tx-1", "Coffee", 5, true);
        let mut previous = Snapshot::new();
        previous.insert("tx-1".to_string(), tx.content_hash);

        let (batch_changes, batch_snap) = diff(&previous, &[tx.clone()]);
        let (stream_changes, stream_snap) = streaming_diff_all(&previous, vec![tx]);

        assert_eq!(
            normalize_changes(&batch_changes),
            normalize_changes(&stream_changes)
        );
        assert_eq!(batch_snap, stream_snap);
    }
}
