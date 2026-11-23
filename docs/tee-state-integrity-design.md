# Confidential Bank Data Provider — TEE Execution & State Integrity Design

**Status:** Draft v0.11 — reconciling §7 with `blind-batch-sealing-plan.md` conflict-by-conflict (**R1 resolved: dedup is FS consensus first-claim — §7.4. R2 resolved: seal-chain/L2-monotone-head retired; settlement rollback/fork closed by cursor monotonicity + set-once nullifiers + `ClaimAfterSeal`, read rollback a bounded residual — §7.1/7.3/7.5, §11. R3 resolved: Verkle = delta-sync read integrity only, per-`(consent,account,cursor)`; OQ-S3 closed, OQ-S6 superseded — §7.2. R4 resolved: no L2 head — read-freshness folded into the read-rollback residual, settlement freshness = posting window, snapshot-restore = cursor reconciliation — §7.6. R5 resolved: "seal" = the FS batch seal only; retired sealer-quorum / seal-chain vocabulary scrubbed doc-wide.** §7 reconciliation with the sealing plan is complete). v0.4 open questions answered against the codebase (audit of `main` @ 5c2da15, 2026-08-25); threat model re-grounded in the data BDP actually stores (§3.1); Verkle/curve decisions recorded from the implementation (§7.2, OQ-S5); the "sealer quorum" role identified as the external `fingerprint-service-next` committee (§2.1, §7.4, OQ-S4); attested runtime manifest + verification handshake specified so a verifier can tell production from sandbox/mock (§4.5, §10.1, threat A13); what-is-sealed / fabrication-vs-omission analysis added (§10.2); threshold crypto corrected to BLS12-381 (`commonware-cryptography`), not FROST (§2.1, §13); operator/deployment identity defined as a two-level delegation — an attester root key certifies the in-TEE-derived enclave key (§2.2, §4.2, A7, OQ-M3/G3); **reconciled with `blind-batch-sealing-plan.md`: TP added as a role, L2 is the single registry the FS follows, and attestation split into an abstract HW `report_data` contract (§4.0, SNP-first, **one IDENTITY report per boot**; settlement and sync are signatures under the boot-attested key, no per-batch quote — superseding sealing-plan §5) and the runtime manifest plane (§4.5)**; remediation priorities in §12.9
**Owner:** DevLab

**Scope:** The Bank Data Provider (BDP) runs inside AMD SEV-SNP confidential VMs operated by independent third-party operators, each against its own untrusted KV store. Consumers (via L2) verify every produced payload cryptographically. The design guarantees that no operator can read protected data, extract key material, or cause a correctly-functioning, correctly-attested service to produce results derived from forged, rolled-back, forked, or silently-censored state.

---

## 1. Target Design Goals

- **G1 — Confidentiality against the operator.** Plaintext bank data and key material are never observable by the operator's hypervisor, storage, or network.
- **G2 — Key non-existence.** The per-deployment master secret `s` is never materialized anywhere. Only threshold shares exist, confined to SEV-SNP memory of attested roster members. Shares never leave TEEs; they rotate (proactive resharing) and the roster shrinks/grows automatically. Per-record keys exist at rest only wrapped.
- **G3 — Code authenticity, verified downstream.** L2 verifies for every payload: AMD cert chain → launch measurement ∈ `SK_policy`-signed policy → TCB floor and policy bits → signature under a report-bound key. "The binary that produced this is the approved binary, unmodified, on approved hardware/firmware."
- **G4 — State integrity, verified downstream.** Code authenticity alone does not establish that the state the code *read* was genuine, current, and singular (an attested binary over a rolled-back DB signs wrong answers honestly). Therefore (R2): **cursor monotonicity in-TEE + set-once settlement nullifiers on L2 + FS first-claim/`ClaimAfterSeal`** make settlement rollback, replay, and forks structurally unsubmittable; **read** rollback is bounded and detectable via RFC-0003 delta-sync continuity (a residual, §11), not structurally closed.
- **G5 — Provable dedup / no silent omission.** Deduplication decisions are explicit state transitions carrying Verkle absence/inclusion proofs — omission is auditable and cryptographically grounded, never silence.
- **G6 — Operator sovereignty with verifiable disclosure.** Each operator chooses its instance count, threshold, and HA level; these parameters are anchored per deployment and verifiable, so the protocol/clients can enforce per-data-class floors and price the guarantee — operators choose their level but cannot misrepresent it.
- **G7 — Machine-agnostic scale, no registries, no custody.** Identity = launch measurement. No per-machine enrollment, no standing key-release service, no human key custody. The only "registry" is the signed list of approved code versions plus the per-deployment roster on the anchor.
- **G8 — Retention as cryptography.** Record-level and epoch-level erasure are provable inabilities to derive keys (destroyed wraps; quorum-enforced derivation tombstones), enforced by measured code, publicly logged — independent of the operator deleting anything.
- **G9 — Auditability.** Source ↔ measurement ↔ policy ↔ registry ↔ FS seal ↔ payload are all externally verifiable (reproducible builds; L2 registry + `GetSealedBatch`; delta-sync proofs in responses).

### Non-Goals

- **Availability against the operator.** Stalls, partitions, and refusal-to-run remain possible; the design makes them *visible* (settlements not landing on L2, a consent's cursor not advancing) and fail-closed, not impossible.
- **Protection against AMD platform compromise.** AMD silicon, signed firmware, and the SNP attestation root are trusted; TCB floors mitigate known-vulnerable firmware.
- **Side-channel hardening beyond platform defaults** — tracked separately.

---

## 2. System Model and Roles

| Role | Trust | Description |
|---|---|---|
| **Operator** (×ma​ny) | Untrusted | Runs BDP instances in SEV-SNP CVMs on its own hosts, against its own untrusted KV store. (The fingerprint committee is a *separate*, possibly shared, service — not operator-run, §2.1.) Controls peer lists, instance count, genesis timing. Sovereign over HA level. |
| **BDP instance** | Trusted iff attested | Ingests bank data per consent, produces responses + transition receipts. Holds one share `s_i`, KEK cache. |
| **TP** (transaction processor) | Untrusted, **not** in a TEE | **Client of BDP.** Schedules ingestions (drives when BDP syncs), receives the streamed batches, composes them into **SU** (settlement-unit) form, and delivers SUs to L2. Computes the raw amount sum; holds no safety-critical secret (`blind-batch-sealing-plan.md` §3). |
| **Fingerprint committee** (external service, `n ≥ 3f+1`) | Trusted iff ≥ `2f+1` honest (BFT), **not** TEE-attested | The concrete "sealer quorum": `psonet/fingerprint-service-next` — a threshold **VOPRF** committee doing blind fingerprinting + consensus-ordered global dedup + two-step seal. **Authenticates BDP/clients by following L2's registry (not a separate registry of its own).** See §2.1. |
| **L2** | Verifier / consumer side; sovereign chain | **The single authoritative registry.** Registers deployments (attester → enclave_pk, §2.2); verifies attestation/quotes + settlement per payload/batch. The FS and consumers both read L2 to authenticate a BDP — one registry, not two. |
| **DevLab governance** | Offline | `SK_policy` (k-of-n): signs measurement policy, TCB floors, role definitions, genesis config format. Holds zero data-key material. |
| **Anchor** | Operator-independent | L2 itself for deployment registry + heads; optional redundancy: transparency log, witnesses, RFC 3161 TSA. |

**Deployment** = one operator's BDP cohort sharing one DKG domain (`s`), one KV store, and one in-TEE **enclave key certified under the operator's attester root (§2.2)**. (Dedup/settlement seals come from the external fingerprint committee, §2.1 — not a per-deployment sealer.) The operator identity is the **attester address**; a deployment is registered by having `attester_sk` sign `(enclave_pk, measurement set, platform_tcb, RM digest, group/committee public keys)` onto L2, with a lifecycle status L2 re-evaluates against the current policy floor (§10.3). Re-genesis is a *new registration* — a new `enclave_pk` under the **same** attester address is rotation/continuity; a new **attester** address is a visibly distinct operator (see OQ-G3), never silent.

### 2.1 The fingerprint committee — what the "sealer quorum" actually is (added v0.6)

The generic draft below models a per-deployment, TEE-attested "sealer quorum" that builds Verkle ingestion roots and submits a seal chain to an L2 monotone head. The concrete component filling the dedup+seal part of that role is **`psonet/fingerprint-service-next`** (source audited 2026-08-25): a distributed **threshold-BLS** committee over BLS12-381 (via `commonware-cryptography`; blinded points in G1, group/verification keys in G2, pairing verify `e(σ,g₂)=e(B,PK_e)`; the fingerprint `F` is finalized as a BN254 **Poseidon2** scalar), fault model `N3f1` (`n ≥ 3f+1`, e.g. `n=7 → t=5`), running **Simplex BFT consensus** with an always-on replicated log. Both the VOPRF and the seal/aggregate signatures are **threshold BLS — not FROST**. Intended flow: **BDP invokes it per pull batch from the bank** — blind each transaction's canonical preimage locally, one committee fan-out round returns `F` per item, and a v2 `batch` call records each `(epoch, F)` claim through consensus under a 32-byte `loader_context`, so a second claim of the same `F` under a different context returns `DUPLICATE`.

What it genuinely provides (and the generic text below under-specifies or gets wrong):

- **Blind by construction (matches §7.4's "sealers see no plaintext").** The committee only ever sees blinded G1 points; the raw transaction, amount, and blind never leave BDP. Privacy does not depend on committee nodes behaving well.
- **Dealerless DKG + proactive resharing (a real, reusable answer to OQ-K1).** The VOPRF key `k_e` exists only as a `t`-of-`n` sharing; no node ever holds it; shares refresh on a schedule while the group public key and every `F` stay unchanged. **But this is the fingerprint key, not BDP's data secret `s`** (§5) — the at-rest token/KEK problem is untouched by this service.
- **Its own epoch system.** Genesis-relative **settlement-week** epochs (7-day, valid from day 0 through 21 days past the last day; `epoch = floor((settlement_secs − genesis_secs)/604800)`), rolled forward automatically. This is orthogonal to §5.4's "monthly per-namespace data-KEK epochs" — same word, different key and different purpose.
- **Untrusted aggregation.** The gateway that fans work out and combines shards is a liveness dependency only; every result is re-verified against the consensus-finalized public key.

Where it **diverges from the generic "sealer quorum"** assumed in §2/§7 — these are design reconciliations, not just gaps:

1. **Trust model is BFT threshold, not TEE attestation.** It is trusted iff `≥ 2f+1` of `n ≥ 3f+1` nodes are honest — there is *no* SEV-SNP measurement, no launch-measurement identity, and it is **not** admitted via `SK_policy` or a roster. So OQ-S4(a)/(b) ("is its image measured + role-listed in policy; is its group key DKG-born in-TEE") are **category errors for this component**: its integrity rests on `n ≥ 3f+1` + threshold crypto + Simplex finality, a *different and independent* trust root from the BDP CVM. The design must treat it as a distinct trust domain, not a second measured role in the same roster.
2. **Dedup evidence is a consensus-ordered claim, not a Verkle absence/inclusion proof.** The committee gives first-wins-by-consensus-order `(epoch, F)` claims finalized in a replicated store — non-silent and verifiable against the group public key. **Resolved (R1):** this is authoritative; §7.4 now describes it and the Verkle-absence-proof formulation is retired.
3. **It is (or can be) a shared, global service, not a per-deployment cohort.** Dedup is global across loaders/SRAs (that is the point — cross-SRA dedup). This is why the per-deployment "seal chain / L2 monotone head" idea was **retired (R2)**: closure now comes from cursor monotonicity + set-once L2 nullifiers (§7.5), not a per-deployment Verkle head.
4. **Its "two-step seal" is claim finalization** — recoverable via `GetSealedBatch`, consumed by the settlement path (§7.3). It was never a Verkle-root→L2 head, and none is needed post-R2.
5. **Alpha / unaudited**, GPL-3.0, seed-mode default is explicitly "never a security boundary" (plaintext seed derives every node key). Not production-ready by its own README.

**Net:** the fingerprint committee is a strong, real implementation of the *fingerprint + global-dedup + committee-key-management* concerns — and a candidate reference for the DKG/resharing/consensus stack (`fp-core`, `fp-consensus`) that §5/§13 still lack. It does **not** supply the Verkle ingestion root, the per-consent chain, the L2 monotone head, or any at-rest encryption of BDP's token store. And **BDP does not call it yet** — today BDP only emits the raw fingerprint-input fields + an Ed25519 signature (RFC-0002/0004); wiring BDP → committee is itself an open integration task.

### 2.2 Operator & deployment identity — attester root key certifies the derived enclave key (added v0.9)

Identity is a **two-level delegation**, not one shared signing key:

- **Attester key** (`attester_sk` / `attester_pk`) — the SRA's **secp256k1 wallet key**, its root key for deployments. Its public half yields the **attester address** = the SRA identity, by the standard Ethereum derivation `keccak256(uncompressed attester_pk without its 0x04 prefix)[12..32]`, so the address that certifies a deployment is the address L2's `AttestersRegistry` records. Registrations are signed as 65-byte recoverable ECDSA (`r ‖ s ‖ v`, `v ∈ {27,28}`, low `s`) over `keccak256` of the domain-tagged payload, which is what L2 `ecrecover`s. (The Ed25519 *consensus* key L2 lists per attester is the attester node's own L2 identity and appears nowhere in the BDP; the **enclave** key is Ed25519.) It is long-lived, held by the organisation **outside the BDP**, and signs deployment registrations and the SRA's L2 transactions (the settlement submission among them) — never on the BDP's hot path: the BDP's claim pages and seal proposals to the fingerprint committee are signed by the enclave (RFC-0015 Stage 4). One operator, one attester address; it can register more than one deployment.
- **Enclave key** (`enclave_sk` / `enclave_pk`) — **derived in-TEE and report-bound** (§4.2): the enclave generates it, and its SNP report binds it (`report_data = H(ctx ‖ enclave_pk)`) to the approved measurement. This is the key that **signs payloads, receipts, and seals**.

**Registration = `attester_sk` signs `enclave_pk`** (plus `measurement set`, `RM digest §4.5`, committee/group public keys) → the deployment record on L2. So the enclave identity is **certified under the attester identity**, giving a clean chain:

```
attester_address  (operator root, off hot path)
      │  attester_sk signs  ⟶  deployment registration
      ▼
enclave_pk  (derived in-TEE, report-bound to measurement)
      │  signs
      ▼
payloads · receipts · seals
```

**Verification chain** (used by §10.1): (1) SNP report binds `enclave_pk`, measurement ∈ policy; (2) `enclave_pk` is signed by an `attester_sk` whose `attester_address` is a registered operator; (3) per-payload signatures verify under `enclave_pk`. **Membership is not a roster lookup** — it is "this enclave_pk is registered under this attester address, and its report proves the code."

**As-built mapping.** The config `sealing_key` HKDF-derives one Ed25519 key — that is the **enclave key** (`enclave_public_key`), and it is the derived key the model wants registered. What is missing is (a) the **attester root key** and any registration signing `enclave_pk` under it (there is no attester, no L2 record), and (b) proper provisioning: `enclave_pk` should be TEE-generated and report-bound, not derived from an operator-visible plaintext `sealing_key` (the P0-2/P0-3 gap). So "derive the enclave key" is essentially present; "certify it under an attester root and register" is the new work — and it is small.

**Notes / trade-offs.**
- **Enclave-key scope.** A deployment registers one `enclave_pk`; instances of that deployment sharing it (today: same `sealing_key`) is fine because it is *certified + report-bound*, and the blast radius of leaking it is one deployment's signing ability, bounded by measurement gating and re-registration. The **attester root** stays out of enclaves entirely, so a TEE compromise never yields the operator's root identity — only a single deployment's enclave key, which the attester can revoke/re-register.
- **Re-genesis / rotation (A7, OQ-M3/G3/S7).** Re-registering a **new** `enclave_pk` under the **same** attester address is normal rotation/continuity (the attester vouches for the succession); a payload under an `enclave_pk` **not** certified by a registered attester is rejected. A brand-new *attester* address is a visibly distinct operator. Silent re-genesis therefore has nowhere to hide once L2 checks the certification chain.
- **Two planes stay distinct:** attester→enclave keys carry *identity/authenticity*; the threshold secret `s` (§5) carries *confidentiality* and is never materialized. Don't conflate them.

---

## 3. Threat Model

Adversary: the operator, with full control of hypervisor, host OS, disks (incl. the KV store), network (delay/drop/replay/partition/MITM), VM lifecycle (start/stop/snapshot/clone/restore), and physical access per the SNP threat model. Not assumed: compromise of AMD keys/firmware, or possession of DevLab governance keys.

| # | Attack | Disposition (target design) | As-built (v0.5, `main` @ 5c2da15) |
|---|---|---|---|
| A1 | Read guest memory from host | Prevented: SEV-SNP | **Not deployed.** No SEV-SNP; runs as an ordinary container (`Dockerfile` `FROM scratch`, uid 65534). Host reads all guest memory. |
| A2 | Launch modified image to join roster / obtain shares | Prevented: admission gated on measurement (§5) | **N/A.** No roster, no shares, no admission — no DKG exists. |
| A3 | Read stored plaintext | Prevented: epoch-tagged AEAD only (§6) | **Open.** No AEAD at rest. Provider tokens are plaintext in `consent_records` (§3.1). PFI is not stored at all, so this reduces to *token theft*. |
| A4 | Forge / modify / transplant records | Rejected: AEAD tag + AAD binding (§6.3) | **Open for stored tokens** (no tag/AAD). PFI-at-rest N/A (none stored). |
| A5 | Roll back the store to an old snapshot | **Settlement:** unsubmittable — set-once L2 nullifiers + in-TEE cursor monotonicity (§7.5, R2). **Reads:** bounded + detectable via RFC-0003 continuity (residual, §11) | **Open.** Settlement path unbuilt; reads have no continuity enforcement — a cursor rollback silently replays old `sync_state`. |
| A6 | Fork state (parallel cohorts / divergent successors) | **Unsubmittable for value:** a `ctx`/`seal_id`/`N` settles once (set-once nullifiers, §7.3/§7.5) | **Open.** Nullifier set unbuilt (no L2 settlement contract yet). |
| A7 | Re-genesis wipe over wiped DB | Visible + governed: L2 registration where `attester_sk` certifies `enclave_pk` (§2.2) | **Open, but cheap to close.** The derived `enclave_pk` already exists; missing is the attester root + the L2 record certifying it, so re-genesis is neither certified nor checked (OQ-M3/G3). |
| A8 | Silent censorship via dedup | Prevented: FS consensus first-claim + `f_fold` — non-silent, auditable via `GetSealedBatch` (§7.4, R1) | **Open, but addressable.** BDP-side dedup is silent today (`warn!` + drop). The `fingerprint-service-next` committee gives non-silent consensus claims (§2.1/§7.4) — but **BDP does not call it yet** (§12, OQ-S4). |
| A9 | Withhold data / claims from the committee (tail censorship) | Detectable: the affected consent's **cursor stops advancing** (§7.6) | **N/A today.** No committee integration yet. |
| A10 | Malicious runtime config / env / DNS / NTP | Prevented: behavior-determining inputs measured (§9.3) | **Open.** HOCON config file is unmeasured and trusted; sealing key read from it (§12, OQ-A3). |
| A11 | Debug bit / vulnerable TCB / snapshot-restore | Prevented / mitigated: policy bits, TCB floors (registry re-check, §10.3), **cursor reconciliation** before externally-visible actions (§7.6, R4) | **Open.** No attestation policy engine; `EnclaveVerifierRegistry` is test-only, never wired. |
| A12 | Denial of service | Not prevented; loud; fail-closed | Accepted (unchanged). |
| A13 | Attested production binary run against **sandbox / mock / fake** data source (provenance spoofing) | Bound + disclosed: measurement pins provider type + release-vs-devmode; runtime data-source config bound in the attested manifest (§4.5); verifier enforces per-data-class source policy | **Open.** Nothing binds the data source. Teller `environment` defaults to `production` but is runtime-settable; `mock-server` has a distinct measurement but no policy exists to reject it; Yapily prod/sandbox is not distinguishable from non-secret config at all (§4.5). |

### 3.1 Assets actually at rest (codebase audit, 2026-08-25)

The generic v0.4 draft assumed "plaintext bank data" at rest and aimed the §5–§6 envelope machinery at transaction records. The implemented BDP is a **pull-through streaming service**: PFI (transactions, accounts, balances, identity) exists in memory only and is **never persisted** (RFC-0002; `docs/data-flow-and-classification.md`), except the held Plaid changes in `plaid_sync` (RFC-0020, last row below). This inverts the priority of the threat table above. What the KV store and host actually hold — and what this design must protect — is:

| Asset | Where | Today | Value to the §3 adversary |
|---|---|---|---|
| **Provider access/consent tokens** (Plaid `access_token` + `link_token`, Yapily `consent_token`, Teller `access_token`) | `consent_records.provider_data` (bincode inside protobuf), **no TTL** | **Plaintext** | **Crown jewels.** Live bank-access tokens. Combined with the provider API credentials (also on the host) they yield full PFI directly from the aggregator — bypassing BDP, its commitments, and its attestation entirely. |
| Provider API credentials (Plaid `client_id`/`secret`, Yapily `api_key`/`secret`, Teller mTLS certs + webhook secret) | HOCON config file on host | Plaintext (redacted only in logs) | Master credentials for the whole deployment's aggregator access. |
| TEE **sealing key** (root of all enclave signing identity) | HOCON config file; **default all-zeros** in every shipped `default.conf` | Plaintext; first 8 hex logged at startup | Whoever holds it can forge every per-change signature and the "attestation". Not TEE-bound. |
| Re-identifying **index keys** | `pending_index` key = `{installation_id}:{institution_id}`; `snapshots`/`sync_state` key = `{consent_id}:{account_id}:{cursor}` | Plaintext identifiers | A `list_all`/`ORDER BY key` scan maps installations→institutions and the consent↔account graph — the exact leak §6.4's blinded index was meant to prevent. |
| Content-hash snapshots + Verkle tree state | `snapshots`, `sync_state` | SHA-256 hashes + KZG commitments (no PFI), 21-day TTL | Low: one-way hashes. This is the *only* asset the current "privacy by hashing" story actually covers. |
| Held Plaid changes (RFC-0020, added after this audit) | `plaid_sync`, keyed `{consent_id}:{account_id}:{cursor}` | PFI fields of transactions not yet delivered, epoch-sealed, retention TTL, erased with the consent | The one exception to "never persisted": confidential at rest by the envelope, not by the data flow. Usually less than a day per account. |

**Consequences for this design:**

1. **Retarget §5–§6 at `provider_data` first, not at transaction records.** The single highest-value at-rest exposure is plaintext bank tokens with no TTL. The immediate, TEE-independent win is wrapping `provider_data` under a KEK and giving it a retention bound — this does not require DKG, sealers, or L2.
2. **G1 is met for PFI by *not storing it*, not by cryptography.** State that plainly; it is a real and strong property, but it is a data-flow property, not an envelope property, and it can regress silently if any future feature caches PFI. RFC-0020's `plaid_sync` is such a feature, made explicit: for that namespace G1 rests on the epoch envelope.
3. **The state-integrity surface A5–A9 defends (per-consent chains, seals, heads) does not exist in code** (§12). Those dispositions describe the target only; today they are undefended, not mitigated.

---

## 4. Attestation and Identity

Attestation splits into two independent planes, deliberately kept separate so either can evolve without the other:

- **§4.0 — HW plane (abstract).** The platform-neutral attestation contract: what a *report* must carry and what a verifier checks, expressed once and satisfied by a per-platform **profile**. **SNP is the first and primary profile** (§4.1–4.4); TDX/DCAP and Nitro are later profiles. There is **one hardware report, per boot** (IDENTITY); settlement and sync are both *signatures under the boot-attested key*, not further reports. The abstract layer exists only so other platforms can be added without a rewrite; nothing ships waiting on them. Code depends on the abstract contract, never on a vendor.
- **§4.5 — Runtime plane.** The attested **runtime manifest** `RM` — which data source / semantics the measured code was configured against (production vs sandbox/mock). Independent of hardware vendor.

### 4.0 The abstract attestation contract (added v0.10)

A verifier consumes an **`AttestationReport`** with these platform-neutral fields; each HW profile maps its native format onto them. **SNP is the primary profile** (the one both docs build against); TDX/DCAP and Nitro columns are shown to prove the abstraction holds, not because anything targets them yet:

| Abstract field | Meaning | **SNP profile (primary)** | TDX/DCAP (later) |
|---|---|---|---|
| `measurement` | hash of the launched code | launch measurement (§4.1) | MRTD + RTMRs |
| `platform_tcb` | firmware/microcode security version | `current_tcb` components | TDX module + SEAM SVN, PCE/QE |
| `policy_bits` | debug/migration/config flags | `DEBUG`, `MIGRATE_MA`, SMT | `DEBUG`, `SEPT_VE_DISABLE`, etc. |
| `report_data` | 64-byte caller-chosen binding (the contract below) | `REPORT_DATA` (64 B) | `REPORTDATA` (64 B) |
| `cert_chain` | roots the report to the vendor | VCEK→ASK→ARK (KDS) | PCK→Intel SGX Root (DCAP collateral) |

**One hardware report, per boot.** `report_data` has a **single use — IDENTITY** — taken once per boot (§4.2):

```
report_data = SHA-512( DST_IDENTITY ‖ enclave_pk ‖ rm_digest )   // 64-byte digest fills SNP REPORT_DATA
```

It binds the in-TEE `enclave_pk` (§2.2) and the runtime manifest digest `rm_digest` (§4.5). **Everything the enclave produces afterward — sync receipts *and* settlement — is a signature under the boot-attested `enclave_sk`, not a fresh hardware report.** Signed messages are domain-separated by tag so a verifier never crosses them:

```
sig = Sign_enclave_sk( DST ‖ tag ‖ body )
tag = 0x11  SYNC_CHANGE   body = change_type ‖ id_hash ‖ content_hash ‖ … (§ OQ-S2 binding)
tag = 0x12  SETTLEMENT    body = handle_hash ‖ amount ‖ currency ‖ worldwide_day
```

**Why not a fresh per-batch SNP quote for settlement (decided against, superseding `blind-batch-sealing-plan.md` §5).** A per-batch quote would re-prove the current TCB/measurement/policy at each settlement. We get that more cheaply, because for **SNP-first with an L2 registry** its two stated benefits collapse:

- *Key-theft resistance* (plan §5) assumes a stolen `enclave_sk` could settle. But defending AMD/SNP compromise is a **non-goal** (§ Non-Goals) — if we trust SNP, a boot-bound key confined to enclave memory is exactly as unstealable as the ability to mint a fresh quote. The per-batch quote defends a threat we have already assumed away.
- *Fail-closed on TCB tightening / revocation* is provided by the **registry**: `enclave_pk` is registered and revocable (§10.3), so L2 re-evaluates the registration's recorded TCB/measurement against the **current** floor at settlement — an SLOAD, not a VCEK-chain verification. Liveness freshness comes from **per-epoch re-attestation** (re-bind `enclave_pk` each epoch), matching the cadence at which floors actually change.

Cost: a per-batch quote is a `/dev/sev-guest` round-trip in the enclave **plus** a full VCEK→ASK→ARK + TCB verification on L2 *every settlement* (~1–2 ms native, per the plan); the boot-key model is one boot report + a signature check per batch. **This is not a new requirement on L2 — it is covered by the deployment registration (§2.2/§10.3):** the registration already records `enclave_pk` and its `platform_tcb`/measurement (from the IDENTITY report at registration), so "re-check TCB at settlement" is just L2 re-evaluating that recorded level against the *current* anchored floor, and "revoke on compromise" / "refresh on upgrade" are registry lifecycle operations, not settlement-time work. Put differently: the current-policy guarantee lives in **identity**, not in a per-batch quote.

**Contract rule (from the sealing plan, kept):** a signed/attested preimage contains **only fields the verifier independently recomputes** — IDENTITY: `enclave_pk` (from the report) + `rm_digest` (from disclosed `RM`); SETTLEMENT: L2 has the submitted handle and SU fields.

**As-built:** none of this exists; today `report_data` is an ad-hoc `SHA-256(commitment_root) ‖ pubkey` under a software-only Local profile (§12 OQ-A1/A2). Adopting it = one **SNP** IDENTITY report per boot, settlement as a signed message under the attested key, Local profile kept dev-only.

### 4.1 Identity = launch measurement

Measured direct boot (kernel-hashes): the measurement covers OVMF, kernel, initrd, cmdline. Any host producing a valid SNP report with an approved measurement is running approved code — no machine registry exists.

### 4.2 One report per boot, report-bound signing key

Per-response hardware reports are unnecessary and slow. At boot, an instance obtains one SNP report — the **IDENTITY report_data** of §4.0 (`tag 0x01`, `body = enclave_pk ‖ rm_digest`) — binding the signing key and the runtime manifest at once; all subsequent artifacts on the sync path — transition receipts, seals, roster events, RA-TLS certs — are signed under `enclave_pk`. Since the code is what is attested, "the code asserts X" under this key carries the same weight as X in `report_data`, without serializing traffic through `/dev/sev-guest`. **Settlement is no exception:** it too is a signature under this boot-attested key (domain tag `SETTLEMENT`), verified by L2 against the registered `enclave_pk` — no per-batch report (§4.0).

**`pk` here is the *enclave key* `enclave_pk`, which is certified under the operator's attester root (see §2.2).** The enclave generates `enclave_sk`/`enclave_pk` in-TEE and binds `enclave_pk` in its SNP report; the report proves *code*. Separately, the operator's **attester root** (`attester_sk`) signs `enclave_pk` into the L2 deployment record, proving *which operator*. A verifier therefore checks both: the report binds `enclave_pk` to an approved measurement, **and** `enclave_pk` is certified by a registered `attester_address`. The attester root itself never enters the enclave and never signs payloads.

### 4.3 Mandatory verifier checks (BDP peers, L2 — identical)

- AMD chain: VCEK → ASK → ARK, correct product line, certs via KDS.
- `measurement` ∈ latest anchored `SK_policy`-signed policy for the BDP role. (The fingerprint committee is a separate BFT trust domain, not SNP-measured — §2.1.)
- Guest policy: `DEBUG = 0`, `MIGRATE_MA = 0`, SMT per policy.
- `current_tcb` ≥ per-component floors (bootloader, TEE, SNP fw, microcode).
- `report_data` binds presented key + context label; challenge nonce for interactive attestation (report replay prevention).

### 4.4 RA-TLS

All intra-deployment BDP channels (BDP↔BDP: roster ops, OPRF partial evals, gossip) are mutually attested TLS — SNP report in a certificate extension, verified per §4.3 in the handshake. Discovery inputs (seed lists, DNS — operator-controlled) are untrusted and grant nothing; the operator can hide peers (DoS) but never introduce one. Client-facing TLS terminates in-TEE.

### 4.5 Attested runtime manifest — binding the data source into the report (added v0.7)

**Problem.** Attestation proves *code* (measurement) and, via §7, the *state the code read*. Neither proves **which upstream the code was talking to.** The same attested `plaid-server` binary, byte-identical measurement, can be pointed at production Plaid or at a sandbox/proxy; a `teller-server` defaults to `environment = "production"` but takes `"sandbox"` at runtime; a whole `mock-server` fabricates data. Without binding the data-source configuration, an operator produces perfectly-attested, perfectly-committed payloads over **fake or sandbox data**, and a downstream consumer (or the fingerprint committee's global dedup) cannot distinguish them from real bank data. This is threat **A13**. The defense is to make the data source a **disclosed, bound, verifiable** property of every payload — so that "provably production" and "provably sandbox/mock" are both first-class, checkable claims.

**What the measurement already covers (do not re-bind, just require in policy).** Provider *type* is the binary — `mock`/`plaid`/`yapily`/`teller` are separate binaries, each reading only its own top-level config key — so the launch measurement already fixes it. In release builds the API base URL is a **compiled-in constant** (`production.plaid.com`, `api.yapily.com`, `api.teller.io`); the runtime `api_base_url` override exists **only under the `devmode` cargo feature**, which changes the binary and therefore the measurement. Likewise `processing_version` is a code enum, not config. Consequence: **a correct `SK_policy` measurement policy is the primary control** — it must (a) bless only *release* (non-`devmode`) measurements for production data classes, and (b) never list `mock-server`'s measurement for a production data class. Get this right and base-URL redirection and mock substitution are caught by measurement alone.

**What the measurement does NOT cover — the runtime manifest.** The residual behavior-determining, data-source-and-semantics config is supplied at boot within one measured binary and must be canonicalized, hashed, and bound. Define the **runtime manifest** `RM` = the canonical (sorted-key, fixed-encoding, versioned) serialization of exactly these fields, secrets replaced by non-secret commitments:

| Field | Source | Why it must be bound |
|---|---|---|
| `provider` | binary / top-level key | Cross-check against measurement; `mock` ⇒ fabricated data. |
| `build_profile` (`release` \| `devmode`) | compile feature | `devmode` ⇒ base URL is runtime-overridable; must be visible even though it also shifts the measurement. |
| `effective_base_url` | resolved constant or `devmode` override | The actual upstream host. In release = the production constant; any other value is non-production. |
| `provider_environment` | Teller `environment` (`sandbox`/`development`/`production`); Yapily `fix_sandbox_iban_checksums`; Plaid `jurisdiction` | The in-binary sandbox/prod selector. Teller's enum is the one explicit case; bind it verbatim. |
| `bank_identifier_scheme` (effective) | Yapily/Teller field; Plaid derived from `jurisdiction` | Changes the canonical fingerprint preimage; **must match the fingerprint committee's `financial_institution_id_schemes` (§2.1) or one institution splits across dedup buckets.** Doubly load-bearing. |
| `credential_id` | non-secret part / commitment of the API credential: Plaid `client_id`, Teller `application_id`, Yapily `HMAC(k, api_key)` | The credential selects the aggregator account/environment. Bind the **non-secret identity or a commitment**, never the secret (`secret`/`api_secret`/`webhook_signing_secret` stay redacted and out of `RM`). |
| `sealing_key_is_zero` (bool) | `tee.sealing_key` == all-zeros | An all-zeros key is the dev/mock tell and a world-known identity (P0-3). Its *derived pubkey* is already in `report_data`; surface the boolean too. |
| `peer_measurements` (schema 2, RFC-0009) | `tee.snp.peer_measurements` | The launch measurements this instance hands the enclave key to: the admission policy, disclosed. |
| `srs_digest` (schema 3, RFC-0010) | `commitment.srs` | The KZG SRS the proofs are made under; a verifier loads the same one by digest. |
| `jurisdiction` (schema 5, RFC-0016) | Plaid / Teller / Yapily `jurisdiction` | The deployment's jurisdiction; the production policy requires `bank_identifier_scheme` to fit it (US → `aba`; GB, EU and the EU codes → `dbc`/`bic`; …). |
| `upstream_pins` (schema 5, RFC-0016) | `<provider>.upstream_ca_file` | SHA-256 of each DER CA certificate the provider HTTP client trusts *exclusively*; empty means the platform root store. The measured client enforces exactly the bundle it discloses, so the production policy can require a pinned upstream and the verifier can list which CAs it accepts. |
| `manifest_schema_version` | constant | Canonical-form evolution (never in-place, per §9.3). Today 6, which dropped the reserved-zero `fs_committee` of schema 4 (RFC-0015). |

Everything else is **allowlisted-inert** and explicitly excluded from `RM`: bind addresses and ports (`grpc.host/port`, callback/consent listen addrs, public URLs), `store` backend + pool/TTL knobs, `management.*`, `commitment.retention_days`, consent-timing fields, log level. These must be provably unable to change data semantics (§9.3); if any ever does, it moves into `RM`.

**Binding mechanism (no per-response hardware report).** This is precisely the **IDENTITY report** of §4.0 (`tag 0x01`): at boot compute `rm_digest = SHA-256(canonical(RM))` and take the one SNP report with `report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)`. Every artifact signed under `enclave_pk` (per-change signatures, the `SyncCommitment`) then inherits the manifest binding for free. Emit `RM` **in cleartext** (it holds no secrets) in the `SyncCommitment` so a verifier recomputes `rm_digest` and re-derives `report_data`. *(Today `report_data` is `SHA-256(root)‖pk` with no `RM`; this is the change.)*

**Verifier / L2 policy (the payoff).** With `RM` bound and disclosed, a consumer or L2 enforces a per-data-class policy, e.g. for real-value flows: `provider ≠ mock` ∧ `build_profile = release` ∧ `effective_base_url = ` the registered production host ∧ `provider_environment = production` (Teller) / `fix_sandbox_iban_checksums = false` (Yapily) ∧ `bank_identifier_scheme ∈` committee-accepted schemes ∧ `credential_id ∈` a registered production-credential set ∧ `¬sealing_key_is_zero` ∧ `bank_identifier_scheme` fits `jurisdiction` ∧ `upstream_pins ≠ ∅` ∧ `upstream_pins ⊆` the CAs the verifier accepts for the provider (RFC-0016). A sandbox/mock deployment yields an `RM` that **provably** says so — safe to route as test traffic, rejectable for real value, with no ambiguity.

**Provider-specific caveat — Yapily has no non-secret prod/sandbox indicator.** Yapily uses one URL for both; the environment is chosen by the *secret* API credentials, and the only plaintext tell is `fix_sandbox_iban_checksums`. So `provider_environment` for Yapily cannot be proven from non-secret config alone. Options: (i) bind a commitment to the credential identity (`credential_id = HMAC(k, api_key)`) and maintain a registry mapping production credential-commitments → allowed, so the *verifier* (not the operator) decides prod-vs-sandbox; or (ii) pin the aggregator's production TLS identity (provider-API cert pinning) and bind that pin into `RM`. RFC-0016 lands (ii) as `upstream_pins` — but Yapily serves sandbox and production from the same host and CA, so the pin proves the deployment talks to Yapily, not to which Yapily; option (i) is still what would close it. **Yapily production cannot be distinguished from Yapily sandbox by attestation**; document that limit rather than imply the manifest closes it.

---

## 5. Key Management — Distributed Key, Epoch KEKs

### 5.1 Hierarchy

| Key | Lives | Purpose |
|---|---|---|
| `s` (group secret, per deployment) | **Nowhere** — fixed by DKG, never materialized | Root of derivation via threshold OPRF |
| `s_j` (share) | TEE memory of roster member `j` | Partial evals; weight ≥ t+1 derives, ≤ t reveals nothing |
| `KEK_e` | TEE cache; `KEK_e = KDF(OPRF_s("kek" ‖ ns ‖ e))` | Wraps DEKs of records **created** in epoch `e` |
| `DEK_r` | Generated at write; at rest only wrapped in the envelope | AEAD over one record |
| `attester_sk` (SRA root) | secp256k1 wallet key: the organisation's credential, held where enclaves are registered and L2 transactions are submitted — **not** by the BDP, whose requests to the fingerprint committee the enclave signs (RFC-0015 Stage 4) | Signs deployment registrations **from a verified attestation only** (`cli attester sign --identity-request`) and the settlement submission, recoverable ECDSA over `keccak256`; its Ethereum address = SRA identity on L2 (§2.2) |
| `enclave_sk` | Derived in-TEE, report-bound (§4.2); certified under `attester_sk` | Signs payloads/receipts/seals, and the evaluate pages, fingerprint claims and seal proposals sent to the fingerprint committee (tags `0x16`/`0x17`). Formerly `SK_inst`; today the `sealing_key`-derived Ed25519 key = `enclave_public_key` |
| `PK_att` (committee group key) | The **fingerprint committee's** threshold key (dealerless BLS DKG, `n ≥ 3f+1`; §2.1) — external, not a BDP key | **Threshold BLS** finalizes FS seals; per-epoch group pk in the L2 registry |
| `SK_policy` | Offline, DevLab k-of-n | Policy, roles, TCB floors, genesis format |

Derivation is deterministic and `s` is fixed for the deployment's lifetime: any attested quorum, at any future time, re-derives `KEK_e` for any past epoch from its label. **Epochs are data partitions, not validity windows** — no expiry, nothing kept alive.

### 5.2 Genesis (operator-initiated, protocol-registered)

Operator boots the cohort; instances mutually attest; Pedersen-style DKG over pairwise RA-TLS (commitments, pairwise shares, complaint-based disqualification) fixes `s = Σ f_i(0)` without materializing it. Cohort commits roster gen 0 (group pk, members' report-bound keys, measurements, roles, weights, t) — and the deployment is **registered on L2** as deployment ID. (The fingerprint committee's threshold key is born by *its own* DKG, in the external service — not part of BDP genesis; §2.1.)

### 5.3 Membership: roster, join, eviction — automatic, shares never leave TEEs

- **Roster on the anchor is membership truth** (quorum-signed generations).
- **Join** = resharing extending the roster (same `s`, fresh shares, +1 member); rate-limited; anchored.
- **Eviction** = shares are obsoleted, not revoked: after grace-period liveness failure, the surviving quorum reshared to the reduced roster; all prior-generation shares become inert wherever they sit. A returning member sees the newer generation on the anchor and re-joins cleanly.
- **Automatic shrink/rotate:** scheduled proactive resharing (same `s`, fresh shares) plus liveness-driven eviction give continuous share rotation with zero human involvement and zero material at rest.
- **Disclosed parameters:** each roster generation exposes (n, t, weights, measurement set) — the basis for per-data-class floors (G6, OQ-M4).

### 5.4 Epoch KEK derivation (threshold OPRF, 2HashDH)

Blind `H("kek" ‖ ns ‖ e)` → collect partial evals of weight ≥ t+1 over RA-TLS → Lagrange-combine, unblind, KDF. Current-epoch KEKs derived eagerly at epoch start and instance join ⇒ **no quorum interaction on any hot path**; historical epochs derived lazily on cache miss (32 B each; working set trivial). Epoch width = blast radius of a hypothetical single-TEE break (that TEE's cached KEKs only, never `s`). Default: monthly per namespace.

### 5.5 Retention and crypto-shredding (G8)

- Record-level: destroy the wrap (versioned envelope update) ⇒ record unrecoverable even with `KEK_e`.
- Epoch-level: quorum-signed tombstone for (ns, e) anchored ⇒ all members refuse partial evals for that label ⇒ every record of the epoch cryptographically erased while ciphertext still sits in the operator's store. GDPR Art. 17 as a derivation-refusal proof.

### 5.6 Invariants

- **`s` survives all rotations.** Resharing preserves `s`. A new DKG (`s' ≠ s`) breaks derivability of every historical epoch ⇒ full re-wrap migration, heavyweight, anchored, never routine.
- **No hardware sealing.** `SNP_GET_DERIVED_KEY` binds material to one chip — reintroduces machine-dependence; rejected.
- **Durability is the operator's disclosed choice** (multi-operator model): survivable iff surviving weight ≥ t+1. Single-operator/DevLab profile may add weighted keeper CVMs on DevLab infra so keepers alone meet t+1 (optional profile, not the default protocol requirement). Rebuild-from-upstream remains the fallback for re-fetchable state.

---

## 6. Data Layer: Epoch-Tagged Envelopes over an Untrusted KV

### 6.1 Schema

```
record_key : bytes  -- application key (HMAC-blinded option, §6.4)
version    : u64    -- monotone per record (CAS)
epoch      : bytes  -- creation-epoch label, plaintext (selects the KEK; also AAD-bound)
envelope   : bytes  -- wrap(DEK_r under KEK_e) ‖ nonce ‖ ct ‖ tag
```

### 6.2 Paths

**Write:** local `DEK_r` → seal payload → wrap under cached current-epoch KEK → CAS store. Fully local. **Read/update (incl. consent revocation years later):** epoch tag → KEK (cache or lazy quorum derivation) → unwrap → operate; updates are versioned writes under the **creation-epoch** KEK, keeping a record's whole history in one key partition.

### 6.3 AEAD binding

XChaCha20-Poly1305, random nonces (no cross-instance coordination). **AAD = ns ‖ record_key ‖ version ‖ epoch ‖ schema_version**, applied to payload AEAD *and* wrap. Transplants across key/ns/version/**epoch** fail the tag; version-CAS makes the store able to serve only older complete tuples — which is exactly the rollback problem §7 closes.

### 6.4 Key privacy / dedup index

`record_key = HMAC(K_index, logical_key)`, `K_index = KDF(OPRF_s("index" ‖ ns))` — equality and dedup work without plaintext. Residual: access patterns + coarse creation time (epoch tag). ORAM out of scope v1.

### 6.5 Intentionally lost

No plaintext-side range queries/joins/indexes; secondary indexes are the service's own encrypted records.

---

## 7. State Integrity: Cursor Monotonicity, Settlement Nullifiers, Delta-Sync Continuity

**Principle (G4):** attestation proves the *code*; this section proves the *state the code consumed*. Both are required for a payload to be credible.

> **Resolved R2 (v0.11):** the earlier "quorum-sealed Verkle-root chain + L2 monotone head" is **retired**. It is not what is built, and the same attacks are closed more cheaply by the mechanisms below (cursor monotonicity + settlement nullifiers + FS `ClaimAfterSeal`), with read-rollback accepted as a **bounded residual risk** (§11) rather than structurally closed. The word "seal" now means only the FS batch seal (R5), not a per-deployment Verkle head.

### 7.1 Structure — two paths, two integrity stories

The BDP produces two kinds of output, and each has its own (lighter) integrity mechanism:

- **Settlement path (value → L2, via the TP).** The anti-rollback primitive is **cursor monotonicity, enforced in-TEE**: per consent/loader the enclave advances the cursor only after verifying the FS seal for that batch (§4.0 settlement signature, `blind-batch-sealing-plan.md` §4 step 4). A rolled-back store can only re-present an *older* cursor; the enclave never regresses, so it never re-settles under a stale cursor. On-chain, **set-once nullifiers** (`settlements[ctx]`, `N` spent) make replay / double-settle / forking a batch structurally unsubmittable, and the FS **`ClaimAfterSeal`** freeze plus first-claim consensus (§7.4) close cross-epoch/duplicate dedup. No per-deployment root chain and no L2 monotone head are needed.
- **Read path (sync/query → clients).** Integrity is **RFC-0003 delta-sync continuity**: each change carries Verkle prev/curr proofs, and consecutive syncs chain via `prev_commitment_root`, which the client checks against the root it stored last time. This detects tampering *within* the committed set and any continuity break — but it does **not** structurally prevent an operator from serving a rolled-back read (there is no external head to fail against). That gap is the accepted bounded residual (§11): a read can be stale up to the client's last-seen root, detectable by continuity, not prevented.

Serialization exists only where the domain already requires it — per consent (two ingestions for one consent never run concurrently; enforced by version-CAS, once OQ-S1/OQ-D1 land). Distinct consents advance with zero coordination; **no global sequencer, sealer quorum, or seal chain exists or is needed.**

```mermaid
flowchart LR
    subgraph OPD["Deployment (one operator)"]
        direction TB
        subgraph BDP["BDP enclave (per-consent cursor, monotone in-TEE)"]
            I1["ingest c1: cursor k to k+1"]
            I2["ingest c2: cursor m to m+1"]
        end
        KV[("untrusted KV<br/>envelopes + cursors")]
        FS["Fingerprint committee<br/>first-claim + f_fold + two-step seal"]
        I1 --> KV
        I2 --> KV
        I1 -->|blinded F, ProposeSeal| FS
    end
    BDP -->|"reads: RFC-0003 delta-sync,<br/>client checks prev_commitment_root"| CL["Clients"]
    FS -->|"settle_sig under registered enclave_pk"| TP["TP"]
    TP -->|"SU + handle"| L2["L2: set-once nullifiers<br/>settled_pools ctx+pool_epoch, N + registry"]
```

### 7.2 Verkle tree — delta-sync read integrity only (resolved R3, v0.11)

**Scope, decided.** The Verkle tree is a **client-verification aid for reads**, nothing more. It is the shipped RFC-0003 structure — a KZG/BLS12-381 tree scoped **per-`(consent, account, cursor)`** — and it carries **no** settlement, dedup, or anti-rollback duty. There is no deployment-wide "ingestion root," no cumulative state root, and no root sealed into any chain (all retired with R2). What it provides:

- **Per-change proofs.** Each streamed `TransactionChange` carries `prev`/`curr` Verkle proofs against the session root, so a client can verify the change against the `commitment_root` in the final `SyncCommitment`.
- **Sync-to-sync continuity.** Consecutive syncs chain via `prev_commitment_root`; the client checks it equals the root it stored last time. This is the only thing that makes a *read* rollback detectable (§7.5) — a bounded residual, not a structural bar.

**OQ-S3 closed:** the tree is **neither** a cumulative deployment root **nor** a per-batch settlement root — it is per-`(consent,account,cursor)` delta-sync state, and settlement uses no tree at all. **OQ-S6 (ZK transition proof) superseded:** with no root sealed into a chain there is no root transition to prove; the settlement record set is bound by the FS-verified `f_fold` (§7.4) and the total by `settle_sig` (§4.0), neither of which is a Verkle transition.

**As-built defects that still matter (they weaken read integrity, §12 OQ-S5):** the shipped SRS has a **publicly derivable trapdoor** (proofs forgeable), the tree indexes only 4 of 32 key bytes (**stem-collision** data loss at ~thousands of tx/account), and there is no true **non-membership** proof for untouched keys. These are P0/P1 fixes for the read-integrity guarantee even though Verkle no longer has any settlement role.

### 7.3 Verification rule at L2 (per settlement)

Settlement is the only thing L2 verifies; reads are verified client-side (RFC-0003, §7.1). Per submitted SU (`blind-batch-sealing-plan.md` §6):

1. **FS handle** threshold-signature valid vs `PK_att(fs_epoch)`.
2. **Settlement signature** `settle_sig` over `handle_hash ‖ amount ‖ currency ‖ worldwideDay` verifies under the **registered** `enclave_pk` (looked up via the handle's `attester`), whose registration is `active` and whose `measurement`/`platform_tcb` still meets the current floor (§10.3).
3. **Ephemeral-key** signature over `su_hash` vs `handle.N`.
4. **Set-once nullifiers:** `settlements[ctx]`, `N` unspent — this is where replay/double-settle/fork die.
5. **Posting window:** `SU.worldwideDay` ∈ the validating key's registered `[start_wwd, end_wwd]`; `SU.amount > 0`.

There is no `seal_n`, no per-deployment head, and no on-chain Verkle proof: the record set is bound by the FS-verified `f_fold` (§7.4, held in FS state, auditable via `GetSealedBatch`), and the total is bound by `settle_sig`.

### 7.4 Provable dedup (G5) — FS consensus first-claim (resolved R1, v0.11)

**Decided:** dedup is the **fingerprint committee's consensus first-claim**, not Verkle absence/inclusion proofs. The Verkle-proof formulation of earlier drafts is **retired** — true non-membership isn't implemented and the tree's stem-collision hazard makes absence unreliable anyway (§12 OQ-S5), and two dedup mechanisms is strictly worse than one. The *property* G5 targets — dedup decisions are non-silent and independently verifiable — is preserved; only the mechanism changes.

The mechanism (per §2.1 and `blind-batch-sealing-plan.md` §1–4):

- **Blind fingerprint.** The BDP enclave blinds each transaction's canonical preimage locally; the committee computes `F` via threshold VOPRF and never sees plaintext or amounts (the strongest form of §6.4's blinded index, done by a separate committee).
- **First-claim consensus.** Each `(epoch, F)` is claimed at most once through the committee's Simplex log; first-wins by consensus order, retries idempotent per `loader_context`. A later claim of the same `F` returns `DUPLICATE`.
- **Verifiable, non-silent record set.** A batch's won records are bound by **`f_fold`** — a fold over the won `(F, ctx)` pairs that the committee *verified* against its own finalized claim pool (`SealFoldMismatch` on any omit/add/substitute). This is what makes exclusion auditable (A8): the won/excluded split is a consensus fact, recoverable out of band via `GetSealedBatch(ctx)`, not a `warn!`-and-drop.
- **`ClaimAfterSeal` freeze.** A new first-claim under a sealed `ctx` is deterministically rejected, so a sealed batch's membership can't be quietly extended later.

**Note on amounts / fuzzy matching.** The committee is amount-blind by construction; binding the *settled value* to the won set is the enclave's settlement signature (§4.0), not the committee's job. If fuzzy/payload-field matching were ever required it would move plaintext into the committee's trust set — an explicit, deliberate widening, not assumed here (OQ-S4). Verkle stays for delta-sync read integrity only (see R3, §7.2).

### 7.5 Rollback/fork closure (R2)

No single monotone head; closure is layered by attack:

- **Settlement rollback / double-settle / fork (A5/A6 for value):** **structurally closed on-chain** by the set-once nullifiers (§7.3.4) — a given `ctx`/`seal_id`/`N` settles exactly once, so a restored old DB or a parallel cohort cannot re-settle or fork a batch. Independently, **cursor monotonicity in-TEE** means the enclave never re-emits a settlement under a regressed cursor, and **`ClaimAfterSeal`** freezes a sealed `ctx`.
- **Re-genesis (A7):** closed by identity, not a head — a wiped deployment either reuses its registered `enclave_pk`/attester (and its cursor/nullifier history still binds it) or presents a new registration (visible, governed; §2.2/§10.3).
- **Read rollback (sync/query, A5 for reads):** **not** structurally closed — accepted as a **bounded residual** (§11). RFC-0003 continuity (`prev_commitment_root`, client-checked) makes it *detectable* and bounds it to the client's last-seen root; there is no external head that would make it unsubmittable. Critical consumers wait for the value to appear on the settlement path (which *is* closed) rather than trusting a bare read.

### 7.6 Freshness and liveness (resolved R4, v0.11)

**No read-freshness primitive; there is no L2 head to age.** Decided (R4): read "staleness" is **folded into the read-rollback residual** (§7.5/§11) — RFC-0003 continuity makes a stale/rolled-back read *detectable* (the client's `prev_commitment_root` fails to match or fails to advance), but nothing forces the operator to serve fresh data, and no attested read-timestamp is added. The only positive freshness bound is on **settlement**: the **posting window** `SU.worldwideDay ∈ [start_wwd, end_wwd]` of the validating FS key (§7.3.5). Consumers needing a fresh, non-repudiable value wait for the settlement path, not a read.

- **Liveness = stall, not fork.** If the FS committee is under quorum (< `t`), no seals/settlements land — visible as SUs not appearing on L2 — but **safety holds**: the enclave's cursor never regresses, so nothing double-settles or forks. *Safety never depends on committee liveness.*
- **Tail censorship (A9):** withheld data surfaces as a consent whose **cursor stops advancing** — detectable by the affected party, not preventable (availability caveat, localized per consent).
- **Snapshot-restore of a live CVM:** an enclave restored to a **stale cursor** must not take externally-visible actions until it reconciles its cursor against L2/FS finalized state (the nullifier/claim record); a restored-behind instance quarantines rather than re-emitting. This replaces the old "chain-head ≤ 2·Δ" check — cursor reconciliation, not head-age, is the primitive now.

---

## 8. (reserved)

Periodic Merkle checkpointing from earlier drafts is retired along with the seal chain (R2, §7); anti-replay/rollback for value now lives in the settlement nullifiers + cursor monotonicity. An external transparency log / witnesses / RFC 3161 remain available as *optional* redundancy for the L2 registry, not load-bearing.

---

## 9. Build, Release, Governance

### 9.1 Reproducible builds
Full image reproducible; CI publishes (source commit, build attestation, expected measurement) for the BDP image. (The fingerprint committee builds and attests separately, in its own repo.) Without this the measurement is an opaque number and G9 collapses.

**Concretely (v0.8):** each release publishes `attestation-registry-<version>.json` (RFC-0013) — the launch measurements of the reference guest profile and the SHA-256 of every release binary — and the release workflow signs it with the release signing key (RFC-0016; `cli release sign`, seed from a CI secret, never on disk). A verifier that lists the key under `release_signers` counts measurements only from a fragment it signed, so `SK_policy`'s "bless only release measurements" is, for now, "accept only what release signing key signed". Reproducibility of the build itself is still open: the signed fragment states what release signing key measured, not that anyone else can rebuild it.

### 9.2 Policy lifecycle
```mermaid
flowchart TD
    R["New release (role r)"] --> RB["Reproducible build → M_new(r)"]
    RB --> P["Policy P_k+1 signed offline by SK_policy<br/>(add M_new; drop M_old after rollout; TCB floors)"]
    P --> AN["Anchored (L2 registry)"]
    AN --> EN["Roster admission, OPRF participation, seal verification<br/>accept only latest anchored policy"]
```
Policy rollback prevented by anchoring; mixed measurements allowed during rolling upgrades while both are in policy.

### 9.3 Runtime input discipline
Anything behavior-determining is measured or authenticated. Operator-tunable surface (bind addrs, peer hints, resources) is an audited allowlist that cannot affect data semantics. Security-relevant time comes from the seal/anchor chain, not host NTP. DNS untrusted (RA-TLS self-authenticates endpoints).

**Concretely (v0.7):** the behavior-determining split is realized as (i) the launch measurement (provider binary, release-vs-`devmode`, `processing_version`, compiled-in base URL) and (ii) the **attested runtime manifest** `RM` of §4.5 (the data-source/semantics config supplied at boot — Teller `environment`, effective base URL, `bank_identifier_scheme`, `credential_id`, sandbox tells). The allowlisted-inert set named in §4.5 is exactly the "cannot affect data semantics" surface here. `RM` is bound into the boot report_data and disclosed in each `SyncCommitment`; a mistyped/unknown config key already fails startup (`deny_unknown_fields`), so the manifest cannot silently gain or drop a field.

---

## 10. Operational Flows

- **Deployment genesis:** operator boots cohort → mutual attestation → DKG (BDP roster for `s`) → roster gen 0 + deployment registration on L2 (attester certifies `enclave_pk`) → eager current-epoch KEKs → serve. (The fingerprint committee runs its own DKG in its own service; BDP just calls it.)
- **Scale-out / scale-in / rotation:** join-by-reshare, evict-by-reshare, scheduled proactive resharing — automatic, anchored, share-material never at rest, never outside TEEs.
- **Upgrade:** rolling replace under mixed-measurement policy; replaced instances re-join as new members.
- **Sub-threshold loss:** historical KEKs underivable ⇒ re-ingest re-fetchable state under fresh genesis (new registration); retention-bound state gone by construction. The operator's (n, t, weights) — disclosed on the roster — price this risk.
- **Tampering suspicion:** tag failures / continuity failures / head-age violations ⇒ quarantine, off-operator alert, incident review with L2 chain + roster history as evidence.

### 10.1 Manifest verification handshake (added v0.7)

How a consumer/L2 establishes — once per BDP session, then amortized — that a payload comes from the approved binary, on approved hardware, **against the declared data source** (§4.5), **for a registered operator**. Here `pk` is the report-bound **enclave key** `enclave_pk` (§2.2); the report proves the code, and step 6 checks that `enclave_pk` is **certified by a registered attester address** (the operator identity). Since a deployment's instances share one certified `enclave_pk`, the cached trusted session is per-*deployment*. Steps 1–6 run once on first contact; steps 7–9 run per payload.

```mermaid
sequenceDiagram
    participant V as Verifier (L2 / consumer)
    participant B as BDP instance (in CVM)
    participant P as SK_policy / registry (anchored)

    Note over B: boot — keygen pk in-TEE, rm_digest = SHA-256(canonical(RM)),<br/>one SNP report with report_data = SHA-512(ctx, rm_digest, pk)
    V->>B: open session (RA-TLS) + challenge nonce
    B-->>V: SNP report, pk, RM (cleartext), nonce echoed
    V->>P: fetch latest anchored policy + credential/source registry
    V->>V: 1. AMD chain VCEK-ASK-ARK, product line; ARK's CRL consulted, chip id not revoked (RFC-0016)
    V->>V: 2. measurement in policy for role — release build, NOT mock, for this data class; from a release-signed release fragment (RFC-0016)
    V->>V: 3. policy bits DEBUG=0 / MIGRATE_MA=0 / SMT, TCB floors, nonce fresh
    V->>V: 4. recompute rm_digest2 = SHA-256(canonical(RM)), check report_data equals SHA-512(ctx, rm_digest2, pk)
    V->>V: 5. source policy on RM — provider not mock, base_url registered, env production, scheme in committee and fits jurisdiction, upstream pinned to an accepted CA, credential_id in registry, sealing_key non-zero
    V->>V: 6. enclave_pk certified by a registered attester_address (registration sig), cache to measurement + RM (trusted session)
    Note over V,B: per payload (amortized)
    B-->>V: TransactionChange(es) + SyncCommitment (root, prev_root, cursor, RM, seal ref)
    V->>V: 7. per-change Ed25519 verify under pk (bound to consent/account/cursor/root, OQ-S2 fix)
    V->>V: 8. Verkle multiproof of each change vs root, replay root
    V->>V: 9. freshness — seal within delta of head, prev_root continues stored head (sec 7.3)
```

Any check failing ⇒ reject the payload and quarantine the session; a manifest mismatch (`rm_digest' ≠ bound`) or a source-policy violation is a hard reject, not a warning. Because `RM` is bound into the boot report and echoed in every `SyncCommitment`, an operator cannot serve one manifest to the verifier and run against a different source — the two would not hash-match. **As-built:** none of steps 1–5, 7-binding, 8-vs-real-root, or 9 exist as described; today the CLI verifies only self-signed Local attestation + per-change signatures + proofs against the *stream's own* root, with no policy, no `RM`, and no freshness (see §12 OQ-A1/OQ-S8).

### 10.2 What is sealed, and what it prevents (added v0.7)

"Sealed" = cryptographically committed and either threshold-finalized (fingerprint committee), attested-bound (report-bound key), or anchored (L2 head). The layers and what each *actually* buys:

| Sealed artifact | Binds | Prevents | As-built |
|---|---|---|---|
| Per-change Ed25519 signature under `pk` | `change_type, id_hash, content_hash, prev/curr proof` — **must also bind** `deployment, consent, account, cursor, root` (OQ-S2) | Tampering a streamed change; (with the added binding) cross-session/-account replay | ⚠ signature exists; binding fields missing |
| Verkle root + per-change proofs (`SyncCommitment`) | The exact multiset of `(id_hash → content_hash)` the code emitted this session | Silently altering the committed set after the fact; client can replay to the same root | ✔ but dev SRS ⇒ forgeable (OQ-S5), per-account scope |
| IDENTITY report (§4.0, one per boot) = `enclave_pk ‖ rm_digest` | Code (measurement) + **data source** (`RM`, §4.5) + signing key | Attesting real code over sandbox/mock/wrong-upstream data (A13) | ✗ manifest not bound |
| SETTLEMENT signature under boot-attested `enclave_pk` (§4.0) = `handle_hash ‖ amount ‖ currency ‖ wwd` | The settled total/currency/day to the FS-won record set, per batch | TP re-currencying/re-dating/inflating a settlement (`blind-batch-sealing-plan.md` §4) | ✗ settlement path not built in BDP |
| Fingerprint committee `(epoch, F)` claim + two-step seal | Global first-claim of each transaction fingerprint | A transaction being counted twice across SRAs; a silent re-use | external service exists; **BDP does not call it** (§2.1) |
| L2 monotone head `(n, Root_n)` + per-consent chain | prev→new head continuity per deployment | Rolling back to omit committed history (A5); forking (A6) | ✗ unbuilt |
| Epoch-tagged AEAD envelope (target §6) | `ns ‖ key ‖ version ‖ epoch` on ciphertext + wrap | Forging/transplanting a **stored** record (A4) | ✗ tokens stored plaintext |

**Faking stored data ⇒ faking a transaction? No — but read the boundary carefully.** Transactions are **never stored** (pull-through, §3.1); the store holds only tokens, content-hash snapshots, and Verkle tree state. So an operator cannot mint a fake transaction *out of stored data* — there is no stored transaction to forge. A fabricated transaction can only enter via: (a) a code change — caught by **measurement**; (b) a rogue upstream (sandbox/mock/MITM) — caught by the **manifest** (A13) plus provider-API cert pinning (still open); or (c) tampering the streamed change — caught by the **per-change signature**. The Verkle commitment faithfully commits *whatever the attested code emitted*; it proves "these are the code's outputs," and the match to the real bank rests on measurement + manifest + a pinned channel, **not** on the commitment. State this explicitly so no one over-reads the commitment as a bank-authenticity proof.

**Skipping / omitting a transaction.** Two distinct cases:
- **Rolling back already-committed transactions** (drop history via an old store snapshot, A5): prevented at the target by the **L2 monotone head** — a submission not extending `Root_n` is unsubmittable — and surfaced meanwhile by `prev_commitment_root` continuity. *Unbuilt today* (no head, no continuity enforcement): a cursor rollback silently replays old tree state.
- **Omitting one transaction the bank returned, within an otherwise-valid batch** (A8/A9): **not structurally prevented** — the verifier has no independent ground truth for what the bank returned. It is bounded and made *detectable*, not impossible, by: (i) delta-sync re-surfacing — a dropped-but-still-present transaction reappears as `Added` on the next sync, *unless the operator also rolls the snapshot back* (so snapshot integrity is load-bearing); (ii) at the target, a per-consent head that **stops advancing** exposes tail-censorship to the affected party; and (iii) true Verkle **absence proofs** (OQ-S5.2, not yet implemented) would let acceptances prove the content key was genuinely new rather than silently swallowed. Be honest in consumer-facing claims: omission-at-source is an availability/detectability property, not a prevention.

### 10.3 Deployment registration (added v0.9)

One registration per deployment, **not per machine** (G7). The operator's attester root certifies a single in-TEE `enclave_pk` (§2.2); L2 independently re-checks the code via the SNP report, so the operator's signature confers *identity/accountability*, never the power to bless unapproved code.

```mermaid
sequenceDiagram
    participant OP as Operator (holds attester_sk, untrusted for data)
    participant E as Genesis enclave (in CVM)
    participant L2 as L2 registry
    participant P as SK_policy (anchored)

    Note over E: boot — cohort mutually attests over RA-TLS, DKG fixes s (never materialized),<br/>keygen enclave_pk in-TEE, one SNP report binds enclave_pk, assemble RM
    E-->>OP: registration request (enclave_pk, SNP report, measurement, rm_digest, committee/group pubkeys, params)
    OP->>OP: attester_sk signs the request — binds it to attester_address
    OP->>L2: submit signed registration
    L2->>P: fetch latest policy + known-operator set
    L2->>L2: 1. AMD chain + measurement in policy (release, per-role, NOT mock for this class)
    L2->>L2: 2. report_data binds enclave_pk, policy bits DEBUG=0 / MIGRATE_MA=0, TCB floors
    L2->>L2: 3. attester signature valid, attester_address known or admissible
    L2->>L2: 4. no conflicting live deployment for this attester (or a valid succession, OQ-G3)
    L2->>L2: 5. record deployment_id, attester_address, enclave_pk, measurement set, platform_tcb, rm_digest, committee keys, genesis head (n=0, Root_0), status=active
    L2-->>OP: deployment registered (deployment_id)
    Note over E,L2: scale-out adds NO L2 record — a new CVM proves the measurement over RA-TLS<br/>and receives enclave_sk + its s-share from an attested peer, invisible to L2
```

**Steps.**
1. **Operator identity, once.** The operator holds `attester_sk`; `attester_address` is its public identity, optionally pre-known to DevLab/L2 (governance choice, OQ-G3/OQ-M4). It is created once and reused across the operator's deployments.
2. **Genesis (in-TEE).** The cohort boots, instances mutually attest over RA-TLS, DKG fixes the data secret `s` (never materialized), the genesis enclave generates `enclave_sk`/`enclave_pk` in-TEE and takes one SNP report binding `enclave_pk`, and assembles the runtime manifest `RM` (§4.5) → `rm_digest`.
3. **Registration request (public, no secrets).** `(enclave_pk, SNP report, measurement, rm_digest, committee/group pubkeys, deployment params)`.
4. **Attester certifies.** `attester_sk` signs the request, binding it to `attester_address`. This is the *only* thing the operator's root key ever signs.
5. **L2 verifies + records.** L2 checks the AMD chain, `measurement ∈` the anchored `SK_policy` for the role (release build, not `mock-server` for a production class), the policy bits/TCB floors, `report_data` binding `enclave_pk`, the attester signature, and the re-genesis rule (§ OQ-G3). It writes the deployment record and the genesis head `(n=0, Root_0)`.
6. **Live.** Instances serve; the §10.1 handshake now resolves `enclave_pk → registered attester_address`.

**What is registered (the deployment record):** `deployment_id`, `attester_address`, `enclave_pk`, the approved `measurement set` (allows rolling upgrades under mixed measurements, §9.2), **`platform_tcb`** (the TCB level from the IDENTITY report — see below), `rm_digest`, committee/group public keys, the genesis head, and a **lifecycle status** (`active` / `revoked`). No IP addresses, no per-machine keys, no instance list.

**Registration lifecycle carries the "current-policy" guarantee (so no per-batch quote is needed, §4.0).** Because the record binds `enclave_pk` to a `measurement` + `platform_tcb`, L2 evaluates *every* use of that key — sync verification and settlement alike — against the **latest anchored `SK_policy`**, not just against the values frozen at registration:
- **TCB tightening / measurement retirement:** if the anchored floor rises above the registered `platform_tcb`, or the registered measurement leaves policy, the registration **stops satisfying policy** and its payloads/settlements are rejected — fail-closed, with no settlement-time quote.
- **Revocation:** **either** the `attester_sk` **or** DevLab governance (`SK_policy`) can sign a revocation that flips the record to `revoked`; L2 rejects thereafter. Simpler still, **revocation cascades from the attester registry**: removing an `attester_address` from the registry **automatically revokes all deployments registered under it** — no per-deployment revocation needed. This is the compromise response (operator self-revoke, governance revoke, or wholesale attester removal).
- **Re-attestation = re-registration:** to refresh liveness/TCB (e.g. per epoch, or after a firmware upgrade), the enclave takes a fresh IDENTITY report under the new TCB and re-registers `enclave_pk` (or a rotated one) under the **same** attester — updating `platform_tcb`. This is the periodic-re-attestation cadence of §4.0, expressed as an ordinary registry update rather than a new mechanism.

**No per-machine registration (confirming the assumption).** Individual CVMs are never enrolled — identity is the certified `enclave_pk` plus the launch measurement, so any host that boots the approved image, attests over RA-TLS, and receives `enclave_sk` + its `s`-share from an attested peer is *ipso facto* a member. L2 and consumers never learn how many machines exist or which. Scale-out, scale-in, upgrade (rolling, mixed-measurement), and instance replacement therefore touch **no** registry state — only the roster/head evolve. The one registry event beyond genesis is a deliberate identity change: a new `enclave_pk` under the same attester (rotation/continuity) or a new attester address (a visibly distinct operator), per OQ-G3.

**As-built:** none of this exists — no attester root, no L2, no registration, no DKG (§12 OQ-M3/S7/G3, and the identity primitive status in §2.2).

---

## 11. Residual Risks

> **v0.5 note:** the "Status" column below is the *target* disposition. Per §12, most of the mitigating machinery is unbuilt, so today these are open exposures, not residual risks. The rows added at the bottom are the *as-built* risks that dominate now.

| Risk | Status |
|---|---|
| Operator DoS / stalls / partitions | Accepted; loud (settlements not landing, cursor not advancing); fail-closed |
| **Read (sync/query) rollback** (R2) | **Accepted, bounded residual.** No external head closes it; RFC-0003 delta-sync continuity (`prev_commitment_root`, client-checked) bounds it to the client's last-seen root and makes it detectable. Critical consumers wait for the value on the settlement path (structurally closed) rather than trusting a bare read. |
| Per-consent tail censorship (A9) | Detectable by affected party; not preventable |
| Access-pattern + epoch-tag leakage | Accepted v1; blinded index; ORAM out of scope |
| Single-TEE break blast radius | One share (inert) + that TEE's cached KEKs (bounded by epoch width) |
| Operator chooses weak (n, t) | Disclosed on roster; per-data-class floors enforceable by L2 (OQ-M4) |
| SEV-SNP platform vulns | TCB floors + advisory tracking; residual trust in AMD |
| `SK_policy` compromise | Highest-value key; offline k-of-n; anchored history makes misuse evident; zero data-key material |
| Fingerprint-committee code bugs (false dedup, bad `f_fold`) | Bounded by `n ≥ 3f+1` BFT + threshold BLS + consensus determinism; committee is alpha/unaudited (§2.1) |
| Bugs in measured code generally | TEE ships the reviewed artifact; SDLC/review/fuzzing still required |
| **(as-built) Forgeable Verkle proofs — dev SRS** | **Open.** Publicly derivable `τ`; all RFC-0003 proofs forgeable (§12 OQ-S5, P0-1) |
| **(as-built) Plaintext bank tokens at rest** | **Open.** No AEAD; no TTL; operator/DB read = live token theft (§3.1, P0-2) |
| **(as-built) All-zero default sealing key** | **Open.** World-known signing identity unless overridden; not rejected (P0-3) |
| **(as-built) Cross-session signature replay** | **Open.** Per-change signature omits session/consent binding (§12 OQ-S2, P0-4) |
| **(as-built) Verkle stem collisions** | **Closed (RFC-0011).** Variable-depth stem tree: every key has its own leaf slot. |
| **(as-built) No CAS / concurrent-write loss** | **Closed (RFC-0012).** Versioned CAS in the KV layer; one sync per account at a time (lease); commitment sequence on the wire. |
| **(as-built) Self-signed non-TEE attestation** | **Open.** No SEV-SNP; `Local` self-signed COSE is the only path (§12 OQ-A1) |

---

## 12. Open Questions — Codebase Gap Analysis

Each item: what to verify in the existing codebase, and what closing it looks like. IDs referenced from the sections above.

### Attestation (OQ-A)
- **OQ-A1 — Verifier completeness.** Does report verification check *all* of §4.3: DEBUG=0, MIGRATE_MA=0, SMT policy, per-component TCB floors, product line, report_data binding, challenge nonce? (Most implementations check the signature chain and measurement, then stop.)
    - **As-built: none of §4.3 exists.** The only verifier is `verify_local_attestation` (`bdp-sync-validator/src/attestation.rs`), which decodes a **self-signed** COSE_Sign1 document, extracts the P-384 key *from the document's own `certificate` field* (`cabundle: []` — no chain), and checks `user_data == report_data` + a measurement equality. There is no AMD chain, no DEBUG/MIGRATE_MA/SMT/TCB/product-line check, and no challenge nonce (so the report is trivially replayable). `EnclaveVerifierRegistry` / `EnclaveVerificationPolicy` / `AcceptedMeasurement` exist but have **no non-test implementation and are never instantiated by any binary**; the CLI prints "platform verification not implemented" for anything but `Local`. **Closing it = build the real SNP verifier (§4.3) as the sole admission gate.**
- **OQ-A2 — Report-per-boot pattern.** Is the signing key report-bound once at boot (§4.2), or are hardware reports requested per artifact? Any signing key that exists without a binding report is a gap.
    - **As-built: the signing key is bound to nothing.** `LocalEnclave` is constructed once at startup and HKDF-derives its Ed25519 signing key and P-384 "attestation" key from the config **sealing key** — there is no hardware report at all, so the report_data→pubkey binding is self-asserted. This is the "signing key that exists without a binding report" gap, in its strongest form. **Closing it = generate the keypair in-TEE and obtain one real SNP report with `report_data = H(ctx‖pk)` at boot.**
- **OQ-A3 — Measured surface.** Is direct boot with kernel-hashes enabled — kernel, initrd, cmdline actually in the measurement? Inventory every runtime input (env, config files, flags) and classify: measured / authenticated / allowlisted-inert. Anything else is A10.
    - **As-built: nothing is measured.** `measurement = SHA-256("bdp-tee-local-v{version}")` — a constant string, not a binary hash (and it diverges from the enclave's hardcoded `v0.1.0` the moment the crate version is bumped). The entire behavior-determining surface — the HOCON config file, which carries the **sealing key**, the DB connection string, and all provider credentials — is read from an unmeasured host file. A10 is wide open. **Closing it = measured direct boot + move behavior-determining inputs into the measurement or authenticate them (§9.3).**
    - **Config inventory + measured/bound/inert classification (drives §4.5, closes A13).** Provider *type* and the *release-vs-`devmode`* build are already in the measurement (separate binaries; base URL is a compiled-in constant in release, runtime-overridable only under `devmode`); `processing_version` is a code enum. The data-source/semantics fields that are **runtime config within one measured binary and bind nothing today** are: Teller `environment` (default `production`, runtime-settable to `sandbox`/`development`), the effective `api_base_url` (under `devmode`), `bank_identifier_scheme` (Yapily/Teller field; Plaid via `jurisdiction`), the non-secret `credential_id` (Plaid `client_id` / Teller `application_id` / a Yapily `api_key` commitment), Yapily `fix_sandbox_iban_checksums`, and `sealing_key == 0`. **Inert** (must stay data-semantics-neutral, excluded from the manifest): `grpc.host/port`, callback/consent listen + public URLs, `store` backend + pool/TTL, `management.*`, `commitment.retention_days`, consent-timing, log level. See §4.5 for the manifest spec and the Yapily caveat (no non-secret prod/sandbox tell).
- **OQ-A4 — Reproducibility.** Can a third party rebuild each role's image to the published measurement today? Which build steps are non-deterministic?
    - **As-built: no.** A static MUSL `FROM scratch` image exists (`Dockerfile`) but there is no reproducible-build attestation, no published expected measurement, and the "measurement" is a constant string (OQ-A3). G9 collapses until a real measurement is published from a reproducible build.

### Attestation — verdict
The RFC-0004 stack is a **software-only development stand-in**: real Ed25519 signing and a Nitro-*shaped* self-signed COSE document, with `TeePlatform::AmdSevSnp` present as an enum variant and **zero SEV-SNP code behind it**. It proves "some process holding the sealing key produced this," not "the approved binary on approved AMD hardware." Every attestation guarantee in §4 is unbuilt.

### Keys (OQ-K)
- **OQ-K1 — DKG implementation.** What exists: FROST-based, custom Pedersen, or none? Does it support complaint rounds, **weighted shares**, and **proactive resharing that provably preserves `s`**? Is there any code path that reconstructs `s` in one place (must not exist)?
    - **As-built (BDP): none.** There is no DKG, no threshold cryptography, no `s`, and no shares anywhere in the BDP workspace. The entire key hierarchy of §5.1 collapses to **one 32-byte sealing key read from the config file**, from which `LocalEnclave` HKDF-derives everything. The intended threshold stack (§13, threshold BLS via `commonware-cryptography`) is not present in BDP at all.
    - **Reference implementation exists in the sibling repo.** `fingerprint-service-next` (§2.1) ships a **dealerless DKG with proactive resharing that provably preserves the group public key** (`fp-core`/`fp-consensus`), with no single holder of the key — exactly the OQ-K1 properties, over BLS12-381. It manages the fingerprint VOPRF key, *not* BDP's `s`, but is a strong candidate to lift/adapt for BDP's own key layer. The concrete stack is **threshold BLS over BLS12-381 via `commonware-cryptography`** (not FROST) — adopt the same crate rather than building from `frost-*` cold.
- **OQ-K2 — Curve consistency.** Which group for DKG/OPRF (ristretto255? BN254/Grumpkin?) — and is it the same as the Verkle commitment curve (OQ-S5)? Misalignment decides in-circuit verification cost.
    - **As-built (BDP): no DKG/OPRF curve (none exists).** The only curves in BDP are **BLS12-381** (Verkle KZG, production) and **P-384** (COSE attestation signature). The fingerprint committee (§2.1) does its threshold **VOPRF over BLS12-381** (G1 blinded points, G2 keys, pairing verify) with `F` as a **BN254 scalar** — so the ecosystem already standardizes on BLS12-381 for threshold work, which aligns with BDP's Verkle curve. Reconcile any BDP-side OPRF (`K_index`, §6.4) with that choice rather than introducing a third curve.
- **OQ-K3 — Epoch discipline.** Is the epoch label format/width fixed (proposal: monthly per ns)? Are current-epoch KEKs derived eagerly (join + epoch start)? Cache bounds? Confirm no derivation sits on a request hot path.
    - **As-built (BDP): no epochs, no KEKs.** Nothing is encrypted at rest, so there is no epoch label, no KEK cache, and no derivation anywhere near a hot path. Entire §5.4 unimplemented. **Do not conflate** with the fingerprint committee's epochs (§2.1): those are genesis-relative **settlement-week** windows for the VOPRF key `k_e`, a different key and semantics from BDP's proposed monthly per-namespace data-KEK epochs.
- **OQ-K4 — Envelope AAD.** Is AAD exactly `ns ‖ key ‖ version ‖ epoch ‖ schema` on *both* payload and wrap? (Epoch missing from wrap AAD = cross-epoch replay to a different KEK.)
- **As-built: no envelopes, no AEAD, no AAD.** All of §6 is unimplemented; the store writes caller bytes verbatim into `BYTEA`/hashmap.
- **OQ-K5 — Tombstones.** Does share-holder code enforce derivation refusal for tombstoned (ns, e), sourced from the anchor? Who may sign an early purge vs. retention-horizon automatic?
    - **As-built: none.** Erasure is the operator deleting rows or the 21-day TTL expiring `snapshots`/`sync_state`. Note the concrete leak: `delete_consent` does **not** delete that consent's `snapshots`/`sync_state`; they linger until TTL. Crypto-shredding (G8) is entirely aspirational.
- **OQ-K6 — Re-key guard.** Is full re-DKG gated behind an explicit migration procedure (re-wrap of all envelopes), impossible to trigger as routine rotation?
    - **As-built: inverted risk.** There is no re-DKG, but there is also no guard against the sealing key changing: editing the config silently changes the enclave identity and invalidates every previously issued signature/attestation with no migration and no warning. The **default sealing key is all-zeros in every shipped `default.conf`**, and nothing rejects a zero key — so an unconfigured deployment ships a world-known signing identity.

### Membership (OQ-M)
**As-built: the entire membership model is unimplemented.** There is no roster, no anchor, no generations, no join/eviction, no genesis registration, and no `(n,t,weights)` disclosure — a deployment is a single container with a single sealing key.
- **OQ-M1 — Roster representation.** *N/A — no roster exists.*
- **OQ-M2 — Eviction parameters.** *N/A — no membership.*
- **OQ-M3 — Genesis registration.** *Nothing registers a deployment today — but half the primitive exists (§2.2).* The `sealing_key`-derived Ed25519 key is already the **enclave key** (`enclave_public_key`) the model wants registered. Closing OQ-M3 = (i) TEE-generate + report-bind `enclave_pk` instead of deriving it from plaintext config (P0-2/P0-3); (ii) add the **attester root** and have `attester_sk` sign `(enclave_pk, measurement set, platform_tcb, RM digest, committee pubkeys)` onto L2, with a lifecycle status re-checked against the current floor (§10.3). Then re-genesis is visible: a new `enclave_pk` under the same attester = rotation; a payload under an uncertified `enclave_pk`, or a new attester address, is caught (A7).
- **OQ-M4 — Parameter floors.** *N/A — no parameters are disclosed; there is no L2 to enforce floors.*

### State integrity (OQ-S)
- **OQ-S1 — Per-consent serialization.** Verify the CAS/versioning actually guarantees no two concurrent ingestions per consent across *instances* (not just per process), and that nothing serializes across consents (a hidden global lock would be a scalability bug; a missing per-consent guarantee would be a safety bug).
    - **As-built: no serialization guarantee at all — safety gap.** The `KvStore` trait has `get`/`put`/`delete`/`list_all` and **no CAS, no version, no conditional write**; `KvError` cannot even represent a conflict. `put` is unconditional last-writer-wins. `ConsentStoreKv::update` is a non-atomic read-decode-write; `SnapshotStoreKv::store`/`CommitmentStoreKv::store` are blind puts keyed by `(consent,account,cursor)`, so two concurrent syncs at the same cursor silently overwrite each other. There is no per-consent lock (in-process or cross-instance) and no advisory lock. The design's core premise — "two ingestions for one consent never run concurrently, enforced by version-CAS" — is **not enforced by anything today**.
- **OQ-S2 — Receipt format.** Do ingestion receipts today carry (deployment_id, consent_id, prev_root → new_root, height, report-bound signature)? What exists vs. must be added?
    - **As-built: far short, and the per-change signature is unbound.** The nearest object is `BatchCommitment { next_cursor, commitment_root, prev_commitment_root, transaction_count }`, wrapped as `AttestedBatchCommitment { batch, attestation, enclave_public_key, sync_timestamp }`. It has **no deployment_id, no consent_id, no height, and no signature over the roots** — binding is only via `report_data = SHA-256(root)‖pubkey` in the self-signed attestation. Worse, the per-change Ed25519 signature covers only `[change_type‖id_hash‖content_hash‖prev_proof‖curr_proof]` — **no consent_id, account_id, cursor, root, or timestamp** — so a signed change is **replayable into a different consent/account/session** and still verifies. `prev_commitment_root`, `next_cursor`, `transaction_count`, and `sync_timestamp` are signed/bound by **nothing**. Must add: session-binding fields into both the per-change payload and a root-level signature.
- **OQ-S3 — Verkle root scope.** **Cumulative state root** (commits to all consents' current heads — sealer chain = chain of these roots; cleaner) or **per-batch root** (commits only that attempt's transactions — receipts must link tx → consent chain → seal, three layers)? Decide and document; the answer restructures §7.1(2).
    - **Closed (R3):** neither. The tree stays **per-`(consent,account,cursor)`** — delta-sync read integrity only (§7.2). It is not a settlement/ingestion root, so the "cumulative vs per-batch" question is moot; settlement uses no tree. As-built matches the decided scope (the earlier "adopt a cumulative root" recommendation is withdrawn with the retired seal chain, R2).
- **OQ-S4 — Sealer service audit.** For the existing 5-instance dedup/sealing service: (a) is its image measured + role-listed in policy; (b) what is the cooperative sealing scheme (threshold signature? which?) and is its group key DKG-born in-TEE; (c) does it verify receipt-chain continuity (one child per parent per consent) before sealing; (d) does dedup run on blinded index or does it need plaintext (⇒ KEK-holding widening, explicit decision); (e) are exclusions emitted as transitions with inclusion proof of the original, acceptances with absence proofs — or is dedup currently silent (A8 gap)?
    - **As-built: the service exists (external: `fingerprint-service-next`), but BDP does not call it and its shape differs from this OQ's assumptions.** See §2.1 for the full mapping. Point by point:
        - **(a) measured + role-listed in policy — no, and by design.** The committee is a **BFT threshold** service (`n ≥ 3f+1`, Simplex), not a SEV-SNP-measured role in the BDP roster. Its integrity root is `≥ 2f+1` honest nodes + threshold crypto, independent of TEE attestation. Treating it as "a measured role in `SK_policy`" is a category error; the design must model it as a separate trust domain.
        - **(b) cooperative sealing scheme — threshold BLS (BLS12-381, `commonware-cryptography`) + dealerless DKG, group key born in the committee's own DKG (not in-TEE).** Seals/aggregates are threshold-BLS, verified by one pairing against the consensus-finalized group key; the VOPRF is the same BLS primitive. Proactive resharing preserves the group public key. This is a real, reusable DKG/resharing/consensus stack (`fp-core`/`fp-consensus`), but it manages the *fingerprint* key `k_e`, not BDP's `s`.
        - **(c) receipt-chain continuity (one child per parent per consent) — not provided.** The committee finalizes `(epoch, F)` dedup claims; it does not track per-consent heads or enforce one-child-per-parent. That continuity check lives with the (unbuilt) L2 head, not here.
        - **(d) plaintext vs blinded — fully blinded.** The committee sees only blinded G1 points; BDP blinds the canonical preimage locally. No KEK-widening question arises; this is the strongest form of §6.4's blinded index, done by a separate committee.
        - **(e) proofs vs silence — non-silent, but claim-based not Verkle-proof-based.** Dedup decisions are consensus-ordered `(epoch, F)` claims verifiable against the finalized group public key (first-wins, idempotent per `loader_context`), plus a two-step seal recoverable from finalized state — **not** Verkle absence/inclusion proofs. So A8 is *addressable* by integrating this service. **Resolved (R1, §7.4):** the FS consensus claim is authoritative; the Verkle-absence-proof formulation is retired.
        - **Meanwhile, inside BDP today, dedup-like behavior is still silent** (the commitment layer skips uncommitted `Modified`/`Removed` with `warn!` + drop; the snapshot adapter omits unchanged/out-of-window entries). The A8 fix is the BDP → committee integration, which does not exist yet.
- **OQ-S5 — Verkle construction.** IPA/Pedersen (no trusted setup) or KZG (setup ceremony to govern)? Which curve (Bandersnatch vs. Grumpkin) — cross-check OQ-K2 for future in-circuit receipt verification? Are absence proofs implemented, and is the tree keyed so the blinded content index supports them?
    - **As-built: KZG over BLS12-381 — with three blocking problems.**
        1. **The SRS is an insecure dev SRS: `τ = SHA-256("verkle-kzg-dev-srs")`, publicly recomputable.** Anyone can forge inclusion *and* absence proofs. The source says so verbatim ("⚠️ INSECURE — anyone can forge proofs") and a regression test even pins the dev-SRS bytes, so it is the shipped default. **Every RFC-0003 integrity guarantee is void until a real trusted-setup/ceremony SRS (or a switch to a no-setup scheme) replaces it.** This is the single most severe finding.
        2. **True non-membership is not implemented.** `verify(value=None)` only checks a *previously-touched* slot is now zero; `prove()` returns an error for any key never inserted. So the "absence proof" the provable-dedup design (§7.4) depends on **does not exist** for untouched keys, and the tree is not keyed to support absence over a blinded content index.
        3. **Structural collision bug.** Only bytes `key[0],[1],[2],[31]` index the tree (4 of 32 bytes committed); two keys sharing the first three bytes but differing in the middle collide into one parent slot, the later insert overwriting the earlier scalar. With SHA-256 keys this is a ~24-bit birthday event: ~3% at 1 000 tx/account, ~48% at ~4 000 — **silent data loss and unverifiable proofs for real workloads.** No test covers it.
    - **Curve note (feeds OQ-K2/OQ-S6):** BLS12-381+KZG is pairing-friendly but a poor base for *in-circuit* receipt verification; a Bandersnatch/IPA Verkle is the usual choice when a ZK transition proof (OQ-S6) is on the roadmap. The curve was chosen for KZG convenience, not for the threshold/ZK future this design posits — revisit before committing to §7.2(ii).
- **OQ-S6 — Transition validity.** *(Superseded, R3.)* There is no root sealed into a chain, so there is no root transition to prove with a ZK circuit. The settlement record set is bound by the FS-verified `f_fold` (§7.4) and the total by `settle_sig` (§4.0); the delta-sync Verkle root (§7.2) commits only per-`(consent,account,cursor)` read state. If in-circuit verification is ever wanted for the FS path, it belongs to the fingerprint committee's threshold proofs, not to a BDP Verkle transition.
- **OQ-S7 — L2 settlement state (was "head tracking").** **Superseded by R2:** there is no per-deployment `(n, Root_n)` monotone head. What L2 must hold instead is the **settlement contract state** — set-once nullifiers `settlements[ctx]`/`N`-spent, the deployment/attester **registry** (with `platform_tcb` + lifecycle, §10.3), and `PK_att(e)` per epoch. As-built: none of it exists (no L2 contract). Equivocation/penalty and re-genesis governance (OQ-G3) attach to the registry, not a head.
    - **As-built: no L2 exists in code.** "L2" appears only in this document. Roots/attestation are emitted solely as the terminal `SyncCommitment` gRPC message; nothing is anchored, submitted, or head-tracked, and there is no non-extending-rejection or equivocation handling. The rollback/fork closure of §7.5 is entirely unbuilt.
- **OQ-S8 — Freshness enforcement.** *(Reframed by R4 — no L2 head, so no heartbeat seals / head-age.)* Two things to implement: (i) **settlement posting window** — L2 rejects `SU.worldwideDay ∉ [start_wwd, end_wwd]` of the validating FS key (§7.3.5); (ii) **cursor reconciliation on snapshot-restore** — an enclave restored to a stale cursor must reconcile against L2/FS finalized state before externally-visible actions (§7.6). Read-freshness is *not* enforced by design (folded into the read-rollback residual, §11).
    - **As-built: none of it.** No posting-window check (no L2 contract), no cursor-reconciliation on restore. `sync_timestamp` is carried in the commitment but **never verified** by the validator or CLI — and under R4 it is not a freshness primitive anyway.

### Data layer (OQ-D)
- **OQ-D1 — Store semantics.** Does the KV backend provide atomic CAS on (key, version)? Epoch column present and immutable?
    - **As-built: no.** Postgres schema is `(key BYTEA PK, value BYTEA, created_at, ttl_seconds)`; `put` is a blind `ON CONFLICT DO UPDATE` upsert with no version predicate, no transaction spanning read-modify-write, no advisory lock. **No version column, no epoch column.** CAS (OQ-S1) and the epoch tag (§6.1) both require schema + trait changes.
- **OQ-D2 — Blinded index.** Is `K_index` OPRF-derived (not derived from any key that a single party could hold), and is dedup keyed on it end-to-end?
    - **As-built: no.** All store keys are plaintext UTF-8 identifiers (`{installation_id}:{institution_id}`, `{consent_id}:{account_id}:{cursor}`). There is no `K_index`, no OPRF, no HMAC blinding. The key-privacy leak of §3.1 is the direct consequence.

### Governance (OQ-G)
**As-built: no governance layer exists** — no policy key, no anchor, no registry.
- **OQ-G1 — `SK_policy` ceremony.** *N/A — no policy-signing key exists.* Everything trusts the local sealing key. Building `SK_policy` (offline k-of-n) is a prerequisite for OQ-A1/OQ-G2.
- **OQ-G2 — Policy anchoring.** *N/A — no policies, no anchor.* The `EnclaveVerificationPolicy` type is test-only and never sourced from anywhere.
- **OQ-G3 — Re-genesis policy.** *N/A today* — with no registration, re-genesis is invisible (A7). Still a **business/protocol decision**, but §2.2 sharpens the mechanism via the attester root: re-registering a fresh `enclave_pk` under an existing **attester address** is normal rotation (the attester signs the succession, and the new enclave must still extend the existing head — which a wiped/rolled-back DB cannot); a brand-new **attester address** from a party already holding a live one is the case to govern. Recommend: require a signed succession from the old attester address **plus** DevLab countersign for that; a bare new attester registration is allowed but flagged.
- **OQ-G4 — Single-operator profile.** *De facto the only profile.* All persisted state is either re-fetchable from the aggregator (tokens → re-consent; PFI → re-sync) or TTL-bounded (`snapshots`/`sync_state`), so **disclosed-(n,t) + rebuild is sufficient and keeper CVMs are not needed** for current deployments. Durability is not a live concern; confidentiality and integrity of the token store are.

---

## 12.9 Gap summary and remediation priority (v0.5)

The audit shows the document describes a **target** whose confidentiality, key-management, membership, state-integrity, and governance layers are essentially **unbuilt**. What exists is: a pull-through streaming service (no PFI at rest), a per-account KZG Verkle tree with per-change Ed25519 signatures, and a software-only self-signed attestation. Prioritized by present-day risk, independent of the full TEE build-out:

**P0 — live security defects in shipped code (fix regardless of the TEE roadmap):**
1. **Insecure Verkle SRS** (OQ-S5.1). `τ` is publicly derivable ⇒ all RFC-0003 proofs are forgeable. Replace with a ceremony/no-setup SRS or stop presenting proofs as integrity.
2. **Plaintext provider tokens at rest, no TTL** (§3.1, OQ-K5). Wrap `provider_data` under a KEK and bound its retention. TEE-independent; highest-value asset.
3. **All-zero default sealing key + world-known identity** (OQ-K6). Reject zero/short keys at startup; stop logging the key prefix.
4. **Unbound per-change signature** (OQ-S2). Bind `deployment/consent/account/cursor/root` into the signed payload; a signed change is otherwise cross-session replayable.
5. **Verkle stem-collision data loss** (OQ-S5.3). Commit the full key path (or re-key the tree); current 4-of-32-byte indexing loses data at ~thousands of tx/account.

**P1 — integrity surface the threat model claims but code lacks:**
6. CAS/versioning in the KV layer + per-consent serialization (OQ-S1, OQ-D1).
7. Real SNP attestation verifier as the sole admission gate; retire the self-signed Local path in production (OQ-A1/A2/A3); publish a reproducible measurement (OQ-A4).
   7b. **Attested runtime manifest** (§4.5, A13): bind `rm_digest` into boot `report_data`, disclose `RM` in each `SyncCommitment`, and set the `SK_policy` measurement policy to (a) bless only release measurements for production and (b) never list `mock-server` for production data classes. Cheap and high-value — it makes "provably production" vs "provably sandbox/mock" a checkable claim, and is largely doable alongside the attestation work in item 7. Note the Yapily limitation (no non-secret prod/sandbox tell) needs a credential-commitment registry or provider-API cert pinning to fully close.
8. True non-membership proofs + explicit (proof-carrying) dedup transitions (OQ-S4e, OQ-S5.2).

**P1 (integration) — wire up the dedup/fingerprint plane that already exists:**
8b. **Integrate BDP → `fingerprint-service-next`** (§2.1): blind the canonical preimage per pulled batch, call the committee's v2 batch/dedup, and carry the consensus-ordered claim/seal as the non-silent dedup evidence (closes A8 the real way). This is integration, not greenfield — the committee is built (though alpha/unaudited). Decide first whether the committee or a BDP-side Verkle absence proof is authoritative for dedup (OQ-S4e / §7.4).

**P2 — the distributed/anchored design (largest, mostly greenfield):**
9. **L2 settlement contract + registry** (R2/R3/R4, OQ-S7): set-once nullifiers (`settlements[ctx]`, `N`), the deployment/attester registry (`platform_tcb` + lifecycle + attester-removal cascade, §10.3), `PK_att(e)` per epoch, and the posting-window check. Plus **in-TEE cursor monotonicity + cursor reconciliation on snapshot-restore** (§7.5/§7.6). *(No seal chain, no L2 monotone head — retired R2.)*
10. DKG, threshold OPRF, epoch KEKs, blinded index, roster/anchor, `SK_policy` governance (OQ-K1–K4, OQ-M*, OQ-G1/G2). **Reuse, don't rebuild:** `fingerprint-service-next`'s `fp-core`/`fp-consensus` already implement dealerless DKG + proactive resharing + Simplex over BLS12-381 using **threshold BLS (`commonware-cryptography`)** — adopt that stack for BDP's `s`/`K_index` layer rather than starting from `frost-*`.
- **Trust-model caveat:** the committee is BFT-threshold, not TEE-attested (§2.1 divergence 1). BDP's own plane is TEE-attested. The combined system has **two independent trust roots**; document which guarantees rest on which, and avoid implying the committee inherits BDP's attestation or vice-versa.

### 12.10 Implementation status (2026-09-02, RFC-0008 + RFC-0009)

What the priority list above looks like after the eight-PR stack
(`docs/rfc/0008-tee-attestation-plane.md`, `docs/rfc/0009-stable-enclave-identity.md`).
"Built" means merged into the stack with tests; hardware validation of the
SEV-SNP device paths is still outstanding.

| Item | Status | Notes |
|---|---|---|
| P0-1 Insecure Verkle SRS (OQ-S5.1) | Built (RFC-0010 stage 1) | `commitment.srs` fetches the Ethereum KZG ceremony SRS from a pinned source (SHA-256 checked at startup); its digest is in the runtime manifest (schema 3); the production policy rejects the dev SRS; the CLI verifies every change's proof under `--srs`. |
| P0-2 Plaintext provider tokens at rest, no TTL (§3.1, §6) | Built (RFC-0010, RFC-0014) | Per-record XChaCha20-Poly1305 envelopes over every namespace: the deployment key for consents and sync heads, a random key per UTC day (kept in the store, dropped after 60 days) for snapshots and tree states; consent retention with cascading erasure. Still open: threshold OPRF derivation of the epoch keys, index-key blinding (§6.4). |
| P0-3 All-zero sealing key (OQ-K6) | Built | Refused at startup unless explicitly allowed; never logged; disclosed in the manifest. |
| P0-4 Unbound per-change signature (OQ-S2) | Built | Domain-separated, bound to consent/account; commitment signature over roots, cursor, count, timestamp, manifest. |
| P0-5 Verkle stem collisions (OQ-S5.3) | Built (RFC-0011) | Variable-depth stem tree; a version-1 state migrates on load. |
| P1-6 CAS / per-consent serialization (OQ-S1, OQ-D1) | Built (RFC-0012) | `put_if_version` on every backend (PostgreSQL `version` column); a per-account lease in `sync_heads` serializes syncs across instances; `SyncCommitment.sequence` is signed. |
| P1-7 SNP attestation verifier, policy engine (OQ-A1/A2/A3) | Built | SNP profile, chain to AMD roots, measurement/TCB/policy-bit engine; one IDENTITY report per boot. First boot on hardware not done. |
| P1-7 Reproducible measurement (OQ-A4, §9.1) | Built (RFC-0013), reference and Kata profiles | Every release publishes `attestation-registry-<version>.json`: the launch measurements of the reference and Kata guest profiles (`deploy/snp/reference-guest.json`, `deploy/snp/kata-guest.json`) and the SHA-256 of every binary, as a verifier-registry fragment. Reproducing the container image bit-for-bit remains a build-system property. |
| P1-7b Attested runtime manifest (§4.5, A13) | Built | Bound at boot, disclosed in every commitment, source policy in the validator. Yapily prod/sandbox tell remains a credential commitment only. |
| P1-8 True non-membership proofs (OQ-S5.2) | Built (RFC-0011) | Absence through an empty slot, a foreign stem, or a zero slot; every ADDED change carries one under the previous root, and the CLI rejects an ADDED without it under `--require-production`. |
| P1-8b BDP → fingerprint committee (§2.1, §7.4) | Built (PR #74) | Claims per page; seals not yet consumed. |
| §2.2 / OQ-M3 Attester certification | Built | The SRA's secp256k1 attester key signs `(enclave_pk, measurements, TCB, rm_digest)` recoverably over `keccak256`, read out of a **verified** identity report (`tee.identity_request_file` → `cli attester sign --identity-request`; a local document only with `--allow-local`); the registration is loaded at boot, disclosed on the wire, verified by recovering the signer's Ethereum address. No L2, no revocation record, no runtime registration endpoint. |
| §4.4 RA-TLS | Built (intra-deployment) | Mutually attested TLS between instances, used for key distribution. Client-facing TLS terminating in-TEE and RA-TLS to consumers: open. |
| §10.3 Scale-out join | Built | `enclave_sk` distributed to attested joiners with the allow-list disclosed in the manifest; sealed per-host cache for restarts. No `s` share (no DKG). |
| §7.5 / §7.6 Cursor monotonicity in-TEE, reconciliation on snapshot restore | Built (RFC-0012), deployment-local | The stage refuses a head that regressed beneath the sequence it advanced (`StateRegressed`); an instance heartbeat with CAS quarantines a clone, a restored snapshot, or an instance whose store was rolled back (`Quarantined`, UNAVAILABLE). Reconciliation against an external finalized state waits for the settlement path. |
| §7.3 / OQ-S7 L2 settlement contract, nullifiers, posting window; settlement signature (tag 0x12) | Built (RFC-0015), BDP side | One `BatchSettlement.settle_sig` per sync under the enclave key over context, manifest digest, committed state, total, and the sums of its pool seals' contents (`count`, `f_fold`, which the committee's handle certifies per pool); the committee's handle verified in the enclave under the group key and hash-to-curve tag the fingerprint service delivers with each seal — the committee is disclosed per seal, not configured or pinned — and both are on the wire with the seal. Open: the committee's two-step seal, the contract (one Ed25519 verify, one BLS verify of the committee's handle per pool seal, the per-context set-once settlement and the posting window; registrations kept as history), currency conversion. |
| §4.5 / §9.1 / §10.1 What a verifier trusts: production configuration, scheme vs jurisdiction, signed releases, chain and chip revocation, development roots | Built (RFC-0016) | Manifest schema 5 discloses `jurisdiction` and the digests of the CA certificates the upstream client trusts exclusively (`<provider>.upstream_ca_file`); the production source policy pairs scheme with jurisdiction and requires a pinned upstream the verifier lists. Release fragments are signed by the release signing key (`cli release sign`); a verifier that lists `release_signers` counts measurements only from signed fragments. The AMD CRL (`amd_crls` / `--amd-crl`) is verified under the chain's ARK and consulted, required by the production policy; `revoked_chip_ids` and `local_attestation_keys` are the verifier's own. Open: fetching the CRL from the KDS in the CLI; roots for TDX / Nitro. |
| §5 DKG, threshold OPRF, epoch KEKs, roster, `SK_policy` governance (OQ-K*, OQ-M*, OQ-G*) | **Open** | Reuse of the fingerprint service's BLS stack still the plan. |
| §5.5 / G8 Crypto-shredding; `delete_consent` leaving snapshots (OQ-K5) | Built (RFC-0014), derivation-refusal form | Epoch KEKs with in-place re-wrap and retirement (a retired epoch's records are unreadable on every instance); `delete_consent` erases the consent's snapshots, tree states and sync heads; a retention janitor deletes terminal and never-authorized consents. Retirement is refusal by attested code, not key destruction; the threshold form waits for the DKG stack. |
| A10 Measured runtime surface (§9.3) | Partial | Data-source config is bound via the manifest; the rest is classified inert but the config file itself is not measured. Measured direct boot is a deployment property. |
| Verifier-side registries (measurements, floors, pins, committees) | Implemented (RFC-0013) | `--registry` document; attester membership is L2's and is not checked by verifiers here. |
| SNP certificate table fallback (KDS) | Built (RFC-0013) | `tee.snp.kds`: the guest fetches the VCEK for its chip id and TCB and the product's ASK/ARK from AMD's KDS, verified to AMD's roots before the enclave starts. |

**Framing note:** the biggest single risk is a **credibility gap** — the README and RFC-0003/0004 present forgeable proofs and a self-signed stand-in as delivered "cryptographic integrity" and "trusted execution." Until P0/P1 land, the docs (and any consumer-facing claims) should state that RFC-0003 proofs use a dev SRS and RFC-0004 attestation is a non-TEE development stand-in.

---

## 13. Implementation Stack (Rust)

| Concern | Component |
|---|---|
| SNP report / chain | `sev` (virtee); `snpguest` for ops |
| DKG + resharing | **Threshold BLS over BLS12-381 via `commonware-cryptography`** — the stack `fingerprint-service-next` actually uses (dealerless DKG, proactive resharing, `N3f1` fault model). *Not* FROST/ristretto (that was a v0.4 guess; corrected v0.8). Adopt the same crate to stay consistent with the committee and share hardening. |
| Threshold VOPRF (blinded index / KEK derivation) | BLS-based verifiable OPRF over BLS12-381 (RFC 9380 hash-to-curve; verify by pairing `e(σ,g₂)=e(B,PK)`), same construction as the committee's `fp-core::suite`. Supersedes the earlier "DevLab 2HashDH stack" note. |
| Threshold seal signature (FS `PK_att`) | **Threshold BLS (BLS12-381)** — the fingerprint committee's, in `fingerprint-service-next` (combined shard verified against the consensus-finalized group key by one pairing). Not a BDP-side key. |
| Fingerprint + global dedup + committee key mgmt | **`psonet/fingerprint-service-next`** (external, alpha) — threshold VOPRF over BLS12-381, dealerless DKG + proactive resharing, Simplex BFT, consensus-ordered `(epoch,F)` dedup + two-step seal, blind by construction (§2.1). Reference for the DKG/resharing/consensus stack BDP lacks. |
| AEAD / wrap | `chacha20poly1305` (XChaCha), `aead`; wrap = same construction, wrap-specific AAD |
| KDF/HMAC | `hkdf`, `hmac`, `sha2` |
| Verkle | `bdp-sync-commitment-verkle` — KZG/BLS12-381, 256-ary variable-depth stem tree, multiproofs, true non-membership (RFC-0011); SRS from a pinned ceremony source (RFC-0010) |
| RA-TLS | `rustls` custom verifier with SNP report extension |
| Store client | `sqlx`/`tokio-postgres` (Postgres-as-KV) — swappable |
| L2 integration | deployment registry + head tracking + seal verification (contract/module per OQ-S7) |
