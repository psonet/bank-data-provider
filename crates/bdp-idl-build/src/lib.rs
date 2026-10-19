//! Build-script support for crates whose gRPC bindings are generated from a
//! contract published to the Buf Schema Registry (BSR).
//!
//! volo-build compiles `.proto` files from disk and knows nothing about the
//! registry, so a build script first exports the contract — with the modules it
//! imports — into `OUT_DIR` with `buf export`, then points volo-build at the
//! result. Nothing from the registry is committed to this repository: the pin
//! is a BSR commit, taken from `buf.lock` when the workspace `buf.yaml`
//! declares the module (the provider API imports it) and written in the build
//! script when nothing imports it (a service this repository is a client of).
//!
//! What this makes a build need: the `buf` CLI on `PATH` (or named by the
//! `BUF` environment variable) and the registry reachable, once per module per
//! fresh build directory. buf caches modules under its own cache directory, so
//! a developer builds offline after the first fetch; a CI runner fetches per
//! job.
//!
//! # Developing against an unpublished contract
//!
//! A contract change is written in its own repository before it is published,
//! and the client code that adopts it is written before the pin can move. For
//! that window, an environment variable points a module at a local checkout
//! instead of the registry: for `buf.build/<owner>/<module>`, set
//! `BDP_IDL_SOURCE_<MODULE>` — the module path's last segment upper-cased with
//! `-` as `_` (see [`source_override_var`]) — to the directory holding the
//! module's `buf.yaml`:
//!
//! ```sh
//! BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE=../pso-currency-exchange-rate cargo build
//! ```
//!
//! [`export`] then runs `buf export <dir>` on that directory, so the module's
//! own files come from the working tree and its dependencies are resolved from
//! the checkout's `buf.lock` — the registry is still consulted for those. The
//! commit argument is ignored for that module and the build prints a
//! `cargo:warning` naming the directory, so a binary built this way is never
//! mistaken for one built from the pin. The variable is a developer
//! convenience only; it is not read anywhere but here, and a release build sets
//! none of them.

// A build-script helper speaks to cargo over stdout (`cargo:` directives) and
// has no channel for failure other than panicking with a clear message.
#![allow(clippy::print_stdout, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// Export `module` at `commit` into `<out_dir>/idl/<module name>`, returning
/// that directory for `include_dirs`.
///
/// The export carries the module's own files and every file they import,
/// except the well-known types pilota ships itself. The directory is emptied
/// first so a bumped pin cannot leave a stale file behind.
///
/// When the module's source-override variable (see [`source_override_var`]
/// and the crate docs) names a directory, the export is taken from that local
/// module directory and `commit` is ignored.
///
/// # Panics
///
/// On a missing `buf` binary or a failed export, with the command's stderr:
/// a build script has no better channel than a clear failure.
pub fn export(module: &str, commit: &str, out_dir: &Path) -> PathBuf {
    export_paths(module, commit, out_dir, &[])
}

/// The environment variable that overrides where `module` is exported from:
/// `BDP_IDL_SOURCE_` followed by the module path's last segment, upper-cased,
/// with every character that is not a letter or digit written as `_`.
///
/// `buf.build/psonet/pso-currency-exchange-rate` →
/// `BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE`.
pub fn source_override_var(module: &str) -> String {
    let name = module.rsplit('/').next().unwrap_or(module);
    let suffix: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("BDP_IDL_SOURCE_{suffix}")
}

/// Where `module` is exported from: the registry at a commit, or a local
/// module directory named by the override variable.
enum Source {
    Registry { reference: String },
    Local { dir: PathBuf },
}

/// Read the override for `module`, telling cargo to rebuild when it changes.
/// An empty value means no override; a value that is not a directory is a
/// misconfiguration and stops the build rather than silently building from
/// the registry.
fn source_for(module: &str, commit: &str) -> Source {
    let var = source_override_var(module);
    println!("cargo:rerun-if-env-changed={var}");
    match std::env::var(&var) {
        Ok(value) if !value.trim().is_empty() => {
            let dir = PathBuf::from(value.trim());
            assert!(
                dir.is_dir(),
                "{var}={} is not a directory; it must name a local checkout of {module}                  (the directory holding its buf.yaml), or be unset to export from the registry",
                dir.display()
            );
            Source::Local { dir }
        }
        _ => Source::Registry {
            reference: format!("{module}:{commit}"),
        },
    }
}

/// [`export`] restricted to `paths` (files or directories within the module),
/// for a large module of which a crate needs one file — `grpc/grpc` for
/// `grpc/health/v1/health.proto`. Imports of the selected files come along.
///
/// # Panics
///
/// As [`export`].
pub fn export_paths(module: &str, commit: &str, out_dir: &Path, paths: &[&str]) -> PathBuf {
    println!("cargo:rerun-if-env-changed=BUF");
    let name = module.rsplit('/').next().unwrap_or(module);
    let dir = out_dir.join("idl").join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clearing the previous IDL export");
    }
    std::fs::create_dir_all(&dir).expect("creating the IDL export directory");

    let buf = std::env::var("BUF").unwrap_or_else(|_| "buf".to_string());
    let source = source_for(module, commit);
    let input = match &source {
        Source::Registry { reference } => reference.clone(),
        Source::Local { dir } => {
            println!(
                "cargo:warning={module} was exported from the local module directory {} \
                 ({}), not from the registry at {commit}; this build does not reflect the \
                 pinned contract",
                dir.display(),
                source_override_var(module),
            );
            // Rebuild when the checkout's files change, not only the variable.
            println!("cargo:rerun-if-changed={}", dir.display());
            dir.to_string_lossy().into_owned()
        }
    };
    let mut command = Command::new(&buf);
    command.args(["export", &input, "-o"]).arg(&dir);
    for path in paths {
        command.args(["--path", path]);
    }
    let output = command.output().unwrap_or_else(|e| {
        panic!(
            "cannot run `{buf}` to export {input}: {e}. The Rust build generates gRPC \
                 bindings from contracts on the Buf Schema Registry and needs the buf CLI \
                 (https://buf.build/docs/cli/installation, or `mise install`); set BUF to a \
                 path if it is not on PATH."
        )
    });
    if !output.status.success() {
        panic!(
            "`{buf} export {input}` failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    dir
}

/// The commit `buf.lock` records for `module`.
///
/// For a module the workspace `buf.yaml` declares as a dependency, the lock
/// is the one pin: bump it with `buf dep update`.
///
/// # Panics
///
/// If the lock file cannot be read or does not list the module.
pub fn locked_commit(buf_lock: &Path, module: &str) -> String {
    println!("cargo:rerun-if-changed={}", buf_lock.display());
    let text = std::fs::read_to_string(buf_lock)
        .unwrap_or_else(|e| panic!("reading {}: {e}", buf_lock.display()));
    let mut in_module = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("- name:") {
            in_module = name.trim() == module;
        } else if in_module {
            if let Some(commit) = line.strip_prefix("commit:") {
                return commit.trim().to_string();
            }
        }
    }
    panic!(
        "{module} is not in {}; declare it under `deps` in buf.yaml and run `buf dep update`",
        buf_lock.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_override_variable_is_derived_from_the_module_name() {
        assert_eq!(
            source_override_var("buf.build/psonet/pso-currency-exchange-rate"),
            "BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE"
        );
        assert_eq!(
            source_override_var("buf.build/psonet/pso-protobuf-common"),
            "BDP_IDL_SOURCE_PSO_PROTOBUF_COMMON"
        );
        assert_eq!(
            source_override_var("buf.build/grpc/grpc"),
            "BDP_IDL_SOURCE_GRPC"
        );
    }

    #[test]
    fn the_locked_commit_is_read_from_a_v2_lock_file() {
        let dir = std::env::temp_dir().join(format!("bdp-idl-build-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let lock = dir.join("buf.lock");
        std::fs::write(
            &lock,
            "# Generated by buf. DO NOT EDIT.\nversion: v2\ndeps:\n  - name: buf.build/a/b\n    commit: 0123\n    digest: b5:x\n  - name: buf.build/psonet/pso-protobuf-common\n    commit: bd838aed4fc24689bf938d08e91d60df\n    digest: b5:y\n",
        )
        .expect("write lock");
        assert_eq!(
            locked_commit(&lock, "buf.build/psonet/pso-protobuf-common"),
            "bd838aed4fc24689bf938d08e91d60df"
        );
        assert_eq!(locked_commit(&lock, "buf.build/a/b"), "0123");
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
