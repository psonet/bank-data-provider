//! Common CLI flags shared by every provider's institution-catalog tool.
//!
//! Flatten [`CommonArgs`] into a per-provider `Cli` with `#[command(flatten)]`
//! so the shared flags (`--client-id`, `--secret`, `--base-url`, `--override`,
//! `--output`) are defined once and identical across tools.

use clap::Args;

/// Flags common to every provider's institution-catalog CLI.
#[derive(Args, Debug)]
pub struct CommonArgs {
    /// API client id (Plaid `client_id`; Yapily application key).
    #[arg(long)]
    pub client_id: String,

    /// API secret (Plaid `secret`; Yapily application secret).
    #[arg(long)]
    pub secret: String,

    /// Explicit API base URL. Overrides the provider/environment default when set
    /// (e.g. a local mock server).
    #[arg(long)]
    pub base_url: Option<String>,

    /// Path to an override CSV keyed by institution id (`iid`/`institution_id`)
    /// whose columns (`c`, `name`, `brand`, `gids`) replace API-derived values
    /// and can supply missing ones. Repeat to merge several. `c`/`gids` are
    /// `;`-separated; unrecognized columns are ignored.
    #[arg(long = "override", value_name = "FILE")]
    pub overrides: Vec<String>,

    /// Output file path. When omitted, the catalog is written to stdout.
    #[arg(long, short)]
    pub output: Option<String>,

    /// Write institutions that end up with **no** `gids` to this CSV, in
    /// override format (`iid,c,name,brand,gids`). Fill in the `gids` column and
    /// feed it back via `--override`. Skipped when omitted.
    #[arg(long, value_name = "FILE")]
    pub dropped_output: Option<String>,
}
