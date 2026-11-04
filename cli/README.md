# cli

Command-line client for interacting with bank-data-provider gRPC services.
Connects to any provider server (Yapily, Plaid, Fake) and exercises the
full consent, account, and transaction APIs.

## Architecture

```mermaid
graph TD
    CLI["CLI<br/><i>cli</i>"]
    GRPC["gRPC Client Stubs<br/><i>bdp-grpc</i>"]
    SERVER["Provider Server<br/><i>bdp-yapily / bdp-mock / bdp-plaid</i>"]

    CLI -->|"gRPC"| GRPC
    GRPC -->|"HTTP/2"| SERVER
```

## Usage

```bash
# Default server address: [::1]:8080
cargo run -p cli -- <command>

# Connect to a different server
cargo run -p cli -- --addr 127.0.0.1:9090 <command>
```

## Commands

### Consent Management

```bash
# Initialize a new consent (returns authorization URL)
cli consent init --institution <INSTITUTION_ID> --country-code <CC> --installation <INSTALLATION_ID> --redirect-url <URL>

# Get consent status
cli consent get --consent <CONSENT_ID>

# Force refresh consent status from provider
cli consent get --consent <CONSENT_ID> --force-refresh

# Revoke a consent
cli consent revoke --consent <CONSENT_ID>

# Recover an expired/errored consent
cli consent recover --consent <CONSENT_ID>
```

### Account Operations

```bash
# List accounts for a consent
cli account list --consent <CONSENT_ID>
```

### Transaction Operations

```bash
# Initial load: one worldwide day D (RFC-0019). --end must be (D+1) 00:00
# in some UTC offset from -12:00 to +14:00, and --start 24 hours before it.
cli transaction load --consent <CONSENT_ID> --account <ACCOUNT_ID> \
    --start 2026-09-09 --end 2026-09-10 --worldwide-day 20260909 \
    --settlement-currency EUR

# Continue from a previous cursor, for a later day than the cursor's
cli transaction continue --consent <CONSENT_ID> --account <ACCOUNT_ID> \
    --end 2026-09-11 --worldwide-day 20260910 --cursor <CURSOR> \
    --settlement-currency EUR
```

### Date Format

The `--start` and `--end` flags accept multiple formats:

| Format | Example | Description |
|--------|---------|-------------|
| `now` | `now` | Current time |
| `-Nd` | `-30d` | N days ago |
| `-Nw` | `-2w` | N weeks ago |
| `-Nh` | `-6h` | N hours ago |
| `-Nm` | `-90m` | N minutes ago |
| `DD.MM.YYYY` | `15.01.2024` | European date |
| `YYYY-MM-DD` | `2024-01-15` | ISO date |
| epoch seconds | `1705276800` | Unix timestamp |

## Output

- Consent operations print structured details to stderr
- Account listing uses tabular format (ID, name, official name, URN)
- Transaction streaming uses tabular format (change type, ID, amount, status, date, name)
- The final cursor (if any) is printed to stdout for piping to subsequent commands

## Error Handling

gRPC errors are decoded with typed error details from the
`grpc-status-details-bin` trailer, showing domain-specific information
(consent ID, bank ID, error codes) when available.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bank-data-provider-grpc` | Generated gRPC client stubs |
| `volo-grpc` | gRPC client runtime |
| `clap` | CLI argument parsing |
| `tabular` | Aligned table output |
| `chrono` | Date parsing and formatting |
