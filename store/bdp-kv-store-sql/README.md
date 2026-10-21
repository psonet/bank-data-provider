# SQL Storage Backend for BDP

A PostgreSQL implementation of the [`KvStore`] trait using SQLx.

## Overview

This crate provides a SQL-backed storage layer for the Bank Data Provider (BDP) system, enabling deployment with managed database services (AWS RDS, GCP Cloud SQL, etc.) instead of embedded storage. It implements the same `KvStore` interface as the in-memory and RocksDB backends.

### Key Features

- **Async-first**: Fully async with Tokio integration; all I/O is non-blocking
- **PostgreSQL 12+**: Production-grade relational backend
- **TTL support**: Automatic expiration of ephemeral data with background cleanup
- **Namespace isolation**: Per-namespace tables with automatic schema creation
- **Zero unsafe code**: Pure safe Rust via SQLx
- **Security-hardened**: Credentials redacted in errors; parameterized queries only

## Architecture

### Types

- **`SqlKvStore`** — Store handle; holds connection pool and namespace config
- **`SqlNamespace`** — Single namespace (table) implementing [`KvStore`]

### Data Model

**Per-namespace tables** named `store_{namespace}`:

| Column | Type | Notes |
|---|---|---|
| `key` | BYTEA | Binary primary key |
| `value` | BYTEA | Binary value |
| `created_at` | TIMESTAMPTZ | Auto-populated; used for TTL calculations |
| `ttl_seconds` | INT | TTL duration in seconds; NULL = persistent |

**Standard namespaces**:

| Namespace | TTL | Purpose |
|---|---|---|
| `consent_records` | Persistent | User authorization metadata |
| `pending_index` | Persistent | Pending consent state machine |
| `snapshots` | 60 days (configurable) | Transaction hashes |
| `sync_state` | 60 days (configurable) | Commitment tree state |
| `plaid_sync` | 60 days (configurable) | Held Plaid changes (Plaid only, RFC-0020) |

## Setup

### Prerequisites

- PostgreSQL 12+
- Network connectivity to the database

### Creating a Database and User

```bash
# Connect as superuser
psql -U postgres

# Create database and user
CREATE DATABASE bdp;
CREATE USER bdp_user WITH ENCRYPTED PASSWORD 'secure_password';

# Grant permissions (least privilege)
GRANT CONNECT ON DATABASE bdp TO bdp_user;
GRANT USAGE ON SCHEMA public TO bdp_user;
GRANT CREATE ON SCHEMA public TO bdp_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO bdp_user;
```

### Connection String Format

```
postgresql://username:password@host:5432/database
```

For TLS:
```
postgresql://user:password@host/db?sslmode=require&sslrootcert=/path/to/ca.crt
```

## Configuration

### HOCON Setup

```hocon
fake {
    store {
        type = "sql"
        connection_string = "postgresql://bdp_user:password@db.example.com:5432/bdp"
        sql {
            pool_size = 16                    # Connection pool size
            pool_idle_timeout = 300           # Idle connection eviction (seconds)
            cleanup_interval_secs = 300       # TTL cleanup interval (seconds)
        }
    }
}
```

### Environment Variables

**Recommended**: Use environment variables for secrets instead of hardcoding:

```hocon
fake {
    store {
        type = "sql"
        connection_string = ${?DB_CONNECTION_STRING}
    }
}
```

Then set at runtime:
```bash
export DB_CONNECTION_STRING="postgresql://bdp_user:password@localhost/bdp"
./mock-server --config config.conf
```

## Credential Management

**NEVER hardcode credentials in configuration files.**

| Method | Example |
|---|---|
| Environment variable | `export DB_CONNECTION_STRING="postgresql://..."` |
| AWS Secrets Manager | `aws secretsmanager get-secret-value --secret-id bdp/database` |
| Kubernetes Secret | `secretKeyRef: { name: bdp-database, key: connection-string }` |
| HashiCorp Vault | `vault kv get -field=connection_string secret/bdp/database` |

## Migrations

SQLx migrations in `migrations/` run automatically at startup. They are idempotent.

```sql
-- View applied migrations
SELECT version, description, installed_on FROM _sqlx_migrations;
```

To add a new migration, create `migrations/YYYYMMDD_NNN_description.sql`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Connection refused | Verify host, port, credentials; test with `psql <url>` |
| Authentication failed | Check username/password; URL-encode special chars (`@` → `%40`) |
| SSL mode required | Add `?sslmode=require` to connection string |
| Slow queries | Check DB performance, increase `pool_size`, verify network latency |
| Expired entries persist | Verify cleanup task in logs; check `cleanup_interval_secs` |

## Testing

Requires Docker:

```bash
cargo test -p bdp-kv-store-sql --features test-integration
```

### Local Development

```bash
docker run -d \
  -e POSTGRES_DB=bdp \
  -e POSTGRES_USER=bdp_user \
  -e POSTGRES_PASSWORD=password \
  -p 5432:5432 \
  postgres:15
```

## References

- [`KvStore` trait documentation](../bdp-kv-store)
- [SQLx documentation](https://docs.rs/sqlx/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)

[`KvStore`]: https://docs.rs/bdp-kv-store/latest/bdp_kv_store/trait.KvStore.html
