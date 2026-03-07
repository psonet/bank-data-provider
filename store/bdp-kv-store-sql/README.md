# SQL Storage Backend for BDP

A production-grade PostgreSQL and MySQL implementation of the [`KvStore`] trait using SQLx.

## Overview

This crate provides a SQL-backed storage layer for the Bank Data Provider (BDP) system, enabling deployment with managed database services (AWS RDS, GCP Cloud SQL, etc.) instead of embedded storage. It implements the same `KvStore` interface as the in-memory and RocksDB backends, ensuring seamless integration.

### Key Features

- **Async-first**: Fully async with Tokio integration; all I/O is non-blocking
- **Multi-database**: PostgreSQL (12+) and MySQL (8.0+) support
- **TTL support**: Automatic expiration of ephemeral data with background cleanup
- **Namespace isolation**: Per-namespace tables with automatic schema creation
- **Zero unsafe code**: Pure safe Rust via SQLx
- **Security-hardened**: Credentials redacted in errors; parameterized queries only

## Supported Databases

| Database | Version | Status |
|---|---|---|
| PostgreSQL | 12+ | Fully supported |
| MySQL | 8.0+ | Fully supported |
| MariaDB | 10.5+ | Compatible (MySQL dialect) |

## Architecture

### Implementation

The crate provides two complete implementations:

- **`SqlKvStorePostgres` / `SqlNamespacePostgres`** — PostgreSQL via `sqlx::postgres::PgPool`
- **`SqlKvStoreMySQL` / `SqlNamespaceMySQL`** — MySQL via `sqlx::mysql::MySqlPool`

Each implements the [`KvStore`] trait with database-specific SQL syntax for TTL handling, upserts, and indexing.

### Data Model

**Per-namespace tables** named `store_{namespace}`:

| Column | Type | Notes |
|---|---|---|
| `key` | BYTEA (PostgreSQL) / BLOB (MySQL) | Binary primary key |
| `value` | BYTEA / BLOB | Binary value |
| `created_at` | TIMESTAMP | Auto-populated; used for TTL calculations |
| `ttl_seconds` | INT | TTL duration in seconds; NULL = persistent |

**Standard namespaces**:

| Namespace | TTL | Purpose |
|---|---|---|
| `consent_records` | Persistent | User authorization metadata |
| `pending_index` | Persistent | Pending consent state machine |
| `snapshots` | 21 days (configurable) | Transaction hashes |
| `sync_state` | 21 days (configurable) | Commitment tree state |

## Installation & Setup

### Prerequisites

- PostgreSQL 12+ or MySQL 8.0+
- Network connectivity to the database
- BDP binary with this crate included

### Creating a Database and User

#### PostgreSQL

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

#### MySQL

```bash
# Connect as root
mysql -u root -p

# Create database and user
CREATE DATABASE bdp;
CREATE USER 'bdp_user'@'localhost' IDENTIFIED BY 'secure_password';

# Grant permissions
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX ON bdp.* TO 'bdp_user'@'localhost';
FLUSH PRIVILEGES;
```

### Connection String Format

**PostgreSQL:**
```
postgresql://username:password@host:5432/database
postgres://username:password@host:5432/database
```

**MySQL:**
```
mysql://username:password@host:3306/database
```

### TLS Configuration

For production, enable TLS:

**PostgreSQL:**
```
postgresql://user:password@host/db?sslmode=require&sslrootcert=/path/to/ca.crt
```

**MySQL:**
```
mysql://user:password@host/db?ssl_mode=REQUIRED
```

## Configuration

### HOCON Setup

Configure in your BDP configuration file:

#### PostgreSQL Example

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

#### MySQL Example

```hocon
fake {
    store {
        type = "sql"
        connection_string = "mysql://bdp_user:password@db.example.com:3306/bdp"
        sql {
            pool_size = 16
            pool_idle_timeout = 300
            cleanup_interval_secs = 300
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
        sql {
            pool_size = 16
            pool_idle_timeout = 300
            cleanup_interval_secs = 300
        }
    }
}
```

Then set at runtime:
```bash
export DB_CONNECTION_STRING="postgresql://bdp_user:password@localhost/bdp"
./fake-server --config config.conf
```

### Connection Pool Tuning

| Parameter | Default | Guidance |
|---|---|---|
| `pool_size` | 16 | Increase for higher concurrency; decrease for lower resource usage |
| `pool_idle_timeout` | 300s | Evict idle connections after this duration |
| `cleanup_interval_secs` | 300s | How often to delete expired entries |

**Recommendations:**

- **Development**: `pool_size = 5`
- **Production**: `pool_size = 16-32`
- **High-load**: `pool_size = 32+` (monitor database connection limits)

## Credential Management

### Security Best Practices

**NEVER hardcode credentials in configuration files.**

#### Option 1: Environment Variables (Recommended)

```bash
export DB_CONNECTION_STRING="postgresql://user:password@host/db"
./fake-server --config config.conf
```

#### Option 2: AWS Secrets Manager

```bash
export DB_CONNECTION_STRING=$(aws secretsmanager get-secret-value \
    --secret-id bdp/database \
    --query SecretString --output text)
./fake-server --config config.conf
```

#### Option 3: Kubernetes Secrets

```yaml
env:
- name: DB_CONNECTION_STRING
  valueFrom:
    secretKeyRef:
      name: bdp-database
      key: connection-string
```

#### Option 4: HashiCorp Vault

```bash
export DB_CONNECTION_STRING=$(vault kv get -field=connection_string secret/bdp/database)
./fake-server --config config.conf
```

### Credential Rotation

When rotating database credentials:

1. Update password in database
2. Update connection string in secrets manager / environment
3. Restart BDP binary
4. Old connections gracefully close after `pool_idle_timeout`

**No downtime required** — connection pool handles rotation transparently.

## Migrations

### How They Work

SQLx migrations are SQL files in `migrations/` that track schema changes. At startup, `SqlKvStore::open()`:

1. Executes all pending migrations
2. Creates namespace tables if needed
3. Spawns background cleanup task

Migrations are idempotent: running them multiple times is safe.

### Viewing Applied Migrations

```sql
SELECT version, description, installed_on FROM _sqlx_migrations;
```

### Adding New Migrations

For future schema changes:

1. Create `migrations/YYYYMMDD_NNN_description.sql`
2. Add SQL statements
3. Rebuild and redeploy (migrations run automatically)

Example:
```sql
-- migrations/20260308_002_add_index.sql
CREATE INDEX idx_ttl_snapshots ON store_snapshots(created_at, ttl_seconds);
```

## Troubleshooting

### Connection Failures

**"Connection refused"**
- Verify database is running and accessible
- Check hostname, port, and credentials
- Test manually: `psql <connection-string>` (PostgreSQL) or `mysql -u user -p host` (MySQL)

**"Authentication failed"**
- Verify username and password
- Ensure user has sufficient permissions
- URL-encode special characters in password (e.g., `@` → `%40`)

**"SSL mode required"**
- Add TLS to connection string: `?sslmode=require` (PostgreSQL)
- Ensure database has valid TLS certificates

### Performance Issues

**Slow queries (> 1 second)**
- Check database query performance (disk I/O, locks)
- Monitor pool utilization; increase `pool_size` if all connections busy
- Verify network latency: `ping <host>` should be < 50ms

**Memory growth**
- Pool is bounded (default 16 connections)
- Verify `pool_size` is reasonable
- Check database server logs for runaway queries

### No TTL Cleanup

**Symptom: Expired entries persist**
- Verify background cleanup task is running (check logs)
- Ensure `cleanup_interval_secs` is reasonable
- Check if database is responsive (slow cleanup = slow deletes)

## Performance

### Typical Latency

| Operation | Latency |
|---|---|
| `get()` | 5-50ms |
| `put()` | 10-100ms |
| `delete()` | 5-50ms |
| `list_all()` | 50-500ms (depends on entry count) |

Factors: network RTT (1-10ms) + database execution (1-5ms).

### Memory Usage

- Connection pool: ~10 MB (16 connections)
- Prepared statements: ~5 MB
- In-flight queries: <1 MB
- **Total**: ~20 MB overhead per BDP instance

### Throughput

Typical: 1,000-10,000 operations/second per instance (with 16-connection pool).

## Backup & Disaster Recovery

### Automated Backups (Recommended)

- **AWS RDS**: Use automated snapshots (1-35 day retention)
- **GCP Cloud SQL**: Use automated backups (7 day retention)
- **Self-hosted**: Use `pg_basebackup` (PostgreSQL) or mysqldump (MySQL)

### Manual Backup

**PostgreSQL:**
```bash
pg_dump -U bdp_user -h host -d bdp > backup.sql
```

**MySQL:**
```bash
mysqldump -u bdp_user -p -h host bdp > backup.sql
```

### Restore from Backup

**PostgreSQL:**
```bash
psql -U bdp_user -h host -d bdp < backup.sql
```

**MySQL:**
```bash
mysql -u bdp_user -p -h host bdp < backup.sql
```

Then restart BDP binary (migrations are idempotent).

## Testing

### Running Contract Tests

Requires Docker for testcontainers:

```bash
# PostgreSQL tests
cargo test --lib -p bdp-kv-store-sql --features test-postgres

# MySQL tests
cargo test --lib -p bdp-kv-store-sql --features test-mysql

# Both
cargo test --lib -p bdp-kv-store-sql --features test-postgres,test-mysql
```

Tests automatically:
- Spawn database containers
- Run migrations
- Execute all `KvStore` contract tests
- Clean up

### Local Development

**PostgreSQL (Docker):**
```bash
docker run -d \
  -e POSTGRES_DB=bdp \
  -e POSTGRES_USER=bdp_user \
  -e POSTGRES_PASSWORD=password \
  -p 5432:5432 \
  postgres:15
```

**MySQL (Docker):**
```bash
docker run -d \
  -e MYSQL_DATABASE=bdp \
  -e MYSQL_USER=bdp_user \
  -e MYSQL_PASSWORD=password \
  -e MYSQL_ROOT_PASSWORD=root \
  -p 3306:3306 \
  mysql:8.0
```

## References

- [`KvStore` trait documentation](../bdp-kv-store)
- [SQLx documentation](https://docs.rs/sqlx/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/)
- [MySQL documentation](https://dev.mysql.com/doc/)

[`KvStore`]: https://docs.rs/bdp-kv-store/latest/bdp_kv_store/trait.KvStore.html
