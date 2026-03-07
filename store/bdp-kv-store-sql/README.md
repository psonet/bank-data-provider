# SQL Storage Backend for BDP

A PostgreSQL and MySQL implementation of the [`KvStore`] trait using SQLx.

## Overview

This crate provides a SQL-based storage backend for the Bank Data Provider (BDP) system. It implements the same `KvStore` interface as the embedded RocksDB and in-memory backends, enabling deployment with managed databases.

## Features

- **Async-first**: Fully async with Tokio integration
- **Multi-database**: Supports both PostgreSQL and MySQL
- **TTL support**: Automatic expiration of ephemeral data
- **Namespace isolation**: Separate tables per namespace
- **Zero unsafe code**: Uses SQLx for safe SQL operations
- **Background cleanup**: Periodic removal of expired entries

## Supported Databases

- **PostgreSQL**: 12+
- **MySQL**: 8.0+ or MariaDB 10.5+

## Configuration

See `bdp-fake/config.example.conf` for complete examples.

### Basic Setup (PostgreSQL)

```hocon
store {
    type = "sql"
    connection_string = "postgresql://bdp_user:password@localhost:5432/bdp"
    sql {
        pool_size = 16
        pool_idle_timeout = 300
        cleanup_interval_secs = 300
    }
}
```

### Basic Setup (MySQL)

```hocon
store {
    type = "sql"
    connection_string = "mysql://bdp_user:password@localhost:3306/bdp"
    sql {
        pool_size = 16
        pool_idle_timeout = 300
        cleanup_interval_secs = 300
    }
}
```

## Deployment

See `store/bdp-kv-store-sql/README.md` for detailed deployment instructions.

**For documentation to be completed by Tech Writer.**

[`KvStore`]: https://docs.rs/bdp-kv-store/latest/bdp_kv_store/trait.KvStore.html
