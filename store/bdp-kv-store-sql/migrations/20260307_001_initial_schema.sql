-- Initial schema for SQL KvStore backend
-- This migration sets up the SQLx migrations tracking table.
-- Namespace tables are created dynamically at application startup.

-- SQLx automatically manages the migrations tracking table.
-- This file is kept minimal; actual table creation happens in Rust code
-- via sqlx::query() in the SqlKvStore::open() method.
