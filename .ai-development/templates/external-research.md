# External Research

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Researcher
**Sources consulted:** {{count}} URLs (listed in References below)

---

## Task Summary

> {{original_task_description}}

## 1. {{Provider / Library / Standard Name}}

### 1.1 Overview

_Brief description of the external system/library/standard and its
relevance to the task._

### 1.2 Authentication / Setup

_How authentication works (OAuth, API keys, tokens). Token types,
lifetimes, refresh mechanisms. Revocation process._

| Token type | Lifetime | Refresh | Storage |
|---|---|---|---|
| `access_token` | _duration_ | _how to refresh_ | _where stored_ |

### 1.3 API Endpoints

| Method | Path | Purpose | Auth required |
|---|---|---|---|
| `POST` | `/example/endpoint` | _what it does_ | Bearer token |

#### Endpoint: `POST /example/endpoint`

**Request:**
```json
{
  "field": "type — description"
}
```

**Response:**
```json
{
  "field": "type — description"
}
```

**Error codes:**

| HTTP Status | Error code | Meaning | Retry? |
|---|---|---|---|
| 429 | `RATE_LIMIT` | Rate limit exceeded | Yes, with backoff |

### 1.4 Data Models

| Field | Type | Nullable | Description |
|---|---|---|---|
| `id` | string | No | _unique identifier_ |

### 1.5 Sync / Pagination Mechanism

_How the API handles pagination, cursors, delta sync. Ordering
guarantees. What constitutes "added", "modified", "removed"._

### 1.6 Webhooks / Callbacks

| Event type | Trigger | Payload |
|---|---|---|
| `EVENT_NAME` | _when fired_ | _key fields_ |

_Verification mechanism (signature, shared secret). Retry policy._

### 1.7 Rate Limits

| Tier | Limit | Window | Backoff |
|---|---|---|---|
| Standard | _N requests_ | _per minute/second_ | _policy_ |

### 1.8 Environments

| Environment | Base URL | Notes |
|---|---|---|
| Sandbox | `https://sandbox.example.com` | Test data, no real banks |
| Production | `https://api.example.com` | Real bank connections |

---

## 2. {{Additional Provider / Library / Standard (if applicable)}}

_Repeat sections 1.1–1.8 as needed for additional external sources._

---

## Cross-Reference with Codebase

### Already implemented

| External feature | Codebase location | Notes |
|---|---|---|
| _feature from API docs_ | `path/to/file.rs:NN` | _how it's implemented_ |

### Not yet implemented (relevant to task)

| External feature | Relevance | Notes |
|---|---|---|
| _feature from API docs_ | _why needed for task_ | _constraints or gotchas_ |

### Discrepancies

| Item | External docs say | Codebase does | Impact |
|---|---|---|---|
| _field/endpoint/behavior_ | _what docs describe_ | _what code does_ | _severity_ |

---

## References

| # | Source | URL | Accessed |
|---|---|---|---|
| 1 | _Title or description_ | `https://...` | {{date}} |
| 2 | _Title or description_ | `https://...` | {{date}} |
