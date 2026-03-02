# Observability & Metrics Analysis

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** DevOps

---

## Summary

_One paragraph: what observability changes does this solution require._

## New Metrics

| Metric name | Type | Labels | Unit | Description |
|---|---|---|---|---|
| `bdp_example_total` | Counter | `consent_id`, `status` | count | _What it measures_ |
| `bdp_example_duration` | Histogram | `consent_id` | seconds | _What it measures_ |

## Modified Metrics

| Metric name | Change | Reason |
|---|---|---|
| `bdp_existing_metric` | _Add label / change type_ | _Why_ |

## Logging

### New Log Lines

| Level | Component | Message pattern | When emitted |
|---|---|---|---|
| INFO | `module::path` | `"Processing {id}"` | _Trigger_ |
| ERROR | `module::path` | `"Failed to {action}: {error}"` | _Trigger_ |

### Sensitive Data

_Are any new log lines at risk of logging sensitive data (keys, tokens,
PII)? If yes, what safeguards are needed._

## Tracing

_Does this change require new spans or span attributes?_

| Span name | Attributes | Parent span |
|---|---|---|
| `operation_name` | `key=value` | `parent_span` |

## Health Checks

_Does this change affect existing health/readiness checks? Should new
checks be added?_

## Alerting Recommendations

| Alert | Condition | Severity | Action |
|---|---|---|---|
| _Name_ | `metric > threshold` | Warning/Critical | _What operator should do_ |

## Dashboards

_What dashboard panels should be added or updated?_
