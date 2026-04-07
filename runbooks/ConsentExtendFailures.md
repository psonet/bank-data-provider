# ConsentExtendFailures

**Severity:** warning
**Service:** Psonet Bank Data Provider

## What this alert means

Consent extension calls have been failing for 10 minutes. Consent extension prolongs the validity of an existing authorized consent with the upstream provider.

## Impact

Consents approaching expiry will not be extended. Users will need to re-authorize, causing disruption to continuous data access.

## Investigation

1. Check pod logs for extension errors:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "extend\|extension\|renew\|consent"
   ```
2. Check if the upstream provider supports consent extension (not all do).
3. Check consent expiry dates -- are extensions being attempted on already-expired consents?
4. Check the provider API response for extension calls:
   ```bash
   kubectl -n $NAMESPACE logs -l app=psonet-bank-data-provider --tail=200 | grep -i "extend" | grep -i "response\|status\|error"
   ```
5. Check if the consent is in a valid state for extension (must be AUTHORIZED, not EXPIRED or REVOKED).

## Remediation

1. If the provider does not support extension, suppress the alert for that provider or update configuration to skip extension.
2. If consents are already expired, they cannot be extended -- users must re-authorize.
3. If the provider API is returning errors, check credentials and provider status page.
4. If consents are in an invalid state, investigate why they transitioned out of AUTHORIZED.

## Escalation

Platform team. Non-urgent unless a large number of consents are about to expire.
