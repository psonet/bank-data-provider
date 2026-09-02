# AMD SEV-SNP test fixtures

`report_milan.hex` is a genuine AMD EPYC Milan `ATTESTATION_REPORT` (hex
text) and `vcek_milan.der` the Versioned Chip Endorsement Key certificate
that signed it. Both are public data: the VCEK chains to AMD's published
Milan ASK/ARK, which ship with the `sev` crate.

Taken unchanged from the `sev` crate, version 8.0.0, `tests/certs_data/`
(https://github.com/virtee/sev), licensed Apache-2.0. They are used here
only as test vectors so that `bdp_sync_validator::snp` is exercised
against production AMD material and roots, not only the generated test
PKI.
