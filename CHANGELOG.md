# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## v9.0.0 - 2026-12-08
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**fingerprint**) the enclave computes the fingerprint; the service evaluates blinded points - (052bc89) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**manifest**) disclose the fingerprint epoch calendar; runtime manifest schema 8 - (53bdf9a) - Anton Velichko
- (**prover**) the client half of the fingerprint OPRF on arkworks - (5ccaf7b) - Anton Velichko
- (**validator**) a registry key for the expected fingerprint calendar - (76ed0db) - Anton Velichko
#### Bug Fixes
- (**fingerprint**) retry a service that does not serve the blinded path - (a100d3c) - Anton Velichko
#### Documentation
- (**rfc**) list RFC-0020 - (a98ebb3) - Anton Velichko
- (**rfc**) RFC-0020, the enclave computes the fingerprint - (866d968) - Anton Velichko
- the enclave-side fingerprint claim path - (e96635c) - Anton Velichko
#### Build system
- (**fingerprint**) take fp-client from outbe/fingerprint-service-next v0.22.0 - (3a7168b) - Anton Velichko

- - -

## v8.1.2 - 2026-11-26
#### Bug Fixes
- (**commitment**) refuse a tree state write from a sync that lost its lease - (592fd85) - Eduard Ruzsa
- (**commitment**) keep a key added again after a removal in one sync - (1e8d72c) - Eduard Ruzsa
- (**commitment**) check every SRS power and harden batch proving - (af5bac9) - Eduard Ruzsa
- (**commitment**) refuse a cursor that no tree state backs - (576898f) - Eduard Ruzsa
- (**consent**) log a provider reference that cannot be dropped on expiry - (7eefd53) - Eduard Ruzsa
- (**consent**) revoke an authorization nothing holds after a lost settle write - (1e0b502) - Eduard Ruzsa
- (**consent**) expire a stale pending consent conditionally - (181004c) - Eduard Ruzsa
- (**consent**) write force-refresh, recover and extend conditionally - (0d7350c) - Eduard Ruzsa
- (**consent**) refuse script redirect schemes and lock down the connect page - (a1b16a6) - Eduard Ruzsa
- (**consent**) write consents conditionally around provider calls - (a96ffa6) - Eduard Ruzsa
- (**exchange-rate**) retry rate-service faults instead of settling nothing - (d306abb) - Eduard Ruzsa
- (**fingerprint**) retry an answer missing a result or a fingerprint - (5f6cbb7) - Eduard Ruzsa
- (**grpc**) return fixed messages for internal and provider failures - (9de394f) - Eduard Ruzsa
- (**grpc**) validate consent and account ids before they reach the store - (9c343dd) - Eduard Ruzsa
- (**http**) cap request bodies, time out requests and bound gRPC streams - (99e68a1) - Eduard Ruzsa
- (**http**) bound upstream client time and stop following redirects - (f534fec) - Eduard Ruzsa
- (**logging**) keep bank codes, tokens and caller input out of log lines - (22f76ed) - Eduard Ruzsa
- (**mock**) write consent page transitions conditionally - (cccea9f) - Eduard Ruzsa
- (**mock**) sign consent URLs with a derived key and an expiry - (fc54049) - Eduard Ruzsa
- (**plaid**) keep consents authorized on pending expiration, drop replays - (6f3747d) - Eduard Ruzsa
- (**plaid**) bound webhook verification key fetches - (da79775) - Eduard Ruzsa
- (**ra-tls**) bound join handshakes per source and in time - (08a05ce) - Eduard Ruzsa
- (**rates**) tighten fingerprint, rate and reference client inputs - (15f1065) - Eduard Ruzsa
- (**tee**) refuse non-VMPL0 reports and unverifiable commitments - (b00e61f) - Eduard Ruzsa
- (**tee-snp**) require peer TCB floors and a CRL for key distribution - (2c847ef) - Eduard Ruzsa
- (**teller**) keep the enrollment when a lost write cannot be re-read - (0e08d0f) - Eduard Ruzsa
- (**teller**) require token signing key and escape account ids - (94ff01c) - Eduard Ruzsa
- (**teller**) keep pending consents pending on unverified callbacks - (df2f3f8) - Eduard Ruzsa
- (**yapily**) remove an authorized consent nothing holds after a lost write - (f721c93) - Eduard Ruzsa
- (**yapily**) settle a pending first authorization on force refresh - (680c5df) - Eduard Ruzsa
- (**yapily**) settle callbacks from Yapily's hosted consent request - (b1bfd73) - Eduard Ruzsa
- (**yapily**) keep response bodies out of client error messages - (d153bc1) - Eduard Ruzsa
#### Documentation
- state that consent retention is off by default - (b735a0b) - Eduard Ruzsa
#### Build system
- pin base images by digest and build release binaries locked - (f84021c) - Eduard Ruzsa
#### Continuous Integration
- keep checkout credentials in the jobs that push the API module - (bebdabe) - Eduard Ruzsa
- scope token permissions per job and pin actions by commit - (659b4d7) - Eduard Ruzsa

- - -

## v8.1.1 - 2026-11-24
#### Bug Fixes
- (**plaid**) ask the raw read for the dates of the request's range - (eadfa04) - Qooqoot
- (**yapily**) pass the raw read's range to the provider unchanged - (2ccbe90) - Qooqoot

- - -

## v8.1.0 - 2026-11-24
#### Features
- (**grpc**) ListRawTransactions, a date-range read beside the sync - (ac12ed0) - Qooqoot
#### Bug Fixes
- (**plaid**) hold a raw read until the historical pull is complete - (23ff4c3) - Qooqoot

- - -

## v8.0.0 - 2026-11-24
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**plaid**) drain a per-account stream and hold changes in plaid_sync - (dbd97c2) - Eduard Ruzsa
- (**plaid**) per-account sync state with apply, reduce and its sealed store - (9e5b97f) - Eduard Ruzsa
- (**store**) erase provider-owned namespaces with the consent - (00a8fe1) - Eduard Ruzsa
#### Bug Fixes
- (**commitment**) treat a re-delivered Added for a held key as Modified - (d629922) - Eduard Ruzsa
- (**plaid**) report an empty Plaid sync cursor as UNAVAILABLE - (b2ce549) - Eduard Ruzsa
#### Documentation
- (**rfc**) stored per-account Plaid sync (RFC-0020) - (3d56c2d) - Eduard Ruzsa

- - -

## v7.0.0 - 2026-11-07

- - -

## v7.0.0-rc.1 - 2026-11-07
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**sync**) settle a sync under the requested worldwide day (RFC-0019) - (24c14b9) - Qooqoot

- - -

## v6.0.0 - 2026-11-03
#### Features
- (**cli**) sign as the attester through a Pop Signer - (a33d04b) - Eduard Ruzsa
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**fingerprint**) sign claim pages and seal proposals with the enclave key - (6736607) - Qooqoot
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**seal**) settle a sync once, with one seal per claim pool - (0d794d1) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**seal**) sign the claim pool into settle_sig - (e916d23) - Qooqoot
#### Bug Fixes
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**cli**) refuse an unbound enclave registration unless --allow-unbound - (b5e4c4b) - Anton Velichko
- (**snp**) request the identity report at VMPL 0 - (8e5610c) - Ivan Drygin
#### Documentation
- (**rfc**) amend RFC-0015 for one settlement per sync - (ae2e63d) - Anton Velichko
#### Tests
- (**fingerprint**) tie the eligibility window to the five-seal bound - (d8e954d) - Anton Velichko
- (**seal**) pin settle_sig with a cross-repo vector; L2 verifies the handle too - (9fef006) - Qooqoot
#### Refactoring
- (**seal**) name the claim pool pool_epoch, keep fs_epoch for the signing epoch - (e88bea7) - Qooqoot
#### Style
- (**proto**) buf format the BatchSeal reserved names - (206693d) - Anton Velichko

- - -

## v5.2.1 - 2026-10-30
#### Bug Fixes
- (**deps**) bump libz-sys to 1.1.31 for RUSTSEC-2026-0418 - (e30220a) - Eduard Ruzsa
#### Miscellaneous Chores
- (**build**) keep dev builds off the disk: no incremental cache, line-table debuginfo - (f17acac) - Eduard Ruzsa
- (**toolchain**) pin Rust to 1.99.1 - (8ffd337) - Eduard Ruzsa
- (**toolchain**) bump Rust to 1.99 - (601ac8e) - Eduard Ruzsa

- - -

## v5.2.0 - 2026-10-19

- - -

## v5.2.0-rc.2 - 2026-10-19
#### Features
- (**exchange-rate**) batch rate lookup - (4aa6017) - Qooqoot
- (**reference-rate**) reference rate check against central banks - (a5c5369) - Qooqoot
- (**seal**) retry seal attempts within a sync; put the claim pool on the wire - (6b711e9) - Qooqoot
#### Bug Fixes
- (**exchange-rate**) rate and claim only settled records - (a313b75) - Qooqoot

- - -

## v5.1.3 - 2026-10-16
#### Bug Fixes
- (**release**) pin the reference OVMF to 2024.02-2ubuntu0.10 - (76c0d4b) - Qooqoot
- (**snp**) cache the VCEK chain between process starts - (4701829) - Ivan Drygin

- - -

## v5.1.2 - 2026-10-05
#### Bug Fixes
- (**grpc**) send error details as a google.rpc.Status - (f61f8a0) - Eduard Ruzsa
#### Refactoring
- (**grpc**) take a typed error's status code from its proto declaration - (202a968) - Eduard Ruzsa

- - -

## v5.1.1 - 2026-10-01
#### Bug Fixes
- (**grpc**) name the consent and institution in BankIdentifierUnavailable - (c58a522) - Eduard Ruzsa
- (**grpc**) fail a sync without a bank identifier as FAILED_PRECONDITION - (1134930) - Eduard Ruzsa

- - -

## v5.1.0 - 2026-09-28
#### Features
- (**release**) publish the verifier CLI as an image - (c4b9231) - Ivan Drygin
#### Continuous Integration
- (**pr**) build the CLI image on pull requests too - (3ff95bb) - Ivan Drygin

- - -

## v5.0.1 - 2026-09-25
#### Bug Fixes
- (**ci**) print repo-relative paths in the coverage table - (0e34ef9) - Anton Velichko
- (**ci**) keep running doctests under nextest - (6415437) - Anton Velichko
- (**integration**) close the f64 saturation gap the cast lints found - (43c1d87) - Anton Velichko
- (**metrics**) drop two casts that are no-ops on the only platform they build for - (4fee76d) - Anton Velichko
- clear the enforced clippy tier - (d7ebc94) - Anton Velichko
#### Continuous Integration
- (**coverage**) render the report instead of dumping it - (bcd96c2) - Anton Velichko
- (**typos**) ground the allow-list in a clean local run - (c507570) - Anton Velichko
- (**zepter**) scope the check and close what it found - (c7b8aa1) - Anton Velichko
- fix the new gates against their first run - (43956b2) - Anton Velichko
- enforce clippy, move to nextest, add supply-chain and spelling gates - (876861a) - Anton Velichko

- - -

## v5.0.0 - 2026-09-24
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**tee**) the enclave names the attester that may register it - (b72d9d5) - Anton Velichko

- - -

## v4.0.0 - 2026-09-24
#### Features
- (**cli**) assemble and submit fingerprint-service epoch chains to the L2 registry - (2a2a045) - Anton Velichko
- (**cli**) register, reattest and retire enclave deployments on the L2 enclave registry - (62949bd) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**fingerprint**) consume the signing epoch's self-certifying entry with every seal - (22e6111) - Anton Velichko
- (**grpc**) expose the epoch entry with each batch seal - (4209d08) - Anton Velichko
- (**tee**) carry the runtime manifest bytes in the identity request - (787f9d8) - Anton Velichko
#### Documentation
- (**rfc-0008**) freeze the first five manifest fields and describe on-chain registration - (2ccf6f2) - Anton Velichko
#### Tests
- (**fingerprint**) pin the vendored idl by sha256 - (4e9ed14) - Anton Velichko

- - -

## v3.0.0 - 2026-09-17
#### Bug Fixes
- (**store**) plaid declares the snapshots namespace the eraser scans; the SQL store refuses undeclared namespaces - (7a5061b) - Qooqoot
- pass settlementCurrency via LoadingOptions instead of BatchInfo, and other small review fixes - (e06a748) - Qooqoot

- - -

## v3.0.0-rc.16.rates.4 - 2026-09-17
#### Features
- generate gRPC client using buf during publishing - (6e50a6e) - Qooqoot

- - -

## v3.0.0-rc.16.rates.2 - 2026-09-17
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>use common protobuf dependencies and remove exported proto files from this repo, building clients on-the-fly in build.rs - (11e6a3a) - Qooqoot

- - -

## v3.0.0-rc.16.rates - 2026-09-17
#### Features
- (**exchange-rate**) convert amounts to the settlement currency in the sync pipeline (RFC-0017) - (46b6ee8) - Qooqoot

- - -

## v3.0.0-rc.16 - 2026-09-17
#### Features
- (**release**) publish a public release registry of signed fragments - (b0cb3f5) - Eduard Ruzsa
#### Bug Fixes
- (**release**) the registry publisher fails closed on exit 2 unless the reason is another schema; retries the listing; documents the index and key retirement - (74cf9c8) - Anton Velichko

- - -

## v3.0.0-rc.15 - 2026-09-17
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**commitment**) disclose prev_value so MODIFIED and REMOVED previous-state proofs verify end to end (PL-411) - (9b06c87) - Anton Velichko

- - -

## v3.0.0-rc.14 - 2026-09-17
#### Features
- (**release**) publish the Kata kata-qemu-snp guest measurements in the signed release fragment (PL-410) - (e9f411e) - Anton Velichko

- - -

## v3.0.0-rc.13 - 2026-09-17
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**seal**) one seal per claim pool — a sync straddling an epoch boundary is sealed once per epoch (PL-408) - (8662e59) - Anton Velichko
- (**seal**) the worldwide_day check is soft: sign through, warn, count prover_seal_day_mismatches_total{reason} - (f3f9b6e) - Anton Velichko
- (**seal**) refuse a committee handle dated to a day the batch cannot belong to (PL-405) - (e567db6) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**store**) seal every namespace; per-namespace strategy, daily epoch keys, erase by dropping the epoch - (84eb876) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**store**) consent provider_data is tagged, self-describing CBOR (PL-403) - (b14fa1f) - Anton Velichko
#### Documentation
- (**seal**) reword a doc line clippy read as a list - (5ca6792) - Anton Velichko
#### Refactoring
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**kv-store**) drop rewrite_if_version, the re-wrap sweep's only reason to exist - (83b4f57) - Anton Velichko
- (**store**) one codec for the consent record — tagged CBOR end to end - (b4db7ec) - Anton Velichko
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**tee**) split the enclave profiles from the boot — bdp-tee-local, bdp-tee-snp, bdp-tee-boot - (e7343ef) - Anton Velichko

- - -

## v3.0.0-rc.12 - 2026-09-17
#### Miscellaneous Chores
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>drop the paths that read data written by earlier builds - (7f23dd3) - Anton Velichko

- - -

## v3.0.0-rc.11 - 2026-09-17
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**manifest**) drop the reserved fs_committee field; runtime manifest schema 6 - (66b7447) - Anton Velichko
- (**release**) publish launch measurements per guest size (xsmall … xxlarge) - (0b44ceb) - Anton Velichko

- - -

## v3.0.0-rc.10 - 2026-09-17
#### Continuous Integration
- free runner disk before the test job; drop a doc comment on a macro invocation - (87f9db6) - Anton Velichko
- run the PR checks for pull requests into release branches - (48812ed) - Anton Velichko
#### Refactoring
- (**bins,config**) one store, commitment and consent config and one boot path for the four providers - (93f7e73) - Anton Velichko
- (**providers**) one cursor, one retry loop and one CA pin for the HTTP providers - (bde48eb) - Anton Velichko
#### Miscellaneous Chores
- delete the BN254 KZG backend, single-implementation trait seams, dead RPC and MCC surface; share AttesterAddress and decode_hex0x - (54e9f11) - Anton Velichko

- - -

## v3.0.0-rc.9 - 2026-09-17
#### Features
- (**sync-fingerprint**) the stand-in fingerprint service certifies seals - (2c3529c) - Anton Velichko
#### Bug Fixes
- (**config**) accept --config more than once and layer the files - (d4b8ace) - Ivan Drygin
- (**docker**) create the SEV-SNP device node before starting the server - (0586eab) - Ivan Drygin
- (**mock**) keep pending records in a continuation window until they settle - (b9d8a49) - Anton Velichko
- (**snp**) request the sealing key as MSG_KEY_REQ version 1 - (3d4d177) - Anton Velichko
- (**tee**) act on the SEV-SNP e2e findings; quieter, truer logs - (8578800) - Anton Velichko
#### Performance Improvements
- (**commitment**) prove a batch in parallel; share KZG openings across proofs - (6b86af2) - Anton Velichko
#### Documentation
- the continuation window contract for mutable records (mock, Yapily, Teller) - (65a1604) - Anton Velichko

- - -

## v3.0.0-rc.8 - 2026-09-17
#### Bug Fixes
- (**snp**) take the KDS product and the certificate chain from sev - (7d4857d) - Anton Velichko
- (**store**) re-wrap reads keys only and keeps every row's TTL deadline - (ed9c8fa) - Anton Velichko
#### Performance Improvements
- (**verkle,validator**) hash the SRS digest once, verify a CRL once, reuse hex - (dd24174) - Anton Velichko
#### Documentation
- (**fingerprint**) record the vendored IDL revision as fingerprint-service v0.13.0 - (bcdb8bb) - Anton Velichko
#### Refactoring
- (**bin**) one TEE boot and one store wiring for the four providers - (aeb7fb4) - Anton Velichko
- (**seal**) one codec crate for the bytes the enclave and verifiers share - (c97e8b7) - Anton Velichko
- (**snp,ra-tls**) reuse hex and x509, one KDS client, verify a peer once - (231b42f) - Anton Velichko
#### Miscellaneous Chores
- (**seal**) clear the clippy warnings in the seal and signing modules - (3c91eb9) - Anton Velichko
- (**store**) derive Debug on the public store adapters - (4d6eafc) - Anton Velichko

- - -

## v3.0.0-rc.7 - 2026-09-17
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**seal**) bind the batch seal certificate to the batch contents - (5974666) - Anton Velichko
#### Documentation
- (**rfc-0015**) the v3 handle, the disclosed batch contents, the retry rule - (98ecba2) - Anton Velichko
#### Build system
- (**fingerprint**) re-vendor the service IDL at the v3 handle contract - (287396e) - Anton Velichko

- - -

## v3.0.0-rc.6 - 2026-09-17
#### Features
- (**fingerprint**) propose and recover a batch seal on the v2 client - (2b47a6d) - Anton Velichko
- (**fingerprint**) vendor the seal contract from fingerprint-service-next PR #51 - (d8d44f1) - Anton Velichko
- (**server**) seal batches when the deployment holds an attester key - (9b78e13) - Anton Velichko
- (**sync-fingerprint**) propose batch seals with the attester key - (2e2f0c0) - Anton Velichko
- (**sync-prover**) fold the claimed fingerprints into a batch seal - (d0905c8) - Anton Velichko
#### Bug Fixes
- (**bin**) handle the fallible attester seed on the server binaries - (25ad50c) - Anton Velichko
#### Documentation
- (**rfc-0015**) write down the seal proposal now that it is sent - (b2772fb) - Anton Velichko
- retire the "the committee does not serve seals yet" wording - (3c5ef06) - Anton Velichko

- - -

## v3.0.0-rc.5 - 2026-09-17
#### Features
- (**attestation**) make the attester key the SRA's secp256k1 wallet key - (db6b2b0) - Anton Velichko
#### Documentation
- (**attestation**) describe the attester key as the SRA's wallet key - (115507e) - Anton Velichko
#### Tests
- (**seal**) pin the hash-to-curve vector shared with the fingerprint service - (d75c958) - Anton Velichko

- - -

## v3.0.0-rc.4 - 2026-09-17
#### Features
- (**fingerprint**) vendor the seal contract from fingerprint-service-next PR #49 - (9c0a8ae) - Anton Velichko
- (**seal**) the committee's handle carries the key and tag it verifies under - (d811c07) - Anton Velichko
- (**verifier**) check a seal under the committee key it discloses - (bf1be55) - Anton Velichko
#### Documentation
- (**config**) drop the fingerprint.committee block from the examples - (fd705db) - Anton Velichko
- (**rfc-0015**) the handle message the service signs is v2; requests carry the attester signature - (92a1be5) - Anton Velichko
- (**rfc-0015**) the committee is disclosed per seal, not configured - (ddb45d9) - Anton Velichko

- - -

## v3.0.0-rc.2 - 2026-09-17
#### Tests
- (**validator**) keep the key binding where the registration test uses it - (1660dd2) - Anton Velichko
- (**validator**) silence the unused key in the registration test - (b31e7fa) - Anton Velichko
#### Refactoring
- (**validator**) drop the attester list from the verifier registry - (eac5983) - Anton Velichko
- (**validator**) drop the verifier-side trusted-attester list - (53d0e08) - Anton Velichko
#### Style
- (**tee**) rustfmt - (2d9fd7e) - Anton Velichko

- - -

## v3.0.0-rc.1 - 2026-09-17
#### Features
- (**validator**) the attester list is an offline mirror of the L2 AttesterRegistry - (7487b3d) - Anton Velichko
#### Bug Fixes
- (**cli,ci**) close the fail-open corners in the new fail-closed rules - (65e81df) - Anton Velichko
- (**commitment**) coalesce a Removed/Modified then Added into a Modified - (95edadc) - Anton Velichko
- (**commitment-verkle**) keep presigned SRS URLs out of logs and errors - (b32e7ab) - Anton Velichko
- (**consent**) erase a missing consent's leftovers and check the lease first - (ed34131) - Anton Velichko
- (**store**) re-wrap every retiring epoch, defer instead of erasing - (47b5b1b) - Anton Velichko
- (**store**) tolerate one lease of clock skew before stealing a lease - (7cf2d9e) - Anton Velichko
- (**tee**) byte-wise hex parsing; say what peer_measurements discloses - (000b808) - Anton Velichko
- (**validator**) committee keys must be G2 points, and committees match by pin - (203d724) - Anton Velichko
#### Documentation
- (**reviews**) round-3 review of the section PRs at v3.0.0-rc.0 - (3913166) - Anton Velichko
- (**seal**) what the curve checks buy, and how a verifier matches a committee - (8426df5) - Anton Velichko
- (**srs**) generator check, the bdp-srs-bin producer, verify's missing-SRS result - (963c6df) - Anton Velichko
- (**store**) describe retirement as it now behaves - (04ac7bd) - Anton Velichko
- (**store**) state that consent erasure is best-effort against a live sync - (af50508) - Anton Velichko
- (**tee**) DeleteConsent on an absent record, the lease window, the retired-read log line - (80d1eb7) - Anton Velichko
- (**tee**) correct the stuck-lease recovery, the clock bound and 8.2 - (13420eb) - Anton Velichko
- (**validator**) state why a VLEK is refused, and what a masked id is - (f69fa55) - Anton Velichko
- correct the paragraphs that describe the code before its fix - (2acc8ad) - Anton Velichko
#### Tests
- (**cli**) the seal summary as a pure function with a table test - (17b71bc) - Anton Velichko
- (**commitment-verkle**) both G1 backends reject the same off-subgroup point - (4baf7f4) - Anton Velichko
- (**tee**) hex_decode refuses non-ASCII input without panicking - (94c835d) - Anton Velichko
- (**validator**) cover the hwID encodings a VCEK may not carry - (24ada02) - Anton Velichko
- make the heartbeat and KDS body-cap tests able to fail - (c94cd36) - Anton Velichko
#### Continuous Integration
- (**rust**) compile the blst backend and the validator C ABI - (eda1ad9) - Anton Velichko
#### Refactoring
- (**cli**) make --after parsing and the continuity verdict testable - (57f80d2) - Anton Velichko
- (**commitment-verkle**) install_embedded_dev_srs stops re-parsing the dev SRS - (0c6a6fe) - Anton Velichko
- (**prover**) SealError::Config for boot-time committee refusals - (9c0de20) - Anton Velichko
- (**validator**) drop the unused `summarise_snp_report` - (8fdeaa6) - Anton Velichko
#### Style
- (**cli**) borrow the flag slices in the policy tests - (27a5f8e) - Anton Velichko
- (**tee**) rustfmt - (75dec94) - Anton Velichko

- - -

## v3.0.0-rc.0 - 2026-09-17
#### Features
- (**cli**) tee measure — precompute the SEV-SNP launch measurement of a guest image - (03949ac) - Anton Velichko
- (**commitment**) RFC-0012 stage 2 — sync head, per-account lease, commitment sequence - (2e1dc88) - Anton Velichko
- (**commitment**) RFC-0010 stage 1 — Verkle SRS from a pinned trusted source, disclosed in the manifest - (700f291) - Anton Velichko
- (**consent**) RFC-0014 stage 2 — cascading erasure and consent retention - (2f2b140) - Anton Velichko
- (**fingerprint**) integrate fingerprinting into sync pipeline - (e1b9c98) - Qooqoot
- (**release**) RFC-0013 stage 3 — publish the reference profile's launch measurements per release - (608a6ea) - Anton Velichko
- (**seal**) RFC-0015 stage 2 — the enclave side: committee handle verification, pinned committee, seal source - (7789862) - Anton Velichko
- (**seal**) RFC-0015 stage 1 — the aligned BatchSeal, settle_sig under tag 0x12, verification - (4473daf) - Anton Velichko
- (**snp**) RFC-0013 stage 1 — fetch the VCEK chain from AMD's KDS when the host provisions none - (cbf369d) - Anton Velichko
- (**store**) RFC-0014 stage 1 — epoch keys, rotation with in-place re-wrap, epoch retirement - (2fd980b) - Anton Velichko
- (**store**) RFC-0012 stage 3 — instance heartbeat and quarantine; operations guide - (412d052) - Anton Velichko
- (**store**) RFC-0012 stage 1 — versioned compare-and-swap in the KV layer - (6b0f5d1) - Anton Velichko
- (**store**) RFC-0010 stage 2 — seal consent records under an enclave-derived key - (e59ccd6) - Anton Velichko
- (**tee**) chain and chip revocation, pinned local signing keys (RFC-0016 stage 3) - (d821353) - Anton Velichko
- (**tee**) sign release registry fragments with the devlab key (RFC-0016 stage 2) - (0fda2cc) - Anton Velichko
- (**tee**) disclose jurisdiction and upstream CA pins in the runtime manifest (RFC-0016 stage 1) - (ce9267b) - Anton Velichko
- (**tee**) key distribution over RA-TLS and the cache -> peers -> genesis boot order - (d8a5b3d) - Anton Velichko
- (**tee**) RA-TLS between enclave instances - (5aa97ff) - Anton Velichko
- (**tee**) sealed identity cache for the SEV-SNP enclave key - (7ef82d3) - Anton Velichko
- (**tee**) attester certification of the enclave key (deployment registration) - (cf2a1ad) - Anton Velichko
- (**tee**) AMD SEV-SNP enclave profile and verifier policy engine - (dd1f140) - Anton Velichko
- (**tee**) attested runtime manifest bound into the boot identity - (0614a5b) - Anton Velichko
- (**tee**) abstract attestation contract, one IDENTITY report per boot, session-bound signatures - (f5fcbc5) - Anton Velichko
- (**tee**) share TeeConfig and refuse the all-zero sealing key at startup - (c09f519) - Anton Velichko
- (**validator**) RFC-0013 stage 2 — the verifier registry document and cli --registry - (375e018) - Anton Velichko
- (**verkle**) RFC-0011 stage 2 — verifiers require absence proofs on ADDED changes; docs - (bd79d3d) - Anton Velichko
- (**verkle**) RFC-0011 stage 1 — variable-depth stem tree, absence proofs, state v2 - (88bb97f) - Anton Velichko
- (**volo-grpc**) add `volo-grpc` gRPC framework to third-party dependencies - (f10be93) - Qooqoot
#### Bug Fixes
- (**cli**) name a malformed upstream pin and wipe the release seed - (0d078df) - Anton Velichko
- (**cli**) a seal nobody could check does not earn the tick - (46ab78a) - Anton Velichko
- (**commitment**) coalesce a sync's changes by key before proving - (4445fc6) - Anton Velichko
- (**commitment**) require standard generators and an explicit SRS install - (97ee2bb) - Anton Velichko
- (**commitment**) prove every change against the sync's two roots - (660d522) - Anton Velichko
- (**release**) the reference OVMF lives under /usr/share/ovmf, not /usr/share/OVMF - (fc818de) - Anton Velichko
- (**seal**) make the manifest committee pin verifiable (RFC-0015) - (525c324) - Anton Velichko
- (**seal**) validate the handle DST and refuse a foreign attester - (330f679) - Anton Velichko
- (**seal**) the enclave certifies only what was verified (F5) - (a81a346) - Anton Velichko
- (**snp**) the prover checks at boot what it promised to check (F3) - (9e4a9db) - Anton Velichko
- (**store**) load the attester seed through one zeroizing path - (e8a0ea2) - Anton Velichko
- (**store**) re-wrap before retiring an epoch, and never brick the ledger - (2d919fc) - Anton Velichko
- (**store**) pending retention from the last update; retired reads as absent; erasure honours leases - (42734f0) - Anton Velichko
- (**store**) --after fails closed without a commitment; stale far-future leases - (d46b75b) - Anton Velichko
- (**store**) validate the retention policy at startup - (d2e8af8) - Anton Velichko
- (**store**) continuity and rotation behave under real operations (F4) - (5356c57) - Anton Velichko
- (**tee**) harden the KDS client and name what it cannot serve; measure guest features - (13c7ce3) - Anton Velichko
- (**tee**) hygiene, CI and documentation drift from the stack review (F6) - (7e1c87c) - Anton Velichko
- (**tee**) close the three code blockers of the stack review - (279b00a) - Anton Velichko
- (**validator**) refuse a CRL with a critical extension we do not implement - (3357fed) - Anton Velichko
- (**validator**) accept only revocation lists in crl_ders - (fde4198) - Anton Velichko
- (**validator**) take the chip id from the VCEK hwID, refuse masked ids - (a211c24) - Anton Velichko
- (**validator**) verify a host-provisioned certificate chain at boot - (c562382) - Anton Velichko
- (**validator**) fail closed on unchecked fragments and withdrawn measurements - (28a59c1) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (45e3b1f) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (b3df0d4) - Anton Velichko
- (**validator**) put the C exports behind an `ffi` feature - (6bdd1db) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (4e8ae0b) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (9605d0b) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (9f57b69) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (792733b) - Anton Velichko
- (**validator**) C exports behind the ffi feature (from stack/1) - (cc8760c) - Anton Velichko
- (**validator**) the verifier fails closed (F2) - (6f2ea42) - Anton Velichko
#### Documentation
- (**commitment**) SRS generator check, ceremony digest, dedupe rule, envelope scope - (fc32240) - Anton Velichko
- (**reviews**) second review of the section PRs #111–#118 - (3dad2a6) - Anton Velichko
- (**runbooks**) improve troubleshooting steps for provider errors and consent issues - (c256adf) - Qooqoot
- (**seal**) put the prover's rustdoc back on the prover - (59f8018) - Anton Velichko
- (**seal**) modified records, the proposal gap, and key retirement - (69e811c) - Anton Velichko
- (**seal**) the seal id is not a secret - (fd582d7) - Anton Velichko
- (**seal**) RFC-0015 stage 3 — the sealing plan revised, the attester key model, operations guide - (118bfed) - Anton Velichko
- (**tee**) correct the operations guide behind the F1–F6 fixes - (79a0872) - Anton Velichko
- (**tee**) pin provenance, CA rotation, masked chip ids and VLEK - (168fb7b) - Anton Velichko
- (**tee**) the validator's C FFI is built with --features ffi - (f5b7403) - Anton Velichko
- (**tee**) describe RFC-0016 across the guides, design and earlier RFCs - (173f27f) - Anton Velichko
- (**tee**) section 2 reflects RFC-0009 join and RFC-0012 serialization - (e899f1e) - Anton Velichko
- (**tee**) bring the operations-facing docs in line with RFC-0010 to RFC-0012 - (dd5a9c3) - Anton Velichko
- (**tee**) explain where SEV-SNP measurements come from and how to obtain them - (586d249) - Anton Velichko
- (**tee**) bring the operations guide in line with RFC-0009 - (3800450) - Anton Velichko
- (**tee**) operations guide for enclave lifecycle, registration, verification and storage - (94e3864) - Anton Velichko
- (**tee**) add TEE state-integrity design and RFC-0008 staged plan - (d552b6a) - Anton Velichko
- bring the operations-facing docs in line with RFC-0014 - (abd8b6e) - Anton Velichko
#### Tests
- (**cli**) cover write_secret_file 0600 mode and create_new refusal - (41e5d25) - Anton Velichko
- (**commitment-verkle**) cover proof depth bound and corrupted v2 migration commitments - (069c613) - Anton Velichko
- (**grpc**) cover HealthRegistry::with_quarantine service-scoped NOT_SERVING - (74648e7) - Anton Velichko
- (**kv-store**) add list_keys_with_prefix contract test and prefix_upper_bound units - (3bab85f) - Anton Velichko
- (**ra-tls**) cover local_attestation_keys and crls wiring in verify_peer_certificate - (63dfe0b) - Anton Velichko
- (**store**) cover versioned::deserialize magic collision and cross-type mismatch - (414dc19) - Anton Velichko
- (**store**) cover ConsentStoreKv::delete pending-index cleanup - (44f80b7) - Anton Velichko
- (**store**) cover heartbeat StoreRolledBack and transient-error retry without quarantine - (a281166) - Anton Velichko
- (**store**) cover SyncHeadStoreKv::renew expiry bump and takeover conflict - (b35990a) - Anton Velichko
- (**sync-commitment**) cover lease renewal across a two-page batch - (1e2a4e0) - Anton Velichko
- (**sync-prover**) cover IdentityRequest JSON round trip - (f2658db) - Anton Velichko
- (**tee**) verify a genuine AMD Milan report against AMD's real roots - (7d6e5ca) - Anton Velichko
- (**teller**) pinning the upstream CA keeps hostname verification - (2891ee0) - Anton Velichko
- (**validator**) read chip-id rejections through one helper - (be52300) - Anton Velichko
#### Build system
- (**cli**) record tempfile dev-dependency in Cargo.lock - (9b53702) - Anton Velichko
- (**deps**) replace vendored volo-grpc with git patch on fork branch - (5b02c57) - Anton Velichko
#### Continuous Integration
- (**release**) sign the registry fragment under the release environment - (bb75081) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (4bf4d52) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (2b64e0f) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (2cb16bc) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (55be55b) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (d6ba958) - Anton Velichko
- run the PR checks for stacked pull requests - (06242e3) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (3ed1999) - Anton Velichko
- run the PR checks for stacked pull requests (from #119) - (9e3edb5) - Anton Velichko
- also run the PR checks for stack/** targets - (f5bb780) - Anton Velichko
- run the PR checks for stacked pull requests - (2f9a00f) - Anton Velichko
#### Refactoring
- (**grpc**) carry each fact once in SyncCommitment - (eb42fcd) - Anton Velichko
- (**validator**) drop the no-CRL verify_snp_attestation wrapper - (d044f9f) - Anton Velichko
#### Style
- (**cli**) use contains() for the accepted-measurement check - (413c3af) - Anton Velichko
- (**commitment**) rustfmt - (c6399d9) - Anton Velichko
- (**snp**) build the XChaCha nonce from an array instead of the deprecated from_slice - (abc6b68) - Anton Velichko

- - -

## v2.2.0 - 2026-08-21
#### Features
- add gRPC health service implementation for all providers - (bae53ab) - Qooqoot
#### Miscellaneous Chores
- remove unnecessary provider identity properties and `/info` endpoint - (8fd33d0) - Qooqoot

- - -

## v2.1.3 - 2026-08-17
#### Bug Fixes
- (**mock**) emit consent-consistent dbc bank identifiers - (6e47e63) - Anton Velichko

- - -

## v2.1.2 - 2026-07-30
#### Bug Fixes
- (**plaid**) stamp resolved bank identifier in date-range filter - (709eecd) - Eduard Ruzsa

- - -

## v2.1.1 - 2026-07-30
#### Bug Fixes
- (**institutions**) keep legal-suffix stripping on char boundaries - (d3d40f2) - Qooqoot

- - -

## v2.1.0 - 2026-07-28
#### Features
- (**institutions**) brand derivation with legal-suffix normalization - (6c91817) - Anton Velichko
- (**institutions**) --dropped-output for no-gid institutions - (2622d31) - Anton Velichko
- (**plaid-institutions**) EU/UK country group aliases - (ced2b54) - Anton Velichko
#### Miscellaneous Chores
- (**institutions**) unify plaid/yapily list-institutions CLIs - (65b09c6) - Anton Velichko
#### Style
- (**institutions**) rustfmt + clippy fixes - (14b033c) - Anton Velichko

- - -

## v2.0.0 - 2026-07-22
#### Features
- <span style="background-color: #d73a49; color: white; padding: 2px 6px; border-radius: 3px; font-weight: bold; font-size: 0.85em;">BREAKING</span>(**grpc**) replace bank_id with institution_id and country_code in consent API - (5f2156a) - Eduard Ruzsa
- (**mock**) accept any institution_id, drop supported-banks validation - (b3f1543) - Eduard Ruzsa
- (**plaid**) accept caller-supplied institution_id directly, drop BIC mapping - (8c5c20d) - Eduard Ruzsa
- (**teller**) accept caller-supplied institution_id directly, drop institution mapping - (3ac4e6e) - Eduard Ruzsa
- (**yapily**) take institution_id and country_code from the request, drop institution mapping - (9e9b226) - Eduard Ruzsa
#### Documentation
- update for caller-supplied institution identity - (ba72035) - Eduard Ruzsa
#### Tests
- (**bdp-core**) assert orchestrator forwards institution_id and country_code to the provider - (ee57ac7) - Eduard Ruzsa
- (**mock**) cover initialize acceptance; address review findings - (766fabe) - Eduard Ruzsa
#### Refactoring
- (**consent**) rename bank_id to institution_id across domain and storage - (0281c92) - Eduard Ruzsa
#### Miscellaneous Chores
- (**config**) remove sync-interval config block consumed only by external tooling - (073d513) - Eduard Ruzsa

- - -

## v1.13.1 - 2026-07-21
#### Bug Fixes
- (**plaid**) map INVALID_REQUEST errors to InvalidRequest domain error - (8d7b195) - Eduard Ruzsa

- - -

## v1.13.0 - 2026-07-14
#### Features
- (**teller**) preselect institution in hosted Connect page - (f7a5b6f) - Eduard Ruzsa
#### Tests
- (**teller**) dedicated test for institution preselection rendering - (8dac8e4) - Eduard Ruzsa

- - -

## v1.12.3 - 2026-07-08
#### Bug Fixes
- (**core**) reinstate the mandatory bank identifier backstop - (bc7f543) - Eduard Ruzsa
- (**core**) scope the mandatory bank identifier to the plaid provider - (118236c) - Eduard Ruzsa
- (**mock**) resolve a constant bank identifier - (7de49b1) - Eduard Ruzsa
- (**teller**) store only routing-capable accounts on the consent - (fbc6add) - Eduard Ruzsa
- (**teller**) confirm ACH routing per account before admitting it - (ee41f5c) - Eduard Ruzsa
- (**teller**) request the verify product and guarantee bank identifiers - (74e0159) - Eduard Ruzsa
- (**yapily**) restore strict IBAN account filtering with a gated sandbox fixup - (2374856) - Eduard Ruzsa
#### Miscellaneous Chores
- address pre-MR review findings - (e44b839) - Eduard Ruzsa

- - -

## v1.12.2 - 2026-07-08
#### Bug Fixes
- (**plaid**) require the auth product so every account yields a bank identifier - (05e6c93) - Eduard Ruzsa

- - -

## v1.12.1 - 2026-07-07
#### Bug Fixes
- (**plaid**) require auth in update mode only when the Item lost the grant - (95ce1d9) - Eduard Ruzsa
#### Miscellaneous Chores
- (**yapily**) update OpenAPI spec to v12.10.2 - (7cd1ba5) - Eduard Ruzsa

- - -

## v1.12.0 - 2026-07-06
#### Features
- (**cli**) add consent delete subcommand - (44e870b) - Eduard Ruzsa
- (**teller**) add Teller.io bank data provider - (98b8727) - Eduard Ruzsa
#### Bug Fixes
- (**teller**) adapt consent flow to ConsentRecord state-machine API - (9946d9a) - Eduard Ruzsa
- (**teller**) set authorization-url expiry on recover() - (a638067) - Eduard Ruzsa
- (**teller**) assign a consent expiry at authorization - (56fad0a) - Eduard Ruzsa
- (**teller**) make Connect page callback POST path-relative - (e14a6ca) - Eduard Ruzsa
#### Continuous Integration
- (**teller**) build and publish teller-server images - (7758a99) - Eduard Ruzsa

- - -

## v1.11.1 - 2026-07-03
#### Bug Fixes
- (**plaid**) request auth where the bank can grant it to avoid ACCESS_NOT_GRANTED - (9f77032) - Eduard Ruzsa

- - -

## v1.11.0 - 2026-06-24
#### Features
- (**consent**) add `reconcile_authorized` to preserve `authorized_at` during routine refresh and improve expiry handling. Delete provider_ref index entry on delete_consent + retention TTL. - (af7cf29) - Qooqoot
- (**consent**) migrate ConsentRecord persistence to protobuf format with prost - (0c78dfb) - Qooqoot
- (**consent**) update ConsentRecord representation to force state invariants more strictly - (02358cf) - Qooqoot
#### Bug Fixes
- (**yapily**) fetch consent.expires_at in callback - (3c195c5) - Qooqoot
#### Miscellaneous Chores
- fix lint & format issues - (9e85bc7) - Qooqoot

- - -

## v1.10.0 - 2026-06-16
#### Features
- (**providers**) model provider identity + expose GET /info on management server - (51ec06b) - Eduard Ruzsa
#### Bug Fixes
- (**plaid**) consent to auth product so /auth/get works after Link - (04b793f) - Eduard Ruzsa

- - -

## v1.9.0 - 2026-06-12
#### Features
- (**plaid**) per-account bank identifier derivation via /auth/get - (dfc810a) - Anton Velichko
#### Bug Fixes
- (**plaid**) address pre-MR review findings on bank identifier branch - (22df7f6) - Eduard Ruzsa

- - -

## v1.8.1 - 2026-06-11
#### Bug Fixes
- (**yapily**) filter SAVINGS accounts from list_accounts - (1bef54c) - Eduard Ruzsa
#### Refactoring
- (**yapily**) keep unsupported-types denylist only in default.conf - (2861010) - Eduard Ruzsa

- - -

## v1.8.0 - 2026-06-11
#### Features
- persist consent error code on the record - (3e8ff69) - Eduard Ruzsa
#### Refactoring
- address review on consent error code - (44ae8b6) - Eduard Ruzsa
#### Miscellaneous Chores
- add pre-commit hook to enforce rustfmt - (0ae22c7) - Eduard Ruzsa

- - -

## v1.7.0 - 2026-06-09
#### Features
- (**yapily**) filter unsupported account types + alert on unknown ones - (a027aa8) - Eduard Ruzsa

- - -

## v1.6.0 - 2026-06-05
#### Features
- (**consent**) validate redirect_url at gRPC boundary - (8bdb969) - Eduard Ruzsa
- (**redirect**) normalize errorMessage into closed ConsentErrorCode set - (a241699) - Eduard Ruzsa
- redirect to client with consent context after authorization - (216865e) - Eduard Ruzsa
#### Bug Fixes
- (**consent**) don't refresh from provider while record is in Error state - (17de766) - Eduard Ruzsa
- (**mock**) align consent-page handlers with bdp-yapily semantics - (e088933) - Eduard Ruzsa
- (**plaid**) map ITEM_LOGIN_REQUIRED webhook to ReauthorizationRequired - (b4d04d1) - Eduard Ruzsa
- (**yapily**) relax IBAN-extractable check from filter to warning - (891c602) - Eduard Ruzsa
#### Refactoring
- (**consent**) return internal error instead of panicking on bad redirect_url - (ced4fb6) - Eduard Ruzsa

- - -

## v1.5.0 - 2026-05-04
#### Features
- add domestic bank code scheme for the IBAN countries. - (2ca8817) - Anton Velichko
- add processing version to consent for beckward compatibility. Add parsing and loading IBAN to map to the BIC later on. Rename field in BDP APi to express that transaction have not BIC but bank identifier. Add 15 different bank identifiers schemas to support. - (9b7691f) - Anton Velichko
#### Bug Fixes
- ci build after merge main branch - (ef3413c) - Anton Velichko
#### Miscellaneous Chores
- resolve warnings in CI build - (369fac7) - Anton Velichko
- add documentation for the issue and changes. - (e923730) - Anton Velichko

- - -

## v1.4.1 - 2026-04-29
#### Bug Fixes
- make Plaid delete idempotent against already-removed Items - (e01b875) - Eduard Ruzsa

- - -

## v1.4.0 - 2026-04-28
#### Features
- add REAUTHORIZATION_REQUIRED consent status - (c6eefef) - Eduard Ruzsa
#### Bug Fixes
- make mock account IDs fully deterministic - (ba04ec0) - Eduard Ruzsa
- Add executable bit on binaries in Dockerfile. - (073a63d) - Rodion Goritskov
- return InvalidConsentStatus when recover lacks access token - (94bbd24) - Eduard Ruzsa
- generate PATCH methods in Yapily codegen - (5cb70e7) - Eduard Ruzsa
- skip force-refresh when consent is awaiting authorization - (9fae581) - Eduard Ruzsa
- Update NoSyncActivity runbook to reflect configurable alert window - (3607a0f) - Eduard Ruzsa
#### Refactoring
- remove ConsentTokenUnavailable, unify reauth errors - (2ae3875) - Eduard Ruzsa
- align internal naming to Reauthorization across all layers - (6010dd2) - Eduard Ruzsa

- - -

## v1.3.0 - 2026-04-27
#### Features
- add provider HTTP error metrics and runbooks - (082607c) - Eduard Ruzsa

- - -

## v1.2.3 - 2026-04-27
#### Bug Fixes
- Correct rights for release token. - (e2d564d) - Rodion Goritskov
#### Continuous Integration
- Try sccache. - (0a1e87e) - Rodion Goritskov

- - -

## v1.2.2 - 2026-04-27
#### Bug Fixes
- Correct release process. - (15b917f) - Rodion Goritskov

- - -

## v1.2.1 - 2026-04-24
#### Bug Fixes
- Fix release process. - (21d9791) - Rodion Goritskov
#### Continuous Integration
- Unify main workflow. - (98651cd) - Rodion Goritskov
- Add workflow for main to maintain cache, enable caching for PR. - (6aef1ee) - Rodion Goritskov

- - -

## v1.2.0 - 2026-04-24
#### Continuous Integration
- Publish image on PR. - (01ddb5a) - Rodion Goritskov
- Add PR image cleanup. - (1e04308) - Rodion Goritskov
- Correct cache entry. - (d440d02) - Rodion Goritskov
- Build with static linkage. - (77b7b35) - Rodion Goritskov
- Add Github Actions. - (70097d8) - Rodion Goritskov
#### Features
- Remove RocksDB. - (e5a2e71) - Rodion Goritskov

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).