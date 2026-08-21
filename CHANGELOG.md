# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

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