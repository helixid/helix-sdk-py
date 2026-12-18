# Changelog

## [6.2.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v6.1.0...helixid-sdk-py-v6.2.0) (2026-12-18)


### Features

* ask for pull requests, issues, CI results and workflow files on GitHub connections ([2f31ad1](https://github.com/helixid/helix-sdk-py/commit/2f31ad1703249d7d122be54fd70f7a059af481f7))
* GitHub permissions: github_scope, request_connection extras, replacing links, helix connect --with ([ea4663b](https://github.com/helixid/helix-sdk-py/commit/ea4663bc13cc03d59e0041fbd934163463000b1b))
* helix connect --with adds pull requests, issues, CI results or workflow files ([3bd13fa](https://github.com/helixid/helix-sdk-py/commit/3bd13fa661781114c71f363c2ad5e8060cadfc88))


### Documentation

* GitHub permissions, the replacing link and what gh pr create needs ([04ef629](https://github.com/helixid/helix-sdk-py/commit/04ef6294abfad0a788119c0f6d540d6ea83b973a))

## [6.1.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v6.0.0...helixid-sdk-py-v6.1.0) (2026-12-15)


### Features

* app_user_id in the consent flow and the transport ([1343ee3](https://github.com/helixid/helix-sdk-py/commit/1343ee33aa7f3986c2c4e65601426f29e662f19b))
* connections in Python, app_user_id, document size limit and helix connect ([637c1e1](https://github.com/helixid/helix-sdk-py/commit/637c1e1ea06d7b94c8d23d6e03d42b1f641e580a))
* connections in Python: connect, wait, get_token, list, disconnect, chat tools and git_env ([079e9a5](https://github.com/helixid/helix-sdk-py/commit/079e9a5207b289203abae2c9e3c0cbf8e2533042))
* helix connect, helix connections list and helix connections disconnect ([b1291a8](https://github.com/helixid/helix-sdk-py/commit/b1291a86179006af83304fcbc97c76a7872fbb89))
* limit the size of documents from outside ([dc1af1e](https://github.com/helixid/helix-sdk-py/commit/dc1af1e948db506169b6ba383b2a7e9f917a5f24))
* request_connection chat tool, required token scope and raw body size checks ([9de01e0](https://github.com/helixid/helix-sdk-py/commit/9de01e0f7c895f3106faa705b21cc5736f168da0))


### Bug Fixes

* **connections:** a signing failure is a connection error, returned by the chat tools ([5d66bf7](https://github.com/helixid/helix-sdk-py/commit/5d66bf7f95889a9979f5f545f109483101d6de72))


### Documentation

* Connect GitHub and the document size limit in the README ([f79ffe7](https://github.com/helixid/helix-sdk-py/commit/f79ffe75afc37710edc8ba6877240d7ae282f0f8))

## [6.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v5.0.0...helixid-sdk-py-v6.0.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* remove the helix activate command

### Features

* remove the helix activate command ([e118e40](https://github.com/helixid/helix-sdk-py/commit/e118e4092a525b9ecbe9e144ea139f7639f6f1d8))


### Bug Fixes

* helix init words "Check now" as the JS command does ([d557cc3](https://github.com/helixid/helix-sdk-py/commit/d557cc3046b0e1b754ad1fb92dd8a63f756b27b6))

## [5.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v4.0.0...helixid-sdk-py-v5.0.0) (2026-12-01)


### ⚠ BREAKING CHANGES

* for_user is required once the service asks for user consent
* consent starts at the service's login; create_helix_consent is removed, the agent finds its grant by its challenge and its own user label

### Features

* consent starts at the service's login; create_helix_consent is removed, the agent finds its grant by its challenge and its own user label ([07813b3](https://github.com/helixid/helix-sdk-py/commit/07813b3ecf3a12fa407fb6343e1ce378ceb45100))
* for_user is required once the service asks for user consent ([2e846fe](https://github.com/helixid/helix-sdk-py/commit/2e846fe5e70e0aa39ac555ed19c1353f0f53c6c0))

## [4.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v3.1.0...helixid-sdk-py-v4.0.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* the console command is helix (was helix-custody), and HelixCustodialSigner refuses to build without a key.
* a grant is valid as long as the user chose and is never renewed. renew_consent_hop, renew_before, ConsentHopKeeper, hop_lifetime_seconds and windowUntil are removed.
* the MCP gate's local verifier requires the two fields on every link by default (require_link_origin); pass False to read chains made before this version.
* create_helix_audit_sink, create_helix_audit_reporter, HelixClient.record_audit_event and HelixClient.audit_sink are removed (they posted to /v1/audit-log/events), with the wallet's consent.approved event. Audit delivery defaults to best-effort; accept_aap1 is gone.

### Features

* a signing transport for the MCP client; the gate serves /.well-known/mcp ([3cebf2b](https://github.com/helixid/helix-sdk-py/commit/3cebf2b68702e0f54e7f18c0b6623b4d8525c006))
* consent in one call, grants in memory, no renewal ([9a09fe8](https://github.com/helixid/helix-sdk-py/commit/9a09fe88ed4dbce444f9b238ec9e2d72cb896e44))
* delegation links say who they act for; the verifier checks the starting agent ([195f58f](https://github.com/helixid/helix-sdk-py/commit/195f58f1ddf866f5900c1b76294d6dacba10e751))
* hand-offs signed in the SDK, and grants listed by agent or service ([a3a69f5](https://github.com/helixid/helix-sdk-py/commit/a3a69f54e3fbecc00e4673e70d307113fb006184))
* the delegation depth limit sits in base visas; the verifier and hand_off check it ([788d1b4](https://github.com/helixid/helix-sdk-py/commit/788d1b4d20f3ceb9652b7c6ca4822c2de9816b9b))
* the gate sends audit by itself, a failed write warns, the old sender is removed ([5906a49](https://github.com/helixid/helix-sdk-py/commit/5906a49f8ab28686476511c7434994812c400cf0))
* two variables per agent, no key id; the command is helix; the gate connects its report hook ([ebedb17](https://github.com/helixid/helix-sdk-py/commit/ebedb1745a079a45120ffed986a2cbd741ae9002))
* **verifier:** accept the status list signed by the controller of the agent's DID document ([4886555](https://github.com/helixid/helix-sdk-py/commit/4886555baf26533cd0e6861a25674b82a2cc7da9))


### Documentation

* install section, Helix-held key first, no audit set-up, stale custody text removed ([5b27ac3](https://github.com/helixid/helix-sdk-py/commit/5b27ac3b17bc1eeca8eb4e811814a664abbe6d13))
* max delegation depth is written into each base visa ([246ce5f](https://github.com/helixid/helix-sdk-py/commit/246ce5fe5df2c562125e22398d4b625bf49b904d))

## [3.1.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v3.0.0...helixid-sdk-py-v3.1.0) (2026-11-26)


### Features

* **custody:** keep a final card.json on activation; say Helix activates on its own ([93d53e5](https://github.com/helixid/helix-sdk-py/commit/93d53e5e38aff7127d04940aae52bf6c27726539))
* **custody:** keep the final card.json; Helix activates on its own ([3da7dd2](https://github.com/helixid/helix-sdk-py/commit/3da7dd24310de907bb09a6df5da0794ad3afc838))

## [3.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v2.1.0...helixid-sdk-py-v3.0.0) (2026-11-26)


### ⚠ BREAKING CHANGES

* VP-based verification and the delegate-authority APIs are removed; agents sign each call with a KYA-OS request proof.

### Features

* KYA-OS conformance ([ada0f04](https://github.com/helixid/helix-sdk-py/commit/ada0f046841ad8f1e81ac0d6f6a755bea9d88476))
* **mcp-middleware:** MCP SDK 2, one-line ASGI gate, parity with sdk-js ([2d22454](https://github.com/helixid/helix-sdk-py/commit/2d2245452b9ceba7d1b75ce636379cd86373ffbe))


### Documentation

* services bind the Helix issuer to its status list (Harish's pick (i)) ([c70efcb](https://github.com/helixid/helix-sdk-py/commit/c70efcbc184ab69b7310238c1e4d2fe04e2937b9))

## [2.1.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v2.0.0...helixid-sdk-py-v2.1.0) (2026-11-15)


### Features

* **mcp-middleware:** Phase 1 auth gate, OAuth, per-tool scopes, audit and order-management sample ([06c5797](https://github.com/helixid/helix-sdk-py/commit/06c579779497a8df17b7894c5849b55f07b75669))
* **mcp-middleware:** Phase 1 auth gate, OAuth, per-tool scopes, audit and order-management sample ([6066c03](https://github.com/helixid/helix-sdk-py/commit/6066c03a6fd74347bdd72af71af7cb5cb60c9255))


### Bug Fixes

* **mcp-middleware:** review fixes for the Phase 1 port ([e97b103](https://github.com/helixid/helix-sdk-py/commit/e97b103e8e361734e89c113212f6ee8a21828879))

## [2.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v1.0.0...helixid-sdk-py-v2.0.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* issue_grant, revoke_grant, prepare_grant, finalize_grant and IssuerKeyMaterial are removed. Grants are now issued server-side via issue_service_delegation_grant and VPs are sent in the X-Helix-VP header or MCP _meta["x-helix-vp"].

### Features

* SDK revamp — VP transport, client updates, audit fixes ([#11](https://github.com/helixid/helix-sdk-py/issues/11)) ([0ca7d35](https://github.com/helixid/helix-sdk-py/commit/0ca7d3516aedbcfa54042e188dceca4c025994e2))

## [1.0.0](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v0.1.1...helixid-sdk-py-v1.0.0) (2026-09-09)


### ⚠ BREAKING CHANGES

* HelixClient no longer reads HELIX_API_URL from the environment; pass base_url explicitly to override the hosted default.

### Features

* default HelixClient's enterprise base_url to the hosted API ([98ba09b](https://github.com/helixid/helix-sdk-py/commit/98ba09b5d1cee9576ccc23263712f1a5ecc6e66d))

## [0.1.1](https://github.com/helixid/helix-sdk-py/compare/helixid-sdk-py-v0.1.0...helixid-sdk-py-v0.1.1) (2026-09-09)


### Bug Fixes

* **ci:** gate mcp dependency behind python_version &gt;= 3.10 ([7c5d547](https://github.com/helixid/helix-sdk-py/commit/7c5d5478b2ee76bc458326a109f06e7c3fa70f0a))
* **release:** use generic extra-files updater for __init__.py version ([#6](https://github.com/helixid/helix-sdk-py/issues/6)) ([8769e31](https://github.com/helixid/helix-sdk-py/commit/8769e315ff3c5009283449604618358af4882339))


### Documentation

* add standard contributor, security and PR docs ([94facbf](https://github.com/helixid/helix-sdk-py/commit/94facbfd80f8f77af7ca9a39ec7eed068336e76c))
* add standard contributor, security and PR docs ([542878b](https://github.com/helixid/helix-sdk-py/commit/542878b24999ab399ea8552c4adef75f7d5be9f1))
