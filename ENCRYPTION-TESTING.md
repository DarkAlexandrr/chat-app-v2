# Encrypted messaging validation

## Current release status

Revision `3b2e2c7` successfully compiled on the VPS and passed **all nine Rust tests**, including PostgreSQL router/policy/race tests and populated legacy migration fixtures. The real HTTPS production-MLS-coordinator test also passed: device/package retries, offline Welcome, bidirectional DM text, durable retry/reload, three-member group removal, block/unblock and logout. The disposable environment was cleaned up. Local client/MLS/vector/UI regressions passed (38 tests), and actual Edge crypto/IndexedDB tests passed.

Messaging is now available as an explicit operator opt-in (`MESSAGING_ENABLED=true`); it defaults off. This flag controls UI capability discovery, not server authorization or encryption enforcement. Actual browser UI against the deployed backend remains a pilot smoke test, not a previously verified result. See `ENCRYPTION-DEPLOY.md`. No formal security audit or Firefox/WebKit validation is claimed.

There is no plaintext fallback. Existing accounts, PostgreSQL volume and TLS configuration must be preserved. This document describes validation, not proof of a deployment or security audit.

## Tests available on the editing PC

See `client/README.md` for Node tests, independently pinned MLS working-group vector data, and the actual Edge browser test. The latter uses a deterministic transport double, not the Rust/PostgreSQL service. It tests encrypted IndexedDB, offline Welcome joining, crash/retry and bidirectional message crypto, but does not establish HTTP/SQL authorization correctness.

## VPS: isolated Rust and PostgreSQL checks

Run as `deploy` from `/home/deploy/chat-app-v2` after the reviewed code has been pushed and pulled. **Do not run these against your production database.** `compose.test.yaml` uses a distinct project, disposable PostgreSQL tmpfs, no host ports and no production TLS/volume mounts. Its fixed password is only for disposable test data and is not a production credential.

Create a fresh disposable checkout without switching the production checkout's branch:

```sh
cd /home/deploy/chat-app-v2
git fetch origin feature/encrypted-messaging
CHECK_DIR=$(mktemp -d /home/deploy/chat-encryption-check.XXXXXX)
git archive origin/feature/encrypted-messaging | tar -x -C "$CHECK_DIR"
cd "$CHECK_DIR"
sh ops/check-encryption.sh
```

Run each line only after the preceding line succeeds. The final script is one command: it builds test images, migrates the disposable database, runs Rust tests **including ignored database tests**, then runs the production MLS coordinator against the real Rust HTTPS server and PostgreSQL. It stops on failure and cleans up the test containers on exit. Retain the full output. Debug tests are compiled into the test image once rather than recompiled in every disposable container.

The test server has no published ports. The script requires `openssl` on the VPS and creates a fresh two-day certificate/private key in its own restrictive temporary directory, mounts that directory read-only into the test services, and deletes those fixtures on exit. They are never production certificates and are not embedded in images. The Node client trusts that certificate with `NODE_EXTRA_CA_CERTS`, checks its hostname, and refuses a production origin or disabled TLS verification. The script overrides the default Compose project with a unique per-run name and cleans up only that run. Existing `private-chat-check` containers from earlier manual checks and all production containers are left untouched.

These commands build Rust in Docker on the VPS, not the Windows PC. If anything fails, do not migrate/restart production or enable messaging. Cleanup does not use `down -v` and does not name the production Compose project. The test DB disappears with its container. This test suite is not a security audit or an actual browser UI test.

## Remaining launch checks

- Run the new HTTP/PostgreSQL suite on the VPS and retain its output: endpoint authorization, immutable retries, burned packages, concurrent bootstrap, receipt ownership, block/leave ordering, expired/revoked sessions, body limits and populated legacy-schema migration. Opaque Rust test fixtures establish transport policy, not MLS validity.
- Run the new HTTPS client suite: real account cookies, production vault/MLS coordinator, offline Welcome, bidirectional DM and group text, exact retry after local acknowledgement persistence failure, removal and block/unblock. Its encrypted in-memory vault storage is not browser IndexedDB.
- Actual browser UI against that Rust server: vault setup/unlock, DM and three-member group send/reload, offline recipient, membership removal, blocking, missing state and tab contention.
- Confirm current backend compilation and migration on populated test fixtures before applying to existing production data.
- Review permanent storage quotas and messaging limitations. No multi-device replacement or recovery is supported in this release.
- For a pilot after the successful isolated checks, follow `ENCRYPTION-DEPLOY.md` and perform its browser smoke test. Keep the UI flag off for a wider rollout until pilot results are satisfactory. Never restore stale private MLS state as a send-capable recovery method.
