# Encrypted messaging validation

## Current release status

The encrypted client, local vault, ciphertext transport, and UI are implemented locally, but **production messaging remains disabled** until Rust/PostgreSQL and real client/server integration are verified. Do not change `/api/capabilities` to claim success merely because browser crypto tests pass.

There is no plaintext fallback. Existing accounts, PostgreSQL volume and TLS configuration must be preserved. This document describes validation, not proof of a deployment or security audit.

## Tests available on the editing PC

See `client/README.md` for Node tests, independently pinned MLS working-group vector data, and the actual Edge browser test. The latter uses a deterministic transport double, not the Rust/PostgreSQL service. It tests encrypted IndexedDB, offline Welcome joining, crash/retry and bidirectional message crypto, but does not establish HTTP/SQL authorization correctness.

## VPS: isolated Rust and PostgreSQL checks

Run as `deploy` from `/home/deploy/chat-app-v2` after the reviewed code has been pushed and pulled. **Do not run these against your production database.** `compose.test.yaml` uses a distinct project, disposable PostgreSQL tmpfs, no host ports and no production TLS/volume mounts. Its fixed password is only for disposable test data and is not a production credential.

```sh
cd /home/deploy/chat-app-v2
sudo docker compose -f compose.test.yaml build backend-check
sudo docker compose -f compose.test.yaml run --rm backend-check cargo test
sudo docker compose -f compose.test.yaml run --rm backend-check /build/target/release/private-chat migrate
sudo docker compose -f compose.test.yaml run --rm backend-check cargo test messaging::tests::sql_policy_and_burned_package_invariants -- --ignored
sudo docker compose -f compose.test.yaml down
```

These commands build Rust in Docker on the VPS, not the Windows PC. If any command fails, retain its output and stop; do not migrate/restart production or enable messaging. Test container cleanup does not use `down -v` and does not name the production Compose project. The test DB disappears with its container.

## Remaining launch checks

- Full HTTP endpoints against the test database: two accounts/device enrollment, exact key-package retries, concurrent bootstrap, receipt retries, send/block/leave ordering, expired sessions and byte limits.
- Actual browser UI against that Rust server: vault setup/unlock, DM and three-member group send/reload, offline recipient, membership removal, blocking, missing state and tab contention.
- Confirm current backend compilation and migration on populated test fixtures before applying to existing production data.
- Review permanent storage quotas and messaging limitations. No multi-device replacement or recovery is supported in this release.
- Enable the capability only after those checks, then produce separate production backup/migrate/restart instructions. Never restore stale private MLS state as a send-capable recovery method.
