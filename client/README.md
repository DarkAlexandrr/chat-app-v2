# Browser encryption client

The source in `src/` uses pinned `ts-mls@1.6.4` for MLS RFC 9420. It is not a custom messaging cryptosystem. The dependency has not received a formal security audit.

## Build / tests

Node 24 is the tested development runtime. From this directory:

```sh
npm ci
npm test
npm run build
```

`npm run build` writes the self-hosted ES module `../web/messaging.js`. No CDN or npm modules are loaded by the deployed browser. Do not edit the generated bundle by hand.

Actual Chromium/Edge compatibility and encrypted IndexedDB tests:

```sh
MLS_TEST_BROWSER='/path/to/msedge-or-chromium' npm run test:browser
```

The runner starts a temporary loopback-only test server, creates its own browser profile and removes that profile on completion. It does not start the production app or access its database.

## Actual Rust HTTPS integration

`test/http-integration.js` exercises the production coordinator and MLS adapter against the isolated Rust/PostgreSQL server, not an in-memory transport. Run it through `sh ops/check-encryption.sh` from the disposable repository checkout (see `../ENCRYPTION-TESTING.md`). It requires the exact test origin, explicit disposable opt-in and the generated test certificate trust; it refuses production URLs and disabled TLS verification.

This complements, but does not replace, actual browser IndexedDB/UI tests. Never point the integration runner at production or copy its generated TLS keys into a real deployment.

## Independent protocol vectors

The suite-1 passive-client tests use working-group fixtures pinned to:

`https://github.com/mlswg/mls-implementations/tree/2034fe72e0c805a683ba76165660c834f2a8142a/test-vectors`

Download these JSON data files into a separate empty directory, not the source/test script directory:

- `passive-client-welcome.json`
- `passive-client-handling-commit.json`
- `passive-client-random.json`
- `message-protection.json`

Then run:

```sh
MLS_VECTOR_DIR='/path/to/isolated-vector-data' npm test
```

Without that variable, vector tests are explicitly **skipped**, not claimed as passed. Downloaded JSON is parsed as data; no remote scripts or test code execute. Node and Edge roundtrips, independent fixtures and application regression tests are useful evidence, not a security audit.

## Initial limitations

Messaging now starts automatically after account login, with automatic conversation initialization/reconciliation. One messaging browser profile per account; no silent device replacement, multi-device support, history transfer, or recovery. The browser persists a nonextractable AES-256-GCM CryptoKey in IndexedDB and encrypts local records with it. This is NOT passphrase protection against browser-profile theft or same-origin JavaScript access. Login does not derive/recover encryption keys. Losing browser data loses access to keys/history. Legacy passphrase vaults require their old passphrase once, then migrate the same data key to browser-managed storage without resetting history.

Membership commits are standard public authenticated MLS commits. Message content is private MLS application ciphertext. Public keys, membership, event timing and sizes remain visible to the server. First-contact identity discovery is server-assisted; local pins and optional independently compared fingerprints do not provide key transparency. A compromised web server can replace browser JavaScript.

Pending application ciphertext durably advances the sending state before publication; uncertain outcomes retry identical operation IDs/bytes. A definitive rejection never rolls back a consumed sending generation. The whole encrypted group record is revision-checked atomically in IndexedDB under a per-group Web Lock. Invalid events halt processing rather than being skipped.
