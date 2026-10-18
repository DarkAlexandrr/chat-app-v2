# Private Chat — Product Roadmap

Status: 2026-10-18. Encrypted 1:1 and small-group text messaging works; the next work should protect existing users' data before adding surface area.

## Where the project is

Working today: sign in/up, admin bootstrap, sessions, friends/requests/blocking, DMs and groups, MLS end-to-end encrypted text, offline delivery, automatic messaging startup, Czech/English UI, Docker deployment.

Hard limits today: one browser/device per account, no key or history recovery, no attachments, no message actions, no notifications, no calls, no multi-device, no admin metadata viewer, ts-mls is unaudited, and only manual DB backups.

Guiding rules for everything below:

1. The server must never receive plaintext message content, filenames, reaction text, or call media keys.
2. Metadata minimization matters: prefer client-side state when a server feature would leak who-read-what or typing patterns.
3. Never weaken the existing guarantees to ship a feature. A smaller feature that keeps E2EE is better than a broad one that breaks it.
4. Every phase ends with two-account and three-account browser tests plus the isolated Rust/PostgreSQL harness.

## Phase 0 — Operational safety (do first, 2–4 days)

Nothing else matters if the VPS disk dies or a database migration goes wrong.

- Automated nightly `pg_dump` to a second location (host directory or object storage), with retention and a restore drill documented in `UPDATE-VPS.md`.
- GitHub Actions CI: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `node --test`, bundle freshness check (`npm run build` produces no diff), Docker image build.
- Fix the bundle build path so `web/messaging.js` is always generated, never hand-patched (Linux esbuild in CI, Windows note in docs).
- Structured server logs with request IDs; health endpoint already exists.
- Security headers/CSP review and dependency pinning (`Cargo.lock` now tracked).
- Write `THREAT-MODEL.md`: server compromise, browser compromise, lost device, malicious group member, metadata visibility.

Acceptance: a restore from backup succeeds on a clean VPS; CI is green on every push; no hand-edited generated files.

## Phase 1 — Never lose the account or history (1–2 weeks)

This is the highest-risk gap. Today clearing browser storage permanently destroys keys and history.

### 1.1 Encrypted recovery backup

- Generate a 256-bit recovery key on first messaging setup. Show it once as grouped base32/words; require the user to confirm.
- Derive a backup encryption key (HKDF-SHA-256; optionally Argon2id if a passphrase is added later).
- Back up the vault record: device identity/signature key, per-conversation MLS state, pins, local message history, outbox.
- Encrypt client-side (AES-256-GCM or XChaCha20-Poly1305) and upload as an opaque versioned blob: `PUT/GET /api/crypto/backup`, size cap, ETag/version, signature by the device key.
- Automatic backup after N events and on logout, throttled; manual "Back up now".
- Restore flow: sign in on a new browser → enter recovery code → download and decrypt → re-import the same device identity and group states → resume history.
- Warn clearly that the old browser still holds keys until device revocation exists; add a "sign out everywhere" step.

Acceptance: restore on a clean browser profile recovers sent/received history and can continue sending; wrong recovery code fails closed; server cannot decrypt the blob.

### 1.2 Password reset without destroying messaging

- Account password reset may restore login, but must not imply message-key recovery. State this explicitly in the UI.
- Recovery code is the only path to message history.

### 1.3 Vault maintenance

- Key-package replenishment while idle (throttled) so a long-lived tab never runs low.
- Expired package cleanup and archive pruning with a hard cap.

## Phase 2 — Make it a usable daily messenger (2–3 weeks)

### 2.1 Encrypted attachments and images

- New server table/objects for opaque ciphertext blobs: `id, conversation_id, uploader, size, created_at`, with membership-authorized download and quotas.
- Per-file random key; encrypt bytes client-side; send the key and metadata (filename, MIME, dimensions) inside the MLS application message, never to the server.
- Chunked upload with resumability, 25 MB default cap, progress UI, cancel.
- Inline image previews generated from decrypted bytes; no server thumbnails.
- Retention/cleanup policy for orphaned blobs; abuse limits per account.

Acceptance: image and PDF send/receive in two profiles; server storage shows only ciphertext; oversize and unauthorized downloads rejected.

### 2.2 Message envelope versioning and actions

- Introduce a versioned plaintext envelope inside MLS: `{v:2, type:"text"|"edit"|"delete"|"reaction"|"reply", ...}`. Treat legacy unprefixed payloads as `text` so existing history keeps working.
- Replies: target message ID, quoted preview rendered locally.
- Edits: new event referencing the original ID; history renders latest revision with an "edited" marker.
- Deletes: tombstone locally; server cannot erase ciphertext already delivered.
- Reactions: emoji events, aggregated per message and per sender.
- All of the above remain application events; server stays opaque.

Acceptance: reply/edit/delete/react work across reload and offline delivery; no duplicate messages; legacy text still renders.

### 2.3 Unread, typing, read receipts

- Unread counts computed locally from the last-read cursor per conversation; persisted in the vault.
- Typing indicators over the existing WebSocket: ephemeral, conversation-scoped, rate-limited, never stored. Extend `/api/events` from a bare `refresh` string to typed JSON with backward compatibility.
- Read receipts optional and off by default; implement as encrypted application events so the server does not learn read times. Document the privacy tradeoff.

Acceptance: badges correct after reload; typing appears and expires; receipts can be disabled.

### 2.4 Local search and drafts

- Search decrypted history locally in IndexedDB; no server search endpoint.
- Per-conversation drafts preserved across navigation and reload.
- Star/pin messages locally.

## Phase 3 — Notifications and installability (1 week)

- PWA manifest and service worker; installable on desktop and Android.
- Web Push with VAPID: generic payload only ("New message"), no sender or content, so push providers learn nothing.
- Per-device subscriptions, permission UX, quiet hours.
- Badge counts from local unread state.
- Optional email notification is deferred: it leaks metadata and requires a mail provider.

Acceptance: background tab receives a push; tapping opens the right conversation; payload contains no content.

## Phase 4 — Voice and calls (2–4 weeks)

- Voice messages: MediaRecorder → encrypt → upload as attachment → inline player. Low risk, high value; do this first.
- 1:1 audio/video calls: WebRTC with signaling over the authenticated WebSocket; DTLS-SRTP provides media encryption; add a TURN server (coturn) for NAT traversal.
- Call UI: ring, accept/decline, mute, camera toggle, device selection, connection state.
- Group calls require an SFU and break naive E2EE; defer until insertable-streams or a purpose-built E2EE SFU is evaluated.

Acceptance: 1:1 call works across two networks; signaling is authenticated; no media touches the server.

## Phase 5 — Multi-device and device management (3–5 weeks)

Architecture change; do not start before recovery exists.

- Server: allow up to N devices per account; packages and welcomes per device; per-device revocation with roster commits.
- Device list UI: name, last seen, created, revoke.
- New device joins each conversation via a Welcome produced by an existing device; sender must be online or the join is queued.
- History transfer device-to-device over an authenticated encrypted channel, never through a plaintext server store.
- Key-change alerts: block on unexpected identity changes, allow explicit re-trust.

Acceptance: two devices for one account exchange messages; revoking one device removes it from all groups; history transfers once.

## Phase 6 — Groups, admin and account features (2–3 weeks, parallelizable)

- Group roles (owner/admin/member), rename, encrypted group avatar, invite links with expiry.
- Mentions and per-conversation mute.
- Admin metadata log: append-only, hash-chained records of sender, conversation, timestamp and size, encrypted to the admin public key; local viewer/CLI decrypts with the admin private key. No message content.
- Account data export and deletion (GDPR-style), with an explicit warning that deletion destroys history.
- 2FA/TOTP and login notifications.

## Phase 7 — Hardening and assurance (ongoing)

- Independent review of the MLS integration and key lifecycle; document that ts-mls is not independently audited.
- Fuzz the message/envelope parser and server submission endpoints.
- Load test groups and attachment uploads.
- Dependency and container scanning; least-privilege container user (already partly done).
- Incident runbook: key compromise, server compromise, lost device, abuse report.

## Recommended immediate order

1. Phase 0 operational safety — this week.
2. Phase 1 recovery backup — next, because every day without it risks permanent data loss.
3. Phase 2.1 encrypted attachments — the most visible missing everyday feature.
4. Phase 2.2 message actions, then 2.3 unread/typing.
5. Phase 3 push/PWA.
6. Phase 5 multi-device only after recovery and attachments are stable.

## Explicit non-goals for now

- Federation with other servers.
- Plaintext server-side search or AI features over message content.
- Group video calls.
- Custom crypto. Only vetted libraries and reviewed protocol usage.
- Storing message content or keys on the server in any recoverable form.
