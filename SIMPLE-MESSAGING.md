# Login and chat

Messaging starts automatically after login. Open an accepted friend's DM and type; conversation initialization and membership reconciliation happen automatically. The other account needs to have logged in to the updated app once to publish its encryption device/packages. Offline delivery works after that enrollment. No separate messaging password or unlock action for new browser storage.

Existing passphrase vaults ask for their old passphrase once to preserve the existing keys/history, then remember the same key locally. Do not clear storage or replace existing keys to bypass this migration.

The browser stores a nonextractable AES-GCM CryptoKey in IndexedDB alongside encrypted records. This removes passphrase-based protection against browser-profile theft; anyone who can run JavaScript in that browser origin can use the key. Logout clears application memory/UI, not the persisted key. Messages remain MLS encrypted over the network and in server storage. This does not provide key recovery, device replacement or multi-device support.

## Readiness race fix

Routine receive synchronization keeps the composer editable while send submission remains serialized. Readiness advances through bounded initialization/reconciliation instead of stopping after one intermediate result. Concurrent initialization joins the winning Welcome; an already initialized, reconciled server head does not create a needless preparation lease. Definitively rejected concurrent sends recover using bounded retries and fresh sender generations, never ratchet rollback. Ambiguous acknowledgements retain the exact durable outbox for resolution; they do not trigger a new send.

After updating, test two enrolled accounts sending/replying concurrently, reloading history, offline reconnect, and a group membership change. Check draft preservation and absence of duplicate messages. Hard-refresh to load new JavaScript; **do not clear site data or encryption keys**. Run the isolated checks in `ENCRYPTION-TESTING.md` before production because this fix also changes the Rust preparation endpoint. Local validation for this patch: client bundle rebuilt; 55 Node regressions passed, zero failed, four independent-vector tests skipped because external fixtures were not configured. Rust/PostgreSQL and actual deployed browser checks were not run locally; use the isolated VPS harness before production.

### Message retention and paging

Application ciphertext is kept on the server for **14 days** and then deleted by the hourly cleanup task in `main.rs`. MLS `init` and `commit` events are kept indefinitely because they carry group-state transitions; only encrypted text events expire. Clients prune decrypted local messages older than 14 days on every synchronization, so the limit applies on each signed-in browser as well. A device that stays offline longer than 14 days may miss expired messages; it still catches up group state from the retained commit events.

The UI renders the newest 20 messages and shows a **Load earlier messages** button that reveals the next 20 from the decrypted local history. This keeps long conversations fast without re-requesting ciphertext for messages the device already decrypted. Consecutive messages from the same sender within five minutes are visually grouped.

Cross-device note: a different browser can load the 14-day server history only if it holds the account's messaging keys. Key transfer/recovery is still not implemented, so a brand-new browser without the original vault cannot decrypt the history even though the ciphertext exists.

### Transient connection retry

A failed background refresh caused by a network blip, restart or 5xx no longer replaces verified readiness with the "Encryption is not ready" state. The last verified messages stay visible and the composer keeps working; the status line shows a quiet reconnecting note and the client retries synchronization with capped exponential backoff. Genuine coordinator states (initializing, membership change, missing keys, blocking) are unchanged and still gate sending. Readiness attempts now include a short bounded backoff so a peer's in-flight initialization can finish instead of surfacing an error immediately.

## Existing VPS update (deploy)

Run commands separately, stop on errors. Preserve `.env`, TLS, accounts and volumes. If tracked local edits exist, stop to preserve them first.

```sh
cd /home/deploy/chat-app-v2
git status --short
umask 077
BACKUP="$HOME/private-chat-before-simple-messaging-$(date +%Y%m%d-%H%M%S).dump"
sudo docker compose exec -T db pg_dump -U chat -d chat -Fc > "$BACKUP"
test -s "$BACKUP"
git fetch origin feature/encrypted-messaging
git switch feature/encrypted-messaging
git pull --ff-only origin feature/encrypted-messaging
sudo docker compose build app
sudo docker compose --profile tools run --rm migrate
sudo env MESSAGING_ENABLED=true docker compose up -d --no-deps --force-recreate app
sudo docker compose logs --tail=30 app
```

Compose now defaults messaging on when `MESSAGING_ENABLED` is absent. If `.env` explicitly contains `MESSAGING_ENABLED=false`, update that one line to true for future recreations. Never replace the whole file.

Hard-refresh both accounts' browsers, sign in, open the DM and send/reload/reply. The local regression suite and actual Edge key-persistence check cover this change; the previous Rust/PostgreSQL/HTTPS transport checks passed. The new automatic UI flow against deployed Rust remains a user smoke test, not a claimed completed test. Attachments/calls/recovery remain outside this text-messaging release.
