# Login and chat

Messaging starts automatically after login. Open an accepted friend's DM and type; conversation initialization and membership reconciliation happen automatically. The other account needs to have logged in to the updated app once to publish its encryption device/packages. Offline delivery works after that enrollment. No separate messaging password or unlock action for new browser storage.

Existing passphrase vaults ask for their old passphrase once to preserve the existing keys/history, then remember the same key locally. Do not clear storage or replace existing keys to bypass this migration.

The browser stores a nonextractable AES-GCM CryptoKey in IndexedDB alongside encrypted records. This removes passphrase-based protection against browser-profile theft; anyone who can run JavaScript in that browser origin can use the key. Logout clears application memory/UI, not the persisted key. Messages remain MLS encrypted over the network and in server storage. This does not provide key recovery, device replacement or multi-device support.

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
