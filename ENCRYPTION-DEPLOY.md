# Encrypted text messaging pilot — existing VPS

The isolated Rust/PostgreSQL/HTTPS checks passed at `3b2e2c7`. This release exposes the implemented UI using `MESSAGING_ENABLED=true`, default false. The flag is UI discovery, not an API kill switch. There is no plaintext message fallback. Attachments, calls, recovery and multi-device enrollment are not implemented.

## Preserve production data

Run as `deploy`. Run commands one at a time; stop on any failure. Do not overwrite `.env`, certificates or the renewal hook, re-bootstrap accounts, restore an old database, or remove volumes. Deployment uses the existing production checkout, unlike earlier disposable checks.

```sh
cd /home/deploy/chat-app-v2
git status --short
```

If tracked files have local changes, stop and preserve/review them before switching. Do not blindly reset or stash/pop deployment configuration.

Back up while the existing app is still running:

```sh
umask 077
BACKUP="$HOME/private-chat-before-encryption-$(date +%Y%m%d-%H%M%S).dump"
sudo docker compose exec -T db pg_dump -U chat -d chat -Fc > "$BACKUP"
test -s "$BACKUP" && printf 'Backup created: %s\n' "$BACKUP"
```

If pg_dump reports an error, stop even if a partial file exists. The dump contains sensitive account metadata/password hashes: do not paste/upload it publicly. Keep an encrypted off-server copy using your established backup procedure.

## Build and test the release image before migration

```sh
git fetch origin feature/encrypted-messaging
git switch feature/encrypted-messaging
git pull --ff-only origin feature/encrypted-messaging
sudo docker compose config --quiet
sudo docker compose build app
sudo docker compose run --rm --entrypoint /bin/sh app -c 'test -r /app/web/index.html && test -r /app/web/messaging.js && test -r /tls/fullchain.pem && test -r /tls/privkey.pem'
```

Production continues using its previous running container during the build. The release retains the original Rust TLS termination and runtime static-file permissions.

## Apply the additive migration and start the pilot

```sh
sudo docker compose --profile tools run --rm migrate
sudo env MESSAGING_ENABLED=true docker compose up -d --no-deps --force-recreate app
sudo docker compose ps
sudo docker compose logs --tail=50 app
curl --fail --show-error -I https://chat.alexprojects.fun/
curl --fail --show-error https://chat.alexprojects.fun/api/health
```

The `env` override deliberately enables only this recreation without rewriting existing `.env` secrets. To make it persist for future recreations, edit `.env` locally on the VPS, preserving all other lines, and add/update exactly one `MESSAGING_ENABLED=true` line. Never post `.env` contents. Do not re-run `bootstrap-admin`.

## Browser acceptance check

Hard-refresh the page. Use two **different accounts**, each in its own stable browser profile (not two profiles for the same account). Edge/Chromium is the tested browser family.

1. Sign in on both. Open Settings and set up each account's local encryption vault with a separate passphrase of at least 12 characters. This is not the login password and is never sent to the server.
2. Accept a friend request; open the DM. Both accounts must set up encryption before initialization is possible. Use the Initialize action if offered.
3. Send text in both directions. Reload and unlock; confirm history and a new reply. Close one account's browser, send from the other, reopen/unlock the offline account and confirm delivery.
4. Compare fingerprints through an independent trusted channel if desired. Initial discovery is server-assisted, not key transparency.
5. Block the peer: sending must stop for both. Unblock and use membership reconciliation if offered.
6. Create a three-account group, initialize, exchange messages, have one account leave, and reconcile on a remaining account before sending again. The leaver must not receive new events.
7. Lock/logout: decrypted history clears and the composer disables. Check mobile layout, dialogs, English/Czech text and theme.

Report any failure with the action and HTTP status, not passwords, cookies, key material or vault contents. This pilot UI acceptance check is not already covered by the Node HTTPS runner.

## If the UI pilot fails

Hide the messaging UI without deleting state or reverting migrations:

```sh
sudo env MESSAGING_ENABLED=false docker compose up -d --no-deps --force-recreate app
```

If you persisted the flag in `.env`, set it to false there too. This is not an API shutdown; authorization and encrypted transport remain installed. Preserve browser vaults and server data for diagnosis. Never restore stale MLS private-state backups as a send-capable recovery path.

## Important limitations

- One immutable messaging browser/device per account. A second browser cannot silently replace keys; logging in does not recover the first browser's vault.
- Lost vault/passphrase means lost access to keys/history; no recovery or history transfer. Do not clear browser storage during testing.
- The MLS dependency is not formally audited. A compromised web server can replace browser JavaScript. Metadata such as membership, event timing and sizes remains visible.
- Conservative permanent limits: 4096 packages/preparations per account, 10000 events per account and per conversation; maintenance/retention is future work, not unlimited storage.
- Sending works only while permitted friendship/block/membership policy and verified MLS state agree. Invalid events fail closed.
