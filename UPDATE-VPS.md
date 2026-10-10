# Updating the existing VPS installation

These commands are for the destination VPS only. Nothing was executed during this update's authoring. This update adds the workspace, conversation membership, session controls and invitation UI; encrypted message sending is still disabled.

## Before updating

First commit/push the local source changes to GitHub yourself. Do not upload `.env`, TLS files or database backups. The changes made manually on your VPS during initial installation may conflict with a pull; preserve them before pulling. Never use `git reset --hard` or `docker compose down -v` for this update.

As deploy, on the VPS:

```sh
cd /home/deploy/chat-app-v2
git status --short
```

If tracked modifications exist, save them with a named stash before pulling:

```sh
git stash push -m 'VPS initial deployment fixes before workspace update'
```

Do not automatically pop that stash: Rustls, networking and tmpfs fixes are now included in the source. Compare its contents later. Ignored `.env` and TLS files are not stashed. If you have new/untracked deployment files, review and back them up separately rather than deleting them.

Back up PostgreSQL and encrypt/copy the backup off-server as explained in README:

```sh
umask 077
sudo docker compose exec -T db pg_dump -U chat -d chat -Fc > workspace-before-update.dump
```

Then run each command separately; stop on any error:

```sh
git pull --ff-only
sudo docker compose config --quiet
sudo docker compose build app
sudo docker compose --profile tools run --rm migrate
sudo docker compose up -d --force-recreate app
sudo docker compose ps
sudo docker compose logs --tail=50 app
```

No re-bootstrap is required. Preserve the already installed `/usr/local/sbin/private-chat-renew` hook, which you configured for `/home/deploy/chat-app-v2`. Replacing it with the repository default without persisting CHAT_DIR would target `/opt/private-chat` incorrectly.

Verify `0.0.0.0:443->8443/tcp` in the container output. Open https://chat.alexprojects.fun and hard-refresh. Existing accounts remain valid.

## Manual verification

- Sign in as admin; generate an invitation; create a second account in another browser.
- Create a conversation with that account's exact username. Both accounts should see it, including realtime updates without reload.
- A third non-member must not access the member endpoint for that conversation.
- Leave as owner and verify ownership is transferred to a remaining member.
- Verify invalid usernames and too-large member lists are rejected.
- Inspect and revoke an active session. WebSocket access must close within approximately 20 seconds after session revocation.
- Non-admin invitation issuance must return 403.
- Verify dark/light theme and mobile navigation, dialog keyboard focus and Escape.
- Message composer must remain disabled; `/api/messages` must return 501 after authentication.
- Verify PostgreSQL port 5432 and internal app port 8443 remain inaccessible publicly.

Compilation, automated tests, browser tests and security review have NOT been run locally. Do not advertise this as a completed secure chat service.
