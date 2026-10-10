# Sign in / Sign up update

No local commands, tests, push or VPS deployment were run. Normal registration is now open: username + password, without invitations. All self-registered accounts are non-admin. Existing accounts/passwords are preserved. This opens registration to anyone who can access the domain; existing per-IP limits remain, but this is not a production abuse-control system.

## PC → GitHub

PowerShell, run separately and stop on error:

```powershell
cd C:\Users\Alex\Desktop\claude_projects\private-chat
git status
git add Cargo.toml README.md compose.yaml ops/renew-certificate.sh src web migrations UPDATE-VPS.md AUTH-DEPLOY.md
git diff --cached --stat
git commit -m "Simplify sign in and sign up, add error dialogs and admin recovery"
git push origin main
```

Never stage .env, keys or backups. No new database migration is needed specifically for authentication, but run migration service to apply any previously missing workspace migration.

## VPS as deploy

```sh
cd /home/deploy/chat-app-v2
git status --short
```

If tracked VPS modifications exist, preserve them with `git stash push -m 'VPS changes before auth update'`. Do not blindly restore the stash after pulling. Review/untracked files separately.

Backup, then run commands individually; stop on error:

```sh
umask 077
sudo docker compose exec -T db pg_dump -U chat -d chat -Fc > "$HOME/private-chat-before-auth-$(date +%Y%m%d-%H%M%S).dump"
git pull --ff-only
sudo docker compose config --quiet
sudo docker compose build app
sudo docker compose --profile tools run --rm migrate
sudo docker compose up -d --force-recreate app
sudo docker compose ps
sudo docker compose logs --tail=50 app
```

Encrypt/copy backup off-server. Do not alter POSTGRES_PASSWORD, recreate the database, replace the configured certificate hook or run `docker compose down -v`.

Open https://chat.alexprojects.fun and hard refresh (Ctrl+Shift+R).

## Admin login/recovery

Administrator uses the SAME Sign in form, with the username/password entered when bootstrap printed `Administrator created.` There is no default admin password. Linux deploy credentials are unrelated.

Find existing admin usernames on the VPS (no password hashes printed):

```sh
sudo docker compose exec -T db psql -U chat -d chat -c 'SELECT username FROM users WHERE is_admin=true;'
```

If you forgot the password, AFTER building the new image:

```sh
sudo docker compose run --rm -it app reset-admin-password
```

Enter existing admin username, new password, confirmation. Input is hidden. Existing sessions for that admin are revoked. The command does not promote normal accounts.

If the query returns no admin rows, create the first administrator with `sudo docker compose run --rm -it app bootstrap-admin`; choose an unused username. Never use this instead of recovery when an admin already exists.

## Errors

- HTTP 401 on Sign in: incorrect username/password; use admin recovery if necessary.
- HTTP 403: wrong origin. Keep CSRF protection enabled; ensure `.env` has exactly `PUBLIC_ORIGIN=https://chat.alexprojects.fun` and recreate app after changing it.
- HTTP 409 on Sign up: username already exists, use Sign in or another username.
- HTTP 429: wait at least a minute, stop repeatedly submitting.
- Network/HTTP 500: inspect `sudo docker compose logs --tail=50 app`; do not share `.env`, cookies or password hashes.

Verify normal sign-up succeeds without invitation; duplicate usernames, mismatched passwords, wrong credentials and connection failures show readable dialogs. Verify new accounts do not have is_admin privileges. Encrypted messaging is still disabled. Tests/compilation of this update have not been executed by the author.
