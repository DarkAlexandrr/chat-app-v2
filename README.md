# Private Chat

**Stage 2 foundation, not a finished chat app. Uncompiled and untested: no commands were executed during authoring. Do not deploy as a public secure messenger.**

Implemented: Rust/Axum HTTPS server; public Sign up and Sign in (no invitation required); actionable error dialogs; VPS-only admin password reset; Argon2id passwords; hashed session tokens; secure cookies; same-origin write checks; bounded password-hashing concurrency; per-IP authentication throttling; session listing and individual/all-session revocation; conversation creation, member listing and leaving with ownership transfer; username-prefix lookup; administrator invitation issuance; bounded same-origin WebSocket workspace invalidation; responsive dark/light workspace UI, mobile navigation and accessible dialogs; explicit migrations; Docker deployment; certificate-reload hook. Local deployment fixes include quoted tmpfs, an explicit Rustls ring provider and a public application network alongside the private database network.

Not implemented: MLS, message sending/history, attachments, encrypted admin audit/viewer, MFA, device enrollment, recovery, message search, calls, comprehensive integration/load/security tests. `/api/messages` returns 501 after authentication. There is no plaintext fallback. Conversation titles/membership and username lookup are plaintext operational metadata. The frontend uses dependency-free vanilla JavaScript to keep deployment simple; this is a workspace expansion, NOT a completed encrypted messenger.

## Blank Ubuntu 24.04 VPS

Run these commands **on the destination VPS**, not your current computer. Replace example domain/IP/user values. Use an invite-only development installation. Keep provider console access available.

### 1. DNS and SSH

Point `chat.example.com` A record at the VPS; add AAAA only with working IPv6. Connect using the provider's initial account:

```sh
ssh root@YOUR_VPS_IP
apt update
apt upgrade -y
apt install -y sudo ufw ca-certificates openssl unattended-upgrades nano
adduser deploy
usermod -aG sudo deploy
```

From your computer, copy your public key with `ssh-copy-id deploy@YOUR_VPS_IP`, or install it through the provider/manual authorized_keys method. Verify a NEW session works:

```sh
ssh deploy@YOUR_VPS_IP
sudo -v
```

Keep the original connection open. On the VPS, create `/etc/ssh/sshd_config.d/00-chat-hardening.conf` using sudo nano:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
```

Validate syntax and inspect effective configuration; provider files and Match blocks may override expectations:

```sh
sudo sshd -t
sudo sshd -T
sudo systemctl reload ssh
```

Test another fresh key-authenticated login before closing the original. Reboot if OS updates require it.

### 2. Firewall and packages

For standard SSH port 22 (adjust if your provider uses another):

```sh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status verbose
sudo apt install -y docker.io docker-compose-v2 certbot
sudo systemctl enable --now docker
sudo docker version
sudo docker compose version
```

Mirror these rules in the provider firewall. Docker publishing can bypass normal UFW rules: this Compose file publishes only HTTPS. PostgreSQL has no published port. Do not add yourself to the Docker group without understanding it is effectively root access.

### 3. Upload this source

On the VPS:

```sh
sudo install -d -m 0750 -o deploy -g deploy /opt/private-chat
```

From your computer, copy the project directory's contents into `/opt/private-chat`, using SCP/SFTP. Do not upload real private keys, `.env`, or backups from another machine. For example, from the directory containing this project:

```sh
scp -r private-chat/. deploy@YOUR_VPS_IP:/opt/private-chat/
```

There is no signed release bundle yet. Review the source before building. Dependencies/base images are currently version-tagged, NOT digest/lockfile pinned; generate and review Cargo.lock and pin images before a reproducible release.

### 4. Configure

On the VPS:

```sh
cd /opt/private-chat
umask 077
cp .env.example .env
chmod 600 .env
openssl rand -hex 32
nano .env
```

Put the generated 64-character hex secret in POSTGRES_PASSWORD and your exact HTTPS domain origin in PUBLIC_ORIGIN. No trailing slash. Use hex because the password is embedded into a database URL. Keep .env out of source control and backups unless separately encrypted. Environment variables remain accessible to host root/Docker administrators.

Protect deployment files against accidental modifications. The TLS deploy hook runs as root and invokes Compose; only trusted deployment administrators should be able to modify this directory.

### 5. Obtain TLS certificate, without Caddy/Nginx

Port 80 must be free for Certbot standalone challenges. Install the reviewed hook root-owned:

```sh
sudo install -m 0755 -o root -g root ops/renew-certificate.sh /usr/local/sbin/private-chat-renew
sudo certbot certonly --standalone --preferred-challenges http --domain chat.example.com --deploy-hook /usr/local/sbin/private-chat-renew
sudo systemctl enable --now certbot.timer
```

Follow Certbot's email/terms prompts. It installs the initial full chain and private key into `/opt/private-chat/tls`. Directory permissions are 0750; private key 0640 with application group 10001. Root and the app can access it; ordinary users cannot. Never loosen the key to world-readable.

Check the certificate's renewal file under `/etc/letsencrypt/renewal/` retains the deploy hook. The hook copies certificate files and signals the app to reload its Rustls certificate. Confirm renewal validation:

```sh
sudo certbot renew --dry-run
```

Dry-run validates ACME renewal; it does not normally execute the deploy hook. To test the hook with your CURRENT production certificate after startup:

```sh
sudo env RENEWED_LINEAGE=/etc/letsencrypt/live/chat.example.com /usr/local/sbin/private-chat-renew
sudo docker compose logs --tail=30 app
```

An HUP reload failure retains the previous in-memory certificate. Monitor logs and certificate expiry. No persistent HTTP server/redirect is included: port 80 is used only temporarily by Certbot. Users must use `https://chat.example.com`; HTTP will not redirect in this foundation. This deliberately simplifies the earlier two-port design.

### 6. Build, test, migrate, start

These commands HAVE NOT been run by the author. Fix any compilation/deployment errors before exposing accounts. On the VPS:

```sh
sudo docker compose config --quiet
sudo docker compose build
sudo docker compose up -d db
sudo docker compose --profile tools run --rm migrate
sudo docker compose run --rm -it app bootstrap-admin
sudo docker compose up -d app
sudo docker compose ps
sudo docker compose logs --tail=100 app
curl --fail --silent --show-error -I https://chat.example.com/
curl --fail --silent --show-error https://chat.example.com/api/health
```

Bootstrap refuses if an administrator already exists; database locking serializes concurrent attempts. Password input is hidden and requires an interactive terminal (`-it`). Minimum password length is 12 bytes; use a unique random password considerably stronger than the minimum. No MFA exists yet.

Generate a one-use invitation, valid for 24 hours:

```sh
sudo docker compose run --rm app invite
```

Share the invitation privately. Open the HTTPS page and choose Use invitation. Administrators can also issue invitations through the workspace invitation panel. Ordinary accounts cannot access that API.

Unit tests require Rust >= 1.85 on a separate build machine, or a reviewed disposable Rust build container:

```sh
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

The source has not been formatted/compiled by tools yet. A successful Docker build alone is not a security review. Add PostgreSQL-backed integration tests for registration races, session expiration/revocation, CSRF rejection, rate limits, invalid bodies, and authorization before public operation.

### 7. Verification

- Confirm only SSH and intended HTTPS/temporary ACME HTTP ports are reachable externally.
- Database 5432 and application 8443 must NOT be reachable on the VPS public IP.
- Sign in, sign out, revoke all sessions, and confirm invalid invitations are rejected.
- Login/write requests without the exact Origin are intentionally rejected; command-line API tests must include `Origin: https://chat.example.com`.
- Confirm secure cookie/header behavior in browser tools.
- Restart the app and verify accounts persist.
- Test the certificate reload as above; inspect HTTPS afterward.
- Verify `/api/messages` never accepts plaintext and returns 501 when authenticated.
- Verify no passwords/session tokens appear in logs.

Rate limits are process-local and reset at restart; they are not distributed protection. TLS connections/public static requests do not yet have comprehensive connection limits. Database resources, log files, and session accumulation need monitoring. The deployment is a foundation, not DoS-hardened or horizontally scalable.

### 8. Backups and restore

There are currently no attachments/audit records to back up. Dump PostgreSQL:

```sh
umask 077
sudo docker compose exec -T db pg_dump -U chat -d chat -Fc > chat.dump
```

`chat.dump` contains password hashes, invitation/session hashes, and account metadata. Encrypt it with an established backup tool before off-server transfer; do not leave unencrypted dumps around. Use a separate backup destination, retention limits, and offline recovery keys. Configure and test your backup tool rather than assuming encryption of disk volumes protects copied dumps.

Restore ONLY into an empty ISOLATED test installation, not over production:

```sh
sudo docker compose exec -T db pg_restore -U chat -d chat --no-owner < chat.dump
sudo docker compose exec -T db psql -U chat -d chat -c 'DELETE FROM sessions;'
```

Revoking restored sessions prevents old sessions from resurrecting. Then start the test app with its own appropriate TLS/origin configuration and verify accounts. Record successful restore dates. PostgreSQL volume snapshots are not automatically consistent backups.

### 9. Updates

Read migration notes, back up, review changes, rebuild, run migrations, restart:

```sh
sudo docker compose build
sudo docker compose --profile tools run --rm migrate
sudo docker compose up -d app
sudo docker compose logs --tail=100 app
```

Do not assume the previous binary works with an updated schema. Do not use `docker compose down -v`: it deletes the database volume. Changing POSTGRES_PASSWORD after database initialization does NOT automatically change the database role password; rotate it explicitly and update app configuration together.

## Next gate

Choose and verify a maintained MLS library with browser/desktop interoperability before enabling MESSAGE APIs. Metadata-only conversation APIs are available now. Then implement devices, epoch/membership handling, authenticated message routing, ciphertext pagination, and test unauthorized access. Encrypted admin metadata requires a separate reviewed HPKE integration and local key viewer; do not substitute homemade crypto or claim a live server compromise cannot observe metadata.
