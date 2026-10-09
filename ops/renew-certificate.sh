#!/bin/sh
set -eu
# Certbot deploy hook. Installed root-owned; never accepts web input.
: "${RENEWED_LINEAGE:?Run through Certbot}"
DEST=/opt/private-chat/tls
install -d -m 0750 -o root -g 10001 "$DEST"
install -m 0644 -o root -g 10001 "$RENEWED_LINEAGE/fullchain.pem" "$DEST/fullchain.pem.new"
install -m 0640 -o root -g 10001 "$RENEWED_LINEAGE/privkey.pem" "$DEST/privkey.pem.new"
mv "$DEST/fullchain.pem.new" "$DEST/fullchain.pem"
mv "$DEST/privkey.pem.new" "$DEST/privkey.pem"
cd /opt/private-chat
# Initial issuance happens before the app exists; subsequent renewals reload it.
if [ -n "$(docker compose ps --status running -q app)" ]; then
    docker compose kill -s HUP app
fi
