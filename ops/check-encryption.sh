#!/bin/sh
# Run from the disposable validation checkout as deploy, never from a production Compose project.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
command -v openssl >/dev/null 2>&1 || { printf 'openssl is required for disposable TLS fixtures.\n' >&2; exit 1; }
umask 077
TEST_TLS_DIR=$(mktemp -d /tmp/private-chat-test-tls.XXXXXX)
export TEST_TLS_DIR
# Derive a unique project from our newly created directory; never remove prior test workloads.
TEST_PROJECT="private-chat-check-$(basename "$TEST_TLS_DIR" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-')"

compose() {
    sudo env TEST_TLS_DIR="$TEST_TLS_DIR" docker compose -p "$TEST_PROJECT" -f "$ROOT/compose.test.yaml" "$@"
}
cleanup() {
    status=$?
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        printf '\nValidation FAILED; production must remain unchanged. Test service logs:\n' >&2
        compose logs --tail=60 backend-https || true
    fi
    compose down || true
    rm -f "$TEST_TLS_DIR/fullchain.pem" "$TEST_TLS_DIR/privkey.pem"
    rmdir "$TEST_TLS_DIR" || true
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '\nGenerating disposable TLS fixtures...\n'
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 \
    -keyout "$TEST_TLS_DIR/privkey.pem" -out "$TEST_TLS_DIR/fullchain.pem" \
    -subj '/CN=backend-https' -addext 'subjectAltName=DNS:backend-https'
printf '\nBuilding disposable backend and client test images...\n'
compose build backend-check backend-https client-check
printf '\nMigrating disposable database...\n'
compose run --rm backend-check /build/target/release/private-chat migrate
printf '\nRunning Rust tests including PostgreSQL integration tests...\n'
compose run --rm backend-check cargo test --locked --offline -- --include-ignored
printf '\nStarting isolated HTTPS backend (no public ports)...\n'
compose up -d backend-https
printf '\nRunning production MLS client against actual Rust HTTPS/PostgreSQL...\n'
compose run --rm client-check
printf '\nPASS: isolated Rust, PostgreSQL and HTTPS MLS checks.\n'
printf 'Production was not migrated, restarted or enabled. Browser UI checks remain separate.\n'
