import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

const script = readFileSync(new URL('../../ops/check-encryption.sh', import.meta.url), 'utf8');
const assignment = script.split('\n').find(line => line.startsWith('TEST_PROJECT='));

test('validation uses valid isolated Compose names for mktemp paths', () => {
  assert.ok(assignment);
  const names = new Set();
  for (const directory of ['/tmp/private-chat-test-tls.boZQjp', '/tmp/private-chat-test-tls.nJE8VR', '/tmp/private-chat-test-tls.A1_9-z']) {
    const result = spawnSync('sh', ['-c', `${assignment}\nprintf '%s' "$TEST_PROJECT"`], {
      encoding: 'utf8', env: { ...process.env, TEST_TLS_DIR: directory }
    });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
    assert.match(result.stdout, /^[a-z0-9][a-z0-9_-]*$/);
    assert.ok(result.stdout.startsWith('private-chat-check-'));
    assert.notEqual(result.stdout, 'private-chat-check');
    assert.ok(!names.has(result.stdout));
    names.add(result.stdout);
  }
});

test('validation cleanup uses the same explicit per-run Compose project', () => {
  assert.match(script, /docker compose -p "\$TEST_PROJECT" -f "\$ROOT\/compose\.test\.yaml" "\$@"/);
  assert.match(script, /compose down \|\| true/);
  assert.doesNotMatch(script, /down\s+-v/);
});
