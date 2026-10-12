// Runs the same compatibility gate in an actual browser, without serving the app or its data.
import { build } from 'esbuild';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const browser = process.env.MLS_TEST_BROWSER;
if (!browser) throw new Error('Set MLS_TEST_BROWSER to a Chromium/Edge executable');
const bundle = await build({
  entryPoints: [fileURLToPath(new URL('./browser-entry.js', import.meta.url))],
  bundle: true, format: 'esm', target: 'es2022', write: false
});
const profile = await mkdtemp(join(tmpdir(), 'private-chat-mls-browser-'));
let child, timer;
let resolveResult, rejectResult;
const result = new Promise((resolve, reject) => { resolveResult = resolve; rejectResult = reject; });
const server = createServer(async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; connect-src 'self'");
  if (req.url === '/gate.js' && req.method === 'GET') {
    res.setHeader('Content-Type', 'text/javascript');
    res.end(bundle.outputFiles[0].contents);
  } else if (req.url === '/' && req.method === 'GET') {
    res.setHeader('Content-Type', 'text/html');
    res.end('<!doctype html><title>MLS compatibility gate</title><script type="module" src="/gate.js"></script>');
  } else if (req.url === '/result' && req.method === 'POST') {
    try {
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 8192) throw new Error('Result too large');
      }
      const value = JSON.parse(body);
      res.end('ok');
      resolveResult(value);
    } catch (error) {
      res.writeHead(400).end();
      rejectResult(error);
    }
  } else res.writeHead(404).end();
});
try {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  child = spawn(browser, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    `--user-data-dir=${profile}`, `http://127.0.0.1:${server.address().port}/`
  ], { stdio: 'ignore' });
  child.on('error', rejectResult);
  timer = setTimeout(() => rejectResult(new Error('Browser gate timed out after 60 seconds')), 60000);
  const value = await result;
  if (!value.ok) throw new Error(value.error || 'Browser gate failed');
  console.log('PASS: browser MLS compatibility gate');
  console.log(value.browser);
} finally {
  clearTimeout(timer);
  if (child && child.exitCode === null) {
    const exited = new Promise(resolve => child.once('exit', resolve));
    child.kill();
    await exited;
  }
  await new Promise(resolve => server.close(resolve));
  // Chromium can briefly hold files after its main process exits.
  await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
