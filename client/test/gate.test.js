import test from 'node:test';
import assert from 'node:assert/strict';
import { runMlsFlow } from './flow.js';

test('MLS flows needed by the app', () => runMlsFlow(assert));
