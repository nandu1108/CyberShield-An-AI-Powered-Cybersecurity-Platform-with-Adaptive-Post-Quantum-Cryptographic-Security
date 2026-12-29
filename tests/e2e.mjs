// Needs the server running: node tests/e2e.mjs
import { openSession, analyze } from '../extension/channel.js';
const store = {};
const pins = { get: async (l) => store[l], set: async (l, k) => { store[l] = k; } };
for (const level of ['standard', 'elevated', 'high']) {
  const s = await openSession('http://127.0.0.1:8000', level, pins);
  const r = await analyze(s, 'http://192.168.4.2/secure-login/verify');
  console.log(level, r.verdict, r.score, r.engine);
}
