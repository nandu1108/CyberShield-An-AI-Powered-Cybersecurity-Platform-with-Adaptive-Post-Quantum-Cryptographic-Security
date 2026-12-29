// PQC secure channel (client side). Bundled into ../channel.js by `npm run build`.
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const KEM = { standard: ml_kem512, elevated: ml_kem768, high: ml_kem1024 };
const SIG = { standard: ml_dsa44, elevated: ml_dsa65, high: ml_dsa87 };
const enc = new TextEncoder();
const b64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`server ${res.status}`);
  return res.json();
}

// pins: object with get(level) and set(level, key), for trust on first use
export async function openSession(base, level, pins) {
  const { publicKey, secretKey } = KEM[level].keygen();
  const r = await post(`${base}/handshake`, { level, kem_public_key: b64(publicKey) });
  const serverKey = unb64(r.server_public_key);
  const pinned = await pins.get(level);
  if (pinned && pinned !== r.server_public_key) throw new Error('server key changed');
  const ct = unb64(r.ciphertext);
  const signed = concat(publicKey, ct, enc.encode(level), enc.encode(r.session_id));
  if (!SIG[level].verify(unb64(r.signature), signed, serverKey)) throw new Error('bad signature');
  if (!pinned) await pins.set(level, r.server_public_key);
  const material = await crypto.subtle.importKey(
    'raw', KEM[level].decapsulate(ct, secretKey), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: enc.encode('cybershield-v1') },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { base, level, id: r.session_id, key };
}

export async function analyze(session, url) {
  const aad = enc.encode(session.id);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad }, session.key, enc.encode(JSON.stringify({ url })));
  const r = await post(`${session.base}/analyze`,
    { session_id: session.id, iv: b64(iv), data: b64(new Uint8Array(data)) });
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(r.iv), additionalData: aad }, session.key, unb64(r.data));
  return JSON.parse(new TextDecoder().decode(plain));
}
