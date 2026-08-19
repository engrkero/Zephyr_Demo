/** Mirrors the server's audit chain — same formula, browser WebCrypto
 *  (with a pure-JS SHA-256 fallback for non-secure contexts). */

export const GENESIS = "0".repeat(64);

/* ---- minimal synchronous SHA-256 (fallback when crypto.subtle is absent) -- */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256BytesPure(data: Uint8Array): Uint8Array {
  const len = data.length;
  const withOne = len + 1;
  const total = Math.ceil((withOne + 8) / 64) * 64;
  const msg = new Uint8Array(total);
  msg.set(data);
  msg[len] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(total - 8, Math.floor((len * 8) / 0x100000000));
  dv.setUint32(total - 4, (len * 8) >>> 0);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  H.forEach((v, i) => odv.setUint32(i * 4, v));
  return out;
}
const rotr = (x: number, n: number) => ((x >>> n) | (x << (32 - n))) >>> 0;
const toHex = (bytes: Uint8Array) => Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");

async function digest(bytes: Uint8Array): Promise<Uint8Array> {
  if (globalThis.crypto?.subtle) {
    const d = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
    return new Uint8Array(d);
  }
  return sha256BytesPure(bytes);
}

export interface ChainRow {
  id: number;
  action: string;
  metaText: string;
  createdAt: string;
  prevHash: string;
  rowHash: string;
}

export async function sha256Hex(input: string): Promise<string> {
  return toHex(await digest(new TextEncoder().encode(input)));
}

/** row_hash = SHA-256(prev_hash || action || meta || created_at) — byte concat, like the server. */
export async function computeRowHash(prevHashHex: string, action: string, metaText: string, createdAt: string): Promise<string> {
  const prevBytes = new Uint8Array(prevHashHex.match(/.{2}/g)!.map((h) => parseInt(h, 16)));
  const rest = new TextEncoder().encode(action + metaText + createdAt);
  const buf = new Uint8Array(prevBytes.length + rest.length);
  buf.set(prevBytes, 0);
  buf.set(rest, prevBytes.length);
  return toHex(await digest(buf));
}

export async function appendRow(rows: ChainRow[], action: string, meta: Record<string, string | number | boolean>): Promise<ChainRow> {
  const metaText = JSON.stringify(meta);
  const createdAt = new Date().toISOString();
  const prevHash = rows.length ? rows[rows.length - 1].rowHash : GENESIS;
  const rowHash = await computeRowHash(prevHash, action, metaText, createdAt);
  return { id: rows.length + 1, action, metaText, createdAt, prevHash, rowHash };
}

export async function verifyChain(rows: ChainRow[]): Promise<{ ok: boolean; brokenAt: number | null }> {
  let prev = GENESIS;
  for (const r of rows) {
    if (r.prevHash !== prev) return { ok: false, brokenAt: r.id };
    const expected = await computeRowHash(r.prevHash, r.action, r.metaText, r.createdAt);
    if (expected !== r.rowHash) return { ok: false, brokenAt: r.id };
    prev = r.rowHash;
  }
  return { ok: true, brokenAt: null };
}

export const shortHash = (h: string, n = 10) => `${h.slice(0, n)}…${h.slice(-6)}`;
