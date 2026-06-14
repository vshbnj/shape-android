const rotl = (x: number, n: number): number => (x << n) | (x >>> (32 - n)) | 0;
const readU32LE = (b: Buffer, o: number): number =>
  b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24) | 0;

export interface CipherParams {
  constants: Record<number, number>;
  keyLayout: ReadonlyArray<readonly [number, number]>; // [stateIndex, keyByteOffset]
  rotations: readonly [number, number, number, number]; // quarter-round rotation amounts
  doubleRounds: number; // iterations of the 8-quarter-round schedule
  schedule: ReadonlyArray<readonly [number, number, number, number]>; // quarter-round (a,b,c,d) quads
  counterIndex: number; // state word bumped after each block
  counterAdd: number;
}

function initState(key: Buffer, p: CipherParams): Int32Array {
  const s = new Int32Array(16);
  for (const k of Object.keys(p.constants)) s[+k] = p.constants[+k];
  for (const [idx, off] of p.keyLayout) s[idx] = readU32LE(key, off);
  return s;
}

function quarterRound(
  x: Int32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  r: readonly number[],
): void {
  x[a] = (x[a] + x[b]) | 0;
  x[d] = rotl(x[d] ^ x[a], r[0]);
  x[c] = (x[c] + x[d]) | 0;
  x[b] = rotl(x[b] ^ x[c], r[1]);
  x[a] = (x[a] + x[b]) | 0;
  x[d] = rotl(x[d] ^ x[a], r[2]);
  x[c] = (x[c] + x[d]) | 0;
  x[b] = rotl(x[b] ^ x[c], r[3]);
}

// One 64-byte keystream block: doubleRounds passes of the schedule, then add the
// original state back in (standard ChaCha finalization).
function block(state: Int32Array, p: CipherParams): Uint8Array {
  const x = Int32Array.from(state);
  for (let r = 0; r < p.doubleRounds; r++)
    for (const [a, b, c, d] of p.schedule)
      quarterRound(x, a, b, c, d, p.rotations);
  const ks = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const w = (x[i] + state[i]) | 0;
    ks[i * 4] = w & 0xff;
    ks[i * 4 + 1] = (w >>> 8) & 0xff;
    ks[i * 4 + 2] = (w >>> 16) & 0xff;
    ks[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return ks;
}

// CFB with plaintext feedback:
//   encrypt: out[i] = in[i] ^ ks[i] ^ in[i-1]
//   decrypt: out[i] = in[i] ^ ks[i] ^ out[i-1]
function cfb(
  data: Buffer,
  key: Buffer,
  p: CipherParams,
  decrypting: boolean,
): Buffer {
  const state = initState(key, p);
  const out = Buffer.alloc(data.length);
  for (let off = 0; off < data.length; off += 64) {
    const ks = block(state, p);
    const n = Math.min(64, data.length - off);
    for (let i = 0; i < n; i++) {
      const g = off + i;
      let v = data[g] ^ ks[i];
      if (g > 0) v ^= decrypting ? out[g - 1] : data[g - 1];
      out[g] = v & 0xff;
    }
    state[p.counterIndex] = (state[p.counterIndex] + p.counterAdd) | 0;
  }
  return out;
}

export const encrypt = (data: Buffer, key: Buffer, p: CipherParams): Buffer =>
  cfb(data, key, p, false);
export const decrypt = (data: Buffer, key: Buffer, p: CipherParams): Buffer =>
  cfb(data, key, p, true);

// `-e` sensor-envelope cipher (com.apiguard3.internal.setStateDescription).
export const E_PARAMS: CipherParams = {
  constants: {
    0: 0x2efb4565,
    1: 0x4cda8c75,
    2: 0xbc0768d6,
    3: 0xf052c889,
    4: 0x2b2f51a2,
    9: 0x8627e318,
    11: 0xae7324e8,
    13: 0x34c382cc,
  },
  keyLayout: [
    [5, 12],
    [6, 16],
    [7, 0],
    [8, 24],
    [10, 20],
    [12, 8],
    [14, 28],
    [15, 4],
  ],
  rotations: [18, 13, 11, 4],
  doubleRounds: 11,
  schedule: [
    [3, 1, 0, 2],
    [4, 5, 7, 6],
    [10, 11, 9, 8],
    [12, 15, 14, 13],
    [0, 7, 11, 12],
    [2, 6, 10, 14],
    [3, 5, 9, 13],
    [1, 4, 8, 15],
  ],
  counterIndex: 15,
  counterAdd: 68,
};

// Native device-attestation `tag` cipher (libag3).
export const TAG_PARAMS: CipherParams = {
  constants: {
    2: 0x9c4244a2,
    3: 0x14279e1a,
    6: 0x04ad9cd8,
    7: 0xda87dfc0,
    8: 0xa9ae6a6d,
    13: 0x41286005,
    14: 0x2e1f1e12,
    15: 0x0854aa1c,
  },
  keyLayout: [
    [0, 8],
    [1, 28],
    [4, 0],
    [5, 12],
    [9, 24],
    [10, 16],
    [11, 4],
    [12, 20],
  ],
  rotations: [19, 14, 3, 10],
  doubleRounds: 9,
  schedule: [
    [7, 6, 4, 5],
    [1, 0, 3, 2],
    [9, 8, 10, 11],
    [12, 15, 14, 13],
    [2, 7, 10, 12],
    [0, 6, 9, 13],
    [1, 4, 8, 15],
    [3, 5, 11, 14],
  ],
  counterIndex: 9,
  counterAdd: 0x3a,
};

// `-g` Lua-VM signal-report cipher (APIGuard f5 "variant g" / IDENTIFIER "g" / config eta).
// Recovered from the modified-LuaJIT proto dump: 8 constant words + 8 key words, 10 double-rounds,
// custom column/diagonal schedule, per-block counter state[5] += 41.
export const G_PARAMS: CipherParams = {
  constants: {
    1: 0x11684ea6,
    2: 0x48ba7fcb,
    3: 0xce327325,
    4: 0xf57eb8e5,
    8: 0x29dd5414,
    13: 0xe8c0de57,
    14: 0xd929f6b7,
    15: 0xeca1e163,
  },
  keyLayout: [
    [10, 0],
    [9, 4],
    [0, 8],
    [5, 12],
    [11, 16],
    [12, 20],
    [6, 24],
    [7, 28],
  ],
  rotations: [17, 18, 13, 6],
  doubleRounds: 10,
  schedule: [
    [1, 0, 2, 3],
    [6, 5, 7, 4],
    [11, 9, 8, 10],
    [14, 12, 13, 15],
    [1, 6, 11, 14],
    [0, 5, 9, 12],
    [2, 7, 8, 13],
    [3, 4, 10, 15],
  ],
  counterIndex: 5,
  counterAdd: 41,
};
