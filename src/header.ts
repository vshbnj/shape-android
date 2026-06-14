import * as zlib from "zlib";
import { randomBytes } from "crypto";
import { encrypt, decrypt, E_PARAMS, TAG_PARAMS, G_PARAMS } from "./cipher";

export const PREFIX = Buffer.from("X-dUblrIiu-");

// base64url (Android Base64.URL_SAFE | NO_WRAP)
function b64uEnc(b: Buffer): string {
  return b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_");
}
export function b64uDec(s: string): Buffer {
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  return Buffer.from(t, "base64");
}

// cipherKey = seed XOR prefix (first prefix.length bytes only)
function shiftSeed(seed: Buffer, prefix: Buffer = PREFIX): Buffer {
  const k = Buffer.from(seed);
  for (let i = 0; i < prefix.length && i < k.length; i++) k[i] ^= prefix[i];
  return k;
}

// ---- `-e` header ----
export interface DecodedE {
  tag: string;
  key32: Buffer;
  sensor: Buffer;
}

export function decodeE(token: string): DecodedE {
  const [tag, ct, key] = token.split(";");
  const key32 = b64uDec(key);
  const sensor = zlib.inflateSync(
    decrypt(b64uDec(ct), shiftSeed(key32), E_PARAMS),
  );
  return { tag, key32, sensor };
}

export function encodeE(
  sensor: Buffer,
  key32: Buffer = randomBytes(32),
): string {
  const ct = encrypt(zlib.deflateSync(sensor), shiftSeed(key32), E_PARAMS);
  return ["b", b64uEnc(ct), b64uEnc(key32)].join(";");
}

// ---- native `tag` ----
export function decodeTag(
  tag0: string,
  tag1: string,
  opts: { raw?: boolean } = {},
): any {
  const json = decrypt(
    b64uDec(tag0),
    shiftSeed(b64uDec(tag1)),
    TAG_PARAMS,
  ).toString("latin1");
  return opts.raw ? json : JSON.parse(json);
}

export function encodeTag(
  payload: string | object,
  seed: Buffer = randomBytes(32),
): [string, string] {
  const pt = Buffer.from(
    typeof payload === "string" ? payload : JSON.stringify(payload),
    "latin1",
  );
  return [b64uEnc(encrypt(pt, shiftSeed(seed), TAG_PARAMS)), b64uEnc(seed)];
}

// ---- `-g` Lua-VM signal report ----
export interface DecodedG {
  version: string;
  key32: Buffer;
  signal: Buffer;
}

export function decodeG(token: string): DecodedG {
  const [ct, key, id] = token
    .replace(/^.*?x-dublriiu-g:\s*/i, "")
    .trim()
    .split(";");
  if (id !== "g") throw new Error(`not a -g token (id=${id})`);
  const key32 = b64uDec(key);
  const pt = decrypt(b64uDec(ct), shiftSeed(key32), G_PARAMS); // "1;" + base64url(zlib(json))
  const semi = pt.indexOf(0x3b); // ';'
  const version = pt.subarray(0, semi).toString("latin1");
  const signal = zlib.inflateSync(
    b64uDec(pt.subarray(semi + 1).toString("latin1")),
  );
  return { version, key32, signal };
}

export function encodeG(
  signal: Buffer,
  key32: Buffer = randomBytes(32),
  version = "1",
): string {
  const body = b64uEnc(zlib.deflateSync(signal));
  const pt = Buffer.from(`${version};${body}`, "latin1");
  const ct = encrypt(pt, shiftSeed(key32), G_PARAMS);
  return [b64uEnc(ct), b64uEnc(key32), "g"].join(";");
}
