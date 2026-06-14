import { randomBytes } from "crypto";
import { encodeE, decodeE, encodeTag, decodeTag } from "./header";

// Device + app identity, mostly from android.os.Build / PackageManager (Java).
export interface DeviceProfile {
  osn: string; // "Android" (constant)
  osv: string; // Build.VERSION.RELEASE      e.g. "9"
  api: string; // Build.VERSION.SDK_INT      e.g. "28"
  hwn: string; // Build.MANUFACTURER + " " + Build.MODEL  e.g. "Xiaomi MI 9"
  fingerprint: string; // Build.FINGERPRINT (used inside the tag)
  sdk: string; // APIGuard SDK version  e.g. "4.7.0"
  cid: string; // config id  e.g. "android_config"
  pkg: string; // PackageInfo.packageName       -> sig[0]
  appVersion: string; // PackageInfo.versionName       -> sig[1]
  installTime: string; // PackageInfo.firstInstallTime  -> sig[2]
  updateTime: string; // PackageInfo.lastUpdateTime    -> sig[3]
  sigHash: string; // APK signing-cert hash         -> sig[10]
  kid: string; // kernel id (from the /init response)
  pid: string; // previous kernel id
  uptime: string; // SystemClock.elapsedRealtime() -> sig[4]
  battery: string; // round(level/scale*100) %      -> sig[5]
  advId: string; // advertising id, "N/A" if none -> sig[6]
  reqHeaderCount: number; // size of the protected request-header map -> sig[8]
  signalStoreLen: number; // Σ value-lengths of the SDK signal hashtable -> sig[9]
}

export interface EidEvent {
  id: string;
  ts: number;
}

export interface EngineState {
  spa: string;
  kag: string;
  mpa: string; // counters/timers
  mpi: string;
  spi: string;
  bio: string;
  bxs: string;
  age: string; // SDK age (ms since engine init)
  mod: { res: string }; // integrity-scan result; {res:"{md=N}"}
  eid: EidEvent[]; // error/event log
  tagSamples: [string, string];
  tagStatusHex: string;
}

export interface RequestContext {
  uri: string;
  hdr: string;
  nowMs: number;
}

export interface GenOverrides {
  key32?: Buffer;
  tagSeed?: Buffer;
  nonceRand?: string;
}

const slashEscape = (s: string): string => s.replace(/\//g, "\\/");

export function buildTag(
  p: DeviceProfile,
  e: EngineState,
  nowMs: number,
  ov: GenOverrides = {},
): [string, string] {
  const nonceRand = ov.nonceRand ?? randAlnum(32);
  const nonce = `${Math.floor(nowMs / 1000)}-${nonceRand}`;
  const fp = slashEscape(p.fingerprint);
  const inner = `{"nonce": "${nonce}", "sig": ["${fp}", "${e.tagSamples[0]}", "${e.tagSamples[1]}", "${e.tagStatusHex}"]}`;
  return encodeTag(inner, ov.tagSeed ?? randomBytes(32));
}

function buildSig(p: DeviceProfile, nowMs: number): string {
  const sig: Array<string | number> = [
    p.pkg, // [0]  PackageInfo.packageName
    p.appVersion, // [1]  PackageInfo.versionName
    p.installTime, // [2]  PackageInfo.firstInstallTime  (String.valueOf)
    p.updateTime, // [3]  PackageInfo.lastUpdateTime    (String.valueOf)
    p.uptime, // [4]  SystemClock.elapsedRealtime() (ms since boot)
    p.battery, // [5]  round(batteryLevel/scale*100) - battery %
    p.advId, // [6]  advertising ID, "N/A" if unavailable
    String(nowMs), // [7]  System.currentTimeMillis()    (== tag nonce seconds)
    p.reqHeaderCount, // [8]  size of the protected request-header map (int), -1 if none
    p.signalStoreLen, // [9]  Σ value-lengths of the SDK signal hashtable (int)
    p.sigHash, // [10] APK signing-cert hash (passed in as param p2)
  ];
  return slashEscape(JSON.stringify(sig)); // escaped again when embedded in the sensor
}

export function buildSensorString(
  p: DeviceProfile,
  e: EngineState,
  ctx: RequestContext,
  tag: [string, string],
): string {
  const ordered = {
    eid: slashEscape(JSON.stringify(e.eid)), // error/event log     [engine]
    mod: slashEscape(JSON.stringify(e.mod)), // integrity result    [engine]  {res:"{md=N}"} = clean
    spa: e.spa, // engine counter/timer [engine]
    kid: p.kid, // kernel id            [server: /init response]
    mpi: e.mpi, // engine counter       [engine]
    bio: e.bio, // engine counter       [engine]
    pid: p.pid, // previous kernel id   [server: prior kid]
    osn: p.osn, // "Android"            [const]
    spi: e.spi, // engine counter       [engine]
    uri: ctx.uri, // request URL being protected   [request]
    kag: e.kag, // engine counter/timer [engine]
    sig: buildSig(p, ctx.nowMs), // app/runtime signature array (see buildSig)  [Java]
    osv: p.osv, // Build.VERSION.RELEASE      [Build]
    hdr: ctx.hdr, // next rotated header name (e.g. "x-nGEtusDen") [engine]
    api: p.api, // Build.VERSION.SDK_INT      [Build]
    sdk: p.sdk, // APIGuard SDK version "4.7.0" [const]
    bxs: e.bxs, // engine flag/counter  [engine]
    hwn: p.hwn, // Build.MANUFACTURER+" "+MODEL [Build]
    age: e.age, // SDK age (ms since init)     [engine]
    cid: p.cid, // config id "android_config"  [const/config]
    mpa: e.mpa, // engine counter/timer [engine]
    tag, // native device-attestation tag (libag3)
  };
  return slashEscape(JSON.stringify(ordered));
}

export function generateE(
  p: DeviceProfile,
  e: EngineState,
  ctx: RequestContext,
  ov: GenOverrides = {},
): string {
  const tag = buildTag(p, e, ctx.nowMs, ov);
  const sensor = Buffer.from(buildSensorString(p, e, ctx, tag), "latin1");
  return encodeE(sensor, ov.key32 ?? randomBytes(32));
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
function randAlnum(n: number): string {
  const r = randomBytes(n);
  let s = "";
  for (let i = 0; i < n; i++) s += ALNUM[r[i] % ALNUM.length];
  return s;
}

// Default profile/engine/context
export const MI9_PROFILE: DeviceProfile = {
  osn: "Android",
  osv: "9",
  api: "28",
  hwn: "Xiaomi MI 9",
  fingerprint: "Xiaomi/Xiaomi/MI 9:9/mv-dev103041042:user/release-keys",
  sdk: "4.7.0",
  cid: "android_config",
  pkg: "com.southwestairlines.mobile",
  appVersion: "13.11.0",
  installTime: "1781212780591",
  updateTime: "1781212780591",
  sigHash: "4bf44ef0",
  kid: "A1fBkLmeAQAA1kUXyb64SJN1YZU_QFF2E8_AhafRkVZRmpHSHHsY2TXjcxEzAS5jMrAAAAAAAAAAAAAAAAAAAA==",
  pid: "AxvPkbieAQAAmPWdPpSmN3kpv_kMJFft9gIzhV8Xp2NHpUCpwbypEsnN6GSlAS5jMrAAAAAAAAAAAAAAAAAAAA==",
  uptime: "664650",
  battery: "100",
  advId: "N/A",
  reqHeaderCount: 6,
  signalStoreLen: 1715,
};

export const MI9_ENGINE: EngineState = {
  spa: "21463",
  kag: "21971",
  mpa: "21439",
  mpi: "13",
  spi: "13",
  bio: "105",
  bxs: "0",
  age: "23665",
  mod: { res: "{md=N}" },
  eid: [
    { id: "T500:{RD=76}", ts: 1781229732748 },
    { id: "T49:java.lang.InterruptedException", ts: 1781229732682 },
    { id: "T49", ts: 1781229732682 },
    { id: "T22:internalRunLuaFunction:event_loop", ts: 1781229732682 },
  ],
  tagSamples: ["11660,1781236290,1781236290", "11798,1781236293,1781236293"],
  tagStatusHex: "2000a05",
};

export const MI9_CTX: RequestContext = {
  uri: "https://mobile.southwest.com/sw_check/android/init",
  hdr: "x-nGEtusDen",
  nowMs: 1781229755205,
};

export function generateDemo(): void {
  const now = Date.now();
  const ctx: RequestContext = { ...MI9_CTX, nowMs: now };
  const engine: EngineState = {
    ...MI9_ENGINE,
    eid: MI9_ENGINE.eid.map((ev, i) => ({ ...ev, ts: now - 23000 - i })),
  };
  const tok = generateE({ ...MI9_PROFILE }, engine, ctx);
  console.log("fresh -e token:\n" + tok + "\n");
  const dec = decodeE(tok);
  console.log("decodes to sensor:\n" + dec.sensor.toString("latin1") + "\n");
  const s = JSON.parse(dec.sensor.toString("latin1"));
  console.log(
    "embedded tag decodes to:",
    JSON.stringify(decodeTag(s.tag[0], s.tag[1])),
  );
}
