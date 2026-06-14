"use strict";

function log(s) {
  console.log("[dex] " + s);
}

var TARGET = "com.apiguard3.internal.setPreferKeepClearH2295";
var UNIQUE = [
  "setImportantForContentCapture",
  "setPreferKeepClearH2295",
  "setDrawingCacheQualityS18084",
];
var MAX_DEX = 6 * 1024 * 1024; // skip the giant main classes.dex; apiguard runtime dexes are small
function pat(s) {
  var a = [];
  for (var i = 0; i < s.length; i++)
    a.push(("0" + (s.charCodeAt(i) & 0xff).toString(16)).slice(-2));
  return a.join(" ");
}
var UPAT = UNIQUE.map(pat);

var saveDir = "/data/local/tmp";
var seen = {},
  count = 0;

function resolveDir() {
  try {
    Java.perform(function () {
      var app = Java.use("android.app.ActivityThread").currentApplication();
      if (app !== null)
        saveDir = app.getApplicationContext().getFilesDir().getAbsolutePath();
    });
  } catch (e) {}
}

function hasUnique(addr, size) {
  for (var i = 0; i < UPAT.length; i++) {
    try {
      if (Memory.scanSync(addr, size, UPAT[i]).length > 0) return UNIQUE[i];
    } catch (e) {}
  }
  return null;
}

function tryDump(addr) {
  try {
    var hh = new Uint8Array(addr.readByteArray(4));
    var isDex =
      hh[0] === 0x64 && hh[1] === 0x65 && hh[2] === 0x78 && hh[3] === 0x0a;
    var isCdex =
      hh[0] === 0x63 && hh[1] === 0x64 && hh[2] === 0x65 && hh[3] === 0x78;
    if (!isDex && !isCdex) return;
    var size = addr.add(0x20).readU32();
    if (size < 0x70 || size > MAX_DEX) return; // skip the main app dex; keep small apiguard runtime dexes
    var key = addr.add(0x8).readU32() + "_" + size;
    if (seen[key]) return;
    var marker = hasUnique(addr, size);
    if (!marker) return;
    var name =
      "apiguard_runtime_" + count + "_" + size + (isCdex ? ".cdex" : ".dex");
    var path = saveDir + "/" + name;
    try {
      var f = new File(path, "wb");
      f.write(addr.readByteArray(size));
      f.flush();
      f.close();
      seen[key] = true;
      count++;
      log(
        "DUMPED " +
          (isCdex ? "CompactDEX" : "DEX") +
          " @ " +
          addr +
          " size=" +
          size +
          ' (has "' +
          marker +
          '") -> ' +
          path,
      );
      log(
        "   adb pull " +
          path +
          (isCdex
            ? "   (CompactDex -> needs compact_dex_converter)"
            : "   ; jadx/baksmali it"),
      );
    } catch (we) {
      log(
        "found dex @ " +
          addr +
          ' (has "' +
          marker +
          '") but write to ' +
          path +
          " failed: " +
          we,
      );
    }
  } catch (e) {}
}

function scan() {
  if (saveDir === "/data/local/tmp") resolveDir();
  var ranges = Process.enumerateRanges("r--"),
    magic = 0;
  ranges.forEach(function (r) {
    try {
      Memory.scanSync(r.base, r.size, "64 65 78 0a 30 33").forEach(
        function (m) {
          magic++;
          tryDump(m.address);
        },
      );
      Memory.scanSync(r.base, r.size, "63 64 65 78 30 30").forEach(
        function (m) {
          magic++;
          tryDump(m.address);
        },
      );
    } catch (e) {}
  });
  log(
    "scan: " +
      ranges.length +
      " ranges, " +
      magic +
      " dex-magic hits, " +
      count +
      " dumped (dir=" +
      saveDir +
      ")",
  );
}

function diagnose() {
  try {
    Java.perform(function () {
      log("--- classloaders that can load " + TARGET + " ---");
      Java.enumerateClassLoaders({
        onMatch: function (loader) {
          var can = false;
          try {
            Java.ClassFactory.get(loader).use(TARGET);
            can = true;
          } catch (e) {}
          if (can) {
            try {
              log("  " + loader);
            } catch (e) {
              log("  <toString failed: " + e + ">");
            }
          }
        },
        onComplete: function () {},
      });
    });
  } catch (e) {
    log("diagnose err: " + e);
  }
}

setTimeout(function () {
  resolveDir();
  diagnose();
  scan();
}, 3000);
var p = 0,
  iv = setInterval(function () {
    scan();
    if (++p >= 8) {
      clearInterval(iv);
      log("done");
    }
  }, 4000);
log("loaded");
