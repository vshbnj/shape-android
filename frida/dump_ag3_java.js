"use strict";

var TARGET_CLASS = "com.apiguard3.internal.setPadding";
var saved = false;
var hooked = false;

function log(s) {
  console.log("[ag3] " + s);
}

function dumpDir() {
  try {
    var ActivityThread = Java.use("android.app.ActivityThread");
    var app = ActivityThread.currentApplication();
    if (app !== null)
      return app.getApplicationContext().getFilesDir().getAbsolutePath();
  } catch (e) {}
  return "/data/local/tmp";
}

function save(name, data) {
  if (saved) return;
  var len = data.length;
  if (len < 0x40) {
    log("rm(" + name + ") tiny buffer (" + len + "), ignoring");
    return;
  }

  if (
    !(
      data[0] === 0x7f &&
      data[1] === 0x45 &&
      data[2] === 0x4c &&
      data[3] === 0x46
    )
  ) {
    log(
      "rm(" +
        name +
        ") data is NOT ELF (len=" +
        len +
        ", first=0x" +
        (data[0] & 0xff).toString(16) +
        ")",
    );
    return;
  }

  var out = new Uint8Array(len);
  for (var i = 0; i < len; i++) out[i] = data[i] & 0xff;

  var path = dumpDir() + "/libag3.decrypted.so";
  try {
    var f = new File(path, "wb");
    f.write(out.buffer);
    f.flush();
    f.close();
    saved = true;
    log("DUMPED " + len + " bytes -> " + path);
    log("pull it:   adb pull " + path);
  } catch (e) {
    log("file write failed (" + e + "); streaming to host via send()");
    send({ kind: "ag3-dump", name: "libag3", size: len }, out.buffer);
    saved = true;
  }
}

function installRmHook() {
  if (hooked) return true;
  var SP;
  try {
    SP = Java.use(TARGET_CLASS);
  } catch (e) {
    return false; // class not loaded yet
  }
  try {
    SP.rm.overload("java.lang.String", "[B").implementation = function (
      name,
      data,
    ) {
      try {
        save(name, data);
      } catch (e) {
        log("save error: " + e);
      }
      return this.rm(name, data); // forward to the real native loader
    };
    hooked = true;
    log("hooked " + TARGET_CLASS + ".rm - waiting for the engine to load…");
    return true;
  } catch (e) {
    log("rm hook failed: " + e);
    return false;
  }
}

Java.perform(function () {
  if (!installRmHook()) {
    var n = 0;
    var iv = setInterval(function () {
      Java.perform(function () {
        if (installRmHook() || n++ > 800) clearInterval(iv);
      });
    }, 25);
  }

  log("ready - only one ART hook (setPadding.rm), no native hooks");
});
