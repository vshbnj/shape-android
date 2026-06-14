"use strict";

var GCT_PROTO = 0x07,
  GCT_STR = 0x04,
  MAX_RANGE = 48 * 1024 * 1024;
var u32 = function (p) {
  return Memory.readU32(p);
};
var u8 = function (p) {
  return Memory.readU8(p);
};

function gcstr(base) {
  try {
    if (u8(base.add(5)) !== GCT_STR) return null;
    var len = u32(base.add(12));
    if (len > 1 << 20) return null;
    return Memory.readUtf8String(base.add(16), len);
  } catch (e) {
    return null;
  }
}
function hexBytes(p, n) {
  try {
    var a = new Uint8Array(Memory.readByteArray(p, n));
    var s = "";
    for (var i = 0; i < a.length; i++) s += ("0" + a[i].toString(16)).slice(-2);
    return s;
  } catch (e) {
    return "";
  }
}

function parseProto(p) {
  try {
    if (u8(p.add(5)) !== GCT_PROTO) return null;
    var numparams = u8(p.add(6)),
      framesize = u8(p.add(7));
    var sizebc = u32(p.add(8)),
      k = ptr(u32(p.add(16)));
    var sizekgc = u32(p.add(24)),
      sizekn = u32(p.add(28)),
      sizeuv = u8(p.add(36)),
      flags = u8(p.add(37));
    var cn = ptr(u32(p.add(40))),
      name = gcstr(cn);
    if (name === null) return null;
    if (
      sizebc < 1 ||
      sizebc > 200000 ||
      numparams > 200 ||
      framesize > 250 ||
      sizeuv > 100 ||
      sizekgc > 20000 ||
      sizekn > 20000
    )
      return null;

    var kgc = [];
    for (var i = 0; i < sizekgc; i++) {
      var ref = ptr(u32(k.sub(4 * (i + 1))));
      var t = 0;
      try {
        t = u8(ref.add(5));
      } catch (e) {
        kgc.push({ t: "bad" });
        continue;
      }
      if (t === GCT_STR) kgc.push({ t: "s", v: gcstr(ref) });
      else if (t === GCT_PROTO) kgc.push({ t: "p", a: ref.toString() });
      else if (t === 11)
        kgc.push({ t: "tab" }); // GCtab
      else kgc.push({ t: "gct" + t });
    }
    var kn = [];
    for (var j = 0; j < sizekn; j++) {
      var lo = u32(k.add(8 * j)),
        hi = u32(k.add(8 * j + 4));
      if (hi === 0xffffffff)
        kn.push(lo | 0); // integer (LJ_TISNUM)
      else {
        var b = Memory.readByteArray(k.add(8 * j), 8);
        kn.push(new Float64Array(b)[0]);
      }
    }
    return {
      addr: p.toString(),
      name: name,
      np: numparams,
      fs: framesize,
      uv: sizeuv,
      flags: flags,
      firstline: u32(p.add(44)),
      sizebc: sizebc,
      sizekgc: sizekgc,
      sizekn: sizekn,
      bc: hexBytes(p.add(64), sizebc * 4),
      kgc: kgc,
      kn: kn,
    };
  } catch (e) {
    return null;
  }
}

function main() {
  var ctx = Java.use("android.app.ActivityThread")
    .currentApplication()
    .getApplicationContext();
  var dir = ctx.getExternalFilesDir(null).getAbsolutePath();
  var path = dir + "/ag3_protos.jsonl";
  var f = new File(path, "w");
  console.log("[extract] writing to " + path);

  var rs = Process.enumerateRanges("rw-").filter(function (r) {
    return !r.file && r.size <= MAX_RANGE;
  });
  var n = 0,
    seen = {};
  for (var i = 0; i < rs.length; i++) {
    var base = rs[i].base,
      end = base.add(rs[i].size),
      cur = base;
    while (cur.compare(end.sub(64)) < 0) {
      try {
        if (u8(cur.add(5)) === GCT_PROTO) {
          var key = cur.toString();
          if (!seen[key]) {
            var info = parseProto(cur);
            if (info) {
              seen[key] = 1;
              f.write(JSON.stringify(info) + "\n");
              n++;
            }
          }
        }
      } catch (e) {}
      cur = cur.add(4);
    }
    if ((i & 63) === 0)
      console.log("[extract] range " + i + "/" + rs.length + "  protos=" + n);
  }
  f.flush();
  f.close();
  console.log("\n[extract] DONE - " + n + " protos written to " + path);
  console.log("[extract] pull: adb pull " + path);
}

setTimeout(function () {
  try {
    main();
  } catch (e) {
    console.log("[extract] error: " + e + "\n" + e.stack);
  }
}, 400);
