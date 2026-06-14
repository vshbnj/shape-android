"use strict";

var MAX_RANGE = 48 * 1024 * 1024;
var GCT_PROTO = 0x07,
  GCT_STR = 0x04; // gct = ~itype (small positive): str=~LJ_TSTR=4, proto=~LJ_TPROTO=7
var u32 = function (p) {
  return Memory.readU32(p);
};
var u8 = function (p) {
  return Memory.readU8(p);
};

function readGCstr(base) {
  try {
    if (u8(base.add(5)) !== GCT_STR) return null;
    var len = u32(base.add(12));
    if (len > 4096) return null;
    return Memory.readUtf8String(base.add(16), len);
  } catch (e) {
    return null;
  }
}

function ranges() {
  var out = [];
  Process.enumerateRanges("rw-").forEach(function (r) {
    if (r.size <= MAX_RANGE && !r.file) out.push(r);
  });
  return out;
}

function looksLikeProto(p) {
  try {
    if (u8(p.add(5)) !== GCT_PROTO) return null;
    var numparams = u8(p.add(6)),
      framesize = u8(p.add(7));
    var sizebc = u32(p.add(8)),
      sizekgc = u32(p.add(24)),
      sizekn = u32(p.add(28));
    var sizeuv = u8(p.add(36)),
      flags = u8(p.add(37));
    if (sizebc < 1 || sizebc > 200000) return null;
    if (numparams > 200 || framesize > 250 || sizeuv > 200) return null;
    if (sizekgc > 100000 || sizekn > 100000) return null;
    var cn = ptr(u32(p.add(40)));
    var name = readGCstr(cn); // strong validator
    if (name === null) return null;
    return {
      p: p,
      numparams: numparams,
      framesize: framesize,
      sizebc: sizebc,
      sizekgc: sizekgc,
      sizekn: sizekn,
      sizeuv: sizeuv,
      flags: flags,
      firstline: u32(p.add(44)),
      name: name,
    };
  } catch (e) {
    return null;
  }
}

function ops(p, sizebc, n) {
  var bc = p.add(64),
    out = [];
  var k = Math.min(sizebc, n);
  for (var i = 0; i < k; i++) {
    try {
      out.push(u8(bc.add(i * 4)));
    } catch (e) {
      break;
    }
  }
  return out
    .map(function (x) {
      return ("0" + x.toString(16)).slice(-2);
    })
    .join(" ");
}

function hex(p, n) {
  try {
    return Array.prototype.map
      .call(new Uint8Array(Memory.readByteArray(p, n)), function (b) {
        return ("0" + b.toString(16)).slice(-2);
      })
      .join(" ");
  } catch (e) {
    return "(unread)";
  }
}

function main() {
  var rs = ranges();
  console.log(
    "[protos] scanning " +
      rs.length +
      " RW anon ranges for GCproto (gct=0xF8)...",
  );
  var protos = [],
    shownRaw = 0;
  for (var i = 0; i < rs.length; i++) {
    var base = rs[i].base,
      end = base.add(rs[i].size);
    var cur = base;
    while (cur.compare(end.sub(64)) < 0) {
      try {
        if (u8(cur.add(5)) === GCT_PROTO) {
          var info = looksLikeProto(cur);
          if (info) {
            protos.push(info);
            if (shownRaw < 3) {
              console.log("\n--- RAW proto @ " + cur + " (verify layout) ---");
              console.log("  struct[0:64]: " + hex(cur, 64));
              console.log("  bc[0:32]    : " + hex(cur.add(64), 32));
              shownRaw++;
            }
          }
        }
      } catch (e) {}
      cur = cur.add(4);
    }
    if ((i & 31) === 0)
      console.log(
        "[protos] range " + i + "/" + rs.length + "  found=" + protos.length,
      );
  }

  console.log("\n===== " + protos.length + " GCproto candidates =====");
  console.log(
    "addr        sizebc  np fs uv  kgc  kn  flags firstln  chunkname            bc[0..9]",
  );
  protos.sort(function (a, b) {
    return a.name < b.name ? -1 : 1;
  });
  protos.forEach(function (x) {
    console.log(
      x.p +
        "  " +
        String(x.sizebc).padStart(6) +
        "  " +
        String(x.numparams).padStart(2) +
        " " +
        String(x.framesize).padStart(2) +
        " " +
        String(x.sizeuv).padStart(2) +
        "  " +
        String(x.sizekgc).padStart(4) +
        " " +
        String(x.sizekn).padStart(3) +
        "  0x" +
        x.flags.toString(16) +
        "   " +
        String(x.firstline).padStart(6) +
        "  " +
        String(x.name).slice(0, 20).padEnd(20) +
        " [" +
        ops(x.p, x.sizebc, 10) +
        "]",
    );
  });
  console.log(
    "\n[protos] done. " + protos.length + " protos. Distinct chunknames:",
  );
  var names = {};
  protos.forEach(function (x) {
    names[x.name] = (names[x.name] || 0) + 1;
  });
  Object.keys(names)
    .sort()
    .forEach(function (k) {
      console.log("  " + names[k] + "x  " + k);
    });
}

setTimeout(function () {
  try {
    main();
  } catch (e) {
    console.log("[protos] error: " + e + "\n" + e.stack);
  }
}, 400);
