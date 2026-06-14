// Partial LuaJIT-variant disassembler using the recovered opcode map.
// Inlines kgc constants (string/proto/number) referenced by each instruction.
const fs = require("fs");
const protos = fs
  .readFileSync("./ag3_protos.jsonl", "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l))
  .filter((p) => p.sizebc);

// op -> [name, fmt]  fmt: AD, ABC, JMP, RET, FUNC
const MAP = {
  0x65: ["FUNCF", "FUNC"],
  0x68: ["FUNCV", "FUNC"],
  0x30: ["RET0", "RET"],
  0x31: ["RET1", "RET"],
  0x29: ["RET", "RET"],
  0x2f: ["RETM", "RET"],
  0x64: ["JMP", "JMP"],
  0x41: ["UGET", "AD_uv"],
  0x48: ["MOV", "AD_reg"],
  0x51: ["TGETS", "ABC_cstr"],
  0x4e: ["GGET", "AD_str"],
  0x02: ["KSTR", "AD_str"],
  0x0e: ["KSTR/GGET", "AD_str"],
  0x4f: ["KSTR?", "AD_str"],
  0x04: ["KSHORT", "AD_lit"],
  0x10: ["KSHORT", "AD_lit"],
  0x27: ["CALL", "ABC_call"],
  0x59: ["FORI", "LOOP"],
  0x5b: ["FORL", "LOOP"],
  0x5e: ["ITERL", "LOOP"],
  0x2a: ["ITERC", "ABC_call"],
  0x61: ["LOOP", "LOOP"],
  0x52: ["TGETV", "TGETV"],
  0x56: ["TSETV", "TSETV"],
  0x50: ["TGETB", "TGETB"],
  0x54: ["TSETB", "TSETB"],
  0x26: ["TSETS", "TSETS"],
  0x32: ["ADDVV", "ARITH+"],
  0x33: ["SUBVV", "ARITH-"],
  0x34: ["MULVV", "ARITH*"],
  0x35: ["DIVVV", "ARITH/"],
  0x36: ["MODVV", "ARITH%"],
};
// comparison/test cluster (always precede JMP)
[
  0x1f, 0x23, 0x22, 0x1b, 0x1a, 0x1e, 0x1d, 0x1c, 0x17, 0x09, 0x0b, 0x15, 0x19,
  0x18, 0x20, 0x08, 0x16, 0x14, 0x21, 0x0a,
].forEach((op) => {
  if (!MAP[op]) MAP[op] = ["CMP_" + op.toString(16), "CMP"];
});

function kref(p, idx, kind) {
  // describe a kgc reference
  if (idx == null || idx < 0 || idx >= p.kgc.length) return null;
  const k = p.kgc[idx];
  if (k.t === "s") return JSON.stringify(k.v);
  if (k.t === "p") return "<proto " + k.a + ">";
  return "<" + k.t + ">";
}

function disasm(p) {
  const b = Buffer.from(p.bc, "hex");
  const out = [];
  out.push(
    `; ${p.name}  np=${p.np} fs=${p.fs} uv=${p.uv} flags=0x${p.flags.toString(16)} sizebc=${p.sizebc} kgc=${p.sizekgc} kn=${p.sizekn}  @${p.addr}`,
  );
  for (let i = 0, pc = 0; i + 4 <= b.length; i += 4, pc++) {
    const op = b[i],
      A = b[i + 1],
      C = b[i + 2],
      B = b[i + 3],
      D = b[i + 2] | (b[i + 3] << 8);
    const m = MAP[op],
      name = m ? m[0] : "OP_" + op.toString(16).padStart(2, "0"),
      fmt = m ? m[1] : "";
    let ops,
      note = "";
    if (fmt === "FUNC") ops = `fs=${A}`;
    else if (fmt === "RET") ops = `base=${A} n=${D - 1}`;
    else if (fmt === "JMP") ops = `=> ${pc + 1 + (D - 0x8000)}`;
    else if (fmt === "AD_uv") ops = `r${A} = uv${D}`;
    else if (fmt === "AD_reg") ops = `r${A} = r${D}`;
    else if (fmt === "AD_str") {
      ops = `r${A} = ${kref(p, D) || "k" + D}`;
    } else if (fmt === "ABC_cstr") {
      ops = `r${A} = r${B}[${kref(p, C) || "k" + C}]`;
    } else if (fmt === "AD_lit")
      ops = `r${A} = ${D > 0x7fff ? D - 0x10000 : D}`;
    else if (fmt === "LOOP") ops = `base=${A} => ${pc + 1 + (D - 0x8000)}`;
    else if (fmt === "TGETV") ops = `r${A} = r${B}[r${C}]`;
    else if (fmt === "TSETV") ops = `r${B}[r${C}] = r${A}`;
    else if (fmt === "TGETB") ops = `r${A} = r${B}[${C}]`;
    else if (fmt === "TSETB") ops = `r${B}[${C}] = r${A}`;
    else if (fmt === "TSETS") ops = `r${B}[${kref(p, C) || "k" + C}] = r${A}`;
    else if (fmt && fmt.startsWith("ARITH"))
      ops = `r${A} = r${B} ${fmt[5]} r${C}`;
    else if (fmt === "ABC_call")
      ops = `r${A}..r${A + B - 2} = r${A}(r${A + 1}..r${A + C - 1})`;
    else if (fmt === "CMP") ops = `r${A} ? ${kref(p, D) || "r" + D}`;
    else {
      ops = `A=${A} B=${B} C=${C} D=${D}`;
    }
    // always annotate any string/proto constants this instruction might reference
    const refs = [];
    const ks = kref(p, D);
    if (ks && fmt !== "AD_str" && fmt !== "ABC_cstr" && fmt !== "CMP")
      refs.push("D->" + ks);
    const kc = kref(p, C);
    if (kc && fmt !== "ABC_cstr") refs.push("C->" + kc);
    if (refs.length) note = "   ; " + refs.join(" ");
    out.push(`  ${String(pc).padStart(3)}: ${name.padEnd(10)} ${ops}${note}`);
  }
  return out.join("\n");
}

const arg = process.argv[2];
if (arg === "find") {
  // find protos referencing a string
  const needle = process.argv[3];
  protos.forEach((p, idx) => {
    if (p.kgc.some((k) => k.t === "s" && k.v && k.v.includes(needle)))
      console.log(
        `#${idx} ${p.name} @${p.addr}  strings: ` +
          p.kgc
            .filter((k) => k.t === "s")
            .map((k) => k.v)
            .slice(0, 10)
            .join(" | "),
      );
  });
} else if (arg === "all") {
  // dump every proto to a file
  fs.writeFileSync(
    "ag3_disasm.txt",
    protos.map((p, i) => "### #" + i + "\n" + disasm(p)).join("\n\n"),
  );
  console.log("wrote ag3_disasm.txt (" + protos.length + " protos)");
} else if (arg !== undefined) {
  // disasm proto by index
  console.log(disasm(protos[+arg]));
} else {
  // default: first 2 protos
  console.log(disasm(protos[0]));
  console.log("\n" + disasm(protos[1]));
}
