import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import {
  decodeE,
  encodeE,
  decodeTag,
  encodeTag,
  decodeG,
  encodeG,
} from "./header";
import { generateDemo } from "./generator";

const [cmd, ...args] = process.argv.slice(2);

function readArg(s: string | undefined): string {
  if (s === undefined) return "";
  if (s === "-") return readFileSync(0, "latin1").replace(/[\r\n]+$/, "");
  if (s.startsWith("@"))
    return readFileSync(s.slice(1), "latin1").replace(/[\r\n]+$/, "");
  return s;
}

function keyArg(s: string | undefined): Buffer {
  return s && /^[0-9a-fA-F]{64}$/.test(s)
    ? Buffer.from(s, "hex")
    : randomBytes(32);
}

function emitJson(raw: string): void {
  if (process.stdout.isTTY) {
    try {
      console.log(JSON.stringify(JSON.parse(raw), null, 2));
      return;
    } catch {
      /* fall through */
    }
  }
  process.stdout.write(raw + "\n");
}

function usage(): void {
  console.log(`usage: bun src/main.ts <command>

  decode-e   <token>            decode an -e header to its sensor JSON
  encode-e   <sensorJSON> [key32hex]   encrypt a sensor JSON into an -e header
  decode-tag <tag0> <tag1>      decode a native device-attestation tag
  encode-tag <innerJSON> [seedhex]     encrypt an inner JSON into a [tag0, tag1] pair
  decode-g   <token>            decode a -g header to its signal JSON
  encode-g   <signalJSON> [key32hex]   encrypt a signal JSON into a -g header
  generate                     mint a fresh -e header (now) and show it decodes

  Any <…JSON> / <token> arg may be given inline, as @<file>, or as - (stdin).
  decode-* write metadata to stderr and the JSON to stdout, e.g.
    bun src/main.ts decode-e "<token>" > sensor.json   # then edit and:
    bun src/main.ts encode-e @sensor.json <key32hex>`);
}

switch (cmd) {
  case "decode-e": {
    if (!args[0]) {
      usage();
      break;
    }
    const d = decodeE(readArg(args[0]));
    console.error("tag    :", d.tag);
    console.error("key32  :", d.key32.toString("hex"));
    emitJson(d.sensor.toString("latin1"));
    break;
  }
  case "encode-e": {
    if (!args[0]) {
      usage();
      break;
    }
    console.log(
      encodeE(Buffer.from(readArg(args[0]), "latin1"), keyArg(args[1])),
    );
    break;
  }
  case "decode-tag": {
    if (!args[0] || !args[1]) {
      usage();
      break;
    }
    emitJson(decodeTag(readArg(args[0]), readArg(args[1]), { raw: true }));
    break;
  }
  case "encode-tag": {
    if (!args[0]) {
      usage();
      break;
    }
    console.log(JSON.stringify(encodeTag(readArg(args[0]), keyArg(args[1]))));
    break;
  }
  case "decode-g": {
    if (!args[0]) {
      usage();
      break;
    }
    const d = decodeG(readArg(args[0]));
    console.error("version:", d.version);
    console.error("key32  :", d.key32.toString("hex"));
    emitJson(d.signal.toString("latin1"));
    break;
  }
  case "encode-g": {
    if (!args[0]) {
      usage();
      break;
    }
    console.log(
      encodeG(Buffer.from(readArg(args[0]), "latin1"), keyArg(args[1])),
    );
    break;
  }
  case "generate":
    generateDemo();
    break;
  default:
    usage();
}
