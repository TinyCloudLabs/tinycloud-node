// Byte helpers, the SPEC.md §3 field encoding and the tagged hash domains.
import { sha256 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";

export class CheckError extends Error {}

export function fail(message: string): never {
  throw new CheckError(message);
}

export function check(condition: boolean, message: string): asserts condition {
  if (!condition) fail(message);
}

export function unhex(value: unknown, label = "hex"): Uint8Array {
  check(typeof value === "string" && /^([0-9a-f]{2})*$/.test(value), `${label}: not lowercase hex`);
  return Uint8Array.from((value.match(/../g) ?? []).map((b) => parseInt(b, 16)));
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export function u8(v: number): Uint8Array {
  return Uint8Array.of(v);
}

export function u16(v: number): Uint8Array {
  return Uint8Array.of((v >>> 8) & 0xff, v & 0xff);
}

export function u32(v: number): Uint8Array {
  return Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
}

export function u64(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}

/** `u32be(len) || bytes`. */
export function lp(bytes: Uint8Array): Uint8Array {
  return concat(u32(bytes.length), bytes);
}

/** Strict reader: every read is bounded and `finish` requires full consumption. */
export class Reader {
  private at = 0;
  constructor(private readonly bytes: Uint8Array) {}

  take(n: number): Uint8Array {
    check(this.at + n <= this.bytes.length, "truncated encoding");
    const out = this.bytes.slice(this.at, this.at + n);
    this.at += n;
    return out;
  }

  u8(): number {
    return this.take(1)[0]!;
  }

  u16(): number {
    const b = this.take(2);
    return (b[0]! << 8) | b[1]!;
  }

  u32(): number {
    const b = this.take(4);
    return ((b[0]! << 24) >>> 0) + (b[1]! << 16) + (b[2]! << 8) + b[3]!;
  }

  u64(): bigint {
    return new DataView(this.take(8).buffer).getBigUint64(0);
  }

  lp(cap: number): Uint8Array {
    const n = this.u32();
    check(n <= cap, "length prefix above cap");
    return this.take(n);
  }

  text(cap: number): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.lp(cap));
  }

  remaining(): number {
    return this.bytes.length - this.at;
  }

  finish(): void {
    check(this.at === this.bytes.length, "trailing bytes");
  }
}

/** Version-two domain tags (SPEC.md §3.1). */
export const DOMAIN_NAMES = [
  "KEY-ID-ENC",
  "KEY-CONTEXT",
  "DEALING",
  "DKG-RHO-COMMIT",
  "DKG-RHO",
  "DKG-SEED-COMMIT",
  "DKG-TU-COMMIT",
  "CEREMONY-AUTH",
  "CEREMONY-MSG",
  "ROUND-CLOSE",
  "TRANSCRIPT",
  "NETWORK-CERT",
  "CERT-STATEMENT",
  "SIGN-R1",
  "SIGN-ENV",
  "SIGN-VIEW",
  "HYPERBALL",
  "SUBSET-SEED",
  "READY",
  "ACTIVATE",
  "SUCCESSION",
  "ESCROW-FO",
  "ESCROW-V",
  "ESCROW-W",
  "ESCROW-TAG",
  "SUBSET-COMMIT",
  "ESCROW-HDR",
  "ESCROW-SLOT",
  "ESCROW-ATTEST",
  "UNWRAP-REQUEST",
  "UNWRAP-SHARE",
  "RSS-SPLIT",
  "RESHARE-SUB-COMMIT",
  "RESHARE-SLOT-FO",
] as const;

export type DomainName = (typeof DOMAIN_NAMES)[number];

export function domain(name: DomainName): Uint8Array {
  return utf8(`TC-THRESHOLD-V2-${name}`);
}

/** `SHA-256(u32be(len(tag)) || tag || parts...)`. */
export function taggedHash(tag: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
  return sha256(concat(u32(tag.length), tag, ...parts));
}

/** `SHAKE256(u32be(len(tag)) || tag || parts...)` read to `len` bytes. */
export function taggedXof(tag: Uint8Array, len: number, ...parts: Uint8Array[]): Uint8Array {
  return shake256(concat(u32(tag.length), tag, ...parts), { dkLen: len });
}

export { sha256 };

export function obj(value: unknown, label: string): Record<string, unknown> {
  check(typeof value === "object" && value !== null && !Array.isArray(value), `${label}: not an object`);
  return value as Record<string, unknown>;
}

export function arr(value: unknown, label: string): unknown[] {
  check(Array.isArray(value), `${label}: not an array`);
  return value;
}

export function num(value: unknown, label: string): number {
  check(typeof value === "number" && Number.isInteger(value), `${label}: not an integer`);
  return value;
}

export function str(value: unknown, label: string): string {
  check(typeof value === "string", `${label}: not a string`);
  return value;
}
