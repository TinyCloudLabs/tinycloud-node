// Version-two structures from SPEC.md §2–§10, decoded independently of the crate.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  Reader,
  check,
  concat,
  domain,
  equal,
  lp,
  sha256,
  taggedHash,
  u8,
  u16,
} from "./bytes.ts";

export const PK_LEN = 1952;
export const SIG_LEN = 3309;
export const XWING_PK_LEN = 1216;
export const VERSION = 2;
export const OWNER_CONTEXT = new TextEncoder().encode("owner");

export const ADMISSIBLE_SHAPES: readonly [number, number][] = [
  [2, 3],
  [2, 4],
  [3, 4],
  [2, 5],
  [3, 5],
  [2, 6],
  [3, 6],
];

export function admissible(t: number, n: number): boolean {
  return ADMISSIBLE_SHAPES.some(([a, b]) => a === t && b === n);
}

/** Unmodified FIPS 204 ML-DSA-65 verification (`@noble/post-quantum`). */
export function mldsaVerify(pk: Uint8Array, msg: Uint8Array, ctx: Uint8Array, sig: Uint8Array): boolean {
  if (pk.length !== PK_LEN || sig.length !== SIG_LEN || ctx.length > 255) return false;
  try {
    return ml_dsa65.verify(sig, msg, pk, { context: ctx });
  } catch {
    return false;
  }
}

export function requireSig(pk: Uint8Array, msg: Uint8Array, ctx: Uint8Array, sig: Uint8Array, what: string): void {
  check(mldsaVerify(pk, msg, ctx, sig), `${what}: ML-DSA-65 signature rejected`);
}

// ------------------------------------------------------------- subsets

/** The 1-based member indices of a mask, ascending. */
export function members(mask: number): number[] {
  return Array.from({ length: 8 }, (_, i) => i + 1).filter((i) => (mask >> (i - 1)) & 1);
}

export function popcount(x: number): number {
  let c = 0;
  for (let v = x; v; v &= v - 1) c++;
  return c;
}

/** Every `U ⊆ {1..n}` with `|U| = n - t + 1`, ascending. */
export function subsetsFor(t: number, n: number): number[] {
  const out: number[] = [];
  for (let m = 1; m < 1 << n; m++) if (popcount(m) === n - t + 1) out.push(m);
  return out;
}

export function activeSets(t: number, n: number): number[] {
  const out: number[] = [];
  for (let m = 1; m < 1 << n; m++) if (popcount(m) === t) out.push(m);
  return out;
}

/** SPEC.md §2 balanced assignment of subsets to active members, as `[mask, owner]` by mask. */
export function partition(active: number, t: number, n: number): [number, number][] {
  check(popcount(active) === t && active < 1 << n, "active set shape");
  const order = subsetsFor(t, n).sort(
    (a, b) => popcount(a & active) - popcount(b & active) || a - b,
  );
  const loads = new Array<number>(n).fill(0);
  const out: [number, number][] = [];
  for (const mask of order) {
    let best = -1;
    for (let i = 1; i <= n; i++) {
      const bit = 1 << (i - 1);
      if (active & bit && mask & bit && (best < 0 || loads[i - 1]! < loads[best - 1]!)) best = i;
    }
    check(best > 0, "subset without active holder");
    loads[best - 1]! += 1;
    out.push([mask, best]);
  }
  return out.sort((a, b) => a[0] - b[0]);
}

// ------------------------------------------------------------- ceremony statement

export type Recipient = { index: number; node: string; vk: Uint8Array; xwingPk: Uint8Array };

export type CeremonyStatement = {
  kind: number;
  id: Uint8Array;
  network: string;
  owner: string;
  current: Uint8Array | null;
  t: number;
  n: number;
  rekey: bigint;
  epoch: bigint;
  recipients: Recipient[];
};

function optDigest(r: Reader): Uint8Array | null {
  const flag = r.u8();
  check(flag === 0 || flag === 1, "option flag");
  return flag === 1 ? r.take(32) : null;
}

export function decodeStatement(bytes: Uint8Array): CeremonyStatement {
  const r = new Reader(bytes);
  check(r.u8() === VERSION, "statement version");
  const kind = r.u8();
  check(kind >= 1 && kind <= 4, "ceremony kind");
  const id = r.take(32);
  const network = r.text(1024);
  const owner = r.text(256);
  const current = optDigest(r);
  const t = r.u16();
  const n = r.u16();
  check(admissible(t, n), "inadmissible shape");
  const rekey = r.u64();
  const epoch = r.u64();
  check(r.u16() === n, "recipient count");
  const recipients: Recipient[] = [];
  for (let i = 1; i <= n; i++) {
    const index = r.u16();
    const node = r.text(256);
    const vk = r.take(PK_LEN);
    const xwingPk = r.take(XWING_PK_LEN);
    check(index === i, "recipient order");
    const repeated = recipients.some((x) => x.node === node || equal(x.vk, vk) || equal(x.xwingPk, xwingPk));
    check(!repeated, "duplicate recipient");
    recipients.push({ index, node, vk, xwingPk });
  }
  r.finish();
  if (kind === 1) check(current === null && rekey === 0n && epoch === 0n, "genesis statement fields");
  else check(current !== null && epoch > 0n, "successor statement fields");
  return { kind, id, network, owner, current, t, n, rekey, epoch, recipients };
}

// ------------------------------------------------------------- certificate

export type CertMember = { index: number; node: string; vk: Uint8Array; epochXwingPk: Uint8Array };

export type CertificateBody = {
  bytes: Uint8Array;
  network: string;
  owner: string;
  rekey: bigint;
  epoch: bigint;
  genesisT: number;
  t: number;
  n: number;
  members: CertMember[];
  qvk: Uint8Array;
  subsetHashes: [number, Uint8Array][];
  transcript: Uint8Array;
  previous: Uint8Array | null;
  previousQvk: Uint8Array | null;
  digest: Uint8Array;
};

export function decodeCertificate(bytes: Uint8Array): CertificateBody {
  const r = new Reader(bytes);
  check(r.u8() === VERSION, "certificate version");
  const network = r.text(1024);
  const owner = r.text(256);
  const rekey = r.u64();
  const epoch = r.u64();
  const genesisT = r.u16();
  const t = r.u16();
  const n = r.u16();
  check(admissible(t, n), "inadmissible shape");
  check(r.u16() === n, "member count");
  const directory: CertMember[] = [];
  for (let i = 1; i <= n; i++) {
    const index = r.u16();
    const node = r.text(256);
    const vk = r.take(PK_LEN);
    const epochXwingPk = r.take(XWING_PK_LEN);
    check(index === i, "member order");
    check(!directory.some((m) => m.node === node || equal(m.vk, vk)), "duplicate member");
    directory.push({ index, node, vk, epochXwingPk });
  }
  const qvk = r.take(PK_LEN);
  const family = subsetsFor(t, n);
  check(r.u16() === family.length, "subset commitment count");
  const subsetHashes: [number, Uint8Array][] = [];
  for (const expected of family) {
    const mask = r.u8();
    check(mask === expected, "subset commitment order");
    subsetHashes.push([mask, r.take(32)]);
  }
  const transcript = r.take(32);
  const previous = optDigest(r);
  const flag = r.u8();
  check(flag === 0 || flag === 1, "option flag");
  const previousQvk = flag === 1 ? r.take(PK_LEN) : null;
  r.finish();
  check(genesisT >= 1 && genesisT <= 6, "genesis threshold");
  if (previous === null) {
    check(previousQvk === null && epoch === 0n && rekey === 0n && genesisT === t, "genesis lineage");
  } else {
    check(previousQvk !== null && epoch > 0n && !equal(previousQvk, qvk), "successor lineage");
  }
  const digest = taggedHash(domain("NETWORK-CERT"), bytes);
  return {
    bytes, network, owner, rekey, epoch, genesisT, t, n, members: directory, qvk, subsetHashes,
    transcript, previous, previousQvk, digest,
  };
}

export type SignedCert = {
  body: CertificateBody;
  ownerSignature: Uint8Array;
  previousQuorumSignature: Uint8Array | null;
};

/** `TH(CERT-STATEMENT, digest)`. */
export function ownerStatement(body: CertificateBody): Uint8Array {
  return taggedHash(domain("CERT-STATEMENT"), body.digest);
}

/** `TH(SUCCESSION, previous || next)`. */
export function successionPreimage(previous: Uint8Array, next: Uint8Array): Uint8Array {
  return taggedHash(domain("SUCCESSION"), previous, next);
}

/**
 * SPEC.md §7: owner signature, then the predecessor quorum signature when
 * present. A body with a predecessor and no quorum signature is a re-key.
 */
export function verifyCertificate(cert: SignedCert, ownerVk: Uint8Array, ownerDid: string): void {
  const b = cert.body;
  check(b.owner === ownerDid, "certificate owner");
  requireSig(ownerVk, ownerStatement(b), OWNER_CONTEXT, cert.ownerSignature, "certificate owner signature");
  if (cert.previousQuorumSignature) {
    check(b.previous !== null && b.previousQvk !== null, "succession without predecessor");
    requireSig(
      b.previousQvk,
      successionPreimage(b.previous, b.digest),
      domain("SUCCESSION"),
      cert.previousQuorumSignature,
      "succession signature",
    );
  } else if (b.previous !== null) {
    check(b.rekey > 0n && b.genesisT === b.t, "re-key lineage");
  }
}

/** Successor rules of SPEC.md §7 against the pinned predecessor. */
export function verifySuccessor(prev: CertificateBody, next: SignedCert): "succession" | "rekey" {
  const b = next.body;
  check(b.previous !== null && equal(b.previous, prev.digest), "predecessor digest");
  check(b.previousQvk !== null && equal(b.previousQvk, prev.qvk), "predecessor quorum key");
  check(b.epoch === prev.epoch + 1n, "successor epoch");
  check(b.network === prev.network && b.owner === prev.owner, "successor anchor");
  if (next.previousQuorumSignature === null) {
    check(b.rekey === prev.rekey + 1n, "re-key counter");
    return "rekey";
  }
  check(b.rekey === prev.rekey && b.genesisT === prev.genesisT, "succession lineage");
  return "succession";
}

// ------------------------------------------------------------- ceremony rounds

export type Statement = { bytes: Uint8Array; signature: Uint8Array };

/** Covers the ordered message bytes; every signature is verified on its own. */
export function messageListHash(messages: Statement[]): Uint8Array {
  return taggedHash(
    domain("TRANSCRIPT"),
    concat(u16(messages.length), ...messages.map((m) => lp(m.bytes))),
  );
}

export function closureBody(ceremony: Uint8Array, round: number, previous: Uint8Array, messages: Statement[]): Uint8Array {
  return concat(u8(VERSION), ceremony, u8(round), messageListHash(messages), previous);
}

export function chainTranscript(previous: Uint8Array, closure: Statement): Uint8Array {
  return taggedHash(domain("TRANSCRIPT"), concat(previous, lp(closure.bytes)));
}

export type Envelope = { ceremony: Uint8Array; round: number; cohort: number; member: number; payload: Uint8Array };

export function decodeEnvelope(bytes: Uint8Array): Envelope {
  const r = new Reader(bytes);
  check(r.u8() === VERSION, "message version");
  const ceremony = r.take(32);
  const round = r.u8();
  const cohort = r.u8();
  check(cohort === 1 || cohort === 2, "message cohort");
  const member = r.u16();
  const payload = r.lp(65_536);
  r.finish();
  return { ceremony, round, cohort, member, payload };
}

/** Escrow header digest and quorum attestation preimage (SPEC.md §10). */
export function escrowAttestation(header: Uint8Array, slots: Uint8Array): Uint8Array {
  return taggedHash(domain("ESCROW-ATTEST"), taggedHash(domain("ESCROW-HDR"), header), sha256(slots));
}
