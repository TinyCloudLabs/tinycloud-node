// Escrow envelopes and their migration (SPEC.md §6.2 and §10).
import {
  Reader, check, concat, domain, equal, lp, taggedHash, taggedXof, u8, u16, u64, utf8,
} from "./bytes.ts";
import { type Sealed, encodeSealed, open, readSealed, sealWithIkm } from "./hpke.ts";
import { type CertificateBody, SIG_LEN, VERSION, members, requireSig, subsetsFor } from "./protocol.ts";

export type SubsetValue = { mask: number; s: Uint8Array; beta: Uint8Array };

const DIRECT = 1;
const RESHARED = 2;

export function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  check(a.length === b.length, "operand length");
  return a.map((x, i) => x ^ b[i]!);
}

function xorAll(values: Uint8Array[]): Uint8Array {
  return values.reduce(xor);
}

function prefix(cert: CertificateBody, id: Uint8Array): Uint8Array {
  return concat(lp(utf8(cert.network)), u64(cert.rekey), lp(id));
}

export function subsetCommit(cert: CertificateBody, id: Uint8Array, v: SubsetValue): Uint8Array {
  return taggedHash(domain("SUBSET-COMMIT"), cert.digest, lp(id), u8(v.mask), v.s, v.beta);
}

/** `u8 count || count × (u8 mask || s(32) || β(32))`. */
function encodeBundle(values: SubsetValue[]): Uint8Array {
  return concat(u8(values.length), ...values.flatMap((v) => [u8(v.mask), v.s, v.beta]));
}

function decodeBundle(bytes: Uint8Array): SubsetValue[] {
  const r = new Reader(bytes);
  const out = Array.from({ length: r.u8() }, () => ({ mask: r.u8(), s: r.take(32), beta: r.take(32) }));
  r.finish();
  return out;
}

type Header = {
  bytes: Uint8Array;
  digest: Uint8Array;
  mode: number;
  v: Uint8Array;
  w: Uint8Array;
  payload: Uint8Array;
  commits: [number, Uint8Array][];
};

export function headerDigest(header: Uint8Array): Uint8Array {
  return taggedHash(domain("ESCROW-HDR"), header);
}

/** Decode a header and check it names `cert`. */
export function decodeHeader(bytes: Uint8Array, cert: CertificateBody): Header {
  const r = new Reader(bytes);
  check(r.u8() === VERSION, "header version");
  const mode = r.u8();
  check(mode === DIRECT || mode === RESHARED, "header mode");
  check(equal(r.take(32), cert.digest), "header certificate");
  check(r.u64() === cert.rekey && r.u64() === cert.epoch, "header counters");
  const [v, w, payload] = [r.take(32), r.take(32), r.take(32)];
  const commits = Array.from({ length: r.u8() }, () => [r.u8(), r.take(32)] as [number, Uint8Array]);
  r.finish();
  check(JSON.stringify(commits.map(([m]) => m)) === JSON.stringify(subsetsFor(cert.t, cert.n)), "header subsets");
  return { bytes, digest: headerDigest(bytes), mode, v, w, payload, commits };
}

function encodeHeader(
  mode: number,
  cert: CertificateBody,
  carried: [Uint8Array, Uint8Array, Uint8Array],
  commits: Uint8Array[],
): Uint8Array {
  const family = subsetsFor(cert.t, cert.n);
  return concat(
    u8(VERSION), u8(mode), cert.digest, u64(cert.rekey), u64(cert.epoch), ...carried,
    u8(family.length), ...family.flatMap((m, i) => [u8(m), commits[i]!]),
  );
}

function directInfo(cert: CertificateBody, i: number): Uint8Array {
  return concat(domain("ESCROW-SLOT"), cert.digest, u16(i));
}

function resharedInfo(cert: CertificateBody, mask: number, k: number): Uint8Array {
  return concat(domain("ESCROW-SLOT"), cert.digest, u8(mask), u16(k));
}

/** Rebuild a complete direct envelope from `σ` and the data key. */
export function buildDirect(
  cert: CertificateBody,
  id: Uint8Array,
  sigma: Uint8Array,
  dataKey: Uint8Array,
): { header: Uint8Array; slots: Uint8Array; encoded: Uint8Array } {
  const family = subsetsFor(cert.t, cert.n);
  const stream = new Reader(
    taggedXof(domain("ESCROW-FO"), 64 * (family.length + cert.n), cert.digest, lp(id), sigma, dataKey),
  );
  const values = family.map((mask) => ({ mask, s: stream.take(32), beta: stream.take(32) }));
  const s0 = xorAll(values.map((v) => v.s));
  const p = prefix(cert, id);
  const header = encodeHeader(
    DIRECT,
    cert,
    [
      xor(sigma, taggedHash(domain("ESCROW-V"), p, s0)),
      xor(dataKey, taggedHash(domain("ESCROW-W"), p, sigma)),
      taggedHash(domain("ESCROW-TAG"), p, s0, sigma, dataKey),
    ],
    values.map((v) => subsetCommit(cert, id, v)),
  );
  const aad = headerDigest(header);
  const sealed = cert.members.map((m) => {
    const bundle = encodeBundle(values.filter((v) => members(v.mask).includes(m.index)));
    return [u16(m.index), sealWithIkm(m.epochXwingPk, directInfo(cert, m.index), aad, bundle, stream.take(64))];
  });
  stream.finish();
  const slots = concat(u8(DIRECT), u16(sealed.length), ...sealed.flat());
  return { header, slots, encoded: concat(header, slots, u8(0)) };
}

/** Open member `i`'s slots and check them against the header commitments. */
export function openSlots(
  cert: CertificateBody,
  id: Uint8Array,
  header: Header,
  slots: Uint8Array,
  i: number,
  seed: Uint8Array,
): SubsetValue[] {
  const r = new Reader(slots);
  check(r.u8() === header.mode, "slot mode");
  const count = r.u16();
  const held = subsetsFor(cert.t, cert.n).filter((m) => members(m).includes(i));
  const values: SubsetValue[] = [];
  if (header.mode === DIRECT) {
    check(count === cert.n, "slot count");
    for (let k = 1; k <= count; k++) {
      check(r.u16() === k, "slot order");
      const sealed = readSealed(r);
      if (k === i) values.push(...decodeBundle(open(seed, directInfo(cert, i), header.digest, sealed)));
    }
  } else {
    const order = subsetsFor(cert.t, cert.n).flatMap((m) => members(m).map((k) => [m, k] as [number, number]));
    check(count === order.length, "slot count");
    for (const [mask, k] of order) {
      check(r.u8() === mask && r.u16() === k, "slot order");
      const sealed = readSealed(r);
      if (k === i) values.push(...decodeBundle(open(seed, resharedInfo(cert, mask, k), header.digest, sealed)));
    }
  }
  r.finish();
  check(JSON.stringify(values.map((v) => v.mask)) === JSON.stringify(held), "bundle subsets");
  for (const v of values) {
    const commit = header.commits.find(([m]) => m === v.mask)![1];
    check(equal(subsetCommit(cert, id, v), commit), "subset commitment opening");
  }
  return values;
}

/** Every subset value, from all members' slots; co-holders must agree. */
export function openAll(
  cert: CertificateBody,
  id: Uint8Array,
  header: Header,
  slots: Uint8Array,
  seeds: Uint8Array[],
): SubsetValue[] {
  check(seeds.length === cert.n, "one epoch seed per member");
  const all = seeds.flatMap((seed, i) => openSlots(cert, id, header, slots, i + 1, seed));
  return subsetsFor(cert.t, cert.n).map((mask) => {
    const held = all.filter((v) => v.mask === mask);
    check(held.length === members(mask).length, "one copy per holder");
    check(held.every((v) => equal(v.s, held[0]!.s) && equal(v.beta, held[0]!.beta)), "holders agree");
    return held[0]!;
  });
}

/** `σ` and the data key from every subset value, with the payload tag checked. */
export function recover(
  cert: CertificateBody,
  id: Uint8Array,
  header: Header,
  values: SubsetValue[],
): { sigma: Uint8Array; dataKey: Uint8Array } {
  const p = prefix(cert, id);
  const s0 = xorAll(values.map((v) => v.s));
  const sigma = xor(header.v, taggedHash(domain("ESCROW-V"), p, s0));
  const dataKey = xor(header.w, taggedHash(domain("ESCROW-W"), p, sigma));
  check(equal(taggedHash(domain("ESCROW-TAG"), p, s0, sigma, dataKey), header.payload), "payload tag");
  return { sigma, dataKey };
}

// ------------------------------------------------------------- migration

/** Deterministic pieces of one old subset value for the new family. */
function splitValue(next: CertificateBody, id: Uint8Array, v: SubsetValue): SubsetValue[] {
  const family = subsetsFor(next.t, next.n);
  const pieces = family.slice(0, -1).map((to) => {
    const out = taggedXof(domain("RSS-SPLIT"), 64, next.digest, lp(id), u8(v.mask), u8(to), v.s, v.beta);
    return { mask: to, s: out.slice(0, 32), beta: out.slice(32) };
  });
  return [
    ...pieces,
    {
      mask: family[family.length - 1]!,
      s: xorAll([v.s, ...pieces.map((p) => p.s)]),
      beta: xorAll([v.beta, ...pieces.map((p) => p.beta)]),
    },
  ];
}

/** Split off and verify the trailing member signature over `TH(context, body)`. */
function signedBody(bytes: Uint8Array, cert: CertificateBody, context: string): [Reader, number] {
  const body = bytes.slice(0, bytes.length - SIG_LEN);
  const r = new Reader(body);
  check(r.u8() === VERSION, "message version");
  const member = r.u16();
  const signer = cert.members.find((m) => m.index === member);
  check(signer !== undefined, "message sender");
  const tag = utf8(`TC-THRESHOLD-V2-${context}`);
  requireSig(signer.vk, taggedHash(tag, body), tag, bytes.slice(bytes.length - SIG_LEN), `${context} signature`);
  return [r, member];
}

export type Migration = {
  old: CertificateBody;
  next: CertificateBody;
  id: Uint8Array;
  oldHeader: Header;
  oldValues: SubsetValue[];
  nextSeeds: Uint8Array[];
  online: number;
};

/** Phase A: each dealer's pieces, commitments and sealed copies. */
export function checkDealings(m: Migration, dealings: Uint8Array[]): void {
  const family = subsetsFor(m.next.t, m.next.n);
  for (const [i, bytes] of dealings.entries()) {
    const [r, dealer] = signedBody(bytes, m.old, "RESHARE-DEAL");
    check(dealer === i + 1, "dealer order");
    check(equal(r.take(32), m.old.digest) && equal(r.take(32), m.next.digest), "dealing certificates");
    check(equal(r.take(32), m.oldHeader.digest), "dealing header");
    const held = m.oldValues.filter((v) => members(v.mask).includes(dealer));
    check(r.u16() === held.length * family.length, "dealing entries");
    for (const value of held) {
      for (const piece of splitValue(m.next, m.id, value)) {
        check(r.u8() === value.mask && r.u8() === piece.mask, "dealing order");
        const pair = concat(m.next.digest, lp(m.id), u8(value.mask), u8(piece.mask), piece.s, piece.beta);
        check(equal(r.take(32), taggedHash(domain("RESHARE-SUB-COMMIT"), pair)), "piece commitment");
        const holders = members(piece.mask);
        check(r.u8() === holders.length, "piece holders");
        for (const k of holders) {
          check(r.u16() === k, "piece holder order");
          const info = concat(domain("RESHARE-SUB-COMMIT"), m.next.digest, u8(value.mask), u8(piece.mask), u16(k));
          const opened = open(m.nextSeeds[k - 1]!, info, m.oldHeader.digest, readSealed(r));
          check(equal(opened, concat(piece.s, piece.beta)), "sealed piece");
        }
      }
    }
    r.finish();
  }
}

/** Subset values of the new cohort: the sum of every old subset's piece. */
export function migratedValues(m: Migration): SubsetValue[] {
  const split = m.oldValues.map((v) => splitValue(m.next, m.id, v));
  return subsetsFor(m.next.t, m.next.n).map((mask, j) => ({
    mask,
    s: xorAll(split.map((p) => p[j]!.s)),
    beta: xorAll(split.map((p) => p[j]!.beta)),
  }));
}

function migratedSlot(m: Migration, header: Uint8Array, v: SubsetValue, k: number): Uint8Array {
  const digest = headerDigest(header);
  const ikm = taggedXof(domain("RESHARE-SLOT-FO"), 64, digest, u8(v.mask), u16(k), v.s, v.beta);
  const pk = m.next.members[k - 1]!.epochXwingPk;
  return sealWithIkm(pk, resharedInfo(m.next, v.mask, k), digest, encodeBundle([v]), ikm);
}

/** Phase B: the header and every slot, rebuilt from the new subset values. */
export function buildReshared(m: Migration): { header: Uint8Array; slots: Uint8Array } {
  const values = migratedValues(m);
  const header = encodeHeader(
    RESHARED,
    m.next,
    [m.oldHeader.v, m.oldHeader.w, m.oldHeader.payload],
    values.map((v) => subsetCommit(m.next, m.id, v)),
  );
  const slots = values.flatMap((v) => members(v.mask).map((k) => [u8(v.mask), u16(k), migratedSlot(m, header, v, k)]));
  return { header, slots: concat(u8(RESHARED), u16(slots.length), ...slots.flat()) };
}

/** Phase B messages: one per online member, for exactly the subsets it holds. */
export function checkPhaseB(m: Migration, header: Uint8Array, commits: Uint8Array[], slotMsgs: Uint8Array[]): void {
  const values = migratedValues(m);
  const online = members(m.online);
  check(commits.length === online.length && slotMsgs.length === online.length, "one message per online member");
  for (const [i, member] of online.entries()) {
    const held = values.filter((v) => members(v.mask).includes(member));
    const [c, from] = signedBody(commits[i]!, m.next, "RESHARE-COMMIT");
    check(from === member, "commitment sender");
    check(equal(c.take(32), m.next.digest) && equal(c.take(32), m.oldHeader.digest), "commitment binding");
    check(c.u8() === held.length, "commitment count");
    for (const v of held) {
      check(c.u8() === v.mask && equal(c.take(32), subsetCommit(m.next, m.id, v)), "migrated subset commitment");
    }
    c.finish();
    const [s, sender] = signedBody(slotMsgs[i]!, m.next, "RESHARE-SLOTS");
    check(sender === member && equal(s.take(32), headerDigest(header)), "slot message binding");
    check(s.u16() === held.reduce((n, v) => n + members(v.mask).length, 0), "slot message count");
    for (const v of held) {
      for (const k of members(v.mask)) {
        check(s.u8() === v.mask && s.u16() === k, "slot message order");
        check(equal(encodeSealed(readSealed(s) as Sealed), migratedSlot(m, header, v, k)), "deterministic slot");
      }
    }
    s.finish();
  }
}
