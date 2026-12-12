// Key ceremony payloads (SPEC.md §6.1): openings, dealings and the quorum key.
import {
  Reader, check, concat, domain, equal, sha256, taggedHash, u8, u16,
} from "./bytes.ts";
import { type Sealed, open, readSealed, xwingPublicKey } from "./hpke.ts";
import {
  type CertificateBody, type CeremonyStatement, type Envelope, VERSION, XWING_PK_LEN, members, subsetsFor,
} from "./protocol.ts";
import {
  type Poly, VECK_BYTES, expandA, packVector, subsetPublic, sumVectors, unpackVector, verifyingKey,
} from "./ring.ts";

type Masked = [number, Uint8Array][];

function payload(e: Envelope, round: number): Reader {
  const r = new Reader(e.payload);
  check(r.u8() === VERSION && r.u8() === round, `round ${round} payload header`);
  return r;
}

function masked(r: Reader, len: number): Masked {
  return Array.from({ length: r.u8() }, () => [r.u8(), r.take(len)] as [number, Uint8Array]);
}

function requireMasks(items: Masked, expected: number[], what: string): void {
  check(JSON.stringify(items.map(([m]) => m)) === JSON.stringify(expected), `${what} subsets`);
}

function lookup(items: Masked, mask: number): Uint8Array {
  const found = items.find(([m]) => m === mask);
  check(found !== undefined, `subset ${mask}`);
  return found[1];
}

/**
 * Recompute a completed ceremony from its five rounds and the fixture X-Wing
 * seeds: every commitment opening, every sealed seed, `t_U = A·s1_U + s2_U`,
 * the quorum verifying key and the certificate material.
 */
export function checkKeyGeneration(
  digest: Uint8Array,
  st: CeremonyStatement,
  rounds: Envelope[][],
  seeds: Uint8Array[],
  cert: CertificateBody,
): void {
  const family = subsetsFor(st.t, st.n);
  const led = (i: number) => family.filter((m) => members(m)[0] === i);
  check(seeds.length === st.n, "one fixture seed per recipient");
  for (const [i, seed] of seeds.entries()) {
    check(equal(xwingPublicKey(seed), st.recipients[i]!.xwingPk), "recipient X-Wing key");
  }
  for (const msgs of rounds) {
    check(msgs.length === st.n && msgs.every((m, i) => m.member === i + 1), "one message per recipient, in order");
  }
  const seedCommits: Masked = [];
  const rhoCommits = rounds[0]!.map((e) => {
    const r = payload(e, 1);
    const rhoCommit = r.take(32);
    check(equal(r.take(XWING_PK_LEN), cert.members[e.member - 1]!.epochXwingPk), "certificate epoch key");
    const commits = masked(r, 32);
    r.finish();
    requireMasks(commits, led(e.member), "round 1");
    seedCommits.push(...commits);
    return rhoCommit;
  });
  const rhos = rounds[1]!.map((e, i) => {
    const r = payload(e, 2);
    const rho = r.take(32);
    r.finish();
    check(equal(taggedHash(domain("DKG-RHO-COMMIT"), digest, u16(e.member), rho), rhoCommits[i]!), "matrix seed opening");
    return rho;
  });
  const rho = taggedHash(domain("DKG-RHO"), digest, ...rhos);
  const tCommits: Masked = [];
  const dealings: { mask: number; recipient: number; sealed: Sealed }[] = [];
  for (const e of rounds[2]!) {
    const r = payload(e, 3);
    const commits = masked(r, 32);
    const own = Array.from({ length: r.u16() }, () => ({ mask: r.u8(), recipient: r.u16(), sealed: readSealed(r) }));
    r.finish();
    requireMasks(commits, led(e.member), "round 3");
    const expected = led(e.member).flatMap((m) => members(m).slice(1).map((k) => [m, k]));
    check(JSON.stringify(own.map((d) => [d.mask, d.recipient])) === JSON.stringify(expected), "round 3 recipients");
    tCommits.push(...commits);
    dealings.push(...own);
  }
  const reveals: Masked = [];
  for (const e of rounds[3]!) {
    const r = payload(e, 4);
    check(r.u8() === 0, "a completed ceremony has no complaints");
    const own = masked(r, VECK_BYTES);
    r.finish();
    requireMasks(own, led(e.member), "round 4");
    reveals.push(...own);
  }
  const aHat = expandA(rho);
  const vectors: Poly[][] = [];
  for (const [i, mask] of family.entries()) {
    const packed = lookup(reveals, mask);
    const cU = lookup(seedCommits, mask);
    const hU = lookup(tCommits, mask);
    check(equal(taggedHash(domain("DKG-TU-COMMIT"), digest, u8(mask), packed), hU), "t_U opening");
    const [, certHash] = cert.subsetHashes[i]!;
    check(equal(sha256(packed), certHash), "certificate subset hash");
    vectors.push(unpackVector(packed));
    for (const d of dealings.filter((x) => x.mask === mask)) {
      const info = concat(domain("DEALING"), digest, u8(mask), u16(d.recipient));
      const seed = open(seeds[d.recipient - 1]!, info, concat(cU, hU), d.sealed);
      check(equal(taggedHash(domain("DKG-SEED-COMMIT"), digest, u8(mask), seed), cU), "subset seed opening");
      check(equal(packVector(subsetPublic(aHat, seed)), packed), "t_U = A·s1_U + s2_U");
    }
  }
  const qvk = verifyingKey(rho, sumVectors(vectors));
  check(equal(qvk, cert.qvk), "quorum verifying key");
  for (const e of rounds[4]!) {
    const r = payload(e, 5);
    check(r.u8() === 0 && equal(r.take(32), sha256(qvk)), "round 5 audit status");
    r.finish();
  }
}
