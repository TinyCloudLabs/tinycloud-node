// The recomputation layers on their own, below the message signatures.
import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { concat, domain, sha256, taggedHash, u8, unhex } from "./bytes.ts";
import { verifyCeremony } from "./checks.ts";
import { V2, load } from "./cli.ts";
import { checkKeyGeneration } from "./dkg.ts";
import { buildDirect, decodeHeader, openSlots } from "./escrow.ts";
import { decodeCertificate } from "./protocol.ts";
import { VECK_BYTES } from "./ring.ts";

describe("key generation", () => {
  const doc = load(join(V2, "dkg-genesis-v2.json")) as any;
  const owner = { did: doc.owner.did, vk: unhex(doc.owner.mldsa65_vk) };
  const ref = verifyCeremony(doc.ceremony, owner, null);
  const seeds = doc.ceremony.ceremony_fixture_seeds.map((s: string) => unhex(s));
  const at = (round: number, member: number, edit: (p: Uint8Array) => void) => {
    const rounds = ref.envelopes.map((r) => r.map((e) => ({ ...e, payload: e.payload.slice() })));
    edit(rounds[round - 1]![member - 1]!.payload);
    return rounds;
  };
  const run = (rounds: typeof ref.envelopes, cert = ref.cert.body) =>
    checkKeyGeneration(ref.digest, ref.statement, rounds, seeds, cert);
  const firstReveal = (p: Uint8Array) => p.subarray(5, 5 + VECK_BYTES);

  test("the committed ceremony recomputes", () => run(ref.envelopes));

  const cases: [string, number, number, (p: Uint8Array) => void, string][] = [
    ["matrix seed", 2, 1, (p) => (p[2]! ^= 1), "matrix seed opening"],
    ["epoch key", 1, 2, (p) => (p[40]! ^= 1), "certificate epoch key"],
    ["public vector", 4, 1, (p) => (firstReveal(p)[0]! ^= 1), "t_U opening"],
    ["audit status", 5, 3, (p) => (p[5]! ^= 1), "round 5 audit status"],
  ];
  for (const [what, round, member, edit, message] of cases) {
    test(`a changed ${what} is refused`, () => {
      expect(() => run(at(round, member, edit))).toThrow(message);
    });
  }

  test("a consistently re-committed public vector fails the sealed dealing", () => {
    const rounds = at(4, 1, (p) => (firstReveal(p)[0]! ^= 1));
    const mask = ref.cert.body.subsetHashes[0]![0];
    const packed = firstReveal(rounds[3]![0]!.payload);
    rounds[2]![0]!.payload.set(taggedHash(domain("DKG-TU-COMMIT"), ref.digest, u8(mask), packed), 4);
    const subsetHashes = ref.cert.body.subsetHashes.map(
      ([m, h]) => [m, m === mask ? sha256(packed) : h] as [number, Uint8Array],
    );
    expect(() => run(rounds, { ...ref.cert.body, subsetHashes })).toThrow();
  });
});

test("slots open only for the member they name", () => {
  const d = (load(join(V2, "xwing-hpke.json")) as any).direct_envelope;
  const cert = decodeCertificate(unhex(d.certificate.body));
  const id = unhex(d.identity);
  const e = buildDirect(cert, id, unhex(d.sigma), unhex(d.unwrapped_hex));
  expect(concat(e.header, e.slots, u8(0))).toEqual(e.encoded);
  const header = decodeHeader(e.header, cert);
  const [one, two] = d.epoch_fixture_seeds.map((s: string) => unhex(s));
  expect(openSlots(cert, id, header, e.slots, 1, one!).length).toBe(2);
  expect(() => openSlots(cert, id, header, e.slots, 1, two!)).toThrow();
  expect(() => openSlots(cert, concat(id, u8(0)), header, e.slots, 1, one!)).toThrow("subset commitment opening");
});
