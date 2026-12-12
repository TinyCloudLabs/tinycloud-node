import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { FILES, checkDocument } from "./checks.ts";
import { V2, load } from "./cli.ts";

const docs = new Map<string, Record<string, unknown>>();
function doc(name: string): Record<string, unknown> {
  if (!docs.has(name)) docs.set(name, load(join(V2, name)));
  return structuredClone(docs.get(name)!);
}

describe("every committed document checks", () => {
  for (const name of FILES) {
    test(name, () => {
      expect(checkDocument(name, doc(name), doc)).toBeGreaterThan(0);
    });
  }
});

/** Flip one byte of a hex field and require rejection. */
function flip(value: string, at = Math.floor(value.length / 4) * 2): string {
  const byte = parseInt(value.slice(at, at + 2), 16) ^ 0x01;
  return value.slice(0, at) + byte.toString(16).padStart(2, "0") + value.slice(at + 2);
}

type Mutation = [string, string, (d: any) => void];

const mutations: Mutation[] = [
  ["mldsa65-acvp.json", "flipped public key", (d) => (d.keygen[0].pk = flip(d.keygen[0].pk))],
  ["mldsa65-acvp.json", "inverted verdict", (d) => (d.sigver[1].testPassed = !d.sigver[1].testPassed)],
  ["xwing-hpke.json", "flipped shared secret", (d) => (d.xwing[0].ss = flip(d.xwing[0].ss, 0))],
  ["primitives-v2.json", "flipped tagged digest", (d) => (d.tagged_hash[3].digest = flip(d.tagged_hash[3].digest, 0))],
  ["primitives-v2.json", "shifted Gaussian", (d) => (d.fixed_point[5].g0_q45 = (BigInt(d.fixed_point[5].g0_q45) + 1n).toString())],
  ["primitives-v2.json", "reassigned subset", (d) => (d.shapes[0].active_sets[0].assignment[0][1] = 2)],
  ["primitives-v2.json", "flipped member signature", (d) => (d.mldsa65_member[0].signature = flip(d.mldsa65_member[0].signature))],
  ["cert-core-v2.json", "flipped owner signature", (d) => (d.certificates[0].owner_signature = flip(d.certificates[0].owner_signature))],
  ["cert-core-v2.json", "flipped succession signature", (d) => (d.certificates[1].previous_quorum_signature = flip(d.certificates[1].previous_quorum_signature))],
  ["cert-core-v2.json", "dropped succession signature", (d) => (d.certificates[1].previous_quorum_signature = null)],
  ["dkg-genesis-v2.json", "flipped member message", (d) => (d.ceremony.rounds[2].messages[1].bytes = flip(d.ceremony.rounds[2].messages[1].bytes, 200))],
  ["dkg-genesis-v2.json", "reordered messages", (d) => d.ceremony.rounds[0].messages.reverse()],
  ["dkg-genesis-v2.json", "flipped closure signature", (d) => (d.ceremony.rounds[4].closure.signature = flip(d.ceremony.rounds[4].closure.signature))],
  ["dkg-genesis-v2.json", "flipped authorization", (d) => (d.ceremony.authorization.signature = flip(d.ceremony.authorization.signature))],
  ["dkg-rekey-v2.json", "flipped certificate body", (d) => (d.ceremony.certificate.body = flip(d.ceremony.certificate.body, 40))],
  ["dkg-omission-v2.json", "swapped outcome", (d) => (d.cases[4].member_errors[0][1] = "OwnMessageOmitted")],
  ["dkg-omission-v2.json", "flipped closure", (d) => (d.cases[7].closure.bytes = flip(d.cases[7].closure.bytes, 2))],
  ["reshare-v2.json", "flipped reshared slots", (d) => (d.new_envelope.slots = flip(d.new_envelope.slots))],
  ["reshare-v2.json", "flipped attestation", (d) => (d.new_envelope.encoded = flip(d.new_envelope.encoded, d.new_envelope.encoded.length - 100))],
  ["signing-v2.json", "flipped quorum signature", (d) => (d.shapes[4].signatures[1].signature = flip(d.shapes[4].signatures[1].signature))],
  ["signing-v2.json", "flipped envelope", (d) => (d.shapes[0].signatures[0].envelopes[3] = flip(d.shapes[0].signatures[0].envelopes[3], 300))],
  ["chain-v2.json", "flipped generation signature", (d) => (d.generations[6].quorum_signature.signature = flip(d.generations[6].quorum_signature.signature))],
  ["chain-v2.json", "removed generation", (d) => d.generations.splice(3, 1)],
];

describe("corrupted documents are refused", () => {
  for (const [name, what, mutate] of mutations) {
    test(`${name}: ${what}`, () => {
      const d = doc(name);
      mutate(d);
      expect(() => checkDocument(name, d, doc)).toThrow();
    });
  }
});
