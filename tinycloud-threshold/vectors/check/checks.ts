// One independent check per committed `vectors/v2/` document.
import { shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
  DOMAIN_NAMES,
  Reader,
  arr,
  check,
  concat,
  domain,
  equal,
  hex,
  num,
  obj,
  str,
  taggedHash,
  taggedXof,
  u8,
  u16,
  unhex,
  utf8,
} from "./bytes.ts";
import { checkKeyGeneration } from "./dkg.ts";
import {
  type Migration,
  buildDirect,
  buildReshared,
  checkDealings,
  checkPhaseB,
  decodeHeader,
  migratedValues,
  openAll,
  recover,
} from "./escrow.ts";
import { acceptsPublicKey, decapsulates, decodeSealed, open, sealWithIkm, xwingPublicKey } from "./hpke.ts";
import { VECK_BYTES, VECL_BYTES } from "./ring.ts";
import { gaussianPairQ45, negLnU1Q60, sinCosU2Q60 } from "./fixed.ts";
import {
  ADMISSIBLE_SHAPES,
  OWNER_CONTEXT,
  PK_LEN,
  SIG_LEN,
  VERSION,
  XWING_PK_LEN,
  type CertificateBody,
  type CeremonyStatement,
  type Envelope,
  type SignedCert,
  type Statement,
  activeSets,
  chainTranscript,
  closureBody,
  decodeCertificate,
  decodeEnvelope,
  decodeStatement,
  escrowAttestation,
  members as membersOf,
  mldsaVerify,
  partition,
  requireSig,
  subsetsFor,
  verifyCertificate,
  verifySuccessor,
} from "./protocol.ts";

type Doc = Record<string, unknown>;
export type Report = { file: string; records: number };

const KIND = { Genesis: 1, Reshare: 2, Refresh: 3, Rekey: 4 } as const;

function version2(doc: Doc): void {
  check(doc.version === 2, "document version");
}

type Owner = { did: string; vk: Uint8Array };

function owner(doc: Doc): Owner {
  const o = obj(doc.owner, "owner");
  check(str(o.context, "owner.context") === "owner", "owner context");
  return { did: str(o.did, "owner.did"), vk: unhex(o.mldsa65_vk, "owner.mldsa65_vk") };
}

const CONTEXTS: Record<string, string> = {
  owner: "owner",
  ceremony_message: "TC-THRESHOLD-V2-CEREMONY-MSG",
  succession: "TC-THRESHOLD-V2-SUCCESSION",
  sign_envelope: "TC-THRESHOLD-V2-SIGN-ENV",
  escrow_attest: "TC-THRESHOLD-V2-ESCROW-ATTEST",
  reshare_deal: "TC-THRESHOLD-V2-RESHARE-DEAL",
  reshare_commit: "TC-THRESHOLD-V2-RESHARE-COMMIT",
  reshare_slots: "TC-THRESHOLD-V2-RESHARE-SLOTS",
};

function contexts(doc: Doc): void {
  const c = obj(doc.contexts, "contexts");
  check(Object.keys(c).length === Object.keys(CONTEXTS).length, "context set");
  for (const [k, v] of Object.entries(CONTEXTS)) check(c[k] === v, `context ${k}`);
}

function statement(value: unknown, label: string): Statement {
  const s = obj(value, label);
  return { bytes: unhex(s.bytes, `${label}.bytes`), signature: unhex(s.signature, `${label}.signature`) };
}

function signedCert(value: unknown, label: string): SignedCert {
  const c = obj(value, label);
  const body = decodeCertificate(unhex(c.body, `${label}.body`));
  check(equal(body.digest, unhex(c.digest, `${label}.digest`)), `${label}: digest`);
  const pqs = c.previous_quorum_signature;
  return {
    body,
    ownerSignature: unhex(c.owner_signature, `${label}.owner_signature`),
    previousQuorumSignature: pqs === null ? null : unhex(pqs, `${label}.previous_quorum_signature`),
  };
}

// ------------------------------------------------------------- KATs

export function checkAcvp(doc: Doc): number {
  version2(doc);
  let n = 0;
  for (const [i, raw] of arr(doc.keygen, "keygen").entries()) {
    const k = obj(raw, `keygen[${i}]`);
    const { publicKey } = ml_dsa65.keygen(unhex(k.fixture_seed));
    check(equal(publicKey, unhex(k.pk)), `keygen tcId ${k.tcId}`);
    n++;
  }
  for (const [i, raw] of arr(doc.sigver, "sigver").entries()) {
    const s = obj(raw, `sigver[${i}]`);
    const ok = mldsaVerify(unhex(s.pk), unhex(s.message), unhex(s.context), unhex(s.signature));
    check(ok === s.testPassed, `sigver tcId ${s.tcId}`);
    n++;
  }
  return n;
}

export function checkXwing(doc: Doc): number {
  version2(doc);
  let n = 0;
  for (const [i, raw] of arr(doc.xwing, "xwing").entries()) {
    const x = obj(raw, `xwing[${i}]`);
    const kp = ml_kem768_x25519.keygen(unhex(x.fixture_seed));
    check(equal(kp.publicKey, unhex(x.pk)), `xwing[${i}] public key`);
    const enc = ml_kem768_x25519.encapsulate(kp.publicKey, unhex(x.eseed));
    check(equal(enc.cipherText, unhex(x.ct)), `xwing[${i}] ciphertext`);
    check(equal(enc.sharedSecret, unhex(x.ss)), `xwing[${i}] shared secret`);
    check(equal(ml_kem768_x25519.decapsulate(enc.cipherText, kp.secretKey), unhex(x.ss)), `xwing[${i}] decapsulation`);
    n++;
  }
  for (const [i, raw] of arr(doc.public_keys, "public_keys").entries()) {
    const k = obj(raw, `public_keys[${i}]`);
    const pk = unhex(k.pk);
    check(equal(xwingPublicKey(unhex(k.fixture_seed)), pk) && acceptsPublicKey(pk), `public_keys[${i}]`);
    n++;
  }
  for (const [i, raw] of arr(doc.sealed, "sealed").entries()) {
    const s = obj(raw, `sealed[${i}]`);
    const seed = unhex(s.fixture_seed);
    const [info, aad, message] = [unhex(s.info), unhex(s.aad), unhex(s.message)];
    const sealed = unhex(s.sealed);
    check(equal(sealWithIkm(xwingPublicKey(seed), info, aad, message, unhex(s.ikm)), sealed), `sealed[${i}] bytes`);
    check(equal(open(seed, info, aad, decodeSealed(sealed)), message), `sealed[${i}] opening`);
    n++;
  }
  const refusedKeys = arr(doc.refused_public_keys, "refused_public_keys").map((raw) => obj(raw, "refused_public_keys"));
  check(refusedKeys.map((k) => k.case).join(",") === REFUSED_KEYS.join(","), "refused key cases");
  for (const [i, k] of refusedKeys.entries()) {
    const pk = unhex(k.pk);
    check(pk.length === XWING_PK_LEN && !acceptsPublicKey(pk), `refused_public_keys[${i}]`);
    n++;
  }
  const refusedEnc = arr(doc.refused_encapsulations, "refused_encapsulations");
  check(refusedEnc.length === 7, "refused encapsulation cases");
  for (const [i, raw] of refusedEnc.entries()) {
    const r = obj(raw, `refused_encapsulations[${i}]`);
    check(r.case === "x25519-small-order", "refused encapsulation case");
    const sealed = decodeSealed(unhex(r.sealed));
    check(!decapsulates(unhex(r.fixture_seed), sealed), `refused_encapsulations[${i}]`);
    n++;
  }
  checkDirectEnvelope(obj(doc.direct_envelope, "direct_envelope"));
  return n + 1;
}

const REFUSED_KEYS = [
  ...new Array<string>(7).fill("x25519-small-order"),
  "mlkem-first-coefficient-q",
  "mlkem-last-coefficient-4095",
];

/** The fixed-randomness direct envelope, rebuilt byte for byte and then opened. */
function checkDirectEnvelope(d: Doc): void {
  const cert = signedCert(d.certificate, "direct_envelope.certificate").body;
  const id = unhex(d.identity);
  const [sigma, dataKey] = [unhex(d.sigma), unhex(d.unwrapped_hex)];
  const e = envelopeParts(d.envelope, "direct_envelope.envelope");
  const built = buildDirect(cert, id, sigma, dataKey);
  check(equal(built.header, e.header), "direct header");
  check(equal(built.slots, e.slots), "direct slots");
  check(equal(built.encoded, e.encoded), "direct envelope");
  const header = decodeHeader(e.header, cert);
  const opened = recover(cert, id, header, openAll(cert, id, header, e.slots, seeds(d.epoch_fixture_seeds)));
  check(equal(opened.sigma, sigma) && equal(opened.dataKey, dataKey), "direct envelope opening");
}

function seeds(value: unknown): Uint8Array[] {
  return arr(value, "fixture seeds").map((s) => unhex(s));
}

// ------------------------------------------------------------- primitives

export function checkPrimitives(doc: Doc): number {
  version2(doc);
  let n = 0;
  const tagged = arr(doc.tagged_hash, "tagged_hash");
  check(tagged.length === DOMAIN_NAMES.length, "domain count");
  for (const [i, raw] of tagged.entries()) {
    const t = obj(raw, "tagged_hash");
    const name = DOMAIN_NAMES[i]!;
    check(t.domain === `TC-THRESHOLD-V2-${name}`, `domain ${i}`);
    check(equal(taggedHash(domain(name), unhex(t.message)), unhex(t.digest)), `tagged hash ${name}`);
    n++;
  }
  for (const raw of arr(doc.shake256, "shake256")) {
    const s = obj(raw, "shake256");
    const parts = arr(s.parts, "parts").map((p) => unhex(p));
    const out = unhex(s.output);
    check(equal(taggedXof(utf8(str(s.domain, "domain")), out.length, ...parts), out), "tagged SHAKE256");
    n++;
  }
  for (const raw of arr(doc.mldsa65_member, "mldsa65_member")) {
    const m = obj(raw, "mldsa65_member");
    const { publicKey } = ml_dsa65.keygen(unhex(m.fixture_seed));
    check(equal(publicKey, unhex(m.mldsa65_vk)), "member key from seed");
    requireSig(publicKey, unhex(m.message), unhex(m.context), unhex(m.signature), "member signature");
    n++;
  }
  for (const raw of arr(doc.xwing, "xwing")) {
    const x = obj(raw, "xwing");
    check(equal(ml_kem768_x25519.keygen(unhex(x.fixture_seed)).publicKey, unhex(x.xwing_pk)), "X-Wing key from seed");
    n++;
  }
  for (const raw of arr(doc.fixed_point, "fixed_point")) {
    const f = obj(raw, "fixed_point");
    const u1 = BigInt(str(f.u1, "u1"));
    const u2 = BigInt(str(f.u2, "u2"));
    check(negLnU1Q60(u1).toString() === f.neg_ln_q60, `neg_ln(${u1})`);
    const [cos, sin] = sinCosU2Q60(u2);
    check(cos.toString() === f.cos_q60 && sin.toString() === f.sin_q60, `sincos(${u2})`);
    const [g0, g1] = gaussianPairQ45(u1, u2);
    check(g0.toString() === f.g0_q45 && g1.toString() === f.g1_q45, `gaussian(${u1}, ${u2})`);
    n++;
  }
  const shapes = arr(doc.shapes, "shapes");
  check(shapes.length === ADMISSIBLE_SHAPES.length, "shape count");
  for (const [i, raw] of shapes.entries()) {
    const s = obj(raw, "shape");
    const [t, nn] = ADMISSIBLE_SHAPES[i]!;
    check(s.t === t && s.n === nn, `shape ${i}`);
    check(JSON.stringify(s.subsets) === JSON.stringify(subsetsFor(t, nn)), `subsets ${t}-of-${nn}`);
    const sets = arr(s.active_sets, "active_sets");
    check(JSON.stringify(sets.map((a) => obj(a, "active").active)) === JSON.stringify(activeSets(t, nn)), "active sets");
    for (const a of sets) {
      const o = obj(a, "active");
      const active = num(o.active, "active");
      check(JSON.stringify(o.assignment) === JSON.stringify(partition(active, t, nn)), `partition ${t}-of-${nn} ${active}`);
      n++;
    }
  }
  return n;
}

// ------------------------------------------------------------- certificates

export function checkCertCore(doc: Doc): number {
  version2(doc);
  contexts(doc);
  const o = owner(doc);
  const certs = arr(doc.certificates, "certificates").map((c, i) => {
    const sc = signedCert(c, `certificates[${i}]`);
    verifyCertificate(sc, o.vk, o.did);
    return { label: str(obj(c, "cert").label, "label"), sc };
  });
  check(certs.map((c) => c.label).join(",") === "genesis,reshare,rekey,refresh", "certificate order");
  check(certs[0]!.sc.body.previous === null, "genesis has no predecessor");
  const expected = ["", "succession", "rekey", "succession"];
  for (let i = 1; i < certs.length; i++) {
    const kind = verifySuccessor(certs[i - 1]!.sc.body, certs[i]!.sc);
    check(kind === expected[i], `lineage ${certs[i]!.label}`);
  }
  const refresh = certs[3]!.sc.body;
  const rekeyed = certs[2]!.sc.body;
  check(refresh.t === rekeyed.t && refresh.n === rekeyed.n, "refresh keeps the shape");
  for (const raw of arr(doc.tampered, "tampered")) {
    const t = obj(raw, "tampered");
    const body = decodeCertificate(unhex(t.body));
    const sc = { body, ownerSignature: unhex(t.owner_signature), previousQuorumSignature: null };
    let rejected = false;
    try {
      verifyCertificate(sc, o.vk, o.did);
    } catch {
      rejected = true;
    }
    check(rejected, "tampered certificate accepted");
  }
  return certs.length + arr(doc.tampered, "tampered").length;
}

// ------------------------------------------------------------- key ceremonies

type CeremonyResult = {
  digest: Uint8Array;
  statement: CeremonyStatement;
  cert: SignedCert;
  messages: number;
  transcripts: Uint8Array[];
  rounds: Statement[][];
  envelopes: Envelope[][];
};

/** SPEC.md §6: authorization, every closure and member signature, transcript chain and certificate binding. */
export function verifyCeremony(raw: unknown, o: Owner, previous: CertificateBody | null): CeremonyResult {
  const c = obj(raw, "ceremony");
  const auth = statement(c.authorization, "authorization");
  const st = decodeStatement(auth.bytes);
  const digest = taggedHash(domain("CEREMONY-AUTH"), auth.bytes);
  check(equal(digest, unhex(c.ceremony_digest)), "ceremony digest");
  requireSig(o.vk, digest, OWNER_CONTEXT, auth.signature, "ceremony authorization");
  check(st.owner === o.did, "ceremony owner");
  check(st.kind === KIND[str(c.kind, "kind") as keyof typeof KIND], "ceremony kind");
  if (previous === null) {
    check(st.kind === KIND.Genesis, "genesis kind");
  } else {
    check(st.current !== null && equal(st.current, previous.digest), "pinned predecessor");
    check(st.epoch === previous.epoch + 1n, "ceremony epoch");
    check(st.rekey === previous.rekey + (st.kind === KIND.Rekey ? 1n : 0n), "ceremony re-key counter");
    check(st.network === previous.network, "ceremony network");
  }
  let transcript = digest;
  const transcripts = [transcript];
  const rounds: Statement[][] = [];
  const envelopes: Envelope[][] = [];
  let messages = 0;
  for (const [i, rr] of arr(c.rounds, "rounds").entries()) {
    const r = obj(rr, "round");
    const round = num(r.round, "round");
    check(round === i + 1, "round order");
    const closure = statement(r.closure, "closure");
    const msgs = arr(r.messages, "messages").map((m) => statement(m, "message"));
    check(equal(closure.bytes, closureBody(digest, round, transcript, msgs)), `round ${round} closure body`);
    requireSig(o.vk, taggedHash(domain("ROUND-CLOSE"), closure.bytes), OWNER_CONTEXT, closure.signature, `round ${round} closure`);
    const decoded: Envelope[] = [];
    for (const m of msgs) {
      const env = decodeEnvelope(m.bytes);
      check(equal(env.ceremony, digest) && env.round === round, "message binding");
      const directory = env.cohort === 1 ? st.recipients : (previous?.members ?? []);
      const signer = directory.find((d) => d.index === env.member);
      check(signer !== undefined, "message sender");
      requireSig(
        signer.vk,
        taggedHash(domain("CEREMONY-MSG"), m.bytes),
        domain("CEREMONY-MSG"),
        m.signature,
        `round ${round} member ${env.member}`,
      );
      decoded.push(env);
      messages++;
    }
    envelopes.push(decoded);
    transcript = chainTranscript(transcript, closure);
    transcripts.push(transcript);
    rounds.push(msgs);
  }
  check(rounds.length === 5, "five rounds");
  const cert = signedCert(c.certificate, "certificate");
  verifyCertificate(cert, o.vk, o.did);
  const b = cert.body;
  check(equal(b.transcript, transcript), "certificate transcript");
  check(b.t === st.t && b.n === st.n && b.epoch === st.epoch && b.rekey === st.rekey, "certificate shape");
  check(b.network === st.network, "certificate network");
  for (const [i, m] of b.members.entries()) {
    const r = st.recipients[i]!;
    check(m.node === r.node && equal(m.vk, r.vk), "certificate member directory");
  }
  if (previous === null) check(b.previous === null, "genesis certificate");
  else verifySuccessor(previous, cert);
  return { digest, statement: st, cert, messages, transcripts, rounds, envelopes };
}

function checkCeremony(raw: unknown, o: Owner, previous: CertificateBody | null): CeremonyResult {
  const r = verifyCeremony(raw, o, previous);
  const fixtureSeeds = seeds(obj(raw, "ceremony").ceremony_fixture_seeds);
  checkKeyGeneration(r.digest, r.statement, r.envelopes, fixtureSeeds, r.cert.body);
  return r;
}

export function checkDkgGenesis(doc: Doc): number {
  version2(doc);
  contexts(doc);
  return checkCeremony(doc.ceremony, owner(doc), null).messages;
}

export function checkDkgRekey(doc: Doc): number {
  version2(doc);
  contexts(doc);
  const o = owner(doc);
  const prev = signedCert(doc.previous_certificate, "previous_certificate");
  verifyCertificate(prev, o.vk, o.did);
  const r = checkCeremony(doc.ceremony, o, prev.body);
  check(r.cert.previousQuorumSignature === null && r.cert.body.rekey === 1n, "re-key certificate");
  check(!equal(r.cert.body.qvk, prev.body.qvk), "re-key replaces the quorum key");
  return r.messages;
}

export function checkDkgOmission(doc: Doc, genesis: Doc): number {
  version2(doc);
  check(doc.reference === "dkg-genesis-v2.json", "omission reference");
  const o = owner(genesis);
  const ref = verifyCeremony(genesis.ceremony, o, null);
  const digest = unhex(obj(genesis.ceremony, "ceremony").ceremony_digest);
  const cases = arr(doc.cases, "cases");
  check(cases.length === 15, "omission case count");
  for (const [i, raw] of cases.entries()) {
    const c = obj(raw, "case");
    const round = num(c.round, "round");
    const dropped = num(c.dropped, "dropped");
    check(round === Math.floor(i / 3) + 1 && dropped === (i % 3) + 1, "case order");
    const kept = ref.rounds[round - 1]!.filter((m) => decodeEnvelope(m.bytes).member !== dropped);
    check(kept.length === ref.rounds[round - 1]!.length - 1, "one message dropped");
    const closure = statement(c.closure, "closure");
    check(equal(closure.bytes, closureBody(digest, round, ref.transcripts[round - 1]!, kept)), `omission ${round}/${dropped} closure body`);
    requireSig(o.vk, taggedHash(domain("ROUND-CLOSE"), closure.bytes), OWNER_CONTEXT, closure.signature, "omission closure");
    const errors = arr(c.member_errors, "member_errors").map((e) => arr(e, "error"));
    check(errors.length === 3, "member error count");
    for (const [j, [who, err]] of errors.entries()) {
      check(who === j + 1, "member error order");
      check(err === (who === dropped ? "OwnMessageOmitted" : "InsufficientQualified"), `member ${who} outcome`);
    }
    check(c.verifier_error === (round === 5 ? "InsufficientQualified" : null), "verifier outcome");
  }
  return cases.length;
}

// ------------------------------------------------------------- reshare

function envelopeParts(value: unknown, label: string) {
  const e = obj(value, label);
  return { encoded: unhex(e.encoded), header: unhex(e.header), slots: unhex(e.slots) };
}

export function checkReshare(doc: Doc): number {
  version2(doc);
  contexts(doc);
  const o = owner(doc);
  const old = signedCert(doc.old_certificate, "old_certificate");
  const next = signedCert(doc.next_certificate, "next_certificate");
  verifyCertificate(old, o.vk, o.did);
  verifyCertificate(next, o.vk, o.did);
  check(verifySuccessor(old.body, next) === "succession", "reshare lineage");
  check(old.body.t === 2 && old.body.n === 3 && next.body.t === 3 && next.body.n === 4, "reshare shapes");
  const before = envelopeParts(doc.old_envelope, "old_envelope");
  const after = envelopeParts(doc.new_envelope, "new_envelope");
  const id = unhex(doc.identity);
  const dataKey = unhex(doc.unwrapped_hex);
  const oldHeader = decodeHeader(before.header, old.body);
  const newHeader = decodeHeader(after.header, next.body);
  check(oldHeader.mode === 1 && newHeader.mode === 2, "header modes");
  check(equal(before.encoded, concat(before.header, before.slots, u8(0))), "direct envelope layout");
  const sig = after.encoded.slice(after.encoded.length - SIG_LEN);
  check(equal(after.encoded, concat(after.header, after.slots, u8(1), sig)), "reshared envelope layout");
  requireSig(next.body.qvk, escrowAttestation(after.header, after.slots), domain("ESCROW-ATTEST"), sig, "escrow attestation");
  check(!mldsaVerify(old.body.qvk, escrowAttestation(after.header, after.slots), domain("ESCROW-ATTEST"), sig), "attestation bound to the successor quorum");
  const online = num(doc.online, "online");
  check(activeSets(3, 4).includes(online), "online set");
  const list = (name: string) => arr(doc[name], name).map((m) => unhex(m));
  const dealings = list("dealings");
  check(dealings.length === old.body.n, "one dealing per old member");
  const nextSeeds = seeds(doc.next_epoch_fixture_seeds);
  const oldValues = openAll(old.body, id, oldHeader, before.slots, seeds(doc.old_epoch_fixture_seeds));
  const migration: Migration = { old: old.body, next: next.body, id, oldHeader, oldValues, nextSeeds, online };
  const direct = recover(old.body, id, oldHeader, oldValues);
  check(equal(direct.dataKey, dataKey), "data key before migration");
  check(equal(buildDirect(old.body, id, direct.sigma, dataKey).encoded, before.encoded), "direct envelope");
  checkDealings(migration, dealings);
  const built = buildReshared(migration);
  check(equal(built.header, after.header), "reshared header");
  check(equal(built.slots, after.slots), "reshared slots");
  checkPhaseB(migration, after.header, list("commits"), list("slot_messages"));
  const newValues = openAll(next.body, id, newHeader, after.slots, nextSeeds);
  check(
    migratedValues(migration).every((v, i) => equal(v.s, newValues[i]!.s) && equal(v.beta, newValues[i]!.beta)),
    "migrated subset values",
  );
  check(equal(recover(next.body, id, newHeader, newValues).dataKey, dataKey), "data key after migration");
  return 2 + dealings.length + 2 * membersOf(online).length;
}

// ------------------------------------------------------------- signing

const MESSAGE_CAP = 4_194_304;

type Session = {
  active: number;
  certDigest: Uint8Array;
  qvk: Uint8Array;
  message: Uint8Array;
  context: Uint8Array;
};

/** SPEC.md §5: round payloads, commitment openings, `mu` and the signing view. */
function checkSigningRounds(envs: Uint8Array[], s: Session): void {
  const signers = membersOf(s.active);
  const tr = shake256(s.qvk, { dkLen: 64 });
  const mu = shake256(concat(tr, u8(0), u8(s.context.length), s.context, s.message), { dkLen: 64 });
  const session = envs[0]!.slice(1, 33);
  const payloads = envs.map((e, j) => {
    const r = new Reader(e.slice(0, e.length - SIG_LEN));
    check(r.u8() === VERSION && equal(r.take(32), session), "envelope session");
    check(equal(r.take(32), s.certDigest), "envelope certificate");
    check(r.u8() === Math.floor(j / signers.length) + 1, "envelope round");
    check(r.u16() === signers[j % signers.length], "envelope sender order");
    const p = new Reader(r.lp(MESSAGE_CAP));
    r.finish();
    check(p.u8() === VERSION && equal(p.take(32), session) && p.u8() === s.active, "payload header");
    return p;
  });
  const round = (k: number) => payloads.slice(k * signers.length, (k + 1) * signers.length);
  const commitments = round(0).map((p) => {
    const c = p.take(32);
    p.finish();
    return c;
  });
  for (const [i, p] of round(1).entries()) {
    check(equal(p.take(64), mu), "message representative");
    const w = readBatch(p, VECK_BYTES);
    const opened = concat(domain("SIGN-R1"), session, s.certDigest, tr, u16(signers[i]!), u8(s.active), w);
    check(equal(shake256(opened, { dkLen: 32 }), commitments[i]!), "round 1 commitment opening");
    p.finish();
  }
  const view = taggedHash(
    domain("SIGN-VIEW"), session, s.certDigest, u8(s.active), mu,
    ...commitments.flatMap((c, i) => [u16(signers[i]!), c]),
  );
  for (const p of round(2)) {
    check(equal(p.take(32), view), "signing view");
    readBatch(p, VECL_BYTES);
    p.finish();
  }
}

/** `u16 K || lp(K packed vectors)`. */
function readBatch(p: Reader, unit: number): Uint8Array {
  const k = p.u16();
  const buffer = p.lp(MESSAGE_CAP);
  check(k > 0 && buffer.length === k * unit, "batch length");
  return buffer;
}

export function checkSigning(doc: Doc): number {
  version2(doc);
  contexts(doc);
  const shapes = arr(doc.shapes, "shapes");
  check(shapes.length === ADMISSIBLE_SHAPES.length, "shape count");
  let n = 0;
  for (const [i, raw] of shapes.entries()) {
    const s = obj(raw, "shape");
    const [t, nn] = ADMISSIBLE_SHAPES[i]!;
    check(s.t === t && s.n === nn, "shape order");
    const qvk = unhex(s.quorum_vk);
    check(qvk.length === PK_LEN, "quorum key length");
    const members = arr(s.members, "members").map((m) => unhex(m));
    check(members.length === nn, "member keys");
    const certDigest = unhex(s.cert_digest);
    const sigs = arr(s.signatures, "signatures");
    const sets = activeSets(t, nn);
    check(sigs.length === 2, "two sessions per shape");
    for (const [k, rs] of sigs.entries()) {
      const g = obj(rs, "signature");
      check(g.active === (k === 0 ? sets[0] : sets[sets.length - 1]), "active set");
      requireSig(qvk, unhex(g.message), unhex(g.context), unhex(g.signature), `${t}-of-${nn} quorum signature`);
      n++;
      if (g.envelopes === undefined) continue;
      const active = num(g.active, "active");
      const envs = arr(g.envelopes, "envelopes").map((e) => unhex(e));
      check(envs.length === 3 * t, "three rounds of envelopes");
      for (const e of envs) {
        const member = (e[66]! << 8) | e[67]!;
        check(member >= 1 && member <= nn, "envelope sender");
        const body = e.slice(0, e.length - SIG_LEN);
        requireSig(members[member - 1]!, body, domain("SIGN-ENV"), e.slice(e.length - SIG_LEN), "sign envelope");
        n++;
      }
      checkSigningRounds(envs, { active, certDigest, qvk, message: unhex(g.message), context: unhex(g.context) });
    }
  }
  return n;
}

// ------------------------------------------------------------- chain

export function checkChain(doc: Doc): number {
  version2(doc);
  contexts(doc);
  const o = owner(doc);
  const gens = arr(doc.generations, "generations");
  const kinds = gens.map((g) => obj(g, "generation").kind);
  check(
    kinds.join(",") === "Genesis,Reshare,Reshare,Refresh,Rekey,Reshare,Rekey,Reshare",
    "generation kinds",
  );
  let prev: CertificateBody | null = null;
  for (const [i, raw] of gens.entries()) {
    const g = obj(raw, "generation");
    const sc = signedCert(g, `generations[${i}]`);
    verifyCertificate(sc, o.vk, o.did);
    if (prev === null) {
      check(sc.body.previous === null, "genesis generation");
    } else {
      const lineage = verifySuccessor(prev, sc);
      check(lineage === (g.kind === "Rekey" ? "rekey" : "succession"), `generation ${i} lineage`);
      if (g.kind === "Refresh") check(sc.body.t === prev.t && sc.body.n === prev.n, "refresh shape");
    }
    const q = obj(g.quorum_signature, "quorum_signature");
    requireSig(sc.body.qvk, unhex(q.message), unhex(q.context), unhex(q.signature), `generation ${i} quorum signature`);
    prev = sc.body;
  }
  return gens.length;
}

// ------------------------------------------------------------- dispatch

export const FILES = [
  "mldsa65-acvp.json",
  "xwing-hpke.json",
  "primitives-v2.json",
  "cert-core-v2.json",
  "dkg-genesis-v2.json",
  "dkg-rekey-v2.json",
  "dkg-omission-v2.json",
  "reshare-v2.json",
  "signing-v2.json",
  "chain-v2.json",
] as const;

export function checkDocument(name: string, doc: Doc, load: (name: string) => Doc): number {
  switch (name) {
    case "mldsa65-acvp.json":
      return checkAcvp(doc);
    case "xwing-hpke.json":
      return checkXwing(doc);
    case "primitives-v2.json":
      return checkPrimitives(doc);
    case "cert-core-v2.json":
      return checkCertCore(doc);
    case "dkg-genesis-v2.json":
      return checkDkgGenesis(doc);
    case "dkg-rekey-v2.json":
      return checkDkgRekey(doc);
    case "dkg-omission-v2.json":
      return checkDkgOmission(doc, load("dkg-genesis-v2.json"));
    case "reshare-v2.json":
      return checkReshare(doc);
    case "signing-v2.json":
      return checkSigning(doc);
    case "chain-v2.json":
      return checkChain(doc);
    default:
      throw new Error(`unknown document ${name}`);
  }
}

export { hex, SIG_LEN };
