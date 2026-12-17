// RFC 9180 base mode over X-Wing, HKDF-SHA256 and ChaCha20-Poly1305 (SPEC.md §9).
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { Reader, check, concat, lp, sha256, u8, u16, utf8 } from "./bytes.ts";

export const XWING_ENC_LEN = 1120;
const KEM_ID = 0x647a;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0003;
const SUITE = concat(utf8("HPKE"), u16(KEM_ID), u16(KDF_ID), u16(AEAD_ID));
const NONE = new Uint8Array(0);

function labeledExtract(salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  return extract(sha256, concat(utf8("HPKE-v1"), SUITE, utf8(label), ikm), salt);
}

function labeledExpand(prk: Uint8Array, label: string, info: Uint8Array, len: number): Uint8Array {
  return expand(sha256, prk, concat(u16(len), utf8("HPKE-v1"), SUITE, utf8(label), info), len);
}

/** Key and nonce of sequence number zero. */
function schedule(shared: Uint8Array, info: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  const context = concat(
    u8(0),
    labeledExtract(NONE, "psk_id_hash", NONE),
    labeledExtract(NONE, "info_hash", info),
  );
  const prk = labeledExtract(shared, "secret", NONE);
  return {
    key: labeledExpand(prk, "key", context, 32),
    nonce: labeledExpand(prk, "base_nonce", context, 12),
  };
}

export type Sealed = { enc: Uint8Array; ciphertext: Uint8Array };

/** `02 || enc(1120) || lp(ciphertext)`. */
export function readSealed(r: Reader): Sealed {
  check(r.u8() === 2, "sealed version");
  const enc = r.take(XWING_ENC_LEN);
  const ciphertext = r.lp(262_144);
  check(ciphertext.length >= 16, "sealed length");
  return { enc, ciphertext };
}

export function decodeSealed(bytes: Uint8Array): Sealed {
  const r = new Reader(bytes);
  const out = readSealed(r);
  r.finish();
  return out;
}

export function encodeSealed(s: Sealed): Uint8Array {
  return concat(u8(2), s.enc, lp(s.ciphertext));
}

/** `ikm` is the ML-KEM message followed by the ephemeral X25519 scalar. */
export function sealWithIkm(
  pk: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  message: Uint8Array,
  ikm: Uint8Array,
): Uint8Array {
  check(ikm.length === 64, "encapsulation input length");
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pk, ikm);
  const { key, nonce } = schedule(sharedSecret, info);
  return encodeSealed({ enc: cipherText, ciphertext: chacha20poly1305(key, nonce, aad).encrypt(message) });
}

export function open(seed: Uint8Array, info: Uint8Array, aad: Uint8Array, sealed: Sealed): Uint8Array {
  const { secretKey } = ml_kem768_x25519.keygen(seed);
  const shared = ml_kem768_x25519.decapsulate(sealed.enc, secretKey);
  const { key, nonce } = schedule(shared, info);
  return chacha20poly1305(key, nonce, aad).decrypt(sealed.ciphertext);
}

export function xwingPublicKey(seed: Uint8Array): Uint8Array {
  return ml_kem768_x25519.keygen(seed).publicKey;
}

/** Decapsulation of `sealed.enc` completes. */
export function decapsulates(seed: Uint8Array, sealed: Sealed): boolean {
  try {
    ml_kem768_x25519.decapsulate(sealed.enc, ml_kem768_x25519.keygen(seed).secretKey);
    return true;
  } catch {
    return false;
  }
}

/** An encapsulation to `pk` completes. */
export function acceptsPublicKey(pk: Uint8Array): boolean {
  try {
    ml_kem768_x25519.encapsulate(pk, new Uint8Array(64).fill(1));
    return true;
  } catch {
    return false;
  }
}
