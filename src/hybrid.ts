import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

import { concat, text, utf8 } from "./bytes.ts";

export const HYBRID_SALT = utf8("bs-gate-v1-salt");
export const HYBRID_INFO = utf8("bs-gate-v1-hybrid");

export type HybridPublic = {
  x25519: Uint8Array;
  mlkem: Uint8Array;
};

export type HybridKeys = HybridPublic & {
  x25519Secret: Uint8Array;
  mlkemSecret: Uint8Array;
};

export function generateHybrid(): HybridKeys {
  const curve = x25519.keygen();
  const kem = ml_kem768.keygen();
  return {
    x25519: curve.publicKey,
    x25519Secret: curve.secretKey,
    mlkem: kem.publicKey,
    mlkemSecret: kem.secretKey,
  };
}

export function deriveHybrid(xSecret: Uint8Array, mlSecret: Uint8Array): Uint8Array {
  if (xSecret.length !== 32 || mlSecret.length !== 32) {
    throw new Error("hybrid shared-secret length rejected");
  }
  return hkdf(sha256, concat([xSecret, mlSecret]), HYBRID_SALT, HYBRID_INFO, 32);
}

export function sealForPeer(peer: HybridPublic, plaintext: Uint8Array): Uint8Array {
  const ephemeral = x25519.keygen();
  const xSecret = sharedX(ephemeral.secretKey, peer.x25519);
  const encapsulated = ml_kem768.encapsulate(peer.mlkem);
  const key = deriveHybrid(xSecret, encapsulated.sharedSecret);
  const nonce = randomBytes(24);
  const ciphertext = xchacha20poly1305(key, nonce, HYBRID_INFO).encrypt(plaintext);
  const length = new Uint8Array(2);
  length[0] = (encapsulated.cipherText.length >> 8) & 0xff;
  length[1] = encapsulated.cipherText.length & 0xff;
  return concat([ephemeral.publicKey, length, encapsulated.cipherText, nonce, ciphertext]);
}

export function openForSelf(keys: HybridKeys, packet: Uint8Array): Uint8Array {
  if (packet.length < 32 + 2 + 24 + 16) throw new Error("hybrid package truncated");
  const ephemeral = packet.slice(0, 32);
  const cipherLength = (packet[32] << 8) | packet[33];
  const start = 34;
  if (packet.length < start + cipherLength + 24 + 16) throw new Error("hybrid package truncated");
  const mlCipher = packet.slice(start, start + cipherLength);
  const nonce = packet.slice(start + cipherLength, start + cipherLength + 24);
  const ciphertext = packet.slice(start + cipherLength + 24);
  const xSecret = sharedX(keys.x25519Secret, ephemeral);
  const mlSecret = ml_kem768.decapsulate(mlCipher, keys.mlkemSecret);
  const key = deriveHybrid(xSecret, mlSecret);
  return xchacha20poly1305(key, nonce, HYBRID_INFO).decrypt(ciphertext);
}

/** One fresh key per session. Dropping either shared secret cannot open it. */
export function proveEitherHalfInsufficient(): { opened: string; xOnly: boolean; kemOnly: boolean } {
  const local = generateHybrid();
  const peer = generateHybrid();
  const packet = sealForPeer(
    { x25519: peer.x25519, mlkem: peer.mlkem },
    utf8("bs-gate-session"),
  );
  const opened = text(openForSelf(peer, packet));
  const xOnly = opensWith(peer, packet, "x");
  const kemOnly = opensWith(peer, packet, "kem");
  return { opened, xOnly, kemOnly };
}

function opensWith(keys: HybridKeys, packet: Uint8Array, half: "x" | "kem"): boolean {
  try {
    const ephemeral = packet.slice(0, 32);
    const cipherLength = (packet[32] << 8) | packet[33];
    const start = 34;
    const mlCipher = packet.slice(start, start + cipherLength);
    const nonce = packet.slice(start + cipherLength, start + cipherLength + 24);
    const ciphertext = packet.slice(start + cipherLength + 24);
    const xSecret = half === "x" ? sharedX(keys.x25519Secret, ephemeral) : new Uint8Array(32);
    const mlSecret = half === "kem" ? ml_kem768.decapsulate(mlCipher, keys.mlkemSecret) : new Uint8Array(32);
    const key = deriveHybrid(xSecret, mlSecret);
    xchacha20poly1305(key, nonce, HYBRID_INFO).decrypt(ciphertext);
    return true;
  } catch {
    return false;
  }
}

function sharedX(secret: Uint8Array, remotePublic: Uint8Array): Uint8Array {
  const shared = x25519.getSharedSecret(secret, remotePublic);
  if (shared.length !== 32) throw new Error("x25519 shared secret rejected");
  return shared;
}
