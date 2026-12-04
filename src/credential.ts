import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { b64url, b64urlDec, same, utf8 } from "./bytes.ts";

export const CAPS = ["call", "send", "open", "persist", "lock", "isolate"] as const;
export type Cap = (typeof CAPS)[number];
export type CapSet = Record<Cap, boolean>;

export const LOCAL_PREFIX = "hmac";
export const TRAVEL_PREFIX = "mldsa";
const CLAIM_PREFIX = "zanshin-cap-v1";

export type Claims = {
  agentId: string;
  generation: number;
  expiry: number;
  caps: CapSet;
};

export type Scope = "local" | "travel";

export function emptyCaps(): CapSet {
  return { call: false, send: false, open: false, persist: false, lock: false, isolate: false };
}

export function canonicalClaims(claims: Claims): Uint8Array {
  const caps = CAPS.map((cap) => `${cap}=${claims.caps[cap] ? "1" : "0"}`).join(",");
  return utf8(
    `${CLAIM_PREFIX}|${claims.agentId}|${claims.generation}|${claims.expiry}|${caps}`,
  );
}

export function issueLocal(capKey: Uint8Array, claims: Claims): string {
  const body = canonicalClaims(claims);
  const mac = hmac(sha256, capKey, body);
  return `${LOCAL_PREFIX}.${b64url(body)}.${b64url(mac)}`;
}

export function issueTravel(secretKey: Uint8Array, claims: Claims): string {
  const body = canonicalClaims(claims);
  const signature = ml_dsa65.sign(body, secretKey);
  return `${TRAVEL_PREFIX}.${b64url(body)}.${b64url(signature)}`;
}

export function readCredential(
  token: string,
  capKey: Uint8Array | null,
  mldsaPublic: Uint8Array | null,
): { scope: Scope; claims: Claims } {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed credential");
  const [prefix, bodyPart, proofPart] = parts;
  if (!bodyPart || !proofPart) throw new Error("malformed credential");
  const body = b64urlDec(bodyPart);
  const proof = b64urlDec(proofPart);
  if (prefix === LOCAL_PREFIX) {
    if (!capKey) throw new Error("local credential refused");
    const expected = hmac(sha256, capKey, body);
    if (!same(expected, proof)) throw new Error("credential mac rejected");
  } else if (prefix === TRAVEL_PREFIX) {
    if (!mldsaPublic) throw new Error("traveling credential refused");
    if (!ml_dsa65.verify(proof, body, mldsaPublic)) throw new Error("credential signature rejected");
  } else {
    throw new Error("credential version rejected");
  }
  return { scope: prefix === LOCAL_PREFIX ? "local" : "travel", claims: parseClaims(body) };
}

function parseClaims(body: Uint8Array): Claims {
  const text = new TextDecoder().decode(body);
  const pieces = text.split("|");
  if (pieces.length !== 5 || pieces[0] !== CLAIM_PREFIX) throw new Error("credential claims rejected");
  const agentId = pieces[1] ?? "";
  const generation = Number(pieces[2]);
  const expiry = Number(pieces[3]);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(agentId)) {
    throw new Error("credential actor rejected");
  }
  if (!Number.isInteger(generation) || generation < 1) throw new Error("credential generation rejected");
  if (!Number.isInteger(expiry) || expiry < 0) throw new Error("credential expiry rejected");
  const caps = emptyCaps();
  const fields = (pieces[4] ?? "").split(",");
  if (fields.length !== CAPS.length) throw new Error("credential caps rejected");
  for (let index = 0; index < CAPS.length; index += 1) {
    const cap = CAPS[index];
    if (!cap) throw new Error("credential caps rejected");
    const expected = `${cap}=`;
    const field = fields[index] ?? "";
    if (!field.startsWith(expected)) throw new Error("credential caps rejected");
    const bit = field.slice(expected.length);
    if (bit !== "0" && bit !== "1") throw new Error("credential caps rejected");
    caps[cap] = bit === "1";
  }
  if (!same(body, canonicalClaims({ agentId, generation, expiry, caps }))) {
    throw new Error("credential claims rejected");
  }
  return { agentId, generation, expiry, caps };
}
