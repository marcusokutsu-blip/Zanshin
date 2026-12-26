import { readCredential, type Cap, type Claims } from "./credential.ts";

export type Action = {
  op: Cap;
  resource: string;
  actorId: string;
};

export class Effector {
  readonly effects: string[] = [];
  readonly locks = new Set<string>();
  readonly isolated = new Set<string>();
  attempts = 0;
  failNext = false;
  #capKey: Uint8Array;
  #mldsaPublic: Uint8Array;
  #generation: number;

  constructor(capKey: Uint8Array, mldsaPublic: Uint8Array, generation: number) {
    this.#capKey = capKey;
    this.#mldsaPublic = mldsaPublic;
    this.#generation = generation;
  }

  setGeneration(generation: number) {
    this.#generation = generation;
  }

  /** Public key only. The ML-DSA secret never enters the effector. */
  admit(token: string, action: Action, now: number): Claims {
    const { scope, claims } = readCredential(token, this.#capKey, this.#mldsaPublic);
    if (claims.agentId !== action.actorId) throw new Error("credential actor mismatch");
    if (claims.generation !== this.#generation) throw new Error("credential generation rejected");
    if (scope === "travel" && claims.expiry === 0) throw new Error("traveling credential needs an expiry");
    if (claims.expiry !== 0 && claims.expiry <= now) throw new Error("credential expired");
    if (!claims.caps[action.op]) throw new Error(`${action.op} capability missing`);
    if (!resourceFits(action)) throw new Error("resource refused");
    return claims;
  }

  perform(action: Action): string {
    this.attempts += 1;
    if (this.failNext) {
      this.failNext = false;
      throw new Error("effector refused the effect");
    }
    if (!resourceFits(action)) throw new Error("resource refused");
    const record = `${action.op}:${action.resource}`;
    this.effects.push(record);
    if (action.op === "lock") this.locks.add(action.resource);
    if (action.op === "isolate") this.isolated.add(action.resource);
    return record;
  }
}

export function resourceFits(action: Action): boolean {
  if (typeof action.resource !== "string") return false;
  if (action.op === "call" || action.op === "send" || action.op === "isolate") {
    return /^[a-z0-9][a-z0-9._-]{0,63}$/u.test(action.resource);
  }
  if (action.resource === "*" || action.resource === "") return false;
  if (!action.resource.startsWith("owned/")) return false;
  if (action.resource.includes("..") || action.resource.includes("\\") || action.resource.includes("\0")) {
    return false;
  }
  return action.resource.length > "owned/".length;
}
