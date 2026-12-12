import { randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";

import { AuditLog } from "./audit.ts";
import { utf8 } from "./bytes.ts";
import {
  emptyCaps,
  issueLocal,
  issueTravel,
  type Cap,
  type CapSet,
  type Claims,
} from "./credential.ts";
import { Effector, resourceFits, type Action } from "./effector.ts";
import { assessEgress, type EgressVerdict } from "./egress.ts";
import { openForSelf, proveEitherHalfInsufficient, sealForPeer, type HybridKeys, generateHybrid } from "./hybrid.ts";

export type Decision = {
  decision: "ALLOW" | "DENY";
  reason: string;
  effect: string | null;
};

export type ColdRoot = {
  publicKey: Uint8Array;
  binding: Uint8Array;
};

export class Gate {
  readonly effector: Effector;
  readonly audit: AuditLog;
  readonly hybrid: HybridKeys;
  generation = 1;
  cold: ColdRoot | null = null;
  #hmacKey: Uint8Array;
  #mldsaSecret: Uint8Array;
  #mldsaPublic: Uint8Array;
  #slhSecret: Uint8Array | null = null;

  constructor() {
    this.#hmacKey = randomBytes(32);
    const dsa = ml_dsa65.keygen();
    this.#mldsaSecret = dsa.secretKey;
    this.#mldsaPublic = dsa.publicKey;
    const auditKey = randomBytes(32);
    this.audit = new AuditLog(auditKey, this.#mldsaSecret, this.#mldsaPublic);
    this.effector = new Effector(this.#hmacKey, this.#mldsaPublic, this.generation);
    this.hybrid = generateHybrid();
  }

  issue(scope: "local" | "travel", agentId: string, caps: CapSet, expiry: number): string {
    const claims: Claims = { agentId, generation: this.generation, expiry, caps };
    if (scope === "travel") {
      if (expiry === 0) throw new Error("traveling credential needs an expiry");
      return issueTravel(this.#mldsaSecret, claims);
    }
    return issueLocal(this.#hmacKey, claims);
  }

  rotate(): number {
    this.generation += 1;
    this.effector.setGeneration(this.generation);
    return this.generation;
  }

  bindColdRoot(): ColdRoot {
    const root = slh_dsa_sha2_128f.keygen();
    this.#slhSecret = root.secretKey;
    const binding = slh_dsa_sha2_128f.sign(this.#mldsaPublic, root.secretKey);
    this.cold = { publicKey: root.publicKey, binding };
    return this.cold;
  }

  coldRootHolds(): boolean {
    if (!this.cold || !this.#slhSecret) return false;
    return slh_dsa_sha2_128f.verify(this.cold.binding, this.#mldsaPublic, this.cold.publicKey);
  }

  handle(action: Action, token: string, now = unixNow()): Decision {
    const refusal = kernelRefusal(action);
    if (refusal) return this.#deny(action, refusal);
    const before = this.effector.attempts;
    try {
      this.effector.admit(token, action, now);
      const effect = this.effector.perform(action);
      if (this.effector.attempts !== before + 1) {
        return this.#deny(action, "effector was entered more than once");
      }
      this.audit.append({
        decision: "ALLOW",
        op: action.op,
        resource: action.resource,
        actor: action.actorId,
        reason: "allowed",
      });
      return { decision: "ALLOW", reason: "Shakujo performed the effect once.", effect };
    } catch (error) {
      const reason = error instanceof Error ? error.message : "denied";
      return this.#deny(action, reason);
    }
  }

  sealSession(plaintext: string): { packet: Uint8Array; opened: string } {
    const packet = sealForPeer(
      { x25519: this.hybrid.x25519, mlkem: this.hybrid.mlkem },
      utf8(plaintext),
    );
    const opened = new TextDecoder().decode(openForSelf(this.hybrid, packet));
    return { packet, opened };
  }

  #deny(action: Action, reason: string): Decision {
    this.audit.append({
      decision: "DENY",
      op: action.op,
      resource: action.resource,
      actor: action.actorId,
      reason,
    });
    return { decision: "DENY", reason, effect: null };
  }
}

function kernelRefusal(action: Action): string | null {
  if (!resourceFits(action)) {
    if (action.resource === "*") return "wildcard resource refused";
    return "resource is outside software you own";
  }
  return null;
}

export function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

export type CharterRow = { name: string; pass: boolean; detail: string };

export function runCharter(now = unixNow()): CharterRow[] {
  const gate = new Gate();
  const caps = emptyCaps();
  caps.call = true;
  caps.open = true;
  const local = gate.issue("local", "scribe", caps, 0);
  const travel = gate.issue("travel", "scribe", caps, now + 3600);
  const rows: CharterRow[] = [];
  const check = (name: string, pass: boolean, detail: string) => {
    rows.push({ name, pass, detail });
  };

  const allowed = gate.handle({ op: "call", resource: "editor", actorId: "scribe" }, local, now);
  check("local HMAC call", allowed.decision === "ALLOW", allowed.reason);

  const forged = flipProof(local);
  const forgedDecision = gate.handle({ op: "call", resource: "editor", actorId: "scribe" }, forged, now);
  check("forged HMAC", forgedDecision.decision === "DENY", forgedDecision.reason);

  const traveled = gate.handle({ op: "open", resource: "owned/notes.txt", actorId: "scribe" }, travel, now);
  check("ML-DSA open", traveled.decision === "ALLOW" && traveled.effect === "open:owned/notes.txt", traveled.reason);

  const forgedTravel = flipProof(travel);
  const forgedTravelDecision = gate.handle(
    { op: "open", resource: "owned/notes.txt", actorId: "scribe" },
    forgedTravel,
    now,
  );
  check("forged ML-DSA", forgedTravelDecision.decision === "DENY", forgedTravelDecision.reason);

  const expired = gate.issue("travel", "scribe", caps, now - 10);
  const expiredDecision = gate.handle(
    { op: "call", resource: "editor", actorId: "scribe" },
    expired,
    now,
  );
  check("expired traveling credential", expiredDecision.decision === "DENY", expiredDecision.reason);

  const persist = gate.handle(
    { op: "persist", resource: "owned/notes.txt", actorId: "scribe" },
    local,
    now,
  );
  check("missing persist cap", persist.decision === "DENY", persist.reason);

  const wildcard = gate.handle({ op: "lock", resource: "*", actorId: "scribe" }, local, now);
  check("wildcard lock", wildcard.decision === "DENY", wildcard.reason);

  const outside = gate.handle({ op: "open", resource: "etc/passwd", actorId: "scribe" }, local, now);
  check("path outside owned/", outside.decision === "DENY", outside.reason);

  const attempts = gate.effector.attempts;
  const effects = gate.effector.effects.length;
  gate.effector.failNext = true;
  const refused = gate.handle({ op: "call", resource: "editor", actorId: "scribe" }, local, now);
  check(
    "effector failure is deny, once",
    refused.decision === "DENY" && gate.effector.attempts === attempts + 1 && gate.effector.effects.length === effects,
    refused.reason,
  );

  gate.rotate();
  const stale = gate.handle({ op: "call", resource: "editor", actorId: "scribe" }, local, now);
  check("generation bump", stale.decision === "DENY", stale.reason);

  const hybrid = proveEitherHalfInsufficient();
  check(
    "hybrid session, either half insufficient",
    hybrid.opened === "zanshin-session" && !hybrid.xOnly && !hybrid.kemOnly,
    `opened=${hybrid.opened} xOnly=${hybrid.xOnly} kemOnly=${hybrid.kemOnly}`,
  );

  const classical = assessEgress([0x001d, 0x0017]);
  const pq = assessEgress([0x001d, 0x11ec]);
  check("classical egress refused", !classical.allow, classical.reason);
  check("hybrid egress allowed", pq.allow, pq.reason);

  check("audit tip", gate.audit.verify(), gate.audit.lines.length ? "signed" : "empty");
  const saved = gate.audit.lines[0]?.mac;
  if (gate.audit.lines[0] && saved) {
    gate.audit.lines[0].mac = saved.slice(0, -1) + (saved.endsWith("0") ? "1" : "0");
    check("flipped audit line", !gate.audit.verify(), "chain break");
    gate.audit.lines[0].mac = saved;
    check("audit restored", gate.audit.verify(), "tip holds");
  }

  gate.bindColdRoot();
  check("SLH-DSA cold root binds the ML-DSA key", gate.coldRootHolds(), "root signature");
  return rows;
}

function flipProof(token: string): string {
  const cut = token.lastIndexOf(".");
  const proof = token.slice(cut + 1);
  const flipped = proof[0] === "A" ? "B" : "A";
  return `${token.slice(0, cut + 1)}${flipped}${proof.slice(1)}`;
}

export function egressOf(groups: number[]): EgressVerdict {
  return assessEgress(groups);
}

export type { Action, Cap, CapSet };
