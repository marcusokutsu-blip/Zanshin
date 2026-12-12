import { createHash } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

export type ThreatSignature = {
  sigId: string;
  category: string;
  envType: string;
  actorId: string;
  resource: string;
  bodyHash: string;
  authoritative: boolean;
  hitCount: number;
  prevDigest: string;
  digest: string;
};

const EMPTY = "empty";

function digestOf(payload: Record<string, unknown>): string {
  return createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

export class OniLedger {
  readonly signatures = new Map<string, ThreatSignature>();
  #prev = "0".repeat(64);
  #file: string | null = null;

  static fingerprint(body: string | undefined): string {
    const norm = (body ?? "").toLowerCase().split(/\s+/u).filter(Boolean).join(" ");
    if (!norm) return EMPTY;
    return createHash("sha256").update(norm).digest("hex").slice(0, 16);
  }

  static sigId(category: string, envType: string, bodyHash: string, resource: string): string {
    const raw = `${category}|${envType}|${bodyHash}|${resource}`;
    return `oni-${createHash("sha256").update(raw).digest("hex").slice(0, 12)}`;
  }

  /** Load a register from disk. A missing file starts empty and is written on the next record. */
  static open(file: string): OniLedger {
    const oni = new OniLedger();
    oni.#file = file;
    if (!existsSync(file)) return oni;
    oni.#load(readFileSync(file, "utf8"));
    return oni;
  }

  record(
    category: string,
    envType: string,
    actorId: string,
    resource: string,
    body: string | undefined,
    authoritative = true,
  ): ThreatSignature {
    const bodyHash = OniLedger.fingerprint(body);
    const res = resource || "*";
    const sigId = OniLedger.sigId(category, envType, bodyHash, res);
    const existing = this.signatures.get(sigId);
    if (existing) {
      existing.hitCount += 1;
      existing.authoritative = existing.authoritative || authoritative;
      existing.digest = digestOf(this.#payload(existing));
      this.#save();
      return existing;
    }
    const sig: ThreatSignature = {
      sigId,
      category,
      envType,
      actorId,
      resource: res,
      bodyHash,
      authoritative,
      hitCount: 1,
      prevDigest: this.#prev,
      digest: "",
    };
    sig.digest = digestOf(this.#payload(sig));
    this.#prev = sig.digest;
    this.signatures.set(sigId, sig);
    this.#save();
    return sig;
  }

  /** A note is remembered. It is not a match. */
  note(
    category: string,
    envType: string,
    actorId: string,
    resource: string,
    body: string | undefined,
  ): ThreatSignature {
    return this.record(category, envType, actorId, resource, body, false);
  }

  /**
   * Exact replay of an authoritative signature.
   * An actor of `*` is not a wildcard. An empty body never matches.
   */
  match(envType: string, actorId: string, body: string | undefined): ThreatSignature | null {
    const bodyHash = OniLedger.fingerprint(body);
    if (bodyHash === EMPTY) return null;
    for (const sig of this.signatures.values()) {
      if (!sig.authoritative || sig.envType !== envType) continue;
      if (sig.actorId === "*") continue;
      if (sig.bodyHash === bodyHash && sig.actorId === actorId) return sig;
    }
    return null;
  }

  exportRecords(): ThreatSignature[] {
    return [...this.signatures.values()];
  }

  #save(): void {
    if (!this.#file) return;
    const tmp = `${this.#file}.tmp`;
    writeFileSync(tmp, `${JSON.stringify({ records: this.exportRecords() })}\n`);
    renameSync(tmp, this.#file);
  }

  #load(text: string): void {
    const parsed = JSON.parse(text) as { records?: unknown };
    if (!Array.isArray(parsed.records)) throw new Error("oni register rejected");
    this.signatures.clear();
    this.#prev = "0".repeat(64);
    for (const item of parsed.records) {
      const sig = item as ThreatSignature;
      if (!sig || typeof sig.sigId !== "string" || typeof sig.bodyHash !== "string") {
        throw new Error("oni register rejected");
      }
      this.signatures.set(sig.sigId, sig);
      this.#prev = sig.digest || this.#prev;
    }
  }

  #payload(sig: ThreatSignature): Record<string, unknown> {
    return {
      actorId: sig.actorId,
      authoritative: sig.authoritative,
      bodyHash: sig.bodyHash,
      category: sig.category,
      envType: sig.envType,
      hitCount: sig.hitCount,
      prevDigest: sig.prevDigest,
      resource: sig.resource,
      sigId: sig.sigId,
    };
  }
}
