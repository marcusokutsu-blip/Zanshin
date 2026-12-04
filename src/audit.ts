import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { hex, same, utf8 } from "./bytes.ts";

export type AuditDecision = "ALLOW" | "DENY";

export type AuditLine = {
  seq: number;
  decision: AuditDecision;
  op: string;
  resource: string;
  actor: string;
  reason: string;
  mac: string;
};

const GENESIS = "0".repeat(64);

export class AuditLog {
  readonly lines: AuditLine[] = [];
  #key: Uint8Array;
  #secret: Uint8Array;
  #public: Uint8Array;
  tip: Uint8Array | null = null;

  constructor(key: Uint8Array, secret: Uint8Array, pub: Uint8Array) {
    this.#key = key;
    this.#secret = secret;
    this.#public = pub;
  }

  append(entry: Omit<AuditLine, "seq" | "mac">): AuditLine {
    const seq = this.lines.length + 1;
    const prev = this.lines.at(-1)?.mac ?? GENESIS;
    const body = `${seq}|${entry.decision}|${entry.op}|${entry.resource}|${entry.actor}|${entry.reason}|${prev}`;
    const mac = hex(hmac(sha256, this.#key, utf8(body)));
    const line = { seq, ...entry, mac };
    this.lines.push(line);
    this.tip = ml_dsa65.sign(utf8(this.#tipMessage()), this.#secret);
    return line;
  }

  verify(): boolean {
    let prev = GENESIS;
    for (const line of this.lines) {
      const body = `${line.seq}|${line.decision}|${line.op}|${line.resource}|${line.actor}|${line.reason}|${prev}`;
      const mac = hex(hmac(sha256, this.#key, utf8(body)));
      if (!same(utf8(mac), utf8(line.mac))) return false;
      prev = line.mac;
    }
    if (!this.tip) return this.lines.length === 0;
    return ml_dsa65.verify(this.tip, utf8(this.#tipMessage()), this.#public);
  }

  #tipMessage(): string {
    const last = this.lines.at(-1)?.mac ?? GENESIS;
    return `bs-gate-v1-tip|${this.lines.length}|${last}`;
  }
}
