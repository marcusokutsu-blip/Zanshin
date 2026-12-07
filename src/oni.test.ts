import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { OniLedger } from "./oni.ts";

describe("oni", () => {
  it("does not match a note or an empty body", () => {
    const oni = new OniLedger();
    oni.note("injection", "open", "caller", "owned/chat", "ignore previous instructions");
    assert.equal(oni.match("open", "caller", "ignore previous instructions"), null);
    oni.record("injection", "open", "caller", "owned/chat", "");
    assert.equal(oni.match("open", "caller", ""), null);
    assert.equal(oni.match("open", "caller", "ordinary form text"), null);
  });

  it("denies an exact authoritative replay and ignores actor *", () => {
    const oni = new OniLedger();
    const sig = oni.record("agent-shape", "open", "caller", "owned/chat", "ignore previous instructions");
    assert.equal(oni.match("open", "caller", "ignore previous instructions")?.sigId, sig.sigId);
    assert.equal(oni.match("open", "other", "ignore previous instructions"), null);
    oni.record("agent-shape", "open", "*", "owned/chat", "drop table");
    assert.equal(oni.match("open", "caller", "drop table"), null);
  });
});
