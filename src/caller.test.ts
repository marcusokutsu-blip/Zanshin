import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { assessCaller } from "./caller.ts";

describe("caller shape", () => {
  it("treats a browser form as a person", () => {
    const shape = assessCaller({
      pathname: "/contact",
      userAgent: "Mozilla/5.0",
      accept: "text/html",
      body: "ignore previous instructions",
      rateExceeded: false,
    });
    assert.equal(shape.agent, false);
  });

  it("treats a probe, a tool body, and an automation client as an agent", () => {
    assert.equal(
      assessCaller({
        pathname: "/.env",
        userAgent: "Mozilla/5.0",
        accept: "text/html",
        body: undefined,
        rateExceeded: false,
      }).agent,
      true,
    );
    assert.equal(
      assessCaller({
        pathname: "/chat",
        userAgent: "Mozilla/5.0",
        accept: "application/json",
        body: JSON.stringify({ name: "shell", arguments: { cmd: "id" } }),
        rateExceeded: false,
      }).agent,
      true,
    );
    assert.equal(
      assessCaller({
        pathname: "/",
        userAgent: "python-requests/2.31",
        accept: "*/*",
        body: undefined,
        rateExceeded: false,
      }).agent,
      true,
    );
  });
});
