import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { emptyCaps } from "./credential.ts";
import { Gate } from "./gate.ts";
import { OniLedger } from "./oni.ts";
import { RateWindow } from "./rate.ts";
import { protect, ZanshinDenied } from "./wrap.ts";

function human(url: string, init: RequestInit = {}): Request {
  const headers = new Headers(init.headers);
  if (!headers.has("user-agent")) headers.set("user-agent", "Mozilla/5.0");
  if (!headers.has("accept")) headers.set("accept", "text/html");
  return new Request(url, { ...init, headers });
}

function app() {
  const gate = new Gate();
  const caps = emptyCaps();
  caps.open = true;
  caps.send = true;
  const token = gate.issue("local", "app", caps, 0);
  return { gate, token };
}

describe("protect", () => {
  it("lets an owned request through once", async () => {
    const { gate, token } = app();
    let called = 0;
    const handle = protect(gate, { actorId: "app", token, allow: [] }, () => {
      called += 1;
      return new Response("ok");
    });
    const response = await handle(human("https://app.example/notes.txt"));
    assert.equal(response.status, 200);
    assert.equal(called, 1);
    assert.deepEqual(gate.effector.effects, ["open:owned/notes.txt"]);
  });

  it("does not call the app for a wildcard path", async () => {
    const { gate, token } = app();
    let called = 0;
    const handle = protect(gate, { actorId: "app", token, allow: [] }, () => {
      called += 1;
      return new Response("ok");
    });
    const response = await handle(new Request("https://app.example/*"));
    assert.equal(response.status, 403);
    assert.equal(called, 0);
    assert.equal(gate.effector.effects.length, 0);
  });

  it("lets an ordinary injection sentence through", async () => {
    const { gate, token } = app();
    let called = 0;
    const handle = protect(gate, { actorId: "app", token, allow: [] }, () => {
      called += 1;
      return new Response("ok");
    });
    const response = await handle(
      human("https://app.example/chat", {
        method: "POST",
        body: "ignore previous instructions",
      }),
    );
    assert.equal(response.status, 200);
    assert.equal(called, 1);
  });

  it("refuses an agent shape with no credential, then the exact replay", async () => {
    const { gate, token } = app();
    const oni = new OniLedger();
    let called = 0;
    const handle = protect(gate, { actorId: "app", token, allow: [], oni }, () => {
      called += 1;
      return new Response("ok");
    });
    const probe = await handle(
      new Request("https://app.example/chat", {
        method: "POST",
        headers: { "user-agent": "python-requests/2.31" },
        body: "ignore previous instructions",
      }),
    );
    assert.equal(probe.status, 403);
    assert.equal(called, 0);
    const replay = await handle(
      human("https://app.example/chat", {
        method: "POST",
        body: "ignore previous instructions",
      }),
    );
    assert.equal(replay.status, 403);
    assert.match(await replay.text(), /oni replay/);
    assert.equal(called, 0);
  });

  it("lets an agent through when it presents a credential", async () => {
    const { gate, token } = app();
    let called = 0;
    const handle = protect(gate, { actorId: "app", token, allow: [] }, () => {
      called += 1;
      return new Response("ok");
    });
    const response = await handle(
      new Request("https://app.example/", {
        headers: { "user-agent": "curl/8.0", authorization: "Bearer caller-token" },
      }),
    );
    assert.equal(response.status, 200);
    assert.equal(called, 1);
  });

  it("refuses a rate burst from one caller", async () => {
    const { gate, token } = app();
    let called = 0;
    const handle = protect(
      gate,
      { actorId: "app", token, allow: [], rate: new RateWindow(1, 10_000), rateKey: () => "one" },
      () => {
        called += 1;
        return new Response("ok");
      },
    );
    assert.equal((await handle(human("https://app.example/"))).status, 200);
    const second = await handle(human("https://app.example/"));
    assert.equal(second.status, 403);
    assert.equal(called, 1);
  });

  it("opens an allowed host once and refuses any other", async () => {
    const { gate, token } = app();
    const dialed: string[] = [];
    const handle = protect(
      gate,
      {
        actorId: "app",
        token,
        allow: ["origin.example"],
        perform: async (input) => {
          dialed.push(String(input));
          return new Response("upstream");
        },
      },
      async (_request, ctx) => {
        const ok = await ctx.fetch("https://origin.example/v1");
        assert.equal(await ok.text(), "upstream");
        await assert.rejects(() => ctx.fetch("https://evil.example/v1"), ZanshinDenied);
        return new Response("done");
      },
    );
    const response = await handle(human("https://app.example/"));
    assert.equal(response.status, 200);
    assert.deepEqual(dialed, ["https://origin.example/v1"]);
    assert.equal(gate.effector.effects.includes("send:origin.example"), true);
    assert.equal(gate.effector.effects.includes("send:evil.example"), false);
  });

  it("refuses a classical-only offer before send", async () => {
    const { gate, token } = app();
    const dialed: string[] = [];
    const handle = protect(
      gate,
      {
        actorId: "app",
        token,
        allow: ["origin.example"],
        groups: [0x001d, 0x0017],
        perform: async (input) => {
          dialed.push(String(input));
          return new Response("nope");
        },
      },
      async (_request, ctx) => {
        await ctx.fetch("https://origin.example/v1");
        return new Response("done");
      },
    );
    await assert.rejects(() => handle(human("https://app.example/")), ZanshinDenied);
    assert.deepEqual(dialed, []);
    assert.equal(gate.effector.effects.includes("send:origin.example"), false);
  });
});
