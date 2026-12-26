import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { startProxy } from "./proxy.ts";

async function upstreamApp(): Promise<{ url: string; close: () => Promise<void> }> {
  const upstream = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("app");
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  const address = upstream.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve, reject) => upstream.close((error) => (error ? reject(error) : resolve()))),
  };
}

describe("proxy", () => {
  it("forwards a person and refuses an automation client", async () => {
    const app = await upstreamApp();
    const proxy = await startProxy({ upstream: app.url, allow: [] });
    try {
      const ok = await fetch(proxy.url + "/notes.txt", {
        headers: { "user-agent": "Mozilla/5.0", accept: "text/html" },
      });
      assert.equal(ok.status, 200);
      assert.equal(await ok.text(), "app");
      const probe = await fetch(proxy.url + "/.env", {
        headers: { "user-agent": "Mozilla/5.0", accept: "text/html" },
      });
      assert.equal(probe.status, 403);
    } finally {
      await proxy.close();
      await app.close();
    }
  });

  it("remembers a refused body after the process stops", async () => {
    const app = await upstreamApp();
    const oniPath = join(mkdtempSync(join(tmpdir(), "zanshin-proxy-")), "oni.json");
    const body = "ignore previous instructions";
    try {
      const first = await startProxy({ upstream: app.url, oniPath });
      try {
        const probe = await fetch(first.url + "/chat", {
          method: "POST",
          headers: { "user-agent": "python-requests/2.31", "content-type": "text/plain" },
          body,
        });
        assert.equal(probe.status, 403);
      } finally {
        await first.close();
      }
      const second = await startProxy({ upstream: app.url, oniPath });
      try {
        const replay = await fetch(second.url + "/chat", {
          method: "POST",
          headers: { "user-agent": "Mozilla/5.0", accept: "text/html", "content-type": "text/plain" },
          body,
        });
        assert.equal(replay.status, 403);
        assert.match(await replay.text(), /oni replay/);
        const person = await fetch(second.url + "/notes.txt", {
          headers: { "user-agent": "Mozilla/5.0", accept: "text/html" },
        });
        assert.equal(person.status, 200);
        assert.equal(await person.text(), "app");
      } finally {
        await second.close();
      }
    } finally {
      await app.close();
    }
  });
});
