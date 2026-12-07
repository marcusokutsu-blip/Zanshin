import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";

import { startProxy } from "./proxy.ts";

describe("proxy", () => {
  it("forwards a person and refuses an automation client", async () => {
    const upstream = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("app");
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const proxy = await startProxy({ upstream: `http://127.0.0.1:${port}`, allow: [] });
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
      await new Promise<void>((resolve, reject) => upstream.close((error) => (error ? reject(error) : resolve())));
    }
  });
});
