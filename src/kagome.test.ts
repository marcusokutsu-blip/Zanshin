import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { describe, it } from "node:test";

import { generateHybrid, openForSelf } from "./hybrid.ts";
import { Kagome } from "./kagome.ts";
import { startProxy } from "./proxy.ts";

describe("kagome", () => {
  it("lists the hybrid algorithms the gate actually uses", () => {
    const bom = new Kagome().bom() as { bomFormat: string; components: { name: string }[] };
    assert.equal(bom.bomFormat, "CycloneDX");
    const names = bom.components.map((item) => item.name);
    assert.ok(names.includes("X25519"));
    assert.ok(names.includes("ML-KEM-768"));
    assert.ok(names.includes("XChaCha20-Poly1305"));
  });

  it("seals the outbound body under the proxy and writes the bill", async () => {
    const peer = generateHybrid();
    let seen = "";
    const upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
      req.on("end", () => {
        seen = Buffer.concat(chunks).toString("utf8");
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("app");
      });
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const kagomePath = join(mkdtempSync(join(tmpdir(), "kagome-")), "kagome.json");
    const proxy = await startProxy({
      upstream: `http://127.0.0.1:${port}`,
      wrapPeer: { x25519: peer.x25519, mlkem: peer.mlkem },
      kagomePath,
    });
    try {
      const response = await fetch(proxy.url + "/chat", {
        method: "POST",
        headers: { "user-agent": "Mozilla/5.0", accept: "text/html", "content-type": "text/plain" },
        body: "hello from the form",
      });
      assert.equal(response.status, 200);
      assert.notEqual(seen, "hello from the form");
      const packed = Buffer.from(seen, "base64");
      const opened = new TextDecoder().decode(openForSelf(peer, packed));
      assert.equal(opened, "hello from the form");
      const bill = JSON.parse(readFileSync(kagomePath, "utf8")) as { components: { name: string }[] };
      assert.ok(bill.components.some((item) => item.name === "X25519+ML-KEM-768"));
    } finally {
      await proxy.close();
      await new Promise((resolve) => upstream.close(() => resolve(undefined)));
    }
  });
});

