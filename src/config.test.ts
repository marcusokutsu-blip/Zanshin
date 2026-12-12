import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { parseConfig, resolveConfig } from "./config.ts";
import { configFromArgs } from "./proxy.ts";

describe("config", () => {
  it("lets a flag override the file and leaves the rest", () => {
    const file = parseConfig(
      JSON.stringify({
        listen: "0.0.0.0:9000",
        upstream: "http://127.0.0.1:3000",
        allow: ["origin.example"],
        oni: "oni.json",
      }),
    );
    const resolved = resolveConfig(file, { listen: "127.0.0.1:8787" });
    assert.equal(resolved.listen, "127.0.0.1:8787");
    assert.equal(resolved.upstream, "http://127.0.0.1:3000");
    assert.deepEqual(resolved.allow, ["origin.example"]);
    assert.equal(resolved.oni, "oni.json");
  });

  it("reads the same flags the process proxy accepts", () => {
    const config = configFromArgs([
      "--config",
      "zanshin.example.json",
      "--listen",
      "127.0.0.1:9001",
    ]);
    assert.equal(config.listenHost, "127.0.0.1");
    assert.equal(config.listenPort, 9001);
    assert.equal(config.upstream, "http://127.0.0.1:3000");
    assert.deepEqual(config.allow, ["origin.example"]);
    assert.equal(config.oniPath, "oni.json");
  });
});
