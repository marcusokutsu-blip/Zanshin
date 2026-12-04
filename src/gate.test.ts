import assert from "node:assert/strict";
import test from "node:test";

import { runCharter } from "./gate.ts";

test("BS-Gate charter", () => {
  const rows = runCharter(1_700_000_000);
  const failed = rows.filter((row) => !row.pass);
  assert.deepEqual(
    failed.map((row) => `${row.name}: ${row.detail}`),
    [],
  );
  assert.equal(rows.length, 17);
});
