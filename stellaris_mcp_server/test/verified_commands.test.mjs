// npm run build && node --test test/verified_commands.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { registerTools } from "../dist/tools.js";

function harness(request) {
  const handlers = new Map();
  registerTools({ tool(name, ...rest) { handlers.set(name, rest.at(-1)); } }, { request });
  return (tool, args) => handlers.get("stellaris_" + tool)(args);
}

test("tradition adoption waits for the right key and posts only once", async () => {
  let reads = 0, posts = 0;
  const call = harness(async name => {
    if (name === "get_traditions") {
      return { unlocked_traditions: [{ key: ++reads > 1 ? "expected" : "different" }] };
    }
    assert.equal(name, "adopt_tradition");
    posts++;
    return { success: true };
  });
  const reply = await call("adopt_tradition", { tradition_key: "expected" });
  assert.equal(JSON.parse(reply.content[0].text).confirmed, true);
  assert.equal(posts, 1);
  assert.equal(reads, 2);
});

test("an engine refusal does not get reported as a purchase", async () => {
  const call = harness(async () => ({ error: { message: "refused" } }));
  const reply = await call("adopt_tradition", { tradition_key: "unavailable" });
  assert.equal(reply.isError, true);
  assert.match(reply.content[0].text, /refused/);
});

test("fleet, unknown, stale and already started projects never post", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "stellaris-mcp-test-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, "common", "special_projects");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "test.txt"), [
    'special_project = { key = "fleet" triggered_requirement = { count = 1 } }',
    'special_project = { key = "orbital_cleanup" tech_department = engineering_technology }'
  ].join("\n"));
  let posts = 0;
  const call = harness(async (name, params) => {
    if (name === "get_screen") return { game_dir: root };
    if (name === "get_situation_log") return {
      special_projects: ["orbital_cleanup", "fleet", "unknown"].map((key, id) =>
        ({ id, key, status_raw: id === 0 && posts ? 1 : 0, can_start: id !== 0 || !posts }))
    };
    assert.equal(name, "start_special_project");
    posts++;
    return { ...params, previous_status: 0, posted: true };
  });
  const start = (project_id, expected_key) => call("start_special_project", { project_id, expected_key });
  for (const args of [[1,"fleet"], [2,"unknown"], [0,"stale"]]) assert.equal((await start(...args)).isError, true);
  assert.equal(posts, 0);
  assert.equal(JSON.parse((await start(0, "orbital_cleanup")).content[0].text).confirmed, true);
  assert.equal((await start(0, "orbital_cleanup")).isError, true);
  assert.equal(posts, 1);
});
