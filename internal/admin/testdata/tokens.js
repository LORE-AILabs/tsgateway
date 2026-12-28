const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { setImmediate: flush } = require("node:timers/promises");

const html = fs.readFileSync("ui/index.html", "utf8");
const elements = new Map();
for (const [tag, id] of html.matchAll(/<[^>]*\bid="([^"]+)"[^>]*>/g)) {
  elements.set(id, Object.assign(new EventTarget(), {
    id, dataset: {}, closest() { return this; }, matches() { return false; },
    max: tag.match(/max="(\d+)"/)?.[1],
    classList: { add() {}, remove() {}, toggle() {} },
  }));
}
const getElementById = (id) => elements.get(id);
let click;
let confirmed = false;
const prompts = [];
const issued = [];
const scoped = [
  { label: "expired", expires_at: "2000-01-01T00:00:00Z", scopes: ["shell"] },
  { label: "revoked", revoked: true, expires_at: "2000-01-01T00:00:00Z", scopes: ["shell"] },
  { label: "future", expires_at: "2200-01-01T00:00:00Z", scopes: ["shell"] },
  { label: "unlimited", scopes: ["shell"] },
];

async function test() {
  vm.runInNewContext(fs.readFileSync("ui/app.js", "utf8"), {
    document: { getElementById, addEventListener(type, fn) { if (type === "click") click = fn; } },
    window: new EventTarget(), location: { hash: "" }, sessionStorage: { getItem: () => "proof" },
    AbortController, URLSearchParams, setInterval() {}, setTimeout() {}, clearTimeout() {},
    confirm(message) { prompts.push(message); return confirmed; },
    async fetch(path, options) {
      if (path === "/api/status") return { ok: true, json: async () => ({ snapshot: {
        pending_manage_request: { id: "manage" },
        shell: { config: { enabled: true }, active_transfers: 1, pending_request: { id: "shell" } },
      } }) };
      if (path === "/api/tokens/scoped/create") issued.push(JSON.parse(options.body).ttl_hours);
      return { ok: true, json: async () => path === "/api/tokens" ? { scoped } : { csrf_token: "test" } };
    },
  });
  await flush();
  assert.match(getElementById("pendingManageCard").innerHTML, /\* スコープでも通常の管理操作/);
  const warning = getElementById("pendingShellCard").innerHTML;
  assert.match(warning, /全保持者.*申請者や予定操作に限定されません/);
  assert.match(warning, /OFF 後も.*他の保持者の出力.*失効/);
  assert.match(getElementById("alertBanner").textContent, /停止未確認.*ファイル転送 1 件/);
  await click({ target: getElementById("btnToggleOptIn") });
  assert.match(prompts.pop(), /ファイル転送が稼働中の場合は無効化できません/);
  getElementById("tLabel").value = "test";
  getElementById("tScopes").value = "provision";
  async function create(hours) {
    getElementById("tHours").value = hours;
    await click({ target: getElementById("btnCreateScoped") });
  }
  for (const value of ["", " ", "0.5", "1.5", "-1", "1e2", "12abc", "2562048"]) {
    await create(value);
    assert.deepEqual(issued, [], value);
  }
  await create("24");
  assert.deepEqual(issued, [24]);
  assert.equal(prompts.length, 0);
  await create("0");
  assert.match(prompts[0], /無期限/);
  assert.deepEqual(issued, [24]);
  confirmed = true;
  await create("0");
  assert.equal(prompts.length, 2);
  assert.deepEqual(issued, [24, 0]);

  await flush();
  const list = getElementById("scopedList").innerHTML;
  assert.deepEqual([...list.matchAll(/class="badge (?:red|green|amber)">([^<]+)/g)].map((m) => m[1]),
    ["期限切れ", "失効済", "有効", "有効"]);
  assert.equal(getElementById("tokStatShellExec").textContent, "有効 2件");
}

test().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
