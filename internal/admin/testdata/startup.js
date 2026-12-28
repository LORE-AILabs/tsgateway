const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { setImmediate: flush } = require("node:timers/promises");

// Run the actual UI with deferred startup responses to control request ordering.
const html = fs.readFileSync("ui/index.html", "utf8");
const elements = new Map();
for (const [tag, id] of html.matchAll(/<[^>]*\bid="([^"]+)"[^>]*>/g)) {
  elements.set(id, Object.assign(new EventTarget(), {
    disabled: /\bdisabled\b/.test(tag),
    classList: { add() {}, remove() {}, toggle() {} },
  }));
}
const shell = elements.get("chkAutoShell");
const manage = elements.get("chkAutoManage");
const requests = [];
function fetch(path, options) {
  if (path !== "/api/startup") {
    return Promise.resolve({ ok: true, json: async () => ({ csrf_token: "test" }) });
  }
  return new Promise((resolve) => {
    requests.push({
      method: options.method,
      body: options.body && JSON.parse(options.body),
      reply: (data, ok = true) => resolve({ ok, json: async () => data }),
    });
  });
}

function checkLocked() {
  for (const input of [shell, manage]) {
    assert.equal(input.disabled, true);
    assert.equal(input.indeterminate, true);
  }
  const count = requests.length;
  manage.dispatchEvent(new Event("change"));
  assert.equal(requests.length, count, "unexpected concurrent request");
}

function checkSettings(settings) {
  assert.equal(shell.checked, settings.auto_enable_shell);
  assert.equal(manage.checked, settings.auto_enable_manage);
  for (const input of [shell, manage]) {
    assert.equal(input.disabled, false);
    assert.equal(input.indeterminate, false);
  }
}

async function test() {
  vm.runInNewContext(fs.readFileSync("ui/app.js", "utf8"), {
    document: { getElementById: (id) => elements.get(id), addEventListener() {} },
    window: new EventTarget(), location: { hash: "" }, sessionStorage: { getItem: () => "proof" },
    AbortController, URLSearchParams, fetch, setInterval() {}, setTimeout() {}, clearTimeout() {},
  });
  await flush();
  assert.equal(requests[0].method, "GET");
  checkLocked();
  const initial = { auto_enable_shell: true, auto_enable_manage: false };
  requests[0].reply(initial);
  await flush();
  checkSettings(initial);

  shell.checked = false;
  shell.dispatchEvent(new Event("change"));
  checkLocked();
  assert.equal(requests[1].method, "POST");
  assert.deepEqual(requests[1].body, { auto_enable_shell: false, auto_enable_manage: false });
  const saved = { auto_enable_shell: false, auto_enable_manage: true };
  requests[1].reply(saved);
  await flush();
  checkSettings(saved);

  manage.checked = false;
  manage.dispatchEvent(new Event("change"));
  assert.equal(requests[2].method, "POST");
  requests[2].reply({ error: "save failed" }, false);
  await flush();
  checkLocked();
  assert.equal(requests[3].method, "GET");
  requests[3].reply(initial);
  await flush();
  checkSettings(initial);

  shell.checked = false;
  shell.dispatchEvent(new Event("change"));
  requests[4].reply({ auto_enable_shell: false }); // Incomplete POST response.
  await flush();
  assert.equal(requests[5].method, "GET");
  requests[5].reply({}); // An incomplete response must not be treated as both OFF.
  await flush();
  checkLocked();
}

test().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
