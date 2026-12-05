const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const bundle = readFileSync(join(__dirname, "app.bundle.js"), "utf8");

function loadLookup(fetchResult = async () => Response.json({ found: false })) {
  const states = [];
  let cursor = 0;
  const calls = [];
  const context = {
    URLSearchParams, AbortController,
    async fetch(path, opts) {
      assert.ok(path.startsWith("api/result?"), `unexpected endpoint: ${path}`);
      calls.push({ path, opts });
      return fetchResult(path, opts);
    },
    document: { getElementById() {} },
    React: {
      createElement: (type, props, ...children) => typeof type === "function"
        ? type({ ...props, children }) : { type, props: props || {}, children },
      useState(initial) {
        const index = cursor++;
        if (!(index in states)) states[index] = typeof initial === "function" ? initial() : initial;
        return [states[index], (next) => { states[index] = typeof next === "function" ? next(states[index]) : next; }];
      },
      useRef(initial) { return this.useState(() => ({ current: initial }))[0]; },
      useEffect() {},
    },
    ReactDOM: { createRoot: () => ({ render() {} }) },
  };
  context.window = context;
  vm.runInNewContext(bundle, context, { filename: "lookup/app.bundle.js" });
  return { ...context, calls, render() { cursor = 0; return context.LookupApp(); } };
}

function nodes(node) { return Array.isArray(node) ? node.flatMap(nodes) : node && typeof node === "object" ? [node, ...(node.children || []).flatMap(nodes)] : []; }
function text(node) { return Array.isArray(node) ? node.map(text).join(" ") : node && typeof node === "object" ? (node.children || []).map(text).join(" ") : String(node ?? ""); }

test("standalone page renders an accessible form without console authentication", async () => {
  const ui = loadLookup();
  let tree = ui.render();
  const fields = nodes(tree).filter((node) => ["input", "select"].includes(node.type));
  assert.deepEqual(fields.map((node) => node.props.name), ["ecosystem", "name", "version"]);
  fields.find((node) => node.props.name === "name").props.onChange({ target: { value: "pkg" } });
  fields.find((node) => node.props.name === "version").props.onChange({ target: { value: "1" } });
  tree = ui.render();
  await nodes(tree).find((node) => node.type === "form").props.onSubmit({ preventDefault() {} });
  assert.equal(ui.calls.length, 1);
  assert.equal(ui.calls[0].opts.credentials, "omit");
  assert.ok(text(ui.render()).includes("No data"));
  assert.ok(text(ui.render()).includes("404"));
});

test("latest submitted lookup wins even if an older fetch ignores abort", async () => {
  const pending = [];
  const ui = loadLookup(() => new Promise((resolve) => pending.push(resolve)));
  const updates = [];
  const client = ui.createPackageLookup((view) => updates.push(view));
  const older = client.submit({ ecosystem: "npm", name: "old", version: "1" });
  const newer = client.submit({ ecosystem: "npm", name: "new", version: "2" });
  pending[1](Response.json({ found: true, result: { pkg: "new" } }));
  await newer;
  pending[0](Response.json({ found: true, result: { pkg: "old" } }));
  await older;
  assert.equal(updates.at(-1).result.pkg, "new");
  assert.equal(ui.calls[0].opts.signal.aborted, true);
});

test("read failure is an error rather than No data", async () => {
  const ui = loadLookup(async () => Response.json({ error: "lookup_unavailable" }, { status: 503 }));
  const updates = [];
  await ui.createPackageLookup((view) => updates.push(view)).submit({ ecosystem: "npm", name: "pkg", version: "1" });
  assert.ok(updates.at(-1).error);
  assert.notEqual(updates.at(-1).found, false);
});

test("diagnostic cards show each verdict without policy controls", () => {
  const ui = loadLookup();
  for (const [verdict, expected] of [["PASS", "Allowed"], ["CACHE", "Allowed"], ["BLOCK", "Blocked"], ["ERROR", "Error"]]) {
    const result = { verdict, pkg: '<script>pkg</script>', eco: "npm", ver: "1", ts: "2026-12-03T10:00:00Z", gate: "cve", reason: verdict === "ERROR" ? "cve_scan_error" : "cve_found", source: "metadata", cves: [{ id: "CVE-2026-1", severity: "HIGH", cvss: 9.8, summary: "Finding detail" }] };
    const card = ui.LookupResult({ view: { found: true, result } });
    assert.ok(text(card).includes(expected));
    assert.ok(text(card).includes("Finding detail"));
    assert.ok(text(card).includes("9.8"));
    assert.ok(text(card).includes("metadata"));
    assert.ok(text(card).includes('<script>pkg</script>'));
    assert.ok(nodes(card).every((node) => !node.props.dangerouslySetInnerHTML));
    assert.doesNotMatch(text(card), /Add to allowlist|Add to denylist/);
  }
});

test("Docker result retains the digest from the build error alongside its tag", () => {
  const ui = loadLookup();
  const card = ui.LookupResult({ view: { found: true, result: { verdict: "BLOCK", eco: "docker", pkg: "library/test", ver: "3.21", requested_ver: "sha256:amd", ts: "2026-12-03T10:00:00Z", gate: "image_scan" } } });
  assert.ok(text(card).includes("sha256:amd"));
  assert.ok(text(card).includes("3.21"));
});
