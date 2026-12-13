const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const bundle = readFileSync(join(__dirname, "app.bundle.js"), "utf8");

function loadConsole(...pages) {
  const context = {
    URLSearchParams, CustomEvent,
    async fetch(path) {
      if (path === "/api/auth/me") return { ok: false };
      assert.ok(path.startsWith("/api/requests?"), path);
      return Response.json(pages.shift());
    },
    dispatchEvent() {}, setInterval(fn, ms) { if (ms === 15000) context.refreshPanels = fn; },
    document: { addEventListener() {}, getElementById() {} },
    // Collect JSX children so assertions see the text emitted by the drawer.
    React: {
      createElement: (type, props, ...children) => type && type.name === "PackageDetails"
        ? type(props) : Object.assign(children, { props: props || {} }),
      useState: (initial) => [initial], useEffect() {},
    },
    ReactDOM: { createRoot: () => ({ render() {} }) },
  };
  context.window = context;
  vm.runInNewContext(bundle, context, { filename: "app.bundle.js" });
  return context;
}

test("the live feed orders late events and replaces scan progress by request ID", async () => {
  const ui = loadConsole();
  await new Promise(setImmediate);
  const event = (request_id, verdict, sec) => ({
    eco: "docker", pkg: "library/example", request_id, verdict, ts: `2026-01-02T00:00:0${sec}Z`,
  });
  let stream;
  ui.EventSource = class { constructor() { stream = this; } };
  ui.fetch = async (path) => Response.json(path === "/api/overview" ? { gates: {}, cache: {} }
    : path.startsWith("/api/requests") ? { requests: [event("new", "PASS", 5)], scanning: [event("slow", "SCANNING", 1)] } : {});
  await ui.JOEI.login("operator", "test");
  function push(row) { stream.onmessage({ data: JSON.stringify(row) }); }
  const rows = () => Array.from(ui.JOEI.requests, (r) => r.request_id + "-" + r.verdict);
  assert.deepEqual(rows(), ["new-PASS", "slow-SCANNING"]);
  push(event("slow", "SCANNING", 1));
  assert.deepEqual(rows(), ["new-PASS", "slow-SCANNING"]);
  push(event("slow", "ERROR", 3));
  push(event("slow", "SCANNING", 1));
  push(event("slow", "ERROR", 3));
  assert.deepEqual(rows(), ["new-PASS", "slow-ERROR"]);
  ui.refreshPanels();
  push(event("slow", "ERROR", 3));
  await new Promise(setImmediate);
  assert.deepEqual(rows(), ["new-PASS", "slow-ERROR"], "a stale refresh resurrected scan progress");
  push({ ...event("a", "PASS", 6), ts: "2026-01-02T00:00:06.111222333Z" });
  push({ ...event("b", "PASS", 6), ts: "2026-01-02T00:00:06.111222332Z" });
  assert.deepEqual(rows().slice(0, 2), ["a-PASS", "b-PASS"]);
});

test("paging older history preserves the selected event's CVE details", async () => {
  const id = "CVE-2025-1234";
  const event = { ts: "2026-01-02T00:00:00Z", reason: "cve_found", gate: "cve", blocked_by: ["cve"] };
  const ui = loadConsole(
    { requests: [{ ...event, cves: [{ id, severity: "HIGH", cvss: 8.2, summary: "Updated assessment" }] }], next_cursor: "older" },
    { requests: [{ ...event, ts: "2026-01-01T00:00:00Z", cves: [{ id, severity: "LOW", cvss: 3, summary: "Initial assessment" }] }] },
  );
  const { rows: [selected], nextCursor } = await ui.JOEI.pageRequests({});
  await ui.JOEI.pageRequests({ cursor: nextCursor });

  const text = ui.ThreatDrawer({ r: selected }).flat(Infinity);
  assert.ok(text.includes("Updated assessment"), "drawer lost the selected event's summary");
  assert.ok(text.includes("HIGH"));
  assert.ok(text.includes("8.2"));
  assert.deepEqual(Array.from(ui.jsonLines(selected).cve_ids), [id]);
});

test("blocked events without blocked_by use the recorded reason and gate", () => {
  const ui = loadConsole();
  for (const [reason, label] of [["scan_failed", "Scan failed"], ["future_policy", "future_policy"]]) {
    const r = { ts: new Date(), reason, gate: "cache", blocked_by: [] };
    assert.equal(ui.jsonLines(r).reason, reason);
    const text = ui.ThreatDrawer({ r }).flat(Infinity);
    assert.ok(text.includes(label), label);
    assert.ok(text.includes("Cache"));
  }
});

test("pipeline stops errors at the stage that failed", () => {
  const ui = loadConsole();
  for (const [gate, index] of [["cache", 0], ["supply", 1], ["cve", 2], ["malware", 3], ["image_scan", 3], ["future_gate", 0]]) {
    ui.JOEI.requests = [{ verdict: "ERROR", gate, eco: "pypi", pkg: "example" }];
    const [item] = ui.buildFlow();
    assert.equal(item.block, index, gate);
    assert.equal(item.verdict, "ERROR");
  }
});

test("pipeline retains success and policy-block behavior", () => {
  const ui = loadConsole();
  ui.JOEI.requests = [
    { verdict: "PASS", eco: "pypi", pkg: "allowed" },
    { verdict: "CACHE", eco: "npm", pkg: "cached" },
    { verdict: "BLOCK", blocked_by: ["cve"], gate: "cve", eco: "pypi", pkg: "blocked" },
  ];
  assert.deepEqual(Array.from(ui.buildFlow(), (item) => item.block), [null, null, 2]);
});

test("CVE cards distinguish an unavailable score from a real zero", () => {
  const ui = loadConsole();
  for (const [cvss, expected] of [[null,"CVSS unavailable"],[undefined,"CVSS unavailable"],[0,"0.0"],[9.8,"9.8"]]) {
    const r = { ts:new Date(), gate:"cve", blocked_by:["cve"], cves:[{id:"CVE-2026-1",severity:"HIGH",cvss,summary:"finding"}] };
    const text=ui.ThreatDrawer({r}).flat(Infinity);
    assert.ok(text.includes(expected), `score ${cvss} should render ${expected}`);
  }
});

test("metadata holds preserve their source while legacy events remain artifacts", async () => {
  const ui = loadConsole({ requests: [{ source: "metadata" }, {}] });
  const { rows } = await ui.JOEI.pageRequests({});
  assert.deepEqual(Array.from(rows, (row) => row.source), ["metadata", "artifact"]);
});

test("pipeline shows an error label and red gate in every treatment", () => {
  const ui = loadConsole();
  const flow = { idle: false, tokenState: "rejected", cur: { pkg: "broken", eco: "pypi", block: 2, verdict: "ERROR" }, glow: ["idle", "idle", "block", "idle"], leftPct: 62.5 };
  assert.match(ui.gateFlowLabel(flow, ui.JOEI.gateStats), /error/i);
  assert.doesNotMatch(ui.gateFlowLabel(flow, ui.JOEI.gateStats), /purified|served|rejected/i);
  const classes = (node) => [node?.props?.className, ...(Array.isArray(node) ? node.flatMap(classes) : [])].filter(Boolean);
  for (const [component, redClass] of [[ui.Procession, "gate block"], [ui.Lanterns, "lantern block"], [ui.InkScroll, "ink-node block"]]) {
    assert.ok(classes(component({ flow, stats: ui.JOEI.gateStats })).includes(redClass), redClass);
  }
});
