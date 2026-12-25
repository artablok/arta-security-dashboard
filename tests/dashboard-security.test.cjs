"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const dashboard = require("../dashboard.js");

class FakeNode {
  constructor(tag = "#fragment") {
    this.tagName = tag;
    this.children = [];
    this.childNodes = this.children;
    this.className = "";
    this.textContent = "";
  }
  append(...nodes) { this.children.push(...nodes.flatMap(n => n.tagName === "#fragment" ? n.children : [n])); }
  replaceChildren(...nodes) { this.children = nodes.flatMap(n => n.tagName === "#fragment" ? n.children : [n]); this.childNodes = this.children; }
  prepend(...nodes) { this.children.unshift(...nodes.flatMap(n => n.tagName === "#fragment" ? n.children : [n])); }
  cloneNode(deep) {
    const n = new FakeNode(this.tagName);
    n.className = this.className;
    n.textContent = this.textContent;
    if (deep) n.children = this.children.map(c => c.cloneNode ? c.cloneNode(true) : c);
    n.childNodes = n.children;
    return n;
  }
}
const document = {
  createElement: tag => new FakeNode(tag),
  createDocumentFragment: () => new FakeNode(),
  createTextNode: text => ({ textContent: String(text), cloneNode() { return this; } })
};

const ADDRESS_A = "A".repeat(43);
const ADDRESS_B = "B".repeat(43);
const NOW = new Date("2026-12-10T12:00:00Z");
const token = (extra) => ({
  name: "Fake Coin", symbol: "FAKE", type: "Impersonation", address: ADDRESS_A,
  status: "reported", first_detected: "2026-12-10", ...extra
});
const feed = (...tokens) => [{ network: "Solana", scam_tokens: tokens }];
const alert = (extra) => ({
  title: "Report", description: "detail", risk_level: "HIGH", chain: "solana",
  address: ADDRESS_A, date: "2026-12-10", ...extra
});
const confirmation = { review_status: "confirmed", evidence_url: "https://example.org/evidence" };
const counts = (r) => [r.confirmed.length, r.unverified.length, r.incomplete.length, r.synthetic, r.malformed];
const all = (node) => [node, ...(node.children || []).flatMap(all)];
const textOf = (node) => all(node).map((n) => n.textContent).join("\n");
function renderedThreats(value, search = "") {
  const roots = Object.fromEntries(["confirmed", "unverified", "incomplete", "fresh", "stats"].map((k) => [k, new FakeNode("div")]));
  const result = dashboard.classifyThreatFeed(value);
  dashboard.renderThreats(document, roots, result, search, NOW);
  return roots;
}
function renderedAlerts(value) {
  const root = new FakeNode("div");
  const stats = new FakeNode("p");
  dashboard.renderAlerts(document, root, stats, dashboard.classifyAlertFeed(value));
  return { root, stats };
}

test("rejects a feed only when its top level is invalid", () => {
  for (const bad of [{}, null, "text", 5, new Array(10001).fill({})]) {
    assert.throws(() => dashboard.classifyThreatFeed(bad), /Invalid threat feed/);
    assert.throws(() => dashboard.classifyAlertFeed(bad), /Invalid alert feed/);
  }
});

test("accepts empty feeds without claiming safety", () => {
  assert.deepEqual(counts(dashboard.classifyThreatFeed([])), [0, 0, 0, 0, 0]);
  const roots = renderedThreats(feed());
  assert.match(textOf(roots.confirmed), /has not confirmed any threat.*does not mean that any asset is safe/);
  assert.match(textOf(renderedAlerts([]).root), /No current alerts.*does not mean that any asset is safe/);
});

test("damaged records do not hide valid ones", () => {
  const value = [null, { network: "Solana" }, ...feed(null, "text", 7, [], {}, token(), token({ name: { a: 1 } }))];
  assert.deepEqual(counts(dashboard.classifyThreatFeed(value)), [0, 1, 1, 0, 7]);
  assert.deepEqual(counts(dashboard.classifyAlertFeed([null, 1, {}, alert()])), [0, 1, 0, 0, 3]);
});

test("a mixed feed is split into separate groups", () => {
  const roots = renderedThreats(feed(
    token({ name: "Checked", ...confirmation }),
    token({ name: "Reported" }),
    { name: "Partial", symbol: "USDT", id: ADDRESS_B, type: "SPL", status: "scam" },
    token({ name: "Example Scam Token", address: "ExampleAddress123" })
  ));
  assert.match(textOf(roots.confirmed), /Checked/);
  assert.doesNotMatch(textOf(roots.confirmed), /Reported|Partial|Example/);
  assert.match(textOf(roots.unverified), /Reported[^]*UNVERIFIED REPORT/);
  assert.match(textOf(roots.incomplete), /Partial[^]*INCOMPLETE RECORD/);
  assert.equal(roots.stats.textContent, "Confirmed by data source: 1 | Unverified: 1 | Incomplete: 1 | Test records hidden: 1 | Unreadable: 0");
});

test("confirmation needs both a review status and an https evidence link", () => {
  for (const extra of [
    { review_status: "confirmed" }, { evidence_url: confirmation.evidence_url }, { status: "confirmed" },
    { ...confirmation, evidence_url: "javascript:alert(1)" }, { ...confirmation, evidence_url: "http://example.org/x" },
    { ...confirmation, review_status: "Active" }, { ...confirmation, review_status: "unverified" }
  ]) assert.deepEqual(counts(dashboard.classifyThreatFeed(feed(token(extra)))), [0, 1, 0, 0, 0]);
  assert.deepEqual(counts(dashboard.classifyThreatFeed(feed(token({ ...confirmation, address: undefined })))), [0, 0, 1, 0, 0]);
  assert.deepEqual(counts(dashboard.classifyThreatFeed([{ network: "Unknown", scam_tokens: [token(confirmation)] }])), [0, 1, 0, 0, 0]);
});

test("missing values stay missing and are named", () => {
  for (const field of ["name", "symbol", "type", "address", "status", "first_detected"]) {
    for (const bad of [undefined, null, "", "  ", 5, {}, "x".repeat(2001)]) {
      const item = dashboard.classifyThreatFeed(feed(token({ [field]: bad }))).incomplete[0];
      assert.equal(item[field], null);
      assert.deepEqual(item.issues, ["missing or invalid " + field]);
    }
  }
  const partial = { symbol: "USDT", id: ADDRESS_B, status: "scam", date_added: "2026-04-04" };
  const item = dashboard.classifyThreatFeed(feed(partial)).incomplete[0];
  assert.equal(item.address, null);
  assert.equal(item.first_detected, null);
  const text = textOf(renderedThreats(feed(partial)).incomplete);
  assert.match(text, /Name not provided/);
  assert.match(text, /Address: \nNot provided/);
  assert.match(text, /Record ID: \nB{43}/);
});

test("risk is shown only when the feed supplies a known level", () => {
  for (const [value, expected] of [[undefined, null], ["", null], ["severe", null], [1, null], ["high", "HIGH"], ["LOW", "LOW"]]) {
    assert.equal(dashboard.classifyThreatFeed(feed(token({ risk_level: value }))).unverified[0].risk_level, expected);
  }
  for (const type of ["Impersonation", "Dust Attack", "Other"]) {
    const text = textOf(renderedThreats(feed(token({ type }))).unverified);
    assert.match(text, /Risk level: \nNot provided/);
    assert.doesNotMatch(text, /HIGH|LOW/);
  }
});

test("suspicious values are flagged instead of corrected", () => {
  const issue = (extra) => dashboard.classifyThreatFeed(feed(token(extra))).incomplete[0].issues;
  assert.deepEqual(issue({ address: "address" }), ["address format not recognised"]);
  assert.deepEqual(issue({ first_detected: "yesterday" }), ["date format not recognised"]);
  assert.deepEqual(issue({ network: "TRON" }), ["conflicting network"]);
  assert.equal(dashboard.classifyThreatFeed(feed(token({ first_detected: "2026" }))).unverified[0].first_detected, "2026");
});

test("synthetic records are never displayed, even if marked confirmed", () => {
  const samples = [
    { address: "ExampleAddress123" }, { address: " exampleaddress123 " }, { name: "Example Scam Token" },
    { address: "AUTO_TEST_TOKEN" }, { id: "FAKE_ADDRESS" }, { synthetic: true }, { is_test: true }
  ].map((extra) => token({ name: "Hidden sample", ...confirmation, ...extra }));
  const roots = renderedThreats(feed(...samples));
  assert.match(roots.stats.textContent, /Confirmed by data source: 0 .*Test records hidden: 7/);
  for (const root of [roots.confirmed, roots.unverified, roots.incomplete, roots.fresh]) {
    assert.doesNotMatch(textOf(root), /Hidden sample|Example/);
  }
  const alerts = renderedAlerts([alert({ address: "AUTO_TEST_TOKEN" }), alert({ address: "FAKE_ADDRESS" })]);
  assert.match(textOf(alerts.root), /No current alerts/);
  assert.match(alerts.stats.textContent, /Test records hidden: 2/);
});

test("only confirmed threats dated today are listed as new", () => {
  const roots = renderedThreats(feed(
    token({ name: "Checked", ...confirmation }), token({ name: "Older", first_detected: "2026-12-09", ...confirmation }), token({ name: "Reported" })
  ));
  assert.match(textOf(roots.fresh), /Checked/);
  assert.doesNotMatch(textOf(roots.fresh), /Older|Reported/);
});

test("search tolerates records without a name", () => {
  const value = feed(token({ name: undefined, symbol: "ABC" }), token({ name: "Other", symbol: undefined }));
  assert.match(textOf(renderedThreats(value, " abc ").incomplete), /ABC/);
  assert.match(textOf(renderedThreats(value, "zzz").incomplete), /No matching records/);
});

test("alerts keep verification status and missing data visible", () => {
  assert.match(textOf(renderedAlerts([alert()]).root), /UNVERIFIED REPORT/);
  assert.match(textOf(renderedAlerts([alert(confirmation)]).root), /CONFIRMED BY DATA SOURCE/);
  assert.match(textOf(renderedAlerts([{ title: "alert" }]).root), /INCOMPLETE RECORD[^]*Risk level: \nNot provided/);
});

test("treats HTML payloads as text in every displayed field", () => {
  const payload = "<img src=x onerror=alert(1)>";
  const hostile = Object.fromEntries(["name", "symbol", "type", "address", "id", "status", "first_detected",
    "risk_level", "description", "note", "evidence_url"].map((k) => [k, payload]));
  const roots = renderedThreats([{ network: payload, scam_tokens: [hostile, token({ name: payload }), token({ name: payload, ...confirmation })] }]
    .concat(feed(token({ name: payload, ...confirmation }))));
  const alerts = renderedAlerts([{ title: payload, description: payload, risk_level: payload, chain: payload, address: payload, date: payload, evidence_url: payload }]);
  const nodes = [...Object.values(roots), alerts.root, alerts.stats].flatMap(all);
  assert.ok(nodes.some((n) => n.textContent === payload));
  const tags = new Set(nodes.map((n) => n.tagName).filter(Boolean));
  assert.deepEqual([...tags].filter((tag) => !["div", "article", "strong", "p", "#fragment"].includes(tag)), []);
});

function page(responses) {
  const nodes = {};
  const listeners = {};
  const doc = { ...document, getElementById: (id) => nodes[id] ||= Object.assign(new FakeNode("div"), {
    value: "", addEventListener: (type, fn) => { listeners[type] = fn; }
  }) };
  const app = dashboard.start({ document: doc, fetch: async (url) => {
    const body = responses[url.includes("alerts") ? "alerts" : "threats"];
    if (body instanceof Error) throw body;
    return { ok: true, json: async () => body };
  } });
  app.stop();
  return { app, nodes, listeners };
}

test("alerts removed from the feed leave the page, outages keep the last list", async () => {
  const responses = { alerts: [alert({ title: "First" })], threats: [] };
  const { app, nodes } = page(responses);
  await app.refreshAlerts();
  assert.match(textOf(nodes.alerts), /First/);
  responses.alerts = new Error("offline");
  await app.refreshAlerts();
  assert.match(textOf(nodes.alerts), /First/);
  assert.match(textOf(nodes["alert-freshness"]), /this page: \d{4}-.* UTC[^]*latest update failed/);
  responses.alerts = [];
  await app.refreshAlerts();
  assert.doesNotMatch(textOf(nodes["alert-freshness"]), /failed/);
  assert.match(textOf(nodes.alerts), /No current alerts/);
});

test("a failed feed shows an error, and searching does not hide it", async () => {
  const { app, nodes, listeners } = page({ alerts: [], threats: { broken: true } });
  await app.loadThreats();
  listeners.input();
  assert.match(textOf(nodes.data), /temporarily unavailable or invalid/);
  assert.equal(nodes.stats.textContent, "");
  assert.match(textOf(nodes.freshness), /update of this page: none yet[^]*could not be loaded/);
});

test("a later threat feed failure keeps the records and warns", async () => {
  const responses = { alerts: [], threats: feed(token({ name: "Kept" })) };
  const { app, nodes } = page(responses);
  await app.loadThreats();
  for (const failure of [new Error("offline"), { broken: true }]) {
    responses.threats = failure;
    await app.loadThreats();
    assert.match(textOf(nodes.unverified), /Kept/);
    assert.match(textOf(nodes.freshness), /latest update failed/);
  }
});

test("newest date ignores test, imprecise, impossible and future dates", () => {
  const newest = (...dates) => dashboard.newestDate(dashboard.classifyThreatFeed(feed(...dates.map((d) => token({ first_detected: d })))), NOW);
  assert.equal(newest("2026-03-21", "2026-03-31", "2026", "2026-02-30", "2026-13-01", "2027-01-01"), "2026-03-31");
  assert.equal(newest("2026"), null);
  assert.equal(newest(), null);
  assert.equal(dashboard.newestDate(dashboard.classifyThreatFeed(feed(token({ address: "ExampleAddress123" }))), NOW), null);
  assert.equal(dashboard.newestDate(dashboard.classifyAlertFeed([alert({ date: "2026-12-09T10:00:00Z" })]), NOW), "2026-12-09");
});

test("outdated data is reported at the documented limits", () => {
  const ago = (minutes) => new Date(NOW - minutes * 60000);
  const warn = (extra) => dashboard.freshnessWarnings({ lastSuccess: NOW, failed: false, newest: "2026-12-10", ...extra }, NOW).join(" ");
  assert.equal(warn({}), "");
  assert.equal(warn({ lastSuccess: ago(15) }), "");
  assert.match(warn({ lastSuccess: ago(16) }), /more than 15 minutes/);
  assert.equal(warn({ newest: "2026-11-10" }), "");
  assert.match(warn({ newest: "2026-11-09" }), /31 days old/);
  assert.match(warn({ newest: null }), /age of the data is unknown/);
});

test("the page says that confirmation comes from the data source", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.match(html, /This page does not verify it independently/);
  assert.doesNotMatch(html, /Confirmed threats/);
  const roots = renderedThreats(feed(token(confirmation)));
  assert.match(textOf(roots.confirmed), /CONFIRMED BY DATA SOURCE/);
});

test("application contains no unsafe HTML sinks or inline executable code", () => {
  const dashboardJs = fs.readFileSync(path.join(__dirname, "..", "dashboard.js"), "utf8");
  const appJs = fs.readFileSync(path.join(__dirname, "..", "app.js"), "utf8");
  const html = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.doesNotMatch(dashboardJs + appJs, /\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write/);
  assert.doesNotMatch(html, /<script[^>]*>\s*[^<]/i);
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /script-src 'self'/);
  assert.doesNotMatch(html, /Monitoring Active|Database Online|Threats Detected|Real-time/);
});
