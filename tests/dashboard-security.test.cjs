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
  append(...nodes) { this.children.push(...nodes); }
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

test("rejects malformed threat feed schemas", () => {
  assert.throws(() => dashboard.validateThreatFeed({}), /Invalid threat feed/);
  assert.throws(() => dashboard.validateThreatFeed([{ network: "Solana", scam_tokens: [{ name: "<img>", symbol: "X" }] }]), /Invalid feed field/);
});

test("rejects malformed alert feed schemas", () => {
  assert.throws(() => dashboard.validateAlertFeed({}), /Invalid alert feed/);
  assert.throws(() => dashboard.validateAlertFeed([{ title: "alert" }]), /Invalid feed field/);
});

test("treats HTML payloads as text when rendering token fields", () => {
  const payload = '<img src=x onerror=alert(1)>';
  const networks = dashboard.validateThreatFeed([{
    network: "Solana",
    scam_tokens: [{
      name: payload, symbol: "BAD", type: "Impersonation",
      address: "address", status: "reported", first_detected: "2026-12-10"
    }]
  }]);
  const data = new FakeNode("div");
  const fresh = new FakeNode("div");
  const stats = new FakeNode("p");
  dashboard.renderThreats(document, data, fresh, stats, networks, "", new Date("2026-12-10T12:00:00Z"));
  const renderedText = data.children[0].children.map(n => n.textContent || (n.children || []).map(x => x.textContent).join("")).join(" ");
  assert.match(renderedText, /<img src=x onerror=alert\(1\)>/);
  assert.equal(data.children[0].children.some(n => n.tagName === "img"), false);
});

test("treats HTML payloads as text when rendering alerts", () => {
  const payload = '<svg onload=alert(1)>';
  const alerts = dashboard.validateAlertFeed([{ title: payload, description: "detail", risk_level: "high" }]);
  const root = new FakeNode("div");
  dashboard.renderAlerts(document, root, alerts, false);
  assert.equal(root.children[0].children[0].textContent, payload);
  assert.equal(root.children[0].children[0].tagName, "strong");
});

test("application contains no unsafe HTML sinks or inline executable code", () => {
  const dashboardJs = fs.readFileSync(path.join(__dirname, "..", "dashboard.js"), "utf8");
  const appJs = fs.readFileSync(path.join(__dirname, "..", "app.js"), "utf8");
  const html = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.doesNotMatch(dashboardJs + appJs, /\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write/);
  assert.doesNotMatch(html, /<script[^>]*>\s*[^<]/i);
  assert.match(html, /Content-Security-Policy/);
});

test("accepts and renders an empty threat feed", () => {
  const networks = dashboard.validateThreatFeed([{ network: "Solana", scam_tokens: [] }]);
  const data = new FakeNode("div");
  const fresh = new FakeNode("div");
  const stats = new FakeNode("p");
  dashboard.renderThreats(document, data, fresh, stats, networks, "", new Date("2026-12-25T12:00:00Z"));
  assert.equal(data.children.length, 0);
});

test("accepts minimal curated records without optional fields", () => {
  // matches the post-B-05 curated feed: some records carry only
  // address/symbol/status (+ review_status). The dashboard must not
  // reject the whole feed for missing optional fields.
  const networks = dashboard.validateThreatFeed([{
    network: "Solana",
    scam_tokens: [{
      address: "GLTjENvmRTWspotyXFFDDjkiESFTgQQCaNxH7D3gGnyb",
      symbol: "USDT",
      status: "scam",
      review_status: "unverified"
    }]
  }]);
  const token = networks[0].scam_tokens[0];
  assert.equal(token.name, "unknown");
  assert.equal(token.type, "unknown");
  assert.equal(token.first_detected, "unknown");
  assert.equal(token.address, "GLTjENvmRTWspotyXFFDDjkiESFTgQQCaNxH7D3gGnyb");
});

test("rejects records without any on-chain identifier", () => {
  assert.throws(
    () => dashboard.validateThreatFeed([{ network: "Solana", scam_tokens: [{ symbol: "X", status: "scam" }] }]),
    /Invalid feed field: address/
  );
});
