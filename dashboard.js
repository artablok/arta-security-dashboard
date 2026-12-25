(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.ArtaSecurityDashboard = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const ALERTS_URL = "https://raw.githubusercontent.com/artablok/crypto-security-research/main/alerts/alerts.json";
  const DATA_URL = "https://raw.githubusercontent.com/artablok/crypto-security-research/main/database/solana.json";

  function isRecord(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  // Known placeholders produced by old test scripts. Compared as whole values, case-insensitively.
  const SYNTHETIC_VALUES = new Set([
    "auto_test_token", "fake_address", "exampleaddress123", "example scam token"
  ]);
  const SOLANA_ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
  const FEED_DATE = /^\d{4}(-\d{2}-\d{2})?$/;
  const RISK_LEVELS = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const MISSING = "Not provided";

  // Returns the feed value unchanged, or null. A missing value is never replaced by a guess.
  function text(value) {
    return typeof value === "string" && value.trim() !== "" && value.length <= 2000 ? value : null;
  }

  function isSynthetic(record) {
    if (record.synthetic === true || record.is_test === true) return true;
    const values = [record.address, record.id, record.name, record.symbol];
    return values.some((value) => typeof value === "string" && SYNTHETIC_VALUES.has(value.trim().toLowerCase()));
  }

  function riskLevel(record) {
    const level = (text(record.risk_level) || "").trim().toUpperCase();
    return RISK_LEVELS.has(level) ? level : null;
  }

  // "Confirmed" needs an explicit review status and an evidence link in the feed itself.
  function hasConfirmation(record) {
    const evidence = text(record.evidence_url);
    return record.verification_status === "confirmed" && evidence !== null && /^https:\/\/[^\s/]+/i.test(evidence);
  }

  function groups() {
    return { confirmed: [], unverified: [], incomplete: [], synthetic: 0, malformed: 0 };
  }

  function classify(result, record, item) {
    item.issues = item.required.filter((field) => item[field] === null).map((field) => "missing or invalid " + field);
    delete item.required;
    if (item.address !== null && (item.network || "").toLowerCase() === "solana" && !SOLANA_ADDRESS.test(item.address)) {
      item.issues.push("address format not recognised");
    }
    if (item.first_detected && !FEED_DATE.test(item.first_detected)) item.issues.push("date format not recognised");
    const ownNetwork = text(record.network);
    if (ownNetwork && item.network && ownNetwork.toLowerCase() !== item.network.toLowerCase()) item.issues.push("conflicting network");
    if (item.issues.length) result.incomplete.push(item);
    else if (hasConfirmation(record) && item.network.toLowerCase() === "solana") result.confirmed.push(item);
    else result.unverified.push(item);
  }

  // Only a broken top level rejects the feed. A bad record affects that record alone.
  function classifyThreatFeed(value) {
    if (!Array.isArray(value) || value.length > 10000) throw new TypeError("Invalid threat feed");
    const result = groups();
    for (const network of value) {
      if (!isRecord(network) || !Array.isArray(network.scam_tokens) || network.scam_tokens.length > 10000) {
        result.malformed += 1;
        continue;
      }
      for (const token of network.scam_tokens) {
        if (!isRecord(token)) { result.malformed += 1; continue; }
        if (isSynthetic(token)) { result.synthetic += 1; continue; }
        const item = {
          required: ["name", "symbol", "type", "address", "network", "status", "first_detected"],
          name: text(token.name),
          symbol: text(token.symbol),
          type: text(token.type),
          address: text(token.address),
          record_id: text(token.id),
          network: text(network.network),
          status: text(token.status),
          first_detected: text(token.first_detected),
          risk_level: riskLevel(token),
          description: text(token.description) || text(token.note),
          evidence_url: text(token.evidence_url)
        };
        if ([item.name, item.symbol, item.address, item.record_id].every((field) => field === null)) {
          result.malformed += 1;
          continue;
        }
        classify(result, token, item);
      }
    }
    return result;
  }

  function classifyAlertFeed(value) {
    if (!Array.isArray(value) || value.length > 10000) throw new TypeError("Invalid alert feed");
    const result = groups();
    for (const alert of value) {
      if (!isRecord(alert)) { result.malformed += 1; continue; }
      if (isSynthetic(alert)) { result.synthetic += 1; continue; }
      const item = {
        required: ["title", "description", "risk_level", "address", "network", "date"],
        title: text(alert.title),
        description: text(alert.description),
        risk_level: riskLevel(alert),
        address: text(alert.address),
        network: text(alert.chain),
        date: text(alert.date),
        evidence_url: text(alert.evidence_url)
      };
      if (item.title === null && item.description === null) { result.malformed += 1; continue; }
      classify(result, alert, item);
    }
    return result;
  }

  function element(document, tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function row(document, label, value) {
    const line = element(document, "div");
    line.append(document.createTextNode(label + ": "), document.createTextNode(value === null ? MISSING : value));
    return line;
  }

  function recordCard(document, item, kind, title, fields) {
    const card = element(document, "article", "card " + kind);
    card.append(element(document, "strong", "", title));
    const badge = { confirmed: "CONFIRMED", unverified: "UNVERIFIED REPORT", incomplete: "INCOMPLETE RECORD" }[kind];
    card.append(element(document, "div", "badge", badge));
    for (const [label, value] of fields) card.append(row(document, label, value));
    if (item.evidence_url) card.append(row(document, "Evidence", item.evidence_url));
    if (item.issues.length) card.append(row(document, "Data issues", item.issues.join("; ")));
    return card;
  }

  function threatCard(document, item, kind) {
    const fields = [
      ["Type", item.type], ["Address", item.address], ["Network", item.network],
      ["Status in feed", item.status], ["First detected", item.first_detected], ["Risk level", item.risk_level]
    ];
    if (item.address === null && item.record_id) fields.push(["Record ID", item.record_id]);
    if (item.description) fields.push(["Description", item.description]);
    return recordCard(document, item, kind, (item.name || "Name not provided") + " (" + (item.symbol || "no symbol") + ")", fields);
  }

  function alertCard(document, item, kind) {
    return recordCard(document, item, kind, item.title || "Title not provided", [
      ["Description", item.description], ["Address", item.address], ["Network", item.network],
      ["Date", item.date], ["Risk level", item.risk_level]
    ]);
  }

  function fill(document, root, cards, emptyText) {
    const fragment = document.createDocumentFragment();
    for (const card of cards) fragment.append(card);
    root.replaceChildren(cards.length ? fragment : element(document, "p", "empty", emptyText));
  }

  function summary(result) {
    return "Confirmed: " + result.confirmed.length + " | Unverified: " + result.unverified.length +
      " | Incomplete: " + result.incomplete.length + " | Test records hidden: " + result.synthetic +
      " | Unreadable: " + result.malformed;
  }

  function renderThreats(document, roots, result, searchValue, now) {
    const query = String(searchValue || "").trim().toLocaleLowerCase();
    const today = (now || new Date()).toISOString().slice(0, 10);
    const matches = (item) => [item.name, item.symbol].some((value) => (value || "").toLocaleLowerCase().includes(query));
    const cards = (kind) => result[kind].filter(matches).map((item) => threatCard(document, item, kind));
    const none = (message) => query ? "No matching records." : message;
    fill(document, roots.confirmed, cards("confirmed"), none("The feed contains no confirmed threats with evidence. This does not mean that any asset is safe."));
    fill(document, roots.unverified, cards("unverified"), none("No unverified reports."));
    fill(document, roots.incomplete, cards("incomplete"), none("No incomplete records."));
    fill(document, roots.fresh, result.confirmed.filter((item) => item.first_detected === today)
      .map((item) => threatCard(document, item, "confirmed")), "No confirmed threats dated today.");
    roots.stats.textContent = summary(result);
  }

  function renderAlerts(document, root, statsRoot, result) {
    const cards = ["confirmed", "unverified", "incomplete"]
      .flatMap((kind) => result[kind].map((item) => alertCard(document, item, kind)));
    fill(document, root, cards, "No current alerts in the feed. This does not mean that any asset is safe.");
    statsRoot.textContent = summary(result);
  }

  async function fetchJson(url, fetchImpl, timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs || 10000);
    try {
      const response = await fetchImpl(url, { signal: controller.signal, credentials: "omit", redirect: "error" });
      if (!response.ok) throw new Error("Feed request failed: HTTP " + response.status);
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  function start(options) {
    const document = options.document;
    const fetchImpl = options.fetch || fetch;
    const get = (id) => document.getElementById(id);
    const alertsRoot = get("alerts");
    const alertStats = get("alert-stats");
    const search = get("search");
    const roots = {
      confirmed: get("data"), unverified: get("unverified"), incomplete: get("incomplete"),
      fresh: get("new-threats"), stats: get("stats")
    };
    let threats = null;
    let lastAlerts = "";

    const showError = (root, message) => {
      root.replaceChildren(element(document, "p", "warning", message));
    };

    // Re-render the whole list so that alerts removed from the feed also leave the page.
    async function updateAlerts() {
      const result = classifyAlertFeed(await fetchJson(ALERTS_URL, fetchImpl));
      const key = JSON.stringify(result);
      if (key === lastAlerts) return;
      renderAlerts(document, alertsRoot, alertStats, result);
      lastAlerts = key;
    }

    async function refreshAlerts() {
      try {
        await updateAlerts();
      } catch (_) {
        lastAlerts = "";
        showError(alertsRoot, "Security alerts are temporarily unavailable.");
        alertStats.textContent = "";
      }
    }

    async function pollLatestAlert() {
      try {
        await updateAlerts();
      } catch (_) {
        // Keep the last successfully rendered alerts during temporary outages.
      }
    }

    async function loadThreats() {
      try {
        threats = classifyThreatFeed(await fetchJson(DATA_URL, fetchImpl));
        renderThreats(document, roots, threats, search.value, new Date());
      } catch (_) {
        threats = null;
        showError(roots.confirmed, "Threat data is temporarily unavailable or invalid.");
        for (const root of [roots.unverified, roots.incomplete, roots.fresh]) showError(root, "Records could not be loaded.");
        roots.stats.textContent = "";
      }
    }

    search.addEventListener("input", () => {
      if (threats) renderThreats(document, roots, threats, search.value, new Date());
    });

    refreshAlerts();
    loadThreats();
    const interval = setInterval(pollLatestAlert, 15000);
    return { refreshAlerts, pollLatestAlert, loadThreats, stop: () => clearInterval(interval) };
  }

  return { classifyThreatFeed, classifyAlertFeed, renderThreats, renderAlerts, fetchJson, start };
});
