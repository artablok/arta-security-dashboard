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

  function requiredText(value, field) {
    if (typeof value !== "string" || value.length > 2000) {
      throw new TypeError("Invalid feed field: " + field);
    }
    return value;
  }

  function optionalText(value, field, fallback) {
    if (value === undefined || value === null) return fallback;
    return requiredText(value, field);
  }

  function validateThreatFeed(value) {
    if (!Array.isArray(value) || value.length > 10000) {
      throw new TypeError("Invalid threat feed");
    }
    return value.map((network) => {
      if (!isRecord(network) || !Array.isArray(network.scam_tokens) || network.scam_tokens.length > 10000) {
        throw new TypeError("Invalid network record");
      }
      return {
        network: requiredText(network.network, "network"),
        scam_tokens: network.scam_tokens.map((token) => {
          if (!isRecord(token)) throw new TypeError("Invalid token record");
          // Curated records vary across eras: some carry only
          // address/symbol/status. Optional fields fall back to
          // "unknown" instead of rejecting the whole feed.
          return {
            name: optionalText(token.name, "name", "unknown"),
            symbol: optionalText(token.symbol, "symbol", "unknown"),
            type: optionalText(token.type, "type", "unknown"),
            address: requiredText(token.address || token.id, "address"),
            status: optionalText(token.status, "status", "unknown"),
            first_detected: optionalText(token.first_detected, "first_detected", "unknown")
          };
        })
      };
    });
  }

  function validateAlertFeed(value) {
    if (!Array.isArray(value) || value.length > 2000) {
      throw new TypeError("Invalid alert feed");
    }
    return value.map((alert) => {
      if (!isRecord(alert)) throw new TypeError("Invalid alert record");
      return {
        title: requiredText(alert.title, "title"),
        description: requiredText(alert.description, "description"),
        risk_level: requiredText(alert.risk_level, "risk_level")
      };
    });
  }

  function element(document, tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderThreats(document, root, newRoot, statsRoot, networks, searchValue, now) {
    const fragment = document.createDocumentFragment();
    const newFragment = document.createDocumentFragment();
    const query = String(searchValue || "").toLocaleLowerCase();
    const today = (now || new Date()).toISOString().slice(0, 10);
    let total = 0;
    let highRisk = 0;

    for (const network of networks) {
      for (const token of network.scam_tokens) {
        total += 1;
        const isNew = token.first_detected === today;
        const high = token.type === "Dust Attack" || token.type === "Impersonation";
        if (high) highRisk += 1;
        if (!token.name.toLocaleLowerCase().includes(query) &&
            !token.symbol.toLocaleLowerCase().includes(query)) continue;

        const card = element(document, "article", "card" + (isNew ? " new" : ""));
        const heading = element(document, "div");
        const name = element(document, "strong", "", token.name);
        heading.append(name, document.createTextNode(" (" + token.symbol + ")"));
        card.append(heading);

        const fields = [
          ["Type: ", token.type],
          ["Address: ", token.address],
          ["Network: ", network.network],
          ["Status: ", "⚠ " + token.status]
        ];
        for (const [label, value] of fields) {
          const line = element(document, "div");
          line.append(document.createTextNode(label), document.createTextNode(value));
          card.append(line);
        }
        const risk = element(document, "div");
        risk.append(document.createTextNode("Risk Level: "));
        risk.append(element(document, "span", high ? "risk-high" : "risk-low", high ? "HIGH" : "LOW"));
        card.append(risk);
        if (isNew) card.append(element(document, "div", "", "🆕 NEW THREAT"));
        fragment.append(card);
        if (isNew) newFragment.append(card.cloneNode(true));
      }
    }

    root.replaceChildren(fragment);
    newRoot.replaceChildren(newFragment.childNodes.length ? newFragment : element(document, "p", "", "No new threats today"));
    statsRoot.textContent = "Total threats: " + total + " | High risk: " + highRisk;
  }

  function renderAlerts(document, root, alerts, prepend) {
    const fragment = document.createDocumentFragment();
    for (const alert of alerts) {
      const card = element(document, "article", "alert");
      card.append(element(document, "strong", "", alert.title));
      card.append(element(document, "p", "", alert.description));
      card.append(element(document, "p", "", "Risk: " + alert.risk_level));
      fragment.append(card);
    }
    if (prepend) root.prepend(fragment);
    else root.replaceChildren(fragment);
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
    const dataRoot = get("data");
    const newRoot = get("new-threats");
    const statsRoot = get("stats");
    const search = get("search");
    let networks = [];
    let lastAlertKey = "";

    const showError = (root, message) => {
      root.replaceChildren(element(document, "p", "warning", message));
    };

    async function refreshAlerts() {
      try {
        const alerts = validateAlertFeed(await fetchJson(ALERTS_URL, fetchImpl));
        renderAlerts(document, alertsRoot, alerts, false);
        const latest = alerts[alerts.length - 1];
        if (latest) lastAlertKey = JSON.stringify(latest);
      } catch (error) {
        showError(alertsRoot, "Security alerts are temporarily unavailable.");
      }
    }

    async function pollLatestAlert() {
      try {
        const alerts = validateAlertFeed(await fetchJson(ALERTS_URL, fetchImpl));
        const latest = alerts[alerts.length - 1];
        if (!latest) return;
        const key = JSON.stringify(latest);
        if (key === lastAlertKey) return;
        lastAlertKey = key;
        renderAlerts(document, alertsRoot, [latest], true);
      } catch (_) {
        // Keep the last successfully rendered alerts during temporary outages.
      }
    }

    async function loadThreats() {
      try {
        networks = validateThreatFeed(await fetchJson(DATA_URL, fetchImpl));
        renderThreats(document, dataRoot, newRoot, statsRoot, networks, search.value, new Date());
      } catch (error) {
        showError(dataRoot, "Threat data is temporarily unavailable or invalid.");
        showError(newRoot, "New threats could not be loaded.");
        statsRoot.textContent = "";
      }
    }

    search.addEventListener("input", () => {
      renderThreats(document, dataRoot, newRoot, statsRoot, networks, search.value, new Date());
    });

    refreshAlerts();
    loadThreats();
    const interval = setInterval(pollLatestAlert, 15000);
    return { refreshAlerts, pollLatestAlert, loadThreats, stop: () => clearInterval(interval) };
  }

  return { validateThreatFeed, validateAlertFeed, renderThreats, renderAlerts, fetchJson, start };
});
