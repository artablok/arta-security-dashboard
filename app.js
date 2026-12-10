"use strict";

document.addEventListener("DOMContentLoaded", () => {
  if (!window.ArtaSecurityDashboard) {
    document.getElementById("alerts").textContent = "Security dashboard could not start.";
    return;
  }
  window.ArtaSecurityDashboard.start({ document, fetch: window.fetch.bind(window) });
});
