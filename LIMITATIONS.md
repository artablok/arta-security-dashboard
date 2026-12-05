# Prototype limitations and operational notes

This repository is a legacy static dashboard prototype. Its current `index.html` fetches public JSON from the `crypto-security-research` repository and renders a limited Solana dataset and alert feed.

## Known scope boundaries

1. **Dataset scope:** the current token list request targets `database/solana.json`. It does not aggregate all feeds in the threat-intelligence repository.
2. **Status labels:** “Monitoring Active”, “Database Online” and “Threats Detected” are hard-coded presentation labels in the current page. They are not health-check results.
3. **Alert polling:** the page polls the public alert JSON on an interval. Polling does not guarantee delivery, completeness, uniqueness or incident response.
4. **Risk classification:** the page applies a small set of client-side type rules. These labels are not equivalent to a full contract analysis or the production ARTA-RISK methodology.
5. **Upstream dependency:** feed freshness, availability and correctness depend on the public upstream repository and raw-content hosting.

## Security review note

The current prototype renders remote feed values into HTML. Because feed content is external input, any future production use must replace HTML-string interpolation with safe DOM construction and text-node assignment, validate the feed schema and handle network/JSON failures explicitly. This repository should not be treated as a hardened production security interface until that work has been implemented and tested.

## Not a production client

The production ARTA SECURITY V6.1 workspace is served separately at <https://security.artablockchain.in/>. This static repository does not contain its authenticated account workspace, report archive, scanner backend, owner tools or server-side access controls.
