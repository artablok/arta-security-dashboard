# Prototype limitations and operational notes

This repository is a legacy static dashboard prototype. Its current `index.html` fetches public JSON from the `crypto-security-research` repository and renders a limited Solana dataset and alert feed.

## Known scope boundaries

1. **Dataset scope:** the current token list request targets `database/solana.json`. It does not aggregate all feeds in the threat-intelligence repository.
2. **Confirmation:** “Confirmed by data source” repeats the review status in the feed. The page does not check the evidence or the blockchain.
3. **Alert polling:** the page polls the public alert JSON on an interval. Polling does not guarantee delivery, completeness, uniqueness or incident response.
4. **Risk level:** the page shows the feed value and does not calculate one. It is not equivalent to a full contract analysis or the production ARTA-RISK methodology.
5. **Test records:** only known placeholder values and explicit test flags are recognised. An unknown fake record would appear as unverified or incomplete.
6. **Freshness:** the feed does not state when it was last published. The page can show only its own update time and the newest record date.
7. **Upstream dependency:** feed freshness, availability and correctness depend on the public upstream repository and raw-content hosting.

## Security review note

Remote feed values are inserted as text, never as HTML. Each record is validated separately, and network and JSON failures are handled. This remains a prototype and has not had an independent security review.

## Not a production client

The production ARTA SECURITY V6.1 workspace is served separately at <https://security.artablockchain.in/>. This static repository does not contain its authenticated account workspace, report archive, scanner backend, owner tools or server-side access controls.
