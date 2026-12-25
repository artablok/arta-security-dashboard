# Arta Security — Legacy Static Threat Dashboard

A small, static HTML dashboard prototype maintained by **Arta Blockchain**.

**Live product:** [ARTA SECURITY](https://security.artablockchain.in/)  
**Threat-feed source:** [crypto-security-research](https://github.com/artablok/crypto-security-research)  
**Product documentation:** [arta-docs](https://github.com/artablok/arta-docs)

## Scope

This repository contains a single-page static dashboard (`index.html`) that currently:

- Loads the Solana token dataset from the public threat-feed repository.
- Loads alert records from the public `alerts/alerts.json` feed.
- Shows threats confirmed by the data source, unverified reports and incomplete records in separate groups.
- Hides known test records and shows how many were hidden.
- Provides a client-side text filter.

This is a legacy prototype, not the production ARTA SECURITY V6.1 client workspace, not a complete security-scanning backend and not a real-time guarantee.

## Run locally

Serve the repository with any static file server:

```bash
python3 -m http.server 8080
```

Open <http://127.0.0.1:8080/>.

## Important limitations

- The page currently fetches the Solana dataset only; the display should not be interpreted as complete multi-chain coverage.
- The alert refresh loop polls the public JSON feed; it is not a push notification or incident-response system.
- A risk level appears only when the feed supplies one. It is not an ARTA-RISK engine assessment.
- Public feed availability, freshness and completeness depend on the upstream repository and hosting provider.

## How records are classified

| Group | Condition |
|---|---|
| Confirmed by data source | All required fields are valid, `review_status` is `confirmed` and `evidence_url` is an HTTPS link |
| Unverified | All required fields are valid, but the confirmation is missing |
| Incomplete | A required field is missing or invalid, or the network conflicts |
| Hidden test record | A known placeholder value, `synthetic: true` or `is_test: true` |
| Unreadable | Not an object, or no usable identity |

Required threat fields: `name`, `symbol`, `type`, `address`, `status`, `first_detected`, plus the network. Required alert fields: `title`, `description`, `risk_level`, `address`, `chain`, `date`. Only Solana records can be confirmed.

Missing values are shown as “Not provided” and are never guessed. A bad record affects only itself; the whole feed is rejected only when its top level is invalid.

The current feed has no record with `review_status: "confirmed"` and an `evidence_url`, so it has no confirmed threats. Both the `confirmed` value and the `evidence_url` field are proposals for the feed contract. The confirmation comes from the data source. The page checks that the fields are present; it does not verify the threat or the evidence independently.

## Data freshness

For each feed the page shows two times:

- **Last successful update of this page:** when the browser last loaded and read the feed. Alerts are requested every 15 seconds, the Solana feed every 5 minutes.
- **Newest record date in the feed:** the latest exact date among the displayed records. Test records, year-only dates and future dates do not count.

A warning appears when the latest update failed, the last successful update is more than 15 minutes old, the newest record is more than 30 days old, or the feed gives no exact date. After a failed update, the last loaded records stay visible. A recent page update does not mean that the data itself is recent.

See [LIMITATIONS.md](./LIMITATIONS.md) before relying on this prototype.

## Security

Treat all public feed content as untrusted input. Do not add private credentials, customer information, private reports or server configuration to this static repository. The production client workspace and operator services are maintained separately.

## License

MIT


## Security hardening

The dashboard treats the public JSON feeds as untrusted input. Dynamic feed values are rendered with DOM node creation and `textContent`; the page does not interpolate feed values into HTML strings. Each record is validated separately, evidence links are shown as plain text, and network/JSON failures produce a safe unavailable message.

The page uses external JavaScript and CSS with a restrictive Content Security Policy. The repository also includes a `_headers` file for static hosts that support this convention (including Cloudflare Pages and Netlify). If the site is deployed on another host, configure the equivalent response headers there; the HTML meta policy cannot enforce every header directive, notably `frame-ancestors`.

Security regression tests:

```bash
node --test tests/*.test.cjs
```

The GitHub Actions workflow runs the tests and checks for unsafe HTML sinks on every pull request and push to `main`.

This repository hardening applies to this legacy static dashboard only. It does not establish the security posture of the separately hosted production ARTA SECURITY V6.1 workspace.
