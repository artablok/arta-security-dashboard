# Arta Security — Legacy Static Threat Dashboard

A small, static HTML dashboard prototype maintained by **Arta Blockchain**.

**Live product:** [ARTA SECURITY](https://security.artablockchain.in/)  
**Threat-feed source:** [crypto-security-research](https://github.com/artablok/crypto-security-research)  
**Product documentation:** [arta-docs](https://github.com/artablok/arta-docs)

## Scope

This repository contains a single-page static dashboard (`index.html`) that currently:

- Loads the Solana token dataset from the public threat-feed repository.
- Loads alert records from the public `alerts/alerts.json` feed.
- Displays token names, symbols, addresses, network labels and basic risk labels.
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
- The “System Status” labels in the current prototype are static presentation text, not live health checks.
- The alert refresh loop polls the public JSON feed; it is not a push notification or incident-response system.
- Risk labels in this prototype use simple client-side rules and are not the ARTA-RISK engine assessment.
- Public feed availability, freshness and completeness depend on the upstream repository and hosting provider.

See [LIMITATIONS.md](./LIMITATIONS.md) before relying on this prototype.

## Security

Treat all public feed content as untrusted input. Do not add private credentials, customer information, private reports or server configuration to this static repository. The production client workspace and operator services are maintained separately.

## License

MIT


## Security hardening

The dashboard treats the public JSON feeds as untrusted input. Dynamic feed values are rendered with DOM node creation and `textContent`; the page does not interpolate feed values into HTML strings. Feed schemas are validated and network/JSON failures produce a safe unavailable message.

The page uses external JavaScript and CSS with a restrictive Content Security Policy. The repository also includes a `_headers` file for static hosts that support this convention (including Cloudflare Pages and Netlify). If the site is deployed on another host, configure the equivalent response headers there; the HTML meta policy cannot enforce every header directive, notably `frame-ancestors`.

Security regression tests:

```bash
node --test tests/*.test.cjs
```

The GitHub Actions workflow runs the tests and checks for unsafe HTML sinks on every pull request and push to `main`.

This repository hardening applies to this legacy static dashboard only. It does not establish the security posture of the separately hosted production ARTA SECURITY V6.1 workspace.
