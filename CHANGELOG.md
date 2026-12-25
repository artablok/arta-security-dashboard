# Changelog

All notable changes to the Arta Security Dashboard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- One incomplete or damaged record no longer hides the whole feed.
- Threats confirmed by the data source, unverified reports and incomplete records are shown separately.
- Missing values are shown as “Not provided”. Risk is no longer inferred from the record type.
- Alerts removed from the feed now also leave the page.

### Removed
- Known test records from display; their number stays visible.
- Hard-coded “Monitoring Active”, “Database Online” and “Threats Detected” labels.

### Added
- Last successful update time, newest record date and warnings about outdated data.
- Regular refresh of the Solana feed. After a failed update, the last loaded records stay visible.
- Regression tests for empty, damaged, mixed, synthetic and outdated feeds, and for HTML in every displayed field.

## [1.1.0] - 2026-12-18

### Added
- CHANGELOG.md (this file)
- CODE_OF_CONDUCT.md - Contributor Covenant 2.1
- .github/ISSUE_TEMPLATE/bug_report.md
- .github/ISSUE_TEMPLATE/feature_request.md
- .github/PULL_REQUEST_TEMPLATE.md

## [1.0.0] - 2026-12-01

### Added
- Static single-page security dashboard (index.html)
- Dashboard logic (dashboard.js, app.js)
- Security regression tests (tests/)
- CI/CD workflow with unsafe HTML sink detection
- LIMITATIONS.md - documented prototype limitations
- _headers for CSP
