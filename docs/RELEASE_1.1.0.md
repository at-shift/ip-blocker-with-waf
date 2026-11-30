# Release 1.1.0 — Login history and lockout observations

The release adds optional CloudSecure and Wordfence login records alongside the existing WAF sources. WAF detections, failed/disabled logins, invalid usernames, passkey failures/refusals and Wordfence lockout requests remain in separate source/result groups. Sources and outcomes are never summed to reach the repeat threshold.

## Upgrade behavior

- Existing settings, protected IPs, backups and managed .htaccess markers are retained. Existing WAF opt-ins do not enable any new source.
- Enable the desired sources individually in Connections & safety after updating. The observations screen is now labelled Security observations.
- Successful logins, logouts, unknown results and generic blocks are excluded. No usernames, account IDs, passwords, URLs, payloads or User-Agent fields are returned to this plugin.
- CloudSecure disabled status can include authentication policy refusals; Wordfence lockout counts represent recorded requests, not distinct lockout decisions. These observations are not proof of an attack.
- The existing manual refresh, latest-10,000-row/200-group bounds, rolling thresholds, administrator-only access, mandatory backup/confirmations and SDN measurement protections remain in place. No automatic IP blocking or external log sharing is added.

## Distributions

- `atshift-ip-blocker.zip`: the approved WordPress.org installation path and update service; no GitHub updater.
- `ip-blocker-with-waf.zip`: the original GitHub installation path and checksum-verifying GitHub updater for existing GitHub installations.
- Each ZIP has its own named `.sha256` companion. Do not activate both distributions together.
- GitHub tag: `v1.1.0`. WordPress.org stable tag: `1.1.0`.

## Validation

Validation was performed against the generated packages in a disposable WordPress 7.1 / PHP 8.6.0 / MySQL 8.4.9 environment on 2026-11-30 (Asia/Tokyo):

- 273 isolated regression assertions, including 94 new login-source permission, consent, privacy, status and rendering checks.
- 196 actual MySQL provider/retention/timezone and WordPress catalog assertions.
- 2,124 real WordPress metadata, translation, view, settings and access assertions across English plus all 14 bundled locales.
- All 142 messages in every non-English catalog passed completeness, format, technical-token and compiled-MO equality checks.
- PHP syntax and Git whitespace checks passed.
- Official ZIP installed before runtime checks and Plugin Check 2.2.0: no errors found, no categories excluded.
- Legacy GitHub ZIP installed separately: original path, version, updater registration and saved source choices verified.
- Both fresh archives passed integrity checks; official ZIP excludes tests, private files and the external updater.
- Previous feature UI verification covered saved source opt-out/opt-in, all three new sources, desktop 1440 × 1100 and mobile 390 × 844 without horizontal overflow or console/page errors. See LOGIN_HISTORY_VERIFICATION.md.

Provider schemas were checked against supplied CloudSecure WP Security 1.4.18 source and Wordfence upstream SVN source. Synthetic records exercise the adapters; this is not a full provider-generated authentication test on every release or hosting configuration. Other authentication mechanisms outside the supported action allowlist are not imported. No production site's plugin settings or server configuration was changed as part of validation.
