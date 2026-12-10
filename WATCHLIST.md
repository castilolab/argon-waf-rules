# Argon WAF rules bank - watch list

Vulnerabilities that commercial WAF vendors (Cloudflare's Managed Ruleset among them) cover, but for which **no public request
pattern** exists yet - or where the WAF engine cannot see the attack. They are **not** shipped as rules: a guessed pattern
either misses the real exploit or blocks legitimate traffic. Each one moves into `rules-bank.json` when a reliable indicator is
published. Reviewed 2026-12-08 (change 97, Argon WAF 1.30.30).

| CVE | Product | Why it is not a rule yet | What to do now |
|---|---|---|---|
| CVE-2026-24423 | SmarterMail ConnectToHub (KEV) | the exact API path is not confirmed publicly | update to build 9511+; CVE-2026-23760 (same chain) is covered by `cve-2026-23760-smartermail-reset` |
| CVE-2025-59718 | FortiOS / FortiProxy FortiCloud SSO | crafted SAML message, no request pattern | update; turn off FortiCloud SSO login on the admin interface |
| CVE-2026-21643 | FortiClient EMS 7.4.4 SQL injection | injection point not published (CRS 942 covers classic SQLi) | update EMS; keep the admin interface off the internet |
| CVE-2026-20079 | Cisco Secure FMC | management-plane request, path not public | update; management interfaces never on the internet |
| CVE-2025-40552 | SolarWinds Web Help Desk | exploit exists, path not public | update to WHD 2026.1 |
| CVE-2026-8451 | NetScaler SAML IdP memory over-read | memory corruption in the SAML parser, no pattern | update to 14.1-72.61 / 13.1-63.18 |
| CVE-2026-48276, CVE-2026-48282 | Adobe ColdFusion APSB26-68 (48282 KEV) | upload / traversal paths not published | apply APSB26-68; block `/CFIDE/administrator` from the internet (exposure rule) |
| CVE-2026-66066 | Rails Active Storage + libvips | crafted image file - content, not request syntax | update Rails 7.2.3.2 / 8.0.5.1 / 8.1.3.1 |
| CVE-2026-23864 | React Server Functions DoS | normal-looking Server Function call | update React 19.0.4 / 19.1.5 / 19.2.4 |
| CVE-2026-21589 | Atlassian file access (KEV) | path not public | apply Atlassian's fix |
| CVE-2026-103849 | Magento / Adobe Commerce template injection (APSB26-153) | PoC not published | apply APSB26-153 |
| CVE-2026-131914 | Idunno.AntiCsrf ASP.NET deserialization (KEV) | no fix and no public payload format | remove the package or restrict the endpoints |
| CVE-2026-119561, CVE-2026-119426 | phpMyAdmin WebAuthn 2FA bypass, CSRF on /sql | application logic, no unique pattern | update phpMyAdmin; CVE-2026-119428 (setup SSRF) is covered |
| CVE-2026-102989 | TanStack Start reflected XSS | the CRS XSS rules (941) already apply; no specific path | update @tanstack/*-start |
| CVE-2026-129506, CVE-2026-15353 | PHP SOAP (DTD in a request; malformed arraySize) | Coraza parses XML bodies itself and drops the DOCTYPE; attribute names are not kept, so neither is visible to a rule without switching XML inspection off | update PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 |
| CVE-2026-129289 | PHP-FPM leftover body bytes read as FastCGI | the smuggled bytes ride in bodies of any content type, which the engine does not expose to rules | update PHP; do not use `fastcgi_keep_conn` |

## Not included on purpose

- **Leaked-password check** (Cloudflare "Exposed Credentials"): needs a breached-password service (k-anonymity lookup) at
  login time - a separate feature, offered as change 98.

## Related engine finding (1.30.30)

Coraza fills `REQUEST_BODY` only for URL-encoded bodies (and the `raw` processor). JSON bodies are visible as
`ARGS` (`json.*`), XML bodies only as `XML:/*` text and attribute values. The older bank entry `inj-xxe` (rule 10503) targets
`REQUEST_BODY` and therefore does not see `text/xml` / `application/xml` bodies. New entries in 1.30.30 target `ARGS` for JSON
APIs for this reason.

## Web shells and backdoors (1.30.34, change 116)
Seven entries, category "Web shells and backdoors" (ids 10729-10736): scripts run from upload / media folders, well-known
web-shell file names, AntSword / China Chopper / Godzilla loaders, bare reconnaissance commands in cmd / exec parameters,
command output in a script page's answer (log first), JSP / ASP.NET / CGI uploads, server-configuration uploads. The OWASP
CRS already covers known shell pages in responses (RESPONSE-955) and PHP code in parameters (933xxx); none of these
patterns repeats a CRS pattern (bank-sign check). Feed: 71 entries, signed 2026-12-10.
