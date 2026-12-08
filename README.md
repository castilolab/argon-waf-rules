# Argon WAF - rules-bank feed

This repository publishes the **Argon WAF rules bank**: ready-made virtual patches and hardening rules.
Every Argon WAF server fetches `rules-bank.json` once a day from

    https://raw.githubusercontent.com/castilolab/argon-waf-rules/main/rules-bank.json

and accepts it **only** if `rules-bank.json.sig` is a valid signature made with CastiloLAB's private key.
New entries appear in **Rules → Rules bank** with a *New* badge and an alert. Nothing is applied by itself:
an administrator chooses the websites (optionally with *Try first*, log only for some days).

© CastiloLAB. Argon WAF is a product of CastiloLAB.

## Files

| File | What it is |
|---|---|
| `rules-bank.json` | the entries (id, category, severity, title, summary, details, false positives, references, rule) |
| `rules-bank.json.sig` | the Ed25519 signature of exactly that file |
| `tools/bank-sign.py` | checks, merges and signs the file |

The **private key is never in this repository.** Keep `argon-bank-signing.key` offline (and a backup copy).
`.gitignore` blocks `*.key` as a safety net.

## Publishing a new rule

1. Write and test the rule on a WAF: **Rules → Rules bank → + My rule** (use *Try first* on a real website).
2. On that WAF: **Export my rules** → `argon-waf-my-rules.json`.
3. Here:

   ```
   python3 tools/bank-sign.py add  rules-bank.json argon-waf-my-rules.json
   python3 tools/bank-sign.py sign rules-bank.json --key /path/to/argon-bank-signing.key
   git add rules-bank.json rules-bank.json.sig && git commit -m "Add <rule>" && git push
   ```

   Always commit **both** files together. A changed `rules-bank.json` without a new signature is rejected by every
   WAF (they keep the last good copy and raise an alert).

4. Each WAF picks it up within a day, or at once with **Check now** under *Rule updates*.

You can also edit `rules-bank.json` by hand, then run `check` and `sign`.

## Every entry must be unique (since 1.30.30)

`check`, `add` and `sign` refuse the file when:

- a CVE is already covered by another entry (extend that entry instead);
- the same pattern - a rule and the rules chained to it - appears in two entries;
- a rule id falls in the OWASP CRS range (900000-999999) or Coraza's recommended configuration (200000-200099);
- a pattern is copied from the OWASP Core Rule Set (compared with the CRS rules folder: `--crs DIR`, `ARGON_CRS_DIR`,
  or `/usr/share/modsecurity-crs/rules` when present). The CRS already runs on every website.

Use rule ids 10001-10899 for CastiloLAB entries (10900-10999 are for each WAF's *My rules*).

Entries whose `rule.action` is `log` are added in log-only mode; keep `deny` inside the SecLang so that *Block* works when
the administrator switches.

Vulnerabilities without a reliable public request pattern go on the [watch list](WATCHLIST.md), not into the feed.

## Entry format

```jsonc
{
  "id": "cve-2024-12345-example",            // a-z 0-9 -, unique, never reused for something else
  "cat": "Virtual patches (CVE)",
  "sev": "critical",                         // critical | high | medium | low
  "title": "Example product RCE (CVE-2024-12345)",
  "summary": "One line: what it blocks.",
  "details": "<p>HTML: p b i code ul li a pre only</p>",
  "fp": "When it could block legitimate traffic.",
  "refs": [{"t": "CVE-2024-12345 (NVD)", "u": "https://nvd.nist.gov/vuln/detail/CVE-2024-12345"}],
  "rule": {"name": "Example RCE (CVE-2024-12345)", "kind": "raw", "action": "deny",
           "params": {"seclang": "SecRule REQUEST_URI \"@rx ^/vulnerable\" \"id:10501,phase:1,deny,status:403,t:none,log,msg:'Example RCE',tag:'castilo-bank',severity:'CRITICAL'\""}}
}
```

* Raw SecLang ids: **10001-10899** for CastiloLAB entries (each id used by one entry only);
  10900-10999 are left for administrators' own rules.
* An entry with the same `id` as a built-in bank entry replaces it on every WAF (use this to fix an entry).
* Never remove an entry that WAFs may be using; mark it in its summary as superseded instead.

## Changing the signing key

`python3 tools/bank-sign.py keygen` makes a new pair. Put the new public key in every WAF
(*Rule updates → Settings → Trusted signing key*) **before** publishing a file signed with it.
