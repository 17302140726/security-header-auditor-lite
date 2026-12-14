# security-header-auditor-lite 🛡️

**HTTP security header auditor — zero-dependency, cron/CI-ready, free.**

Your site works. TLS is on. But your server is probably *not* telling browsers
to enforce HSTS, refuse iframes, or stop MIME-sniffing. Most sites are missing
several of the 8 headers that matter — and you only find out when someone
strips your HTTPS or frames your login page.

`security-header-auditor-lite` makes checking a cron line:

```cron
0 9 * * * /usr/bin/python3 /opt/sha-lite/security_header_auditor_lite.py \
    --file /opt/sha-lite/sites.txt || your-alert.sh
```

## Features

- **Zero dependencies** — Python 3.8+ stdlib only. `pip install nothing`.
- **8 headers audited, graded by severity** — HSTS + CSP = HIGH, nosniff +
  XFO = MEDIUM, referrer/permissions/COOP/CORP = LOW.
- **Cron/CI exit codes** — `0` all clean, `1` findings or unreachable host
  (alerts fire), `2` usage error.
- **Batch mode** — `--file sites.txt` (one URL per line, `#` comments).
- **Smart XFO exemption** — CSP `frame-ancestors` satisfies the XFO check.
- **Audits error pages too** — 4xx/5xx responses still carry headers worth checking.
- **100% local** — nothing uploaded anywhere; only your own machine makes the requests.

## Quick start

```bash
python3 security_header_auditor_lite.py audit https://yoursite.com
python3 security_header_auditor_lite.py audit https://site.com https://api.site.com
echo "https://yoursite.com" >> sites.txt
python3 security_header_auditor_lite.py audit --file sites.txt
python3 security_header_auditor_lite.py selftest   # offline verification
```

Sample output (a real audit of a site missing HSTS and CSP):

```
==============================================================
URL: https://example.com
  HTTP 200
  [HIGH] MISSING: strict-transport-security
        HSTS missing: first request can be downgraded to plain HTTP (SSL-strip).
  [HIGH] MISSING: content-security-policy
        CSP missing: any injected script runs unrestricted (XSS has no backstop).
  [MEDIUM] MISSING: x-content-type-options
        nosniff missing: browser may MIME-sniff uploads into scripts.
==============================================================
```

JSON output for dashboards: add `--json`.

## Exit codes

| code | meaning |
|------|---------|
| `0`  | all audited headers present |
| `1`  | at least one missing header **or** a host was unreachable (cron/CI should alert) |
| `2`  | usage error |

## Need more?

The full **Security Header Auditor** ships with a severity-graded report,
baseline diffing for continuous monitoring, and batch hardening guides — plus
50+ more dev/security CLI tools in the catalog:

- **[Security Header Auditor (full, $19)](https://qiliang.gumroad.com/l/epmlii)** — severity-graded report, baseline diffing & batch hardening guides
- **[Cert Sentinel](https://qiliang.gumroad.com/l/scndto)** & **[Env Drift Detector](https://qiliang.gumroad.com/l/pgsxer)** — pair with TLS expiry & .env checks
- **Full catalog (65+ zero-dependency tools)** → <https://qiliang.gumroad.com>

## License

MIT — see [LICENSE](LICENSE).
