#!/usr/bin/env python3
"""Security Header Auditor — HTTP security header auditor for busy site owners.

Usage:
  security_headers.py audit <url> [more_urls...]        Audit one or more URLs
  security_headers.py audit --file urls.txt             Audit list from file (# comments ok)
  security_headers.py selftest                          Run built-in self test
  security_headers.py --help                            Show help

Modes: audit (default command), selftest.
Exit codes: 0 = all clean, 1 = missing headers found (cron/CI alert), 2 = bad usage.
100% local: URLs are only fetched by your machine, nothing is uploaded.
"""
import argparse
import json
import ssl
import sys
import urllib.request
import urllib.error

# ---------------------------------------------------------------- constants

# (header, severity, why-it-matters). LOW = hardening, HIGH = classic oops.
CHECKS = [
    ("strict-transport-security", "HIGH",
     "HSTS missing: first request can be downgraded to plain HTTP (SSL-strip)."),
    ("content-security-policy", "HIGH",
     "CSP missing: any injected script runs unrestricted (XSS has no backstop)."),
    ("x-content-type-options", "MEDIUM",
     "nosniff missing: browser may MIME-sniff uploads into scripts."),
    ("x-frame-options", "MEDIUM",
     "Framing control missing: page can be iframed (clickjacking). "
     "OK only if CSP frame-ancestors is set."),
    ("referrer-policy", "LOW",
     "Referrer-Policy missing: full URLs (with tokens) may leak via Referer."),
    ("permissions-policy", "LOW",
     "Permissions-Policy missing: camera/mic/geolocation not explicitly gated."),
    ("cross-origin-opener-policy", "LOW",
     "COOP missing: window cross-origin isolation not enforced."),
    ("cross-origin-resource-policy", "LOW",
     "CORP missing: your resources can be hot-linked from attacker sites."),
]

SEV_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


def normalize_url(u: str) -> str:
    u = u.strip()
    if not u:
        return ""
    if "://" not in u:
        u = "http://" + u
    return u


def fetch_headers(url: str, timeout: float = 12.0, insecure: bool = False):
    """Return (status_code, headers_dict, error_or_None)."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, dict(resp.headers), None
    except urllib.error.HTTPError as e:
        # 4xx/5xx still carry headers worth auditing
        return e.code, dict(e.headers or {}), None
    except Exception as e:  # DNS fail, refused, timeout, SSL...
        return None, None, str(e)


def audit_headers(headers: dict):
    """Return list of findings: (severity, header, why). Sorted HIGH first."""
    h = {k.lower(): v for k, v in headers.items()}
    findings = []
    for name, sev, why in CHECKS:
        if name not in h:
            # x-frame-options satisfied by CSP frame-ancestors
            if name == "x-frame-options" and "frame-ancestors" in h.get(
                    "content-security-policy", "").lower():
                continue
            findings.append((sev, name, why))
    findings.sort(key=lambda f: -SEV_RANK[f[0]])
    return findings


def audit_url(url: str, timeout: float = 12.0, insecure: bool = False) -> dict:
    url = normalize_url(url)
    status, headers, err = fetch_headers(url, timeout=timeout, insecure=insecure)
    if err:
        return {"url": url, "error": err, "findings": [], "status": None}
    findings = audit_headers(headers or {})
    return {"url": url, "status": status, "findings": findings,
            "error": None, "headers": {k.lower(): v for k, v in (headers or {}).items()}}


def grade(results: list) -> int:
    """Exit code: 0 clean, 1 any finding or fetch error, 2 usage error (caller)."""
    for r in results:
        if r["error"]:
            return 1  # unreachable host is itself an alert
    worst = 0
    for r in results:
        for sev, _h, _w in r["findings"]:
            worst = max(worst, SEV_RANK[sev])
    return 1 if worst else 0


# ---------------------------------------------------------------- reporting

def report(results: list, as_json: bool = False, quiet: bool = False) -> None:
    if as_json:
        out = []
        for r in results:
            out.append({
                "url": r["url"],
                "http_status": r["status"],
                "error": r["error"],
                "missing": [{"severity": s, "header": h, "why": w}
                            for s, h, w in r["findings"]],
            })
        print(json.dumps(out, indent=2))
        return
    any_problem = False
    for r in results:
        print("=" * 62)
        print("URL:", r["url"])
        if r["error"]:
            print("  ERROR:", r["error"])
            any_problem = True
            continue
        print("  HTTP", r["status"])
        if not r["findings"]:
            print("  CLEAN — all %d audited headers present." % len(CHECKS))
            continue
        any_problem = True
        for sev, name, why in r["findings"]:
            print("  [%s] MISSING: %s" % (sev, name))
            if not quiet:
                print("        %s" % why)
    print("=" * 62)
    if not any_problem:
        print("RESULT: CLEAN")


def load_urls_from_file(path: str) -> list:
    urls = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def run_selftest() -> int:
    """Offline self test: no network. Returns 0 if all pass."""
    failures = []

    def check(name, cond):
        if cond:
            print("PASS %s" % name)
        else:
            print("FAIL %s" % name)
            failures.append(name)

    # 1. clean headers -> no findings
    clean = {n.upper(): "x" for n, _s, _w in CHECKS}
    check("clean-headers-zero-findings", audit_headers(clean) == [])

    # 2. all missing -> 8 findings, HIGH first
    f = audit_headers({})
    check("empty-headers-8-findings", len(f) == 8)
    check("high-severity-sorted-first", f and f[0][0] == "HIGH" and f[1][0] == "HIGH")

    # 3. HSTS-only missing is detected as HIGH
    almost = {n.upper(): "x" for n, _s, _w in CHECKS if n != "strict-transport-security"}
    f = audit_headers(almost)
    check("hsts-missing-detected",
          len(f) == 1 and f[0][1] == "strict-transport-security" and f[0][0] == "HIGH")

    # 4. frame-ancestors in CSP satisfies x-frame-options
    csp_ok = {n.upper(): "x" for n, _s, _w in CHECKS if n != "x-frame-options"}
    csp_ok["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    f = audit_headers(csp_ok)
    check("frame-ancestors-satisfies-xfo", len(f) == 0)

    # 5. grade: clean -> 0, findings -> 1
    clean_res = {"url": "x", "status": 200, "error": None, "findings": []}
    dirty_res = {"url": "x", "status": 200, "error": None,
                 "findings": [("HIGH", "strict-transport-security", "why")]}
    check("grade-clean-rc0", grade([clean_res]) == 0)
    check("grade-dirty-rc1", grade([dirty_res]) == 1)

    # 6. normalize: bare domain gets scheme
    check("normalize-bare-domain",
          normalize_url("example.com") == "http://example.com")
    check("normalize-keeps-scheme",
          normalize_url("https://example.com") == "https://example.com")

    # 7. JSON report shape
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        report([clean_res, dirty_res], as_json=True)
    try:
        arr = json.loads(buf.getvalue())
        ok = (isinstance(arr, list) and len(arr) == 2
              and arr[0]["missing"] == [] and len(arr[1]["missing"]) == 1
              and arr[1]["missing"][0]["severity"] == "HIGH"
              and "header" in arr[1]["missing"][0] and "why" in arr[1]["missing"][0])
    except Exception:
        ok = False
    check("json-report-shape", ok)

    # 8. file loader skips comments/blanks
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("# comment line\n\nexample.com\n  spaced.org  \n")
        tmp = tf.name
    try:
        urls = load_urls_from_file(tmp)
        check("file-loader-comments", urls == ["example.com", "spaced.org"])
    finally:
        os.unlink(tmp)

    print("-" * 40)
    if failures:
        print("SELFTEST: %d FAILURES" % len(failures))
        return 1
    print("SELFTEST: ALL PASS")
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="security_headers.py",
        description="HTTP security header auditor — zero-dependency, 100%% local.",
        epilog="exit codes: 0 clean / 1 findings (cron alert) / 2 usage error")
    parser.add_argument("command", nargs="?", default=None,
                        help="audit | selftest (omit: show help, rc=2)")
    parser.add_argument("targets", nargs="*", help="URLs or bare domains")
    parser.add_argument("--file", metavar="F", help="read URLs from file (# comments ok)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--quiet", action="store_true", help="findings only, no advice")
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS verification (for staging hosts)")
    args = parser.parse_args(argv)

    # 铁律0: no optional-arg default path — no command at all = usage error
    if not args.command or (not args.targets and not args.file):
        if args.command == "selftest":
            return run_selftest()
        parser.print_help(sys.stderr)
        return 2

    cmd = args.command
    if cmd == "selftest":
        return run_selftest()
    if cmd != "audit":
        print("unknown command: %s (use audit|selftest)" % cmd, file=sys.stderr)
        return 2

    if args.file:
        try:
            urls = load_urls_from_file(args.file)
        except OSError as e:
            print("cannot read file: %s" % e, file=sys.stderr)
            return 2
        if not urls:
            print("no URLs in file", file=sys.stderr)
            return 2
    else:
        urls = args.targets

    results = [audit_url(u, timeout=args.timeout, insecure=args.insecure) for u in urls]
    report(results, as_json=args.json, quiet=args.quiet)
    return grade(results)


if __name__ == "__main__":
    sys.exit(main())
