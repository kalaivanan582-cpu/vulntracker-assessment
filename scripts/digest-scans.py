#!/usr/bin/env python3
"""Compact one-line-per-finding digest of the scan reports.
Usage: python3 scripts/digest-scans.py [reportdir] > /tmp/digest.txt"""
import json, os, sys

MISSING = object()
d = sys.argv[1] if len(sys.argv) > 1 else "reports"
SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

def load(name):
    p = os.path.join(d, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return MISSING
    with open(p) as f:
        return json.load(f)

def short(s, n=150):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"

def head(t):
    print(f"\n##### {t}")

x = load("sast.semgrep.json")
head("SEMGREP")
if x is MISSING: print("missing")
else:
    for r in x.get("results", []):
        e = r.get("extra", {})
        print(f"{e.get('severity')} | {r['check_id'].split('.')[-1]} | {r['path']}:{r['start']['line']} | {short(e.get('message'), 110)}")

x = load("sast.bandit.json")
head("BANDIT")
if x is MISSING: print("missing")
else:
    for r in x.get("results", []):
        print(f"{r['issue_severity']}/{r['issue_confidence']} | {r['test_id']} | {r['filename']}:{r['line_number']} | {short(r['issue_text'], 110)}")

x = load("sca.pip-audit.json")
head("PIP-AUDIT (package==version: id [CVE] fix)")
if x is MISSING: print("missing")
else:
    deps = x["dependencies"] if isinstance(x, dict) else x
    for dd in deps:
        vs = dd.get("vulns", [])
        if not vs: continue
        print(f"{dd['name']}=={dd['version']}: {len(vs)} vulns")
        for v in vs:
            cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
            print(f"   {v['id']} {cves[:1]} fix={v.get('fix_versions')}")

x = load("sca.npm-audit.json")
head("NPM AUDIT")
if x is MISSING: print("missing")
else:
    print(x.get("metadata", {}).get("vulnerabilities"))
    for name, v in x.get("vulnerabilities", {}).items():
        titles = [short(i.get("title"), 70) for i in v.get("via", []) if isinstance(i, dict)]
        print(f"{v.get('severity')} | {name} | range={v.get('range')} | fix={v.get('fixAvailable')} | {titles[:3]}")

x = load("container.trivy.json")
head("TRIVY")
if x is MISSING: print("missing")
else:
    rows, mis, sec = [], [], []
    for r in x.get("Results", []):
        for v in r.get("Vulnerabilities") or []:
            rows.append((SEV.get(v["Severity"], 4), r.get("Class"), v["Severity"], v["PkgName"],
                         v["InstalledVersion"], v["VulnerabilityID"], v.get("FixedVersion", "-")))
        for m in r.get("Misconfigurations") or []:
            mis.append(f"{m.get('Severity')} | {m.get('ID')} | {short(m.get('Title'), 90)}")
        for s in r.get("Secrets") or []:
            sec.append(f"{s.get('Severity')} | {s.get('RuleID')} | {r.get('Target')}")
    counts = {}
    for row in rows: counts[row[2]] = counts.get(row[2], 0) + 1
    print("totals:", counts)
    rows.sort()
    shown = [r for r in rows if r[0] <= 1]          # CRITICAL + HIGH only
    print(f"CRITICAL/HIGH ({len(shown)}), class | sev | pkg | installed | id | fixed:")
    for r in shown[:60]:
        print(f"{r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} | {r[6]}")
    if len(shown) > 60: print(f"... {len(shown) - 60} more")
    print("misconfigs:", *mis, sep="\n  ") if mis else print("misconfigs: none")
    print("secrets:", *sec, sep="\n  ") if sec else print("secrets: none")

x = load("iac.checkov.json")
head("CHECKOV (failed checks)")
if x is MISSING: print("missing")
else:
    for blk in (x if isinstance(x, list) else [x]):
        print(blk.get("check_type"), blk.get("summary"))
        seen = set()
        for c in blk.get("results", {}).get("failed_checks", []):
            key = (c["check_id"], c.get("resource"))
            if key in seen: continue
            seen.add(key)
            print(f"{c['check_id']} | {short(c['check_name'], 70)} | {c.get('resource')} | {c.get('file_path')}")

x = load("secrets.gitleaks.json")
head("GITLEAKS")
if x is MISSING: print("missing")
else:
    for l in x or []:
        print(f"{l.get('RuleID')} | {l.get('File')}:{l.get('StartLine')} | commit {str(l.get('Commit'))[:7]}")
