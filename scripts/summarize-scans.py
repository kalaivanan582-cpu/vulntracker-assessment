#!/usr/bin/env python3
"""Print finding counts for every scan report. Usage: summarize-scans.py [outdir]"""
import json, sys, collections, os

MISSING = object()
d = sys.argv[1] if len(sys.argv) > 1 else "reports"

def load(name):
    p = os.path.join(d, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return MISSING
    with open(p) as f:
        return json.load(f)

def show(label, value):
    print(f"{label:<22} {value}")

x = load("sast.semgrep.json")
if x is MISSING: show("semgrep", "MISSING/EMPTY")
else:
    c = collections.Counter(r["extra"]["severity"] for r in x["results"])
    show("semgrep", f"{len(x['results'])} findings {dict(c)}")

x = load("sast.bandit.json")
if x is MISSING: show("bandit", "MISSING/EMPTY")
else:
    c = collections.Counter(r["issue_severity"] for r in x["results"])
    show("bandit", f"{len(x['results'])} findings {dict(c)}")

x = load("sca.pip-audit.json")
if x is MISSING: show("pip-audit", "MISSING/EMPTY")
else:
    deps = x["dependencies"] if isinstance(x, dict) else x
    vulns = [(dd["name"], dd["version"], v["id"]) for dd in deps for v in dd.get("vulns", [])]
    show("pip-audit", f"{len(vulns)} vulns in {len({v[0] for v in vulns})} packages")

x = load("sca.npm-audit.json")
if x is MISSING: show("npm audit", "MISSING/EMPTY")
else: show("npm audit", x.get("metadata", {}).get("vulnerabilities", x))

x = load("container.trivy.json")
if x is MISSING: show("trivy", "MISSING/EMPTY")
else:
    c = collections.Counter()
    mis = 0; sec = 0
    for r in x.get("Results", []):
        for v in r.get("Vulnerabilities") or []: c[v["Severity"]] += 1
        mis += len(r.get("Misconfigurations") or [])
        sec += len(r.get("Secrets") or [])
    show("trivy vulns", dict(c)); show("trivy misconfig/secret", f"{mis} / {sec}")

x = load("iac.checkov.json")
if x is MISSING: show("checkov", "MISSING/EMPTY")
else:
    x = x[0] if isinstance(x, list) else x
    show("checkov", x.get("summary"))

x = load("secrets.gitleaks.json")
if x is MISSING: show("gitleaks", "MISSING/EMPTY")
else: show("gitleaks", f"{len(x or [])} leaks")
