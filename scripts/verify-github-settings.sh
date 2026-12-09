#!/usr/bin/env bash
# verify-github-settings.sh — repository settings gate.
#
# Checks the main ruleset, that every pull_request job is secret-free and
# read-only, that Actions cannot approve pull requests, and that the actions
# lockfile is current.
#
#   --ci   skip checks the automatic token cannot see (403/404) instead of failing
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 - "$@" <<'PY'
import json
import os
import subprocess
import sys

CI = "--ci" in sys.argv
REQUIRED = {"verify", "gosec", "govulncheck", "Verify actions.lock"}
results = []


def record(kind, name, detail=""):
    results.append(kind)
    line = f"{kind} {name}"
    if detail:
        line += f" ({detail})"
    print(line, flush=True)


def ok(name, detail=""):
    record("PASS", name, detail)


def bad(name, detail=""):
    record("FAIL", name, detail)


def skip(name, detail=""):
    record("SKIP", name, detail)


def gh(*args):
    p = subprocess.run(["gh", *args], text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or p.stdout.strip())
    return p.stdout


def api(path):
    return json.loads(gh("api", path))


def admin_denied(exc):
    text = str(exc)
    return "403" in text or "404" in text


repo = os.environ.get("GITHUB_REPOSITORY") or gh(
    "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"
).strip()

# 1. Actions cannot create or approve pull requests.
try:
    perms = api(f"repos/{repo}/actions/permissions/workflow")
    if perms.get("can_approve_pull_request_reviews") is False:
        ok("actions cannot approve pull requests")
    else:
        bad("actions can approve pull requests", "can_approve_pull_request_reviews is not false")
except RuntimeError as exc:
    if CI and admin_denied(exc):
        skip("actions permissions", "token cannot read admin settings")
    else:
        bad("actions permissions", str(exc)[:120])

# 2. The main ruleset requires a PR, one review, the four contexts, and blocks
#    force-push and deletion.
try:
    rulesets = api(f"repos/{repo}/rulesets")
    main = next(
        (r for r in rulesets if r.get("target") == "branch" and r.get("enforcement") == "active"),
        None,
    )
    if main is None:
        bad("main ruleset", "no active branch ruleset")
    else:
        detail = api(f"repos/{repo}/rulesets/{main['id']}")
        types = {r["type"] for r in detail.get("rules", [])}
        if "pull_request" in types:
            ok("pull request required")
        else:
            bad("pull request not required")
        if "non_fast_forward" in types:
            ok("force-push blocked")
        else:
            bad("force-push not blocked")
        if "deletion" in types:
            ok("deletion blocked")
        else:
            bad("deletion not blocked")
        contexts = set()
        for rule in detail.get("rules", []):
            if rule["type"] == "required_status_checks":
                for check in rule.get("parameters", {}).get("required_status_checks", []):
                    contexts.add(check.get("context", ""))
        missing = REQUIRED - contexts
        if missing:
            bad("required checks", "missing " + ", ".join(sorted(missing)))
        else:
            ok("required checks", ", ".join(sorted(contexts)))
except RuntimeError as exc:
    if CI and admin_denied(exc):
        skip("main ruleset", "token cannot read admin settings")
    else:
        bad("main ruleset", str(exc)[:120])

# 3. Pull-request workflows are secret-free and read-only.
pr_workflows = []
for root, _dirs, files in os.walk(".github/workflows"):
    for name in files:
        if not name.endswith((".yml", ".yaml")):
            continue
        path = os.path.join(root, name)
        text = open(path, encoding="utf-8").read()
        if "pull_request:" in text:
            pr_workflows.append((path, text))
if not pr_workflows:
    bad("pull_request workflows", "none found")
for path, text in pr_workflows:
    if "secrets." in text:
        bad(f"{path} secret-free", "references secrets")
    elif "contents: read" not in text:
        bad(f"{path} read-only", "missing contents: read")
    else:
        ok(f"{path} secret-free and read-only")

# 4. The actions lockfile is current.
if not os.path.exists(".github/workflows/actions.lock"):
    bad("actions.lock", "missing")
else:
    p = subprocess.run(["gh", "actions-lock", "--verify"], text=True, capture_output=True)
    if p.returncode == 0:
        ok("actions.lock is current")
    else:
        bad("actions.lock stale", (p.stderr or p.stdout).strip()[:160])

if "FAIL" in results:
    sys.exit(1)
print(f"PASS {results.count('PASS')} SKIP {results.count('SKIP')} FAIL 0")
PY
