"""Publish a minimal, public view of community issues. No package or release writes."""
import base64
import hashlib
from http.client import HTTPException
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, HTTPRedirectHandler, build_opener

REPO = "getpatched/requests"
API = "https://api.github.com/repos/"
LABELS = json.loads(Path("labels.json").read_text())
ALIASES = {"ubuntu": {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute"},
           "debian": {"11": "bullseye", "12": "bookworm", "13": "trixie"}}
NAME = r"[a-z0-9][a-z0-9.+-]{1,63}"
SHA = r"[0-9a-f]{40}"
CVE = r"CVE-[0-9]{4}-[0-9]{4,16}"
MANUAL = {"investigating", "declined", "superseded"}
PLANS = {"accepted", "in progress"}
AUTO = {"testing", "sponsor early access", "available"}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(url, method="GET", data=None):
    headers = {"User-Agent": "GetPatched-Community", "Accept": "application/json", "Content-Type": "application/json"}
    if url.startswith(API):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = Request(url, method=method, headers=headers,
                      data=None if data is None else json.dumps(data).encode())
    with build_opener(NoRedirect).open(request, timeout=30) as response:
        if response.url != url:
            raise ValueError("unexpected redirect")
        return json.load(response) if response.status != 204 else None


def fields(issue):
    parts = re.split(r"^### ([^\n]+)\n", (issue["body"] or "").replace("\r", ""), flags=re.M)
    values = {k: v.strip() for k, v in zip(parts[1::2], parts[2::2])}
    if len(values) != len(parts[1::2]):
        return None
    package = values.get("Package name", "")
    distro = values.get("Distribution", "").lower()
    release = values.get("Release", "").lower()
    arch = values.get("Architecture", "").lower()
    cve = values.get("Public CVE", "")
    cve = "" if cve == "_No response_" else cve.upper()
    types = [x["name"][6:] for x in issue["labels"] if x["name"].startswith("type: ") and x["name"] in LABELS]
    if (len(types) != 1 or not re.fullmatch(NAME, package) or distro not in ALIASES
            or not re.fullmatch(r"[a-z][a-z0-9]{1,24}|[0-9]{1,2}(?:\.[0-9]{1,2})?", release)
            or not re.fullmatch(r"[a-z0-9]{2,16}", arch)
            or (cve or types[0] == "patch") and not re.fullmatch(CVE, cve)
            or values.get("Use case", "") in ("", "_No response_")):
        return None
    if any(release in names.values() for system, names in ALIASES.items() if system != distro):
        return None
    target = f"{distro}-{ALIASES[distro].get(release, release)}-{arch}"
    return dict(package=package, target=target, cve=cve, kind=types[0])


def fingerprint(issue):
    kind = sorted(l["name"] for l in issue["labels"] if l["name"].startswith("type: "))
    content = json.dumps([kind, (issue["body"] or "").replace("\r", "")])
    return hashlib.sha256(content.encode()).hexdigest()


def validate_links(links):
    for number, link in links.items():
        if (re.fullmatch(r"[1-9][0-9]*", number) and set(link) == {"body", "plan"}
                and link["plan"] in PLANS and re.fullmatch(r"[a-f0-9]{64}", link["body"])):
            continue
        if (not re.fullmatch(r"[1-9][0-9]*", number)
                or set(link) != {"body", "source", "target", "version", "commit", "run"}
                or not re.fullmatch(r"[a-f0-9]{64}", link["body"])
                or not re.fullmatch(NAME, link["source"]) or not re.fullmatch(SHA, link["commit"])
                or not re.fullmatch(r"(ubuntu|debian)-[a-z0-9.]+-[a-z0-9]+", link["target"])
                or not re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]*\+getpatched[1-9][0-9]*", link["version"])
                or type(link["run"]) is not int or link["run"] <= 0):
            raise ValueError(f"invalid reviewed link for issue {number}")


def verified(link, run):
    title = f"{link['source']} on {link['target']} at {link['commit']}"
    return (run["id"] == link["run"] and run["event"] == "workflow_dispatch"
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == "getpatched/platform"
            and run["path"] == ".github/workflows/package-verification.yml" and run["head_branch"] == "main"
            and run["status"] == "completed" and run["conclusion"] == "success"
            and (run["display_title"] == "Verify " + title or
                 re.fullmatch("Verification only " + re.escape(title) + r"( request [0-9]+-[0-9]+)?", run["display_title"]) is not None))


def progress(row, link, catalogue, run, now):
    if not run or not verified(link, run):
        return "in progress"
    row.update(source=link["source"], commit=link["commit"], version=link["version"], run=link["run"])
    proof = catalogue.get((link["source"], link["target"]))
    if (not proof or proof["version"] != link["version"] or proof["commit"] != link["commit"]
            or proof["run"] != link["run"] or not isinstance(proof["binaries"], list)
            or (row["package"] != link["source"] and row["package"] not in proof["binaries"])
            or not isinstance(proof["advisoryPackages"], dict)):
        return "testing"
    if row["cve"]:
        covered = proof["advisoryPackages"].get(row["cve"])
        if (not isinstance(covered, list) or not covered or not set(covered).issubset(proof["binaries"])
                or (row["package"] in proof["binaries"] and row["package"] not in covered)):
            return "testing"
    checked = datetime.fromisoformat(proof["checked"].replace("Z", "+00:00"))
    if not timedelta() <= now - checked < timedelta(hours=24):
        return "testing"
    if proof["channel"] == "public":
        row["checked"] = proof["checked"]
        return "available"
    if (proof["channel"] == "early"
            and now < datetime.fromisoformat(proof["until"].replace("Z", "+00:00"))):
        row.update(checked=proof["checked"], until=proof["until"])
        return "sponsor early access"
    return "testing"


def plan(issues, links, catalogue, runs, now):
    groups, rows, changes = defaultdict(list), [], {}
    for issue in issues:
        n = issue["number"]
        labels = {l["name"] for l in issue["labels"]}
        statuses = {s[8:] for s in labels if s.startswith("status: ") and s in LABELS}
        # A maintainer's explicit disposition wins over automation.
        manual = statuses & MANUAL
        if len(manual) > 1:
            print(f"::warning::Conflicting maintainer labels on #{n}. Resolve manually.")
            changes[n] = (labels, {"status: " + s for s in manual})
            continue
        status = next(iter(manual), "requested")
        row = fields(issue)
        desired = {"status: " + s for s in manual}
        if not row:
            if issue["state"] == "closed" and status not in {"declined", "superseded"}:
                status = "closed"
            desired.add("needs details")
        else:
            link = links.get(str(n))
            if link and link["body"] == fingerprint(issue) and not manual:
                if "plan" in link:
                    status = link["plan"]
                elif link["target"] == row["target"]:
                    try:
                        status = progress(row, link, catalogue, runs.get(link["run"]), now)
                    except (KeyError, TypeError, ValueError, AttributeError):
                        print(f"::warning::Incomplete verification data for #{n}")
                        status = "in progress"
            if issue["state"] == "closed" and status not in {"declined", "superseded", "available"}:
                status = "closed"
            row.update(number=n, status=status, votes=issue["reactions"]["+1"])
            groups[row["package"], row["target"], row["cve"]].append(n)
            rows.append(row)
        if status != "closed":
            desired.add("status: " + status)
        changes[n] = (labels, desired)
    for row in rows:
        n = row["number"]
        matches = groups[row["package"], row["target"], row["cve"]]
        row["related"] = [other for other in matches if other != n][:3]
        if n != min(matches):
            changes[n][1].add("possible duplicate")
    return rows, changes


def all_issues():
    issues = {}
    for page in range(1, 101):
        batch = get(f"{API}{REPO}/issues?state=all&sort=created&direction=asc&per_page=100&page={page}")
        for item in batch:
            if "pull_request" not in item:
                issues[item["number"]] = item
        if len(batch) < 100:
            return issues
    raise ValueError("issue list exceeds current pagination limit")


def verified_scope(proof, run):
    """Intersect the active scope with what was actually verified at the time."""
    sha = proof["platformCommit"]
    if not run or not re.fullmatch(SHA, sha) or run["head_sha"] != sha:
        return None
    data = get(f"{API}getpatched/platform/contents/packages.json?ref={sha}")
    raw = base64.b64decode(data["content"])
    if data["encoding"] != "base64" or hashlib.sha256(raw).hexdigest() != proof["policySha256"]:
        return None
    policy = json.loads(raw)["packages"][proof["source"]]["targets"][proof["target"]]
    if (policy["packageVersion"] != proof["version"] or not isinstance(policy["binaryPackages"], list)
            or set(policy["binaryPackages"]) != set(proof["binaries"])):
        return None
    scopes = {}
    for cve in policy["targetCves"]:
        old = (policy["advisoryPackagesByCve"].get(cve) if policy.get("advisoryPackagesByCve") is not None
               else policy.get("advisoryPackages", policy["binaryPackages"]))
        current = proof["advisoryPackages"].get(cve)
        if isinstance(current, list) and isinstance(old, list):
            scopes[cve] = sorted(set(old) & set(current))
    return dict(proof, advisoryPackages=scopes)


def sync():
    from urllib.parse import quote
    links = json.loads(Path("links.json").read_text())
    validate_links(links)
    issues = all_issues()
    catalogue, runs = {}, {}
    run_ids = {link["run"] for n, link in links.items() if "run" in link and int(n) in issues}
    if run_ids:
        try:
            data = get("https://getpatched.dev/api/community-evidence")
            releases = data["releases"]
            if not isinstance(releases, list):
                raise ValueError("invalid release list")
        except (OSError, HTTPException, KeyError, TypeError, ValueError):
            releases = []
            print("::warning::Release evidence unavailable. Withholding release statuses.")
        for run in run_ids:
            try:
                runs[run] = get(f"{API}getpatched/platform/actions/runs/{run}")
            except (OSError, HTTPException, ValueError):
                print(f"::warning::Verification run {run} unavailable")
        for proof in releases:
            try:
                if proof["run"] in runs:
                    scoped = verified_scope(proof, runs[proof["run"]])
                    if scoped:
                        catalogue[proof["source"], proof["target"]] = scoped
            except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError):
                print("::warning::Could not confirm historical release scope")
    now = datetime.now(timezone.utc)
    rows, changes = plan(issues.values(), links, catalogue, runs, now)
    managed = {name for name in LABELS if not name.startswith("type: ")}
    for number, (labels, desired) in changes.items():
        remove, add = (labels & managed) - desired, desired - labels
        if not remove and not add:
            continue
        endpoint = f"{API}{REPO}/issues/{number}"
        try:
            current = get(endpoint)
            if ("pull_request" in current or current["updated_at"] != issues[number]["updated_at"]
                    or fingerprint(current) != fingerprint(issues[number])
                    or {l["name"] for l in current["labels"]} != labels):
                print(f"::warning::Issue #{number} changed during reconciliation")
                rows = [r for r in rows if r["number"] != number]
                continue
            for label in sorted(remove):
                get(endpoint + "/labels/" + quote(label, safe=""), "DELETE")
            if add:
                get(endpoint + "/labels", "POST", {"labels": sorted(add)})
        except HTTPError as error:
            if error.code not in (404, 410):
                raise
            print(f"::warning::Issue or label disappeared on #{number}. Retrying next sync.")
            rows = [r for r in rows if r["number"] != number]
    visible = {r["number"] for r in rows}
    for row in rows:
        row["related"] = [n for n in row["related"] if n in visible]
    out = Path("public")
    out.mkdir(exist_ok=True)
    (out / "requests.json").write_text(json.dumps({"updated": now.isoformat(), "requests": rows}) + "\n")
    print(f"Published feed prepared for {len(rows)} requests from {len(issues)} issues")


if __name__ == "__main__":
    sync()
