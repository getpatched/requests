"""Maintain ten open requests with public, mechanically checked Ubuntu fixes."""

import argparse
import base64
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import queue_sync as queue
import ubuntu_evidence as ubuntu

TARGET = 10
LABELS = ["type: patch", "status: requested"]
VERSION = r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]{0,119}"
SHA256 = r"[0-9a-f]{64}"
REPOSITORY = queue.API + queue.REPO


def targets(policy):
    enabled = set()
    for suite in ubuntu.TARGETS:
        item = policy["targets"].get(f"ubuntu-{suite}-amd64")
        if not item or item["repository"]["enabled"] is not True:
            continue
        if (
            item["distribution"] != "Ubuntu"
            or item["releaseVersion"] != ubuntu.SUITES[suite]
            or item["codename"] != suite
            or item["architecture"] != "amd64"
            or item["repository"]["suite"] != suite
            or item["repository"]["architecture"] != "amd64"
            or item["build"]["containerPlatform"] != "linux/amd64"
            or item.get("kernel")
            or item.get("kernels")
        ):
            raise ValueError("unexpected target profile")
        enabled.add(suite)
    return enabled


def scope():
    # Intersect the live public service with the protected Platform policy.
    content = queue.get(queue.API + "getpatched/platform/contents/packages.json?ref=main")
    if content["encoding"] != "base64":
        raise ValueError("unreadable Platform policy")
    main = json.loads(base64.b64decode(content["content"]))
    live = queue.get("https://getpatched.dev/packages.json")
    recipes = queue.get("https://getpatched.dev/recipes.json")
    if not recipes or not main["packages"] or not live["packages"]:
        raise ValueError("incomplete package inventory")
    excluded = set(main["packages"]) | set(live["packages"]) | {r["source"] for r in recipes}
    for page in range(1, 101):
        repos = queue.get(queue.PUBLIC_REPOS + str(page))
        excluded.update(
            r["name"].lower().removeprefix("packaging-")
            for r in repos
            if r["name"].startswith("packaging-")
        )
        if len(repos) < 100:
            break
    else:
        raise ValueError("incomplete repository inventory")
    if "template" not in excluded:
        raise ValueError("missing packaging repository inventory")
    return targets(main) & targets(live), excluded


@dataclass(frozen=True)
class QueueState:
    slots: int
    packages: set[str]
    cves: set[str]


def requested_package(issue):
    # Reserve an unambiguous source even if the rest of the form still needs details.
    parts = re.split(r"^### ([^\n]+)\n", (issue["body"] or "").replace("\r", ""), flags=re.M)
    names = [value.strip() for key, value in zip(parts[1::2], parts[2::2]) if key == "Package name"]
    if len(names) == 1 and re.fullmatch(queue.NAME, names[0]):
        return names[0]


def history(own=(), *, visibility_only=False):
    # GitHub's list index may lag a successful issue POST. Retry reads only.
    for delay in (0, 2, 4, 8, 16):
        if delay:
            time.sleep(delay)
        issues = queue.all_issues()  # Includes closed issues and omits pull requests.
        if set(own).issubset(issues):
            if visibility_only:
                return None
            if any(issues[n]["state"] != "open" for n in own):
                return None
            break
    else:
        raise RuntimeError("New request still absent from GitHub issue list. Stopped without retrying POST.")
    opened = [item for item in issues.values() if item["state"] != "closed"]
    packages = {name for item in opened if (name := requested_package(item))}
    cves = {
        cve
        for item in issues.values()
        for cve in re.findall(
            r"\b" + queue.CVE + r"\b", (item["title"] + "\n" + (item["body"] or "")).upper()
        )
    }
    return QueueState(max(0, TARGET - len(opened)), packages, cves)


def prepare():
    state = history()
    print(f"Open slots to reach {TARGET} requests: {state.slots}")
    if not state.slots:
        print("Queue at or above target. Skipping search.")
        return
    suites, excluded = scope()
    excluded.update(state.packages)
    if not suites:
        print("No matching enabled Ubuntu amd64 target.")
        return
    return dict(suites=sorted(suites), excluded=sorted(excluded), skipped=sorted(state.cves), slots=state.slots)


def scan(config):
    now = datetime.now(timezone.utc)
    if not config or config["slots"] <= 0:
        return []
    deadline = time.monotonic() + 20 * 60
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        path = root / "osv.tar.xz"
        ubuntu.fetch(ubuntu.FEED, path, ubuntu.MAX_BYTES)
        rows = list(
            ubuntu.leads(
                path, set(config["suites"]), set(config["excluded"]), set(config["skipped"]), now
            )
        )
        if not rows:
            return []
        suites = {row["suite"] for row in rows} | {s for row in rows for s, _ in row["fixes"]}
        indexes = {s: ubuntu.update(root, s) for s in sorted(suites)}
        ranked, packages = ubuntu.ranked(rows, indexes)
        print(f"Examining {len(set(item[5] for item in ranked))} sources with newer fixes")
        chosen = ubuntu.select(ranked, packages, root, min(TARGET, config["slots"]), deadline=deadline)
        print(f"Qualified {len(chosen)} proposals for {config['slots']} slots.")
        return chosen


def validate(item, now):
    name, suite, newer, cve = (item[key] for key in ("source", "suite", "newer", "cve"))
    if (
        not re.fullmatch(queue.NAME, name)
        or name.startswith(("linux", "nvidia", "firmware-", "u-boot"))
        or suite not in ubuntu.TARGETS
        or newer not in ubuntu.SUITES
        or ubuntu.SUITES[newer] <= ubuntu.SUITES[suite]
        or not re.fullmatch(queue.CVE, cve)
        or not re.fullmatch(re.escape(cve) + r"\.(patch|diff)", item["patch"], re.IGNORECASE)
    ):
        raise ValueError("invalid candidate")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", item["date"]) or not ubuntu.recent(item["date"], now):
        raise ValueError("invalid advisory date")
    if (
        type(item["reach"]) != int
        or not 0 <= item["reach"] <= 1000000
        or type(item["score"]) not in (int, float)
        or not 4 <= item["score"] <= 10
        or type(item["rank"]) not in (int, float)
        or item["rank"] != ubuntu.priority(item["score"], item["reach"])
    ):
        raise ValueError("invalid ranking")
    for key in ("version", "fixed", "donor"):
        if not re.fullmatch(VERSION, item[key]):
            raise ValueError("invalid package version")
    for key in ("sha256", "archive_hash", "source_hash"):
        if not re.fullmatch(SHA256, item[key]):
            raise ValueError("invalid checksum")
    for key, version, extension in (
        ("archive", "donor", r"\.debian\.tar\.(xz|gz|bz2)"),
        ("source_url", "version", r"\.dsc"),
    ):
        filename = name + "_" + item[version].split(":")[-1]
        if not re.fullmatch(
            re.escape(ubuntu.ARCHIVE)
            + r"pool/(main|universe)/[a-z0-9]+/"
            + re.escape(name + "/" + filename)
            + extension,
            item[key],
        ):
            raise ValueError("untrusted archive reference")


def payload(item, now):
    validate(item, now)
    name, suite, newer, cve = (item[key] for key in ("source", "suite", "newer", "cve"))
    body = f"""Automated backport proposal for maintainer review. No build or publication was requested.

### Package name

{name}

### Distribution

Ubuntu

### Release

{suite}

### Architecture

amd64

### Installed version

{item["version"]}

### Public CVE

{cve}

### Upstream fix

[Ubuntu advisory](https://ubuntu.com/security/{cve}) · [Public {newer} patch archive]({item["archive"]})

Ubuntu lists the fix in {newer} `{item["fixed"]}`. The active patch `debian/patches/{item["patch"]}` from `{item["donor"]}` passed `git apply --check` against the [public {suite} source]({item["source_url"]}). Ubuntu Pro may already offer a fix.

### Use case

Review this user-space backport for Ubuntu {ubuntu.SUITES[suite]} amd64. Confirm upstream completeness, affected binaries and licensing. Reproduce the baseline and run upstream, patched, installed-package and scan checks before considering release.

- Published {item["date"]} · maximum reported CVSS v3 base score {item["score"]:.1f}/10
- {item["reach"]} other binary packages reference this source's binaries in Depends or Pre-Depends. This measures dependency reach only.
- Priority {item["rank"]:.3f}/10 · [Method](https://github.com/getpatched/requests#automatic-backport-requests)
- Source descriptor SHA-256 `{item["source_hash"]}`
- Patch archive SHA-256 `{item["archive_hash"]}`
- Patch SHA-256 `{item["sha256"]}`
"""
    return dict(title=f"[Patch] {name} · {cve} · Ubuntu {suite} amd64", body=body, labels=LABELS)


def submit(items, write=False):
    if not isinstance(items, list) or len(items) > TARGET:
        raise ValueError("invalid batch")
    now = datetime.now(timezone.utc)
    bodies = [payload(item, now) for item in items]
    if any(len({item[k] for item in items}) != len(items) for k in ("source", "cve")):
        raise ValueError("duplicate batch")
    created = []
    previewed = 0
    for item, body in zip(items, bodies):
        suites, excluded = scope()
        state = history(created)
        if state is None or state.slots <= previewed:
            print("Queue is full or a submitted request was closed. Stopping.")
            break
        if (item["suite"] not in suites or item["source"] in excluded
                or item["source"] in state.packages or item["cve"] in state.cves):
            continue
        print(body["title"], item["score"], item["reach"])
        if write:
            result = queue.get(REPOSITORY + "/issues", "POST", body)
            created.append(result["number"])
            print("Opened request", result["number"])
        else:
            previewed += 1
    if created:
        history(created, visibility_only=True)  # Allow the final issue to become visible before the feed sync.
    return created


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=("prepare", "scan", "preview", "submit"))
    args = parser.parse_args()
    if args.step == "prepare":
        config = prepare()
        if config:
            Path("search.json").write_text(json.dumps(config))
    elif args.step == "scan":
        results = scan(json.loads(Path("search.json").read_text()))
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            batch = {"time": datetime.now(timezone.utc).isoformat(), "items": results} if results else []
            print("batch=" + json.dumps(batch, separators=(",", ":")), file=out)
    else:
        batch = json.loads(os.environ["BATCH"])
        age = datetime.now(timezone.utc) - datetime.fromisoformat(batch["time"])
        if not timedelta() <= age <= timedelta(hours=1):
            raise ValueError("stale scan, rerun the whole workflow")
        if args.step == "submit" and (
            os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_REPOSITORY") != queue.REPO
            or queue.get(REPOSITORY + "/commits/main")["sha"] != os.environ["GITHUB_SHA"]
        ):
            raise ValueError("submission requires the current main revision")
        submit(batch["items"], write=args.step == "submit")


if __name__ == "__main__":
    main()
