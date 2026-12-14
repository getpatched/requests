# GetPatched community requests

Maintainers can [start a request goal](GOAL.md) with one GitHub issue URL. The read-only helper validates the form and prints a prompt. It never dispatches work or publishes a package.

[Request a package](https://github.com/getpatched/requests/issues/new?template=package.yml) · [Request a public CVE fix](https://github.com/getpatched/requests/issues/new?template=patch.yml) · [Request another target](https://github.com/getpatched/requests/issues/new?template=target.yml)

Search [existing requests](https://github.com/getpatched/requests/issues) first. Add a 👍 reaction to the original issue to vote and use **Subscribe** for updates. Please submit one package, distribution release and architecture per issue. Include the installed version and a public advisory when available. Run `dpkg --print-architecture` to check your architecture. Votes inform priorities but cannot guarantee support.

[Browse requests](https://getpatched.dev/requests) · [Roadmap](https://getpatched.dev/roadmap) · [Packages](https://getpatched.dev/packages)

Report package bugs in the relevant [package repository](https://github.com/orgs/getpatched/repositories). [Report undisclosed vulnerabilities privately](https://github.com/getpatched/platform/security/advisories/new). Never post credentials or private infrastructure details.

## Automatic backport requests

For existing recipes, check [Platform maintenance issues](https://github.com/getpatched/platform/issues?q=is%3Aissue+%22Maintenance%22+in%3Atitle)
before proposing duplicate work. The [daily maintenance workflow](https://github.com/getpatched/platform/blob/main/docs/maintenance.md)
tracks upstream and vendor changes separately. Those issues have no request form,
do not consume community slots and cannot establish verified availability.

[Maintain ten open requests](https://github.com/getpatched/requests/actions/workflows/refill.yml) is scheduled hourly at minute 13 UTC. Manual runs preview by default. Choose **create** on main to fill the gap up to ten. Every open issue counts, including incomplete requests. Pull requests and closed issues do not count. At ten or more the workflow skips discovery and leaves all issues open.

The job excludes packages named in open forms and CVEs mentioned in open or closed issues. It takes at most one candidate per source and CVE and rechecks capacity before every submission. GitHub lists and creates issues in separate calls. A simultaneous community submission or a delayed listing can temporarily push the total above ten. The workflow never closes a request to meet its target.

1. Intersect the live and main Platform policy. Limit discovery to enabled Ubuntu Focal and Jammy amd64 user-space targets. Exclude existing package repositories, recipes and Platform sources. Kernel builds and other targets need separate support.
2. Read [Canonical OSV](https://documentation.ubuntu.com/security/security-updates/osv/) published within 90 days. Require the exact latest public source version in the affected list and a matching binary in signed amd64 indexes. Ubuntu Pro advisories may identify affected public versions. No private sources or packages are used.
3. Require a public fixed version for the same source in a newer Ubuntu LTS through 26.04. Download the active CVE-named patch from a signed newer source package. Verify source hashes, unpack the original target with its packaging changes and require a clean `git apply --check`. The job skips ambiguous patch series, common vendor directories and incompatible platform paths. It requires a change to an existing source file in a recognized language. Path filters are conservative heuristics. Maintainers still verify which files the target builds and whether any are vendored. It never builds or runs package code.
4. Sort by 75% maximum [CVSS v3 base score](https://www.first.org/cvss/v3.1/specification-document) and 25% reach. Reach is the number of distinct other binary packages with a Depends or Pre-Depends reference to the source's binaries, including alternatives. Scale it as `min(10, 2.5 × log10(1 + count))`. This estimates dependency reach across main and universe. It cannot measure installations, vulnerable feature use or exploitability.

Only CVSS v3 scores of 4.0 or higher qualify. The search starts with the highest-ranked candidates and stops starting new checks after 20 minutes. It supports quilt sources up to 160 MiB and packaging archives up to 16 MiB. If too few qualify, the queue can stay below ten. Later runs retry the remaining slots with fresh evidence. Review the [run logs](https://github.com/getpatched/requests/actions/workflows/refill.yml) for inaccessible files or failed patch checks. Rerun the whole workflow after transient failures. After each submission the next check allows up to 30 seconds for GitHub to list it. Only reads are retried.

The reader and writer use separate runners. Only fixed-format evidence crosses the boundary. The writer validates each proposal against the current inventory, checks freshness and refuses stale main revisions. The workflow calls the existing feed sync explicitly after submission. Every proposal starts as **Requested**. A clean patch check still requires human assessment, baseline reproduction, upstream and installed-package tests, scanning and the normal release gates.

## Triage

- **Requested** means awaiting assessment. Use **Investigating** to check feasibility. For **Accepted** or **In progress**, review a links.json entry keyed by issue number with `{"body":"<digest>","plan":"accepted"}` or `"plan":"in progress"`. Remove the investigating label when proceeding. For **Declined** or **Superseded**, explain why and close the issue.
- **Needs details** means the required fields could not be parsed. Preserve the form headings and use one package name, numeric release or codename, architecture, and one public CVE for patch requests. The site omits incomplete issues. **Possible duplicate** links to matches on the site by package, distribution release, architecture and CVE. Numeric releases and codenames are grouped for Ubuntu LTS 16.04 through 26.04 and Debian 9 through 13. Other releases require the same spelling. These aliases describe requests and imply no package support. Review manually before closing.
- **Testing**, **Sponsor early access** and **Available** follow the verified evidence below. Testing includes verified candidates awaiting publication. Sponsor access requires an active early snapshot. Availability requires a recent signed public index observation. A deadline alone never grants availability. Use the linked release and package repository to inspect artifacts and patches.

## Connect a verified build

Review the package, binary-to-source mapping, requested version, CVE and target. Use a pull request to add a record to [links.json](links.json), keyed by issue number. The example is illustrative.

```json
{
  "123": {
    "body": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "source": "libgit2",
    "target": "ubuntu-jammy-amd64",
    "version": "1.1.0+dfsg.1-4.1ubuntu0.1+getpatched1",
    "commit": "dc0f86e4fd044a9436ae8b196a42fd18acab562f",
    "run": 49045571007
  }
}
```

Calculate the reviewed form type and body digest with `gh api repos/getpatched/requests/issues/123 | python3 -c 'import json,sys,queue_sync as q; print(q.fingerprint(json.load(sys.stdin)))'`. A body or type edit invalidates this binding. The issue title is never used. Review any new body before updating its digest. Pin the successful Platform verification run and exact recipe commit. If the final release uses another run or commit, review and update both. The matching [active release evidence](https://getpatched.dev/api/community-evidence) must identify the same source, target, version, commit and verification run. Public CVEs must match the candidate. An unavailable or failed run keeps the bound request in progress. A manual disposition takes precedence. Remove the link to stop tracking a build.

[Sync](https://github.com/getpatched/requests/actions/workflows/sync.yml) runs on issue changes, main pushes, manual dispatch and an hourly schedule. It reconciles status labels and publishes a minimal [JSON feed](https://getpatched.github.io/requests/requests.json) via Pages. Votes refresh on the next sync. Schedules may be delayed. Re-run manually after recovery. Keep the Pages environment restricted to main. Tests run with `python3 -B -m unittest -v`. The [label definitions](labels.json) document the repository settings.

**No build or publication authority.** Public issues, reactions and labels never start builds, sign tags, create package repositories or dispatch releases. Maintainers use separate reviewed [package-owned requests](https://github.com/getpatched/platform/blob/main/docs/package-requests.md) and protected Platform gates. This repository needs no custom secrets.
