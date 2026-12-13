# GetPatched community requests

[Request a package](https://github.com/getpatched/requests/issues/new?template=package.yml) · [Request a public CVE fix](https://github.com/getpatched/requests/issues/new?template=patch.yml) · [Request another target](https://github.com/getpatched/requests/issues/new?template=target.yml)

Search [existing requests](https://github.com/getpatched/requests/issues) first. Add a 👍 reaction to the original issue to vote and use **Subscribe** for updates. Please submit one package, distribution release and architecture per issue. Include the installed version and a public advisory when available. Run `dpkg --print-architecture` to check your architecture. Votes inform priorities but cannot guarantee support.

[Browse requests](https://getpatched.dev/requests) · [Roadmap](https://getpatched.dev/roadmap) · [Packages](https://getpatched.dev/packages)

Report package bugs in the relevant [package repository](https://github.com/orgs/getpatched/repositories). [Report undisclosed vulnerabilities privately](https://github.com/getpatched/platform/security/advisories/new). Never post credentials or private infrastructure details.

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
