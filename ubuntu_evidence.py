"""Read Canonical OSV and signed Ubuntu deb/deb-src indexes. Never run package code."""

import hashlib
import json
import math
import re
import subprocess
import tarfile
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import urlopen

from queue_sync import CVE, NAME

ARCHIVE = "https://archive.ubuntu.com/ubuntu/"
FEED = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
SUITES = {"focal": "20.04", "jammy": "22.04", "noble": "24.04", "resolute": "26.04"}
TARGETS = {"focal", "jammy"}
DAYS = 90
MAX_BYTES = 160 * 1024**2


def cvss(vector):
    """FIRST CVSS 3.1 base formula with Roundup to one decimal."""
    if not re.fullmatch(
        r"CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]", vector
    ):
        return 0
    metrics = dict(x.split(":") for x in vector.split("/")[1:])
    changed = metrics["S"] == "C"
    av = dict(N=0.85, A=0.62, L=0.55, P=0.2)[metrics["AV"]]
    ac = 0.77 if metrics["AC"] == "L" else 0.44
    pr = dict(N=0.85, L=0.68 if changed else 0.62, H=0.50 if changed else 0.27)[metrics["PR"]]
    ui = 0.85 if metrics["UI"] == "N" else 0.62
    iss = 1 - math.prod(1 - dict(N=0, L=0.22, H=0.56)[metrics[k]] for k in "CIA")
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0
    base = (1.08 if changed else 1) * (impact + 8.22 * av * ac * pr * ui)
    return math.ceil(round(min(10, base), 5) * 10) / 10


def recent(date, now):
    return 0 <= (now.astimezone(timezone.utc).date() - datetime.fromisoformat(date).date()).days < DAYS


def advisories(path, now):
    with tarfile.open(path, "r|xz") as stream:
        for member in stream:
            if not member.isfile() or not re.fullmatch(
                r"osv/cve/\d{4}/UBUNTU-" + CVE + r"\.json", member.name
            ):
                continue
            if member.size > 12 * 1024**2:
                continue
            data = json.load(stream.extractfile(member))
            if data.get("withdrawn") or member.name.split("/")[-1] != data["id"] + ".json":
                continue
            published = datetime.fromisoformat(data["published"].replace("Z", "+00:00"))
            data["published"] = published.astimezone(timezone.utc).date().isoformat()
            if published > now or not recent(data["published"], now):
                continue
            scores = [cvss(s["score"]) for s in data.get("severity", []) if s["type"] == "CVSS_V3"]
            if max(scores, default=0) < 4:
                continue
            yield data, max(scores)


def newer_fixes(data, name, suite):
    for other in data["affected"]:
        if other["package"]["name"] != name:
            continue
        for newer, version in SUITES.items():
            if version <= SUITES[suite] or other["package"]["ecosystem"] != "Ubuntu:" + version + ":LTS":
                continue
            for group in other.get("ranges", []):
                if group["type"] == "ECOSYSTEM":
                    for event in group["events"]:
                        if event.get("fixed"):
                            yield newer, event["fixed"]


def leads(path, targets, excluded, skipped, now):
    for data, score in advisories(path, now):
        cve = data["id"].removeprefix("UBUNTU-")
        if cve in skipped:
            continue
        for affected in data.get("affected", []):
            pkg = affected["package"]
            name = pkg["name"]
            if (
                name in excluded
                or not re.fullmatch(NAME, name)
                or name.startswith(("linux", "nvidia", "firmware-", "u-boot"))
            ):
                continue
            for suite in sorted(targets):
                if pkg["ecosystem"] not in {
                    "Ubuntu:" + SUITES[suite] + ":LTS",
                    "Ubuntu:Pro:" + SUITES[suite] + ":LTS",
                }:
                    continue
                fixes = sorted(set(newer_fixes(data, name, suite)), key=lambda pair: SUITES[pair[0]])
                if fixes and affected.get("versions"):
                    yield dict(
                        source=name,
                        suite=suite,
                        cve=cve,
                        score=score,
                        date=data["published"][:10],
                        versions=set(affected["versions"]),
                        fixes=fixes,
                    )


def fetch(url, destination, limit, digest=None):
    total = 0
    checksum = hashlib.sha256()
    with urlopen(url, timeout=60) as response, destination.open("wb") as out:
        if response.url != url:
            raise ValueError("unexpected archive redirect")
        if url == FEED:
            age = datetime.now(timezone.utc) - parsedate_to_datetime(response.headers["Last-Modified"])
            if not timedelta() <= age <= timedelta(days=7):
                raise ValueError("stale advisory feed")
        while chunk := response.read(1024**2):
            total += len(chunk)
            if total > limit:
                raise ValueError("download exceeds size limit")
            checksum.update(chunk)
            out.write(chunk)
    if digest and (total != limit or checksum.hexdigest() != digest):
        raise ValueError("signed source file mismatch")


def update(root, suite):
    if suite not in SUITES:
        raise ValueError("unsupported suite")
    directory = root / suite
    lists = directory / "lists"
    (lists / "partial").mkdir(parents=True)
    source = directory / "ubuntu.list"
    kinds = ["deb-src", "deb"] if suite in TARGETS else ["deb-src"]
    source.write_text(
        "".join(
            f"{kind} [arch=amd64 signed-by={KEYRING}] {ARCHIVE} {suite}{suffix} main universe\n"
            for suffix in ("", "-updates", "-security")
            for kind in kinds
        )
    )
    options = [
        "Acquire::Languages=none",
        "Acquire::Retries=2",
        "APT::Update::Error-Mode=any",
        "Dir::State::lists=" + str(lists),
        "Dir::Etc::sourcelist=" + str(source),
        "Dir::Etc::sourceparts=-",
        "Dir::Cache::pkgcache=",
        "Dir::Cache::srcpkgcache=",
        "APT::Architecture=amd64",
        "Acquire::https::Timeout=30",
    ]
    subprocess.run(["apt-get", "-qq", *["-o" + opt for opt in options], "update"], check=True)
    return lists


def sections(lists, kind):
    import apt_pkg

    files = sorted(lists.glob("*_" + kind + "*"))
    if len(files) != 6:
        raise ValueError("incomplete Ubuntu indexes")
    with subprocess.Popen(
        ["/usr/lib/apt/apt-helper", "cat-file", *files], stdout=subprocess.PIPE
    ) as process:
        yield from apt_pkg.TagFile(process.stdout)
    if process.returncode:
        raise ValueError("index decompression failed")


def kernel_source(entry):
    # Reject the entire source, including mixed user-space/DKMS projects.
    fields = ("Package", "Binary", "Section", "Package-List", "Build-Depends", "Build-Depends-Indep")
    return any(
        re.search(
            r"(?:^|[^a-z0-9])(?:dkms|kmod|kernel|linux-headers|linux-modules|module-assistant)(?:$|[^a-z0-9])",
            entry.get(key, ""),
            re.IGNORECASE,
        )
        for key in fields
    )


def sources(lists, names):
    import apt_pkg

    result = {}
    for entry in sections(lists, "source_Sources"):
        source, version = entry["Package"], entry["Version"]
        if source not in names or (
            source in result and apt_pkg.version_compare(result[source]["version"], version) >= 0
        ):
            continue
        result[source] = dict(
            version=version,
            directory=entry["Directory"],
            fmt=entry["Format"],
            kernel=kernel_source(entry),
            files=entry["Checksums-Sha256"].strip().splitlines(),
        )
    return {name: row for name, row in result.items() if not row["kernel"]}


def reach(lists, packages):
    import apt_pkg

    latest = {}
    for entry in sections(lists, "binary-amd64_Packages"):
        name, version = entry["Package"], entry["Version"]
        if name in latest and apt_pkg.version_compare(latest[name][0], version) >= 0:
            continue
        source = entry.get("Source", name).split()
        dependencies = set()
        for field in ("Depends", "Pre-Depends"):
            if entry.get(field):
                dependencies.update(
                    dep[0] for group in apt_pkg.parse_depends(entry[field]) for dep in group
                )
        latest[name] = (
            version,
            source[0],
            source[1].strip("()") if len(source) > 1 else version,
            entry["Architecture"],
            dependencies,
        )
    binaries = {}
    for name, (_, src, ver, arch, _) in latest.items():
        if src in packages and ver == packages[src]["version"] and arch in {"amd64", "all"}:
            binaries[name] = src
    dependents = defaultdict(set)
    for name, (_, src, _, _, deps) in latest.items():
        for dep in deps:
            if dep in binaries and binaries[dep] != src:
                dependents[binaries[dep]].add(name)
    return {src: len(dependents[src]) for src in set(binaries.values())}


def priority(score, count):
    return round(0.75 * score + 0.25 * min(10, 2.5 * math.log10(1 + count)), 3)


def ranked(rows, indexes):
    import apt_pkg

    apt_pkg.init()
    names = {r["source"] for r in rows}
    packages = {s: sources(path, names) for s, path in indexes.items()}
    counts = {s: reach(indexes[s], packages[s]) for s in {r["suite"] for r in rows}}
    result = []
    for row in rows:
        name, suite = row["source"], row["suite"]
        base = packages[suite].get(name)
        if name not in counts[suite] or not base or base["version"] not in row["versions"]:
            continue
        for newer, first in row["fixes"]:
            donor = packages[newer].get(name)
            if (
                not donor
                or apt_pkg.version_compare(first, base["version"]) <= 0
                or apt_pkg.version_compare(donor["version"], first) < 0
            ):
                continue
            if base["fmt"] != "3.0 (quilt)" or donor["fmt"] != "3.0 (quilt)":
                continue
            count = counts[suite][name]
            weight = priority(row["score"], count)
            result.append(
                (weight, row["score"], count, row["date"], row["cve"], name, suite, newer, first)
            )
    return sorted(set(result), reverse=True), packages


def assets(record):
    directory = record["directory"]
    if not re.fullmatch(r"pool/(main|universe)/[a-z0-9]+/" + NAME, directory):
        raise ValueError("unexpected archive directory")
    for line in record["files"]:
        digest, size, name = line.split()
        if not re.fullmatch(r"[a-z0-9][A-Za-z0-9._+~-]+", name) or not re.fullmatch(
            r"[0-9a-f]{64}", digest
        ):
            raise ValueError("invalid source asset")
        yield name, ARCHIVE + directory + "/" + name, int(size), digest


def obtain(file, directory):
    name, url, size, digest = file
    path = directory / name
    if not path.exists():
        fetch(url, path, size, digest)
    if path.stat().st_size != size or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("cache mismatch")
    return path


def patch_from(record, cve, cache):
    parts = [file for file in assets(record) if ".debian.tar." in file[0]]
    if len(parts) != 1 or parts[0][2] > 16 * 1024**2:
        return
    archive = obtain(parts[0], cache)
    with tarfile.open(archive) as tar:
        files = {}
        for member in tar:
            path = Path(member.name)
            if path.name == "ubuntu.series" or ".." in path.parts or path.is_absolute():
                return
            if path.parent != Path("debian/patches") or path.name.lower() not in {
                "series",
                cve.lower() + ".patch",
                cve.lower() + ".diff",
            }:
                continue
            if not member.isfile() or member.size >= 1024**2 or str(path) in files:
                return
            files[str(path)] = member
        if "debian/patches/series" not in files:
            return
        series = tar.extractfile(files["debian/patches/series"]).read().decode().splitlines()
        active = [line.split("#")[0].strip() for line in series if not line.lstrip().startswith("#")]
        names = [line for line in active if re.search(re.escape(cve) + r"(?!\d)", line, re.IGNORECASE)]
        if len(names) != 1 or not re.fullmatch(
            re.escape(cve) + r"\.(patch|diff)", names[0], re.IGNORECASE
        ):
            return
        member = files.get("debian/patches/" + names[0])
        if not member:
            return
        patch = tar.extractfile(member).read()
        if (
            b"@@ " not in patch
            or b"GIT binary patch" in patch
            or re.search(rb"^(?:rename|copy) (?:from|to) ", patch, re.MULTILINE)
        ):
            return
        before = re.findall(rb"^--- ([^\t\r\n ]+)", patch, re.MULTILINE)
        after = re.findall(rb"^\+\+\+ ([^\t\r\n ]+)", patch, re.MULTILINE)
        if (
            not before
            or len(before) != len(after)
            or any(
                left != b"/dev/null"
                and right != b"/dev/null"
                and left.partition(b"/")[2] != right.partition(b"/")[2]
                for left, right in zip(before, after)
            )
        ):
            return
        return patch, names[0], parts[0]


def applies(base, patch, cache):
    parts = list(assets(base))
    if sum(file[2] for file in parts) > MAX_BYTES:
        return
    dsc = [file for file in parts if file[0].endswith(".dsc")]
    if len(dsc) != 1:
        return
    for part in parts:
        obtain(part, cache)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve() / "src"
        env = {"PATH": "/usr/bin:/bin", "HOME": work, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1"}
        # Signatures on the APT indexes authenticate every downloaded file, including the .dsc.
        subprocess.run(
            ["dpkg-source", "-x", str(cache / dsc[0][0]), str(root)],
            cwd=work,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=90,
            check=True,
        )

        def git(*args):
            return subprocess.run(
                ["git", "apply", *args, "-"],
                input=patch,
                cwd=root,
                env=env,
                capture_output=True,
                timeout=20,
                check=True,
            ).stdout

        files = git("--numstat", "-z").decode().split("\0")[:-1]
        paths = [line.split("\t", 2)[-1] for line in files]
        if not paths or any(
            not re.fullmatch(r"[A-Za-z0-9_./+~-]+", path)
            or path.startswith("/")
            or ".." in path.split("/")
            or re.search(
                r"(?:^|[/_.+-])(?:vendors?|vendored|vendoring|(?:third|3rd)[_-]?party|"
                r"kernel|dkms|kmod|module/os/linux|extern(?:al)?s?|bundled|deps|node_modules|git|debian|arm(?:64|hf|el|v[0-9a-z]+)?|"
                r"aarch64|mips[0-9a-z]*|riscv[0-9]*|s390x?|powerpc[0-9a-z]*|ppc[0-9a-z]*|"
                r"sparc[0-9]*|loong(?:arch)?[0-9]*|ia64|i?[3-6]86|darwin|win32|macos|windows|android|"
                r"freebsd|netbsd|openbsd|dragonfly|solaris|aix|illumos|plan9|ios|wasm|wasip1)"
                r"(?:$|[/_.+-])",
                path,
                re.IGNORECASE,
            )
            or (root / path).resolve() != (root / path)
            or not (root / path).resolve().is_relative_to(root)
            for path in paths
        ):
            return
        if not any(
            (root / path).is_file()
            and Path(path).suffix.lower()
            in {
                ".c",
                ".cc",
                ".cpp",
                ".cxx",
                ".h",
                ".hpp",
                ".py",
                ".pm",
                ".pl",
                ".rb",
                ".rs",
                ".java",
                ".go",
                ".php",
                ".js",
                ".ts",
            }
            and not re.search(
                r"(^|[./_+-])(tests?|testing|testdata|docs?|examples?|benchmarks?|fixtures?|specs?|fuzz|samples?|demos?)([./_+-]|$)",
                path,
                re.IGNORECASE,
            )
            for path in paths
        ):
            return
        git("--check")
        return dsc[0]


def select(ranks, packages, cache, limit, *, deadline=None):
    chosen, seen = [], set()
    checked = set()
    # Prefer the nearest fixed release when the priority and request are identical.
    order = sorted(ranks, key=lambda x: (-x[0], -x[1], -x[2], x[4], x[5], x[6], SUITES[x[7]]))
    for weight, score, count, date, cve, name, suite, newer, first in order:
        if name in seen or cve in seen:
            continue
        if len(chosen) >= limit:
            break
        if deadline is not None and time.monotonic() >= deadline:
            print("Search time budget reached. Returning verified proposals.")
            break
        base, donor = packages[suite][name], packages[newer][name]
        try:
            result = patch_from(donor, cve, cache)
            if not result:
                continue
            patch, patch_name, archive = result
            digest = hashlib.sha256(patch).hexdigest()
            identity = (name, suite, digest)
            if identity in checked:
                continue
            checked.add(identity)
            original = applies(base, patch, cache)
            if not original:
                continue
        except (subprocess.SubprocessError, tarfile.TarError, UnicodeError, ValueError, OSError) as exc:
            print("Unable to confirm", name, cve, newer, type(exc).__name__, flush=True)
            continue
        seen.update((name, cve))
        chosen.append(
            dict(
                source=name,
                suite=suite,
                cve=cve,
                date=date,
                score=score,
                reach=count,
                rank=weight,
                version=base["version"],
                newer=newer,
                fixed=first,
                donor=donor["version"],
                patch=patch_name,
                sha256=digest,
                archive=archive[1],
                archive_hash=archive[3],
                source_url=original[1],
                source_hash=original[3],
            )
        )
        print("Confirmed clean patch check", name, suite, cve, newer, flush=True)
    return chosen
