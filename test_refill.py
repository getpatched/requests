import io
import tarfile
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import queue_sync as q
import refill as r
import ubuntu_evidence as u


def item(name="sample", number=1234):
    return dict(
        source=name,
        suite="focal",
        newer="jammy",
        cve=f"CVE-2026-{number}",
        patch=f"CVE-2026-{number}.patch",
        version="1:1.0-1",
        fixed="1:2.0-1",
        donor="1:2.0-2",
        score=9.8,
        reach=15,
        rank=u.priority(9.8, 15),
        sha256="a" * 64,
        archive_hash="b" * 64,
        source_hash="c" * 64,
        date=datetime.now(timezone.utc).date().isoformat(),
        archive=u.ARCHIVE + f"pool/main/s/{name}/{name}_2.0-2.debian.tar.xz",
        source_url=u.ARCHIVE + f"pool/main/s/{name}/{name}_1.0-1.dsc",
    )


class Refill(unittest.TestCase):
    def test_github_inventory_auth_is_scoped(self):
        with patch.dict("os.environ", GH_TOKEN="test-only"), patch.object(q, "build_opener") as opener:
            for url, auth in [
                (q.PUBLIC_REPOS + "1", True),
                (q.PUBLIC_REPOS + "2", True),
                (q.PUBLIC_REPOS + "1&extra=yes", False),
                ("https://api.github.com/orgs/another/repos", False),
                ("https://getpatched.dev/recipes.json", False),
                (q.API + q.REPO + "/issues", True),
            ]:
                response = opener.return_value.open.return_value.__enter__.return_value
                response.url = url
                response.status = 204
                q.get(url)
                request = opener.return_value.open.call_args.args[0]
                self.assertEqual(request.has_header("Authorization"), auth)

    def test_cvss_and_reach(self):
        for vector, expected in [
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
            ("AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N", 0),
        ]:
            self.assertEqual(u.cvss("CVSS:3.1/" + vector), expected)
        self.assertEqual(u.cvss("CVSS:4.0/invalid"), 0)
        self.assertGreater(u.priority(8.0, 12), u.priority(8.0, 5))
        self.assertGreater(u.priority(9.8, 0), u.priority(5, 10000))

    def test_only_enabled_amd64(self):
        profile = dict(
            distribution="Ubuntu",
            releaseVersion="20.04",
            architecture="amd64",
            codename="focal",
            build=dict(containerPlatform="linux/amd64"),
            repository=dict(enabled=True, suite="focal", architecture="amd64"),
        )

        def read(**overrides):
            return r.targets(
                {
                    "targets": {
                        "ubuntu-focal-amd64": dict(profile, **overrides),
                        "debian-trixie-amd64": profile,
                    }
                }
            )

        self.assertEqual(read(), {"focal"})
        self.assertFalse(read(repository={"enabled": False}))
        for invalid in [dict(kernel="5.10"), dict(architecture="arm64"), dict(releaseVersion="22.04")]:
            with self.assertRaises(ValueError):
                read(**invalid)

    def test_no_open_issue_even_if_unparseable(self):
        with (
            patch.object(q, "all_issues", return_value={1: dict(state="open")}),
            patch.object(r, "scope") as scope,
        ):
            self.assertIsNone(r.prepare())
            scope.assert_not_called()

    def test_closed_advisories_stay_closed(self):
        with patch.object(
            q,
            "all_issues",
            return_value={1: dict(state="closed", title="CVE-2025-1234", body="cve-2026-1234")},
        ):
            self.assertEqual(r.history(), {"CVE-2025-1234", "CVE-2026-1234"})

    def test_delayed_listing_finishes_batch_without_reposting(self):
        items = [item(), item("second",2222), item("third",3333)]
        first = dict(state="open",title=items[0]["cve"],body="")
        second = dict(state="open",title=items[1]["cve"],body="")
        with (
            patch.object(r, "scope", return_value=({"focal"},set())),
            patch.object(r.time, "sleep") as pause,
            patch.object(q,"all_issues",side_effect=[
                {}, {}, {15:first}, {15:first}, {15:first,16:second}, {15:first,16:second},
                {15:first,16:second,17:dict(second)},
            ]),
            patch.object(q,"get",side_effect=[dict(number=n) for n in (15,16,17)]) as api,
        ):
            self.assertEqual(r.submit(items,True),[15,16,17])
            self.assertEqual(pause.call_count,3)
            self.assertEqual(api.call_count,3)
            self.assertEqual(len({call.args[2]["title"] for call in api.call_args_list}),3)

    def test_lag_or_intervening_requests_never_replay_a_post(self):
        with patch.object(r.time,"sleep") as pause:
            with patch.object(q,"all_issues",return_value={}):
                with self.assertRaises(RuntimeError):
                    r.history([15])
                self.assertEqual(pause.call_count,4)
            with patch.object(q,"all_issues",side_effect=[{}, {16:dict(state="open")}]) as reads:
                self.assertIsNone(r.history([15]))
                self.assertEqual(reads.call_count,2)
            with patch.object(q,"all_issues",return_value={15:dict(state="closed")}):
                self.assertIsNone(r.history([15]))

    def test_final_visibility_waits_even_if_someone_else_arrives(self):
        other = {42: dict(state="open")}
        with (
            patch.object(r.time, "sleep") as pause,
            patch.object(r, "scope", return_value=({"focal"}, set())),
            patch.object(q, "get", return_value=dict(number=15)) as api,
            patch.object(q, "all_issues", side_effect=[{}, other, other, {**other, 15: dict(state="open")}]),
        ):
            self.assertEqual(r.submit([item(), item("second",2222)], True), [15])
            api.assert_called_once()
            pause.assert_called_once_with(2)

    def test_preview_and_race(self):
        items = [item(), item("second", 2222), item("third", 3333)]
        with (
            patch.object(r, "scope", return_value=({"focal"}, set())),
            patch.object(q, "get", return_value=dict(number=15)) as api,
        ):
            with patch.object(q, "all_issues", return_value={}):
                self.assertEqual(r.submit(items), [])
                api.assert_not_called()
            own = dict(state="open", title=items[0]["cve"], body="")
            with patch.object(q, "all_issues", side_effect=[{}, {15: own, 16: dict(own)}, {15: own, 16: dict(own)}]):
                self.assertEqual(r.submit(items, True), [15])
                api.assert_called_once()
                _, method, payload = api.call_args.args
                self.assertEqual(method, "POST")
                row = q.fields(
                    dict(body=payload["body"], labels=[dict(name=n) for n in payload["labels"]])
                )
                self.assertEqual(
                    row,
                    dict(
                        package="sample", target="ubuntu-focal-amd64", cve=items[0]["cve"], kind="patch"
                    ),
                )

    def test_no_duplicates_supported_or_disabled(self):
        items = [item(), item("second", 2222), item("third", 3333)]
        with (
            patch.object(
                r, "scope", side_effect=[({"focal"}, {"sample"}), (set(), set()), ({"focal"}, set())]
            ),
            patch.object(r, "history", return_value={"CVE-2026-3333"}),
            patch.object(q, "get") as api,
        ):
            self.assertEqual(r.submit(items, True), [])
            api.assert_not_called()

    def test_bad_output_blocks_entire_batch(self):
        for change in (
            dict(source="x\n@all"),
            dict(newer="focal"),
            dict(source="linux-generic"),
            dict(patch="foo"),
            dict(rank=999),
            dict(score=float("nan")),
            dict(date="2020-01-01"),
            dict(archive="https://invalid/"),
            dict(fixed="[bad](x)"),
            dict(sha256="*"),
            dict(version="1\n### Heading"),
        ):
            with self.assertRaises(ValueError):
                r.submit([item(), dict(item("second", 2222), **change)], True)
        with self.assertRaises(ValueError):
            r.submit([item()] * 4, True)
        with self.assertRaises(ValueError):
            r.submit([item(), item("second")], True)

    def test_fix_must_be_public_and_same_source(self):
        def affected(source, eco):
            return dict(
                package=dict(name=source, ecosystem=eco),
                versions=["1"],
                ranges=[dict(type="ECOSYSTEM", events=[dict(fixed="2")])],
            )

        data = dict(
            id="UBUNTU-CVE-2026-1234",
            published="2026-12-01T00:00:00Z",
            affected=[
                affected("foo", "Ubuntu:Pro:20.04:LTS"),
                affected("bar", "Ubuntu:22.04:LTS"),
                affected("foo", "Ubuntu:Pro:24.04:LTS"),
            ],
        )
        with patch.object(u, "advisories", return_value=[(data, 8)]):

            def find(skip=(), excluded=()):
                return list(u.leads(None, {"focal"}, excluded, skip, None))

            self.assertFalse(find())
            data["affected"].append(affected("foo", "Ubuntu:22.04:LTS"))
            self.assertEqual(find()[0]["fixes"], [("jammy", "2")])
            self.assertFalse(find(excluded=["foo"]))
            self.assertFalse(find(skip=["CVE-2026-1234"]))

    def test_mixed_kernel_sources_never_fall_back_to_an_older_version(self):
        for fields in (
            {"Binary": "zfsutils-linux, zfs-dkms"},
            {"Binary": "openafs-modules-dkms, openafs-client"},
            {"Section": "universe/kernel"},
            {"Build-Depends": "debhelper, dkms (>= 2.0)"},
            {"Package-List": "v4l2loopback-dkms deb kernel optional arch=all"},
        ):
            self.assertTrue(u.kernel_source(fields))
        normal = {
            "Package": "example",
            "Version": "1",
            "Directory": "pool/main/e/example",
            "Format": "3.0 (quilt)",
            "Checksums-Sha256": "abc",
            "Binary": "example, example-tools",
        }
        self.assertFalse(u.kernel_source(normal))
        mixed = dict(normal, Version="2", Binary="example, example-dkms")
        with patch.dict("sys.modules", {"apt_pkg": Mock(version_compare=lambda a, b: int(a) - int(b))}):
            for entries in ([normal, mixed], [mixed, normal]):
                with patch.object(u, "sections", return_value=entries):
                    self.assertFalse(u.sources(None, {"example"}))

    def test_exact_target_version_and_fixed_donor(self):
        row = dict(
            source="foo",
            suite="focal",
            versions={"1"},
            fixes=[("jammy", "2")],
            score=9,
            date="2026-10-10",
            cve="CVE-2026-1234",
        )
        apt = Mock(version_compare=lambda a, b: int(a) - int(b))
        with (
            patch.dict("sys.modules", {"apt_pkg": apt}),
            patch.object(u, "reach", return_value={"foo": 8}),
        ):
            for src, donor, ok in [("1", "2", True), ("2", "3", False), ("1", "1", False)]:
                with patch.object(
                    u,
                    "sources",
                    side_effect=lambda path, names: {"foo": dict(version=path, fmt="3.0 (quilt)")},
                ):
                    self.assertEqual(bool(u.ranked([row], dict(focal=src, jammy=donor))[0]), ok)

    def test_utc_window(self):
        now = datetime.fromisoformat("2026-12-13T15:13:00+00:00")
        self.assertFalse(u.recent("2026-09-14", now))
        self.assertTrue(u.recent("2026-09-15", now))
        self.assertFalse(u.recent("2026-12-14", now))

    def test_patch_must_be_active_single_and_named(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "changes.tar"
            name = "CVE-2026-1234.patch"
            diff = "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-a\n+b\n"
            for change in ("override", "symlink", "rename", "copy", "moved"):
                with tarfile.open(path, "w") as archive:
                    content = diff
                    if change in {"rename", "copy"}:
                        content = f"{change} from vendor/a\n{change} to b\n" + diff
                    if change == "moved":
                        content = diff.replace("a/foo.c", "a/vendor/foo.c")
                    for part, body in (("series", name), (name, content)):
                        info = tarfile.TarInfo("debian/patches/" + part)
                        info.size = len(body)
                        archive.addfile(info, io.BytesIO(body.encode()))
                    if change in {"override", "symlink"}:
                        info = tarfile.TarInfo("./debian/patches/ubuntu.series")
                        if change == "symlink":
                            info.type = tarfile.SYMTYPE
                            info.linkname = "other"
                        archive.addfile(info)
                with (
                    patch.object(u, "assets", return_value=[("test.debian.tar.xz", "url", 12, "")]),
                    patch.object(u, "obtain", return_value=path),
                ):
                    self.assertIsNone(u.patch_from({}, "CVE-2026-1234", None))
            for series, ok in [
                (name, True),
                ("# " + name, False),
                (name + "\n" + name, False),
                (name + " -p0", False),
                (name + "1", False),
            ]:
                with tarfile.open(path, "w") as archive:
                    for part, body in (("series", series), (name, diff)):
                        info = tarfile.TarInfo("debian/patches/" + part)
                        info.size = len(body)
                        archive.addfile(info, io.BytesIO(body.encode()))
                with (
                    patch.object(u, "assets", return_value=[("test.debian.tar.xz", "url", 12, "")]),
                    patch.object(u, "obtain", return_value=path),
                ):
                    self.assertEqual(bool(u.patch_from({}, "CVE-2026-1234", None)), ok)

    def test_apply_check_rejects_vendored_or_incompatible_paths(self):
        real_run = subprocess.run

        def extract_or_git(command, **kwargs):
            if command[0] != "dpkg-source":
                return real_run(command, **kwargs)
            dest = Path(command[-1]) / filename
            dest.parent.mkdir(parents=True)
            dest.write_text("before\n")

        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(u, "assets", return_value=[("test.dsc", "url", 12, "")]),
            patch.object(u, "obtain"),
            patch.object(subprocess, "run", side_effect=extract_or_git),
        ):
            for component in (
                "core",
                "amd64",
                "_vendored",
                "vendored-lib",
                "third_party_code",
                "extern/zlib",
                "kernel",
                "module/os/linux",
                "arm64",
                "aarch64",
                "riscv64",
                "ppc64el",
            ):
                filename = f"src/{component}/foo.c"
                diff = f"--- a/{filename}\n+++ b/{filename}\n@@ -1 +1 @@\n-before\n+after\n".encode()
                self.assertEqual(bool(u.applies({}, diff, Path(work))), component in {"core", "amd64"})
            for filename in (
                "src/parser_freebsd.go",
                "src/parser_linux_386.go",
                "src/parser_test.go",
                "README.md",
                "tests/foo.c",
                "src/parser_linux_amd64.go",
            ):
                candidate = (
                    f"--- a/{filename}\n+++ b/{filename}\n@@ -1 +1 @@\n-before\n+after\n".encode()
                )
                self.assertEqual(
                    bool(u.applies({}, candidate, Path(work))), filename == "src/parser_linux_amd64.go"
                )
            filename = "src/core/foo.c"
            with self.assertRaises(subprocess.CalledProcessError):
                u.applies(
                    {}, diff.replace(b"ppc64el", b"core").replace(b"-before", b"-unknown"), Path(work)
                )

    def test_clean_application_and_unique_bounded_batch(self):
        ranks = [
            (9, 9, 10, "2026-12-01", "CVE-2026-" + str(1234 + i), name, "focal", "jammy", "2")
            for i, name in enumerate(["failed", "sample", "sample", "second", "third", "fourth"])
        ]
        records = {row[5]: dict(version="1") for row in ranks}
        f = ("source", "url", 1, "a")
        with (
            patch.object(u, "patch_from", return_value=(b"a", "patch", f)),
            patch.object(u, "applies", side_effect=[None, f, f, f]) as apply,
        ):
            result = u.select(ranks, dict(focal=records, jammy=records), None)
            self.assertEqual([x["source"] for x in result], ["sample", "second", "third"])
            self.assertEqual(apply.call_count, 4)
