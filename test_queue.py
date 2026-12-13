import json
from pathlib import Path
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
import queue_sync as q

NOW = datetime.now(timezone.utc)
BODY = """### Package name

libgit2

### Distribution

Ubuntu

### Release

22.04

### Architecture

amd64

### Installed version

_No response_

### Public CVE

CVE-2026-53584

### Upstream fix

_No response_

### Use case

Never copy **user text** here or @mentions into JSON."""
TARGET = "ubuntu-jammy-amd64"
SHA = "a" * 40
VERSION = "1.1.0+getpatched1"
REPO = {"full_name": "getpatched/platform"}
BUILD = dict(packageVersion=VERSION, binaryPackages=["libgit2-1.1","libgit2-dev"],targetCves=["CVE-2026-53584"])
RUN = dict(id=45,head_sha=SHA,policySha256="b"*64,packages={"libgit2":{"targets":{TARGET:BUILD}}}, event="workflow_dispatch", repository=REPO, head_repository=REPO,
           path=".github/workflows/package-verification.yml", head_branch="main", status="completed",
           conclusion="success", display_title=f"Verify libgit2 on {TARGET} at {SHA}")


def issue(n=1, body=BODY, status="requested"):
    return dict(number=n, body=body, state="open", labels=[{"name":"type: patch"}, {"name":"status: "+status}],
                reactions={"+1": 7}, title="<script>", updated_at="today")


class Queue(unittest.TestCase):
    def setUp(self):
        self.target = dict(version=VERSION,platformCommit=SHA,policySha256="b"*64, binaries=["libgit2-1.1","libgit2-dev"], advisoryPackages={"CVE-2026-53584":["libgit2-1.1","libgit2-dev"]},
                           checked=NOW.isoformat(), commit=SHA, run=45, channel="public")
        self.link = dict(source="libgit2", target=TARGET, commit=SHA, run=45, version=VERSION,
                         body=q.fingerprint(issue()))
        self.links = {"1":self.link}

    def plan(self, *items):
        return q.plan(items or [issue()], self.links, {("libgit2",TARGET):self.target}, {45:RUN}, NOW)

    def test_forms_and_labels(self):
        q.validate_links(json.loads(Path("links.json").read_text()))
        q.validate_links(self.links)
        for kind in ("package", "target", "patch"):
            form = Path(f".github/ISSUE_TEMPLATE/{kind}.yml").read_text()
            self.assertIn(f'"type: {kind}"', form)
            self.assertIn("type: " + kind, q.LABELS)
            for label in ("Package name", "Release", "Architecture", "Distribution", "Public CVE", "Use case"):
                self.assertIn("label: "+label, form)
        for status in q.MANUAL | q.PLANS | q.AUTO | {"requested"}:
            self.assertIn("status: "+status, q.LABELS)

    def test_untrusted_content_is_not_copied(self):
        rows, _ = self.plan(issue(9, status="available"))
        self.assertEqual(rows[0]["status"], "requested")
        self.assertEqual(rows[0]["votes"], 7)
        self.assertNotIn("mentions", json.dumps(rows))
        self.assertNotIn("script", json.dumps(rows))
        for bad in [BODY.replace("libgit2","a/b"), BODY.replace("libgit2","a\n::error::"),
                    BODY+"\n### Release\n14", BODY.replace("CVE-2026-53584","not disclosed")]:
            rows, changes = self.plan(issue(body=bad))
            self.assertEqual(rows, [])
            self.assertIn("needs details", changes[1][1])

    def test_duplicate_suggestions_include_target_and_cve(self):
        for distro, releases in q.ALIASES.items():
            body = BODY.replace("Ubuntu",distro)
            for version, name in releases.items():
                rows, _ = self.plan(issue(1,body.replace("22.04",version)), issue(2,body.replace("22.04",name)))
                self.assertEqual(rows[1]["related"],[1])

        rows, changes = self.plan(issue(), issue(2,BODY.replace("22.04","jammy")),
                                  issue(3,BODY.replace("53584","53585")), issue(4,BODY.replace("amd64","arm64")))
        self.assertEqual([r["related"] for r in rows], [[2],[1],[],[]])
        self.assertIn("possible duplicate", changes[2][1])

        older = [dict(issue(n,status="superseded"),state="closed") for n in (1,2,3)]
        rows, changes = self.plan(*older, issue(5), issue(4))
        self.assertEqual(rows[3]["related"], [4,1,2])
        self.assertEqual(rows[4]["related"], [5,1,2])
        self.assertEqual([n for n, (_,labels) in changes.items() if "possible duplicate" in labels],[5])

    def test_verified_build_and_catalogue(self):
        self.assertEqual(self.plan()[0][0]["status"],"available")
        for key,value in [("run",46), ("channel","invalid"), ("commit","b"*40)]:
            with patch.dict(self.target, {key:value}):
                self.assertEqual(self.plan()[0][0]["status"],"testing")
        for key,value in [("version","2"),("advisoryPackages",[]), ("advisoryPackages","CVE-2026-535840"), ("advisoryPackages",[None]),("checked",(NOW-timedelta(days=1)).isoformat())]:
            with patch.dict(self.target, {key:value}):
                self.assertEqual(self.plan()[0][0]["status"],"testing")
        for key,value in [("conclusion","failure"), ("head_branch","fork"), ("display_title","fake"),("path","other")]:
            with patch.dict(RUN, {key:value}):
                self.assertEqual(self.plan()[0][0]["status"],"in progress")

    def test_sponsor_expiry_never_implies_public(self):
        for delta,expected in [(1,"sponsor early access"),(0,"testing"),(-1,"testing")]:
            self.target.update(channel="early",until=(NOW+timedelta(seconds=delta)).isoformat())
            self.assertEqual(self.plan()[0][0]["status"],expected)

    def test_disposition_and_edit_override(self):
        self.assertEqual(self.plan(issue(status="declined"))[0][0]["status"],"declined")
        self.assertEqual(self.plan(issue(body=BODY+" edited"))[0][0]["status"],"requested")

    def test_issue_list_skips_pr_and_follows_pages(self):
        with patch.object(q,"get",side_effect=[[{"pull_request":{}}]*100,[issue()]]):
            self.assertEqual(list(q.all_issues()),[1])

    def test_decisions_require_a_matching_digest(self):
        self.links["1"] = dict(body=q.fingerprint(issue()),plan="accepted")
        q.validate_links(self.links)
        self.assertEqual(self.plan()[0][0]["status"],"accepted")
        for label in ["in progress","accepted","testing","available"]:
            edited = issue(body=BODY.replace("libgit2","otherpackage"),status=label)
            self.assertEqual(self.plan(edited)[0][0]["status"],"requested")
        self.links.clear()
        self.assertEqual(self.plan(issue(status="in progress"))[0][0]["status"],"requested")

    def test_one_missing_run_or_conflict_does_not_stop_others(self):
        conflict = issue(2,status="investigating")
        conflict["labels"].append({"name":"status: declined"})
        rows,_ = q.plan([issue(),conflict,issue(3)],self.links,{}, {},NOW)
        self.assertEqual([r["status"] for r in rows],["in progress","requested"])

    def test_closing_and_reopening_preserves_manual_hold(self):
        for body in [BODY,"incomplete"]:
            item = issue(body=body,status="investigating")
            item["state"] = "closed"
            rows,changes = self.plan(item)
            self.assertIn("status: investigating",changes[1][1])
            if rows:
                self.assertEqual(rows[0]["status"],"closed")
            item["state"] = "open"
            item["labels"] = [{"name":"type: patch"}]+[{"name":l} for l in changes[1][1]]
            item["body"] = BODY
            self.assertEqual(self.plan(item)[0][0]["status"],"investigating")

    def test_removed_issue_cannot_block_unrelated_rows(self):
        gone = issue(1,status="available")
        other = issue(2,body=BODY.replace("libgit2","libxml2"))
        for code in (301,302,303,307,308,404,410,403):
            error = q.HTTPError("https://api.github.com",code,"failed",{},None)
            self.addCleanup(error.close)
            with patch.object(q,"all_issues",return_value={1:gone,2:other}), patch.object(q,"get",side_effect=[gone,error]), \
                    patch.object(Path,"read_text",return_value="{}"), patch.object(Path,"mkdir"), patch.object(Path,"write_text") as write:
                if code == 403:
                    with self.assertRaises(q.HTTPError):
                        q.sync()
                else:
                    q.sync()
                    self.assertEqual([r["number"] for r in json.loads(write.call_args.args[0])["requests"]],[2])

    def test_interrupted_evidence_keeps_unrelated_requests(self):
        from http.client import IncompleteRead
        items = {1:issue(),2:issue(2,body=BODY.replace("libgit2","libxml2"))}
        raw = json.dumps({"packages":RUN["packages"]}).encode()
        contents = dict(encoding="base64",content=q.base64.b64encode(raw))
        for responses in ([IncompleteRead(b""),RUN,contents],[{"releases":[]},IncompleteRead(b"")],
                          [{"releases":[]},RUN,IncompleteRead(b"")]):
            expected = "testing" if responses[-1] is contents else "in progress"
            with patch.object(q,"all_issues",return_value=items), patch.object(q,"get",side_effect=[*responses,items[1],[],[]]), \
                    patch.object(Path,"read_text",return_value=json.dumps(self.links)), patch.object(Path,"mkdir"), patch.object(Path,"write_text") as write:
                q.sync()
                self.assertEqual([r["status"] for r in json.loads(write.call_args.args[0])["requests"]],[expected,"requested"])

    def test_codename_belongs_to_distro(self):
        self.assertIsNone(q.fields(issue(body=BODY.replace("22.04","bookworm"))))
        self.assertIsNone(q.fields(issue(body=BODY.replace("Ubuntu","Debian").replace("22.04","jammy"))))
        self.assertEqual(q.fields(issue(body=BODY.replace("22.04","future")))["target"],"ubuntu-future-amd64")

    def test_only_the_requested_binary_on_this_target_can_be_available(self):
        for name,expected in [("libgit2-1.1","available"),("libgit2-28","in progress")]:
            item = issue(body=BODY.replace("libgit2",name))
            self.link["body"] = q.fingerprint(item)
            self.assertEqual(self.plan(item)[0][0]["status"],expected)

    def test_binary_cve_requires_advisory_scope(self):
        proof = dict(self.target, binaries=["libpoppler97","libpoppler-glib-doc"],
                     advisoryPackages={"CVE-2025-52885":["libpoppler97"]})
        link = dict(self.link,source="poppler",target="ubuntu-focal-amd64")
        config = dict(packageVersion=VERSION,binaryPackages=proof["binaries"],targetCves=["CVE-2025-52885"],
                      advisoryPackages=["libpoppler97"])
        run = dict(RUN, display_title=f"Verify poppler on ubuntu-focal-amd64 at {SHA}",
                   packages={"poppler":{"targets":{"ubuntu-focal-amd64":config}}})
        for package,cve,expected in [("libpoppler-glib-doc","CVE-2025-52885","in progress"),
                                     ("libpoppler-glib-doc","","available"),
                                     ("libpoppler97","CVE-2025-52885","available"),
                                     ("poppler","CVE-2025-52885","available")]:
            self.assertEqual(q.progress(dict(package=package,cve=cve),link,
                             {("poppler","ubuntu-focal-amd64"):proof},run,NOW),expected)

    def test_historical_scope_survives_unrelated_changes_but_cannot_expand(self):
        cve = "CVE-2026-53584"
        old = dict(packageVersion=VERSION, binaryPackages=self.target["binaries"], targetCves=[cve],
                   advisoryPackagesByCve={cve:["libgit2-1.1"]})
        raw = json.dumps({"packages":{"libgit2":{"targets":{TARGET:old}}},"unrelated":True}).encode()
        proof = dict(self.target, source="libgit2", target=TARGET, platformCommit=SHA,
                     policySha256=q.hashlib.sha256(raw).hexdigest())
        with patch.object(q,"get",side_effect=[RUN,dict(encoding="base64",content=q.base64.b64encode(raw))]):
            run = q.build_run(45)
        for channel in ("early","public"):
            proof.update(channel=channel,until=(NOW+timedelta(days=1)).isoformat())
            for name,expected in [("libgit2-dev","in progress"),("libgit2-1.1","available" if channel=="public" else "sponsor early access")]:
                self.assertEqual(q.progress(dict(package=name,cve=cve),self.link,
                    {("libgit2",TARGET):proof},run,NOW),expected)
            for binary,expected in [("libgit2-dev","testing"),("libgit2-1.1","available" if channel=="public" else "sponsor early access")]:
                scoped = dict(proof,advisoryPackages={cve:[binary]})
                self.assertEqual(q.progress(dict(package="libgit2",cve=cve),self.link,
                    {("libgit2",TARGET):scoped},run,NOW),expected)
            with patch.dict(run["packages"]["libgit2"]["targets"][TARGET],
                            {"binaryPackages":["libgit2","libgit2-dev"]}):
                self.assertEqual(q.progress(dict(package="libgit2",cve=""),self.link,
                    {("libgit2",TARGET):proof},run,NOW),"testing")
            for key,wrong in [("platformCommit","b"*40),("policySha256","f"*64)]:
                self.assertEqual(q.progress(dict(package="libgit2-1.1",cve=cve),self.link,
                    {("libgit2",TARGET):dict(proof,**{key:wrong})},run,NOW),"testing")

    def test_testing_requires_correct_candidate(self):
        for key,value in [("packageVersion","999+getpatched1"),("targetCves",[])]:
            with patch.dict(BUILD,{key:value}):
                row=self.plan()[0][0]
                self.assertEqual(row["status"],"in progress")
                self.assertNotIn("run",row)
