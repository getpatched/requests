import unittest

from test_queue import issue
from request_goal import prepare
from queue_sync import fingerprint


class RequestGoal(unittest.TestCase):
    url = "https://github.com/getpatched/requests/issues/42"

    def test_goal_binds_one_open_request_without_interpreting_user_text(self):
        record = dict(issue(42), html_url=self.url)
        prompt = prepare(self.url, lambda path: record)
        self.assertTrue(prompt.startswith("/goal "))
        for item in (self.url, fingerprint(record), "libgit2", "ubuntu-jammy-amd64", "CVE-2026-53584"):
            self.assertIn(item, prompt)
        self.assertNotIn("Never copy", prompt)
        self.assertNotIn("<script>", prompt)
        for status in ("declined", "superseded"):
            with self.assertRaises(ValueError):
                prepare(self.url, lambda _: dict(record, labels=issue(status=status)["labels"]))
        for url in (self.url + "?other", self.url + "/comments", self.url.replace("requests", "platform"),
                    self.url.replace("/42", "/0"), "http://" + self.url):
            with self.assertRaises(ValueError):
                prepare(url, lambda _: self.fail("unexpected fetch"))
        for changes in (dict(number=41), dict(state="closed"), dict(pull_request={}),
                        dict(body=""), dict(html_url=self.url + "0"), dict(labels=[])):
            with self.assertRaises(ValueError):
                prepare(self.url, lambda _: dict(record, **changes))
