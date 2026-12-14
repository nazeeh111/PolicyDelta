"""Read real archived outputs without starting a service."""
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from xml.etree import ElementTree as ET

from policy_delta.report import render_html, render_junit
from scripts.build_recorded_demo import EXAMPLES, paired_examples

DOCS = Path(__file__).resolve().parents[1] / "docs"
ARCHIVE = DOCS / "presentation"


class Page(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.targets, self.links, self.scripts, self.rows = [], [], [], []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if "id" in fields:
            self.targets.append(fields["id"])
        if tag == "a":
            self.links.append(fields["href"])
        if tag == "tr" and "id" in fields:
            self.rows.append(fields["id"])
        if tag == "script" or "src" in fields:
            self.scripts.append(tag)


class ViewerTests(unittest.TestCase):
    def test_all_records_have_one_reachable_row_per_case(self):
        for file in DOCS.rglob("report.json"):
            with self.subTest(file=file):
                record = json.loads(file.read_bytes())
                html = render_html(record)
                page = Page(html)
                self.assertFalse(page.scripts)
                self.assertEqual(len(page.targets), len(set(page.targets)))
                ids = [f"case-{i + 1}" for i in range(len(record["cases"]))]
                self.assertEqual(page.rows, ids)
                self.assertTrue(all(url in {"report.json", "junit.xml"} or
                                    (url.startswith("#") and url[1:] in page.targets)
                                    for url in page.links))
                for key in ids:
                    self.assertIn("#" + key, page.links)
                suite = ET.fromstring(render_junit(record)).find("testsuite")
                cases = list(suite)[:len(ids)]
                count = sum(1 for c in cases if c.find("error") is not None or c.find("failure") is not None)
                self.assertIn(f">{count} cases to review", html)
                if file.parent.name == "shutdown":
                    self.assertIn("Review run errors", html)
                    self.assertIn("Exit 2", html)
                    self.assertEqual(count, 0)

    def test_not_run_is_scoped_to_the_missing_side(self):
        for source, observed_before in [("incomplete/startup", 11), ("incomplete/interrupted", 1),
                                        ("unavailable-runtime", 0), ("incomplete/shutdown", 11)]:
            report = json.loads((ARCHIVE / source / "report.json").read_bytes())
            html = render_html(report)
            self.assertIn("no decision was recorded for that side", html)
            self.assertEqual(sum(c["before"]["decision"] in {"allow", "deny"}
                                 for c in report["cases"]), observed_before)
            self.assertEqual(html.count("<strong>Not run</strong>"),
                             sum(c[side]["decision"] == "not_run"
                                 for c in report["cases"] for side in ("before", "after")))
            self.assertIn('id="report" tabindex="-1"', html)

    def test_matched_reports_keep_their_original_downloads(self):
        files = paired_examples(ARCHIVE)
        for (folder, _), verdict, affected in zip(EXAMPLES, [1, 1, 0], [4, 4, 0]):
            base = f"review/{folder}/"
            page = files[base + "index.html"].decode()
            self.assertIn(f"Exit {verdict}", page)
            self.assertIn(f"{affected} cases to review", page)
            for name in ("report.json", "junit.xml"):
                self.assertEqual(files[base + name], (ARCHIVE / folder / name).read_bytes())

    def test_the_comparison_requires_matching_observations_and_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for directory, _ in EXAMPLES:
                shutil.copytree(ARCHIVE / directory, root / directory)
            manifest = root / "MANIFEST.json"
            shutil.copyfile(ARCHIVE / manifest.name, manifest)
            key = "approved/report.json"
            record = json.loads((root / key).read_bytes())
            record["cases"].reverse()
            (root / key).write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "evidence differs"):
                paired_examples(root)
            hashes = json.loads(manifest.read_bytes())
            hashes[key] = hashlib.sha256((root / key).read_bytes()).hexdigest()
            manifest.write_text(json.dumps(hashes))
            with self.assertRaisesRegex(ValueError, "different observations"):
                paired_examples(root)

    def test_unapproved_and_mismatch_count_once_even_in_a_long_review(self):
        report = json.loads((ARCHIVE / "expansion/report.json").read_bytes())
        bad = next(c for c in report["cases"] if "unapproved expansion" in c["findings"])
        report["cases"] = [dict(bad, id=f"case-{i}") for i in range(100)]
        report["summary"].update(expansions=100, unapproved_expansions=100, mismatches=100)
        html = render_html(report)
        self.assertIn("100 cases to review", html)
        self.assertEqual(html.count("Next case to review"), 99)
        self.assertEqual(len(Page(html).rows), 100)
        self.assertLess(len(html.encode()), 128 * 1024)
