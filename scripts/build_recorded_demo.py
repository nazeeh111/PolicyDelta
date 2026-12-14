"""Package retained synthetic evidence for a read-only Pages preview."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from policy_delta.viewer import render_html  # noqa: E402

NOTICE = (
    '<aside class="scope" aria-label="Recorded example">'
    '<strong>Recorded synthetic example.</strong> Retained OpenBao 2.7.0 results; '
    'this page does not evaluate policies. '
    '<a href="https://github.com/nazeeh111/PolicyDelta#try-the-example">'
    'Run the example locally</a>. '
    '<a href="junit.xml">JUnit evidence</a>.</aside>'
)


# Each archive has its own JSON, XML and suite identity. Only the observations are shared.
EXAMPLES = (
    ("expansion", "Original"),
    ("expectations-only", "Expected"),
    ("approved", "Approved"),
)


def paired_examples(directory):
    manifest = json.loads((directory / "MANIFEST.json").read_bytes())
    reference = None
    payloads = {}
    for folder, label in EXAMPLES:
        for name in ("report.json", "junit.xml"):
            path = f"{folder}/{name}"
            data = (directory / path).read_bytes()
            if hashlib.sha256(data).hexdigest() != manifest[path]:
                raise ValueError(f"Recorded evidence differs at {path}")
            payloads[f"review/{path}"] = data
        report = json.loads(payloads[f"review/{folder}/report.json"])
        observations = [
            [case[key] for key in ("id", "principal", "method", "path", "before", "after")]
            for case in report["cases"]
        ]
        current = json.dumps([report["engine_version"], report["policy_sha256"], observations], sort_keys=True)
        if reference is not None and current != reference:
            raise ValueError(f"Cannot pair different observations in {folder}")
        reference = current
        links = " ".join(
            f'<a href="../{key}/index.html">{text}</a>' if key != folder
            else f'<strong aria-current="page">{text}</strong>'
            for key, text in EXAMPLES
        )
        notice = (
            '<aside aria-label="Recorded examples">'
            f'<nav class="choices" aria-label="Compare recorded suites">{links}</nav>'
            f'All three examples have the same {len(observations)} synthetic observations. '
            'Only the expectations and approvals vary.</aside>'
        )
        page = render_html(report)
        anchor = '<div class="intro">'
        if page.count(anchor) != 1:
            raise ValueError("Expected one report introduction")
        payloads[f"review/{folder}/index.html"] = page.replace(anchor, notice + anchor).encode()
    return payloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New output directory")
    output = parser.parse_args().output
    payloads = {".nojekyll": b""}
    for directory, prefix in (("example", ""), ("current-example", "current/")):
        source = ROOT / "docs" / directory
        page = (source / "index.html").read_text(encoding="utf-8")
        if page.count("</header>") != 1:
            raise ValueError(f"Expected one report header in {directory}; inspect the recorded template")
        payloads[prefix + "index.html"] = page.replace("</header>", "</header>" + NOTICE).encode("utf-8")
        for name in ("report.json", "junit.xml"):
            payloads[prefix + name] = (source / name).read_bytes()
    payloads.update(paired_examples(ROOT / 'docs' / 'presentation'))
    output.mkdir(parents=True)
    for name, content in payloads.items():
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    print(f"Recorded example: {output / 'index.html'}")


if __name__ == "__main__":
    main()
