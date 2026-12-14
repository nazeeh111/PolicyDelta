"""Classify observed requests and render a portable, value-free review artifact."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
from xml.etree import ElementTree as ET

from .viewer import VERDICTS, case_outcome, render_html


def assess(report: dict) -> dict:
    result = deepcopy(report)
    totals = dict(errors=0, mismatches=0, expansions=0, unapproved_expansions=0,
                  restrictions=0, capability_invisible_expansions=0, not_run=0,
                  run_errors=len(result.get("execution", {}).get("failures", [])))
    for case in result["cases"]:
        before, after = case["before"], case["after"]
        findings = []
        if "not_run" in (before["decision"], after["decision"]):
            totals["not_run"] += 1
            findings.append("not run")
        if {"error", "not_run"} & {before["decision"], after["decision"]}:
            totals["errors"] += 1
            findings.append("execution error")
        if any(case[v]["decision"] in {"allow", "deny"} and case[v]["decision"] != case["expect"][v]
               for v in ("before", "after")):
            totals["mismatches"] += 1
            findings.append("expectation mismatch")
        if before["decision"] == "deny" and after["decision"] == "allow":
            totals["expansions"] += 1
            if case["allow_expansion"]:
                findings.append("approved expansion")
            else:
                totals["unapproved_expansions"] += 1
                findings.append("unapproved expansion")
            if set(before["capabilities"]) == set(after["capabilities"]):
                totals["capability_invisible_expansions"] += 1
                findings.append("capabilities unchanged")
        if before["decision"] == "allow" and after["decision"] == "deny":
            totals["restrictions"] += 1
            findings.append("access restricted")
        case["findings"] = findings
    totals["exit_code"] = 2 if totals["errors"] or totals["run_errors"] else 1 if totals["mismatches"] or totals["unapproved_expansions"] else 0
    result["summary"] = totals
    return result


def _xml_safe(value: object, *, attribute: bool = False) -> str:
    """Replace controls, surrogates, and noncharacters before XML serialization."""
    safe = []
    for character in str(value):
        codepoint = ord(character)
        if ((codepoint < 0x20 and (attribute or codepoint not in (9, 10, 13)))
                or 0x7F <= codepoint <= 0x9F
                or 0xD800 <= codepoint <= 0xDFFF
                or 0xFDD0 <= codepoint <= 0xFDEF
                or codepoint & 0xFFFF in (0xFFFE, 0xFFFF)):
            safe.append("\ufffd")
        else:
            safe.append(character)
    return "".join(safe)


def render_junit(report: dict) -> str:
    """Render assessed policy cases as one JUnit testcase each."""
    outcomes = [case_outcome(case) for case in report["cases"]]
    failures = report.get("execution", {}).get("failures", [])
    counts = {
        "tests": str(len(outcomes) + len(failures)),
        "failures": str(outcomes.count("failure")),
        "errors": str(outcomes.count("error") + len(failures)),
    }
    root = ET.Element("testsuites", counts)
    suite_name = _xml_safe(report["suite_name"], attribute=True)
    suite = ET.SubElement(root, "testsuite", {"name": suite_name, **counts})
    for case, outcome in zip(report["cases"], outcomes):
        item = ET.SubElement(
            suite, "testcase", {"classname": f"PolicyDelta.{suite_name}",
                                "name": _xml_safe(case["id"], attribute=True)}
        )
        evidence = [f"{case['method']} {case['path']} · principal {case['principal']}"]
        for variant in ("before", "after"):
            observed = case[variant]
            status = observed["status"] if observed["status"] is not None else "unavailable"
            line = (f"{variant}: expected {case['expect'][variant]}, observed "
                    f"{observed['decision']} (HTTP {status})")
            if observed.get("error"):
                line += f"; error {observed['error']}"
            evidence.append(line)
        if case["findings"]:
            evidence.append("Findings: " + ", ".join(case["findings"]))
        detail = _xml_safe("\n".join(evidence))
        if outcome != "pass":
            message = ("execution error" if outcome == "error" else
                       ", ".join(finding for finding in case["findings"]
                                 if finding in ("expectation mismatch", "unapproved expansion")))
            ET.SubElement(item, outcome, {"message": message}).text = detail
        ET.SubElement(item, "system-out").text = detail
    for number, failure in enumerate(failures, 1):
        detail = _xml_safe(json.dumps(failure, sort_keys=True))
        item = ET.SubElement(suite, "testcase", {
            "classname": f"PolicyDelta.{suite_name}.execution",
            "name": _xml_safe(f"run {number}: {failure['stage']}", attribute=True),
        })
        ET.SubElement(item, "error", {"message": _xml_safe(failure["code"], attribute=True)}).text = detail
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def write_reports(report: dict, output: Path) -> None:
    """Fresh directories only; atomic files; remove our incomplete output on failure."""
    payloads = {
        "report.json": json.dumps(report, indent=2, allow_nan=False) + "\n",
        "index.html": render_html(report),
        "junit.xml": render_junit(report),
    }
    output.mkdir(mode=0o700)
    owned = []
    try:
        for name, payload in payloads.items():
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output, delete=False) as stream:
                temporary = Path(stream.name)
                owned.append(temporary)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            destination = output / name
            os.replace(temporary, destination)
            owned.append(destination)
    except BaseException:
        for path in owned:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise
