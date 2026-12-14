"""Static comparison view for previously assessed rows. No service or script required."""

from html import escape
import json

VERDICTS = {0: "Expectations met", 1: "Policy change needs review", 2: "Execution incomplete"}


def case_outcome(case):
    """Count once per row, in the same order as the JUnit writer."""
    findings = case["findings"]
    if "execution error" in findings:
        return "error"
    if "expectation mismatch" in findings or "unapproved expansion" in findings:
        return "failure"
    return "pass"


def e(value):
    return escape(str(value), quote=True)


def _observation(case, variant):
    observed = case[variant]
    decision = observed["decision"]
    status = observed["status"]
    capabilities = ", ".join(observed["capabilities"]) or (
        "not observed" if decision == "not_run" else "none reported"
    )
    http = "No HTTP status" if status is None else f"HTTP {e(status)}"
    error = f'<code class="issue">{e(observed["error"])}</code>' if observed.get("error") else ""
    return (
        f'<td role="cell"><span class="mobile" aria-hidden="true">{variant.title()}</span>'
        f'<strong>{e(decision.replace("_", " ").capitalize())}</strong> <span>{http}</span>'
        f'<small>Expected {e(case["expect"][variant])}</small>'
        f'<small>Capabilities · {e(capabilities)}</small>{error}</td>'
    )


def _row(number, case, needs_review, following):
    findings = "".join(f"<small>{e(text.capitalize())}</small>" for text in case["findings"])
    if needs_review:
        target = f"#case-{following}" if following else "#report"
        label = "Next case to review" if following else "Back to summary"
        findings += f'<a class="move" href="{target}">{label}</a>'
    return (
        f'<tr id="case-{number}" role="row" tabindex="-1">'
        f'<th scope="row" role="rowheader"><a href="#case-{number}">{e(case["id"])}</a>'
        f'<small>{e(case["principal"])}</small><code>{e(case["method"])} {e(case["path"])}</code></th>'
        f'{_observation(case, "before")}{_observation(case, "after")}'
        f'<td role="cell" class="findings{" issue" if needs_review else ""}">'
        f'<span class="mobile" aria-hidden="true">Finding</span>'
        f'{findings or "Expectations met"}</td></tr>'
    )


def _run_issues(failures):
    if not failures:
        return ""
    entries = []
    for failure in failures:
        parts = [failure["stage"], failure.get("variant", "run")]
        parts.extend(failure[key] for key in ("case_id", "code", "reason") if key in failure)
        details = " · ".join(e(item) for item in parts)
        if "startup_diagnostics" in failure:
            details += f'<code>{e(json.dumps(failure["startup_diagnostics"], sort_keys=True))}</code>'
        if "owned_process" in failure:
            details += (f'<code>{e(json.dumps(failure["owned_process"], sort_keys=True))}</code>'
                        'The PID may be reused. Verify the identity before acting.')
        entries.append(f"<li>{details}</li>")
    return (
        '<section id="run" tabindex="-1"><h2>Run incomplete</h2>'
        '<p>Read each side separately. “Not run” means no decision was recorded for that side. Completed observations remain visible.</p>'
        f'<ul>{"".join(entries)}</ul></section>'
    )


def render_html(report: dict) -> str:
    summary = report["summary"]
    code = summary["exit_code"]
    failures = report.get("execution", {}).get("failures", [])
    cases = report["cases"]
    # A case can fail both checks. Link it exactly once, retaining the input order.
    flagged = [i for i, case in enumerate(cases, 1) if case_outcome(case) != "pass"]
    next_case = dict(zip(flagged, flagged[1:] + [None], strict=True)) if flagged else {}
    jump = ""
    if failures:
        jump = '<a class="action" href="#run">Review run errors</a>'
    elif flagged:
        jump = f'<a class="action" href="#case-{flagged[0]}">Review first case</a>'
    elif summary["expansions"] or summary["restrictions"]:
        first = next(i for i, case in enumerate(cases, 1)
                     if "approved expansion" in case["findings"] or "access restricted" in case["findings"])
        jump = f'<a class="action" href="#case-{first}">See first change</a>'

    stats = (("Newly allowed", "expansions"), ("Unapproved", "unapproved_expansions"),
             ("Mismatches", "mismatches"), ("Newly denied", "restrictions"))
    strip = "".join(f'<div><dt>{label}</dt><dd>{e(summary[key])}</dd></div>' for label, key in stats)
    rows = "".join(_row(i, case, i in next_case, next_case.get(i)) for i, case in enumerate(cases, 1))
    hashes = "".join(f'<dt>{e(side)} / {e(name)}</dt><dd><code>{e(digest)}</code></dd>'
                     for side, policies in report["policy_sha256"].items() for name, digest in policies.items())
    missing = summary.get("not_run")
    partial = "" if missing is None else f' · {e(missing)} not fully run'
    engine = report["engine_version"] or "Engine not verified"
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(report["suite_name"])} · PolicyDelta</title><style>{STYLE}</style></head>
<body><header><div class="width">
<strong class="brand"><svg aria-hidden="true" width="23" height="19" viewBox="0 0 23 19">
<path d="M1 5H14M1 14H22" stroke="currentColor" stroke-width="3"/></svg>PolicyDelta</strong>
<nav aria-label="Evidence"><a href="report.json">JSON</a><a href="junit.xml">JUnit</a></nav>
</div></header>
<main class="width">
<div class="intro"><div><h1 id="report" tabindex="-1">{e(report["suite_name"])}</h1>
<p>{e(engine)} · {len(cases)} declared {"case" if len(cases)==1 else "cases"}</p></div>{jump}</div>
<div class="verdict"><h2>{e(VERDICTS[code])}</h2><span>Exit {code}</span></div>
<p><strong class="{"issue" if flagged else ""}">{len(flagged)} {"case" if len(flagged)==1 else "cases"} to review</strong>
 · {e(summary["errors"])} with errors{partial} · {len(failures)} run {"error" if len(failures)==1 else "errors"}</p>
{_run_issues(failures)}
<dl class="counts">{strip}</dl>
<p class="note">Each case counts once, even with several findings.</p>
<table role="table"><caption>Recorded comparisons</caption>
<thead role="rowgroup"><tr role="row">
<th role="columnheader" scope="col">Case and request</th>
<th role="columnheader" scope="col">Before</th><th role="columnheader" scope="col">After</th>
<th role="columnheader" scope="col">Finding</th></tr></thead>
<tbody role="rowgroup">{rows}</tbody></table>
<p class="scope">Newly allowed with unchanged capabilities · {e(summary["capability_invisible_expansions"])}.
Matching an expectation does not approve a change. Results cover only the declared requests and fixtures. Only HTTP 403 means denied. A missing response or
execution error cannot count as a denial. Bodies, returned values and tokens are omitted.
The recorded results cannot establish all possible access or production behavior.</p>
<details><summary>Input identities</summary><dl><dt>Suite SHA-256</dt>
<dd><code>{e(report["suite_sha256"])}</code></dd>{hashes}</dl></details>
<footer><a href="#report">Back to summary</a></footer></main></body></html>'''


STYLE = """
:root{color-scheme:light;--paper:#f5f5f1;--ink:#1e2723;--sub:#505c56;--line:#d9ded9;--blue:#124c75}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.45 system-ui,sans-serif;
    font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.width{width:min(1088px,100% - 64px);margin:auto}
header{border-bottom:1px solid var(--line)}
header div,.brand,nav,.intro,.verdict,.choices{display:flex;align-items:center;gap:16px}
header div,.intro{justify-content:space-between}
header div{min-height:48px}
.brand{font-size:17px;letter-spacing:-.5px;gap:8px}
a{color:inherit;text-underline-offset:3px}
a:hover{color:var(--blue);text-decoration-thickness:2px}
a,summary{align-content:center}
nav a,.choices a,summary,footer a,.move{display:inline-block;min-height:36px}
a:focus-visible,summary:focus-visible,tr:focus-visible,#run:focus-visible{outline:3px solid var(--blue);outline-offset:3px}
#report{scroll-margin-top:20px}
#report:focus{outline:3px solid var(--blue);outline-offset:4px}
.intro{margin-top:32px}
h1,h2,p,dl,dd{margin:0}
h1{font-size:24px;font-weight:620;letter-spacing:-.55px;line-height:1.16}
h2{font-size:18px;font-weight:620;line-height:1.2}
p,small,td span,dt,code{color:var(--sub)}
p,small,code{display:block;margin-top:4px}
small,code,.note{font-size:13px}
p strong,td strong{color:var(--ink)}
.action{display:inline-flex;align-items:center;min-height:38px;flex:none;border-radius:6px;
    background:var(--ink);color:#fff;padding:6px 14px;text-decoration:none;font-weight:600}
.action:hover{background:#38433e;color:#fff}
.verdict{margin-top:20px;gap:12px}
.verdict span{font-size:13px;white-space:nowrap}
.issue,.issue small{color:#903327}
.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:20px}
.counts div{padding:12px 16px;background:white;border:1px solid var(--line);border-radius:8px}
dt{font-size:13px}
.counts dd{font-size:19px;font-weight:600}
.note{margin-top:8px}
#run,aside{border-left:3px solid #775314;padding:12px 16px;background:#fffdf4;margin-top:16px}
#run ul{padding-left:20px;margin:8px 0 0}
.choices{gap:8px 20px;flex-wrap:wrap}
.choices [aria-current]{text-decoration:underline;text-underline-offset:5px;text-decoration-thickness:2px}
table{border-spacing:0;table-layout:fixed;width:100%;background:#fff;line-height:1.4;
    text-align:left;border:1px solid var(--line);border-radius:8px}
caption{text-align:left;padding:22px 0 10px;font-size:16px;font-weight:620}
th,td{vertical-align:top;padding:13px 16px}
thead th{font-weight:600;color:var(--sub);font-size:13px}
th:first-child{width:29%}
td,tbody th{border-top:1px solid #e7ebe8}
tbody th{font-weight:400}
th a{font-weight:630}
td span{font-size:13px}
td strong{margin-right:6px}
.findings small{margin:0}
.findings small:first-of-type{font-weight:600}
.move{color:var(--ink);margin-top:3px;font-size:13px}
tr{scroll-margin-top:14px}
tr:target{outline:2px solid var(--blue);outline-offset:1px}
tr:target th a{color:var(--blue)}
.scope{margin:18px 0;max-width:85ch}
details{border-top:1px solid var(--line)}
summary{display:list-item;padding:10px 0;font-weight:600;cursor:pointer}
details dl{display:grid;grid-template-columns:minmax(130px,22%) 1fr;gap:10px}
details code{margin:0}
footer{margin:18px 0 48px}
.mobile{display:none}
@media screen and (max-width:920px){
    .width{width:calc(100% - 32px)}
    td,th{padding:12px 9px}
    td strong{display:block}
}
@media screen and (max-width:720px){
    .intro{margin-top:12px;display:block}
    caption{padding:12px 0 6px}
    h1{font-size:22px}
    .action{margin-top:10px;min-height:44px}
    nav a,.choices a,footer a,.move,th a,summary{min-height:44px}
    .verdict{margin-top:10px;justify-content:space-between}
    .counts{grid-template-columns:repeat(2,1fr);margin-top:12px;gap:6px}
    .counts div{display:flex;align-items:center;justify-content:space-between;gap:4px;padding:6px 10px}
    .counts dd{font-size:17px}
    aside{padding:0 10px 4px;font-size:13px;margin-top:8px}
    .choices{gap:2px 12px}
    table,caption,tbody{display:block}
    table{border:none;background:transparent}
    thead{position:absolute;width:1px;height:1px;clip-path:inset(50%);overflow:hidden}
    tbody tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 12px;
        background:white;border:1px solid var(--line);border-radius:8px;padding:0 12px;margin-bottom:10px}
    th:first-child,.findings{grid-column:1/-1;width:100%}
    tbody th,td{padding:10px 0}
    tbody th{border:0;padding-top:0}
    th a{display:inline-block}
    tbody th small{display:inline;margin-left:10px}
    th code{margin-top:0}
    td strong{margin:4px 0 0;font-size:16px}
    .mobile{display:block;font-size:12px}
    .move{display:block;width:fit-content}
    details dl{display:block}
    details dt{margin-top:12px}
}
@media print{
    body{background:white;font-size:10pt}
    .width{width:100%}
    nav,.action,.move,footer,.choices{display:none}
    small,code,td span{font-size:9pt}
    td,th{padding:7px}
    tr,dt,dd{break-inside:avoid}
    tr:target{outline:none}
    a{text-decoration:none}
}
"""
