"""Portable, inert report formats. No network calls or embedded scripts."""
from collections import Counter
from html import escape
from urllib.parse import quote
from . import __version__

def sarif(report):
    rules = {}
    results = []
    for f in report.findings:
        rules.setdefault(f.rule, {"id": f.rule, "shortDescription": {"text": f.message},
                                  "help": {"text": f.guidance}})
        results.append({"ruleId": f.rule, "level": "note" if f.level == "info" else f.level,
                        "message": {"text": f.message + " Next: " + f.guidance},
                        "locations": [{"physicalLocation": {"artifactLocation": {
                            "uri": quote(f.file, safe="/")}}}],
                        "properties": {"workflowLocation": f.location}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "ActionReady", "version": __version__,
                                          "informationUri": "https://github.com/buurosaaqi-dev/ActionReady",
                                          "rules": [rules[k] for k in sorted(rules)]}},
                      "invocations": [{"executionSuccessful": not report.incomplete}],
                      "results": results}]}

def html_report(report):
    counts = Counter(f.level for f in report.findings)
    e = escape
    rows = "".join(
        "<tr><td>" + e(f.level.upper()) + "</td><td>" + e(f.rule)
        + "</td><td><code>" + e(f.file + (":" + f.location if f.location else ""))
        + "</code></td><td>" + e(f.message) + "<br><small>" + e(f.guidance)
        + "</small></td></tr>" for f in report.findings)
    state = "Incomplete scan — review required" if report.incomplete else (
        "No workflows found — no conclusion" if not report.workflows else "Scan complete — findings are advisory")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ActionReady report</title><style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}
body{{max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.6}}
h1{{letter-spacing:-.04em}} .summary{{display:flex;gap:1rem;flex-wrap:wrap}}
.summary div{{border:1px solid #7b8b93;border-radius:12px;padding:1rem;min-width:110px}}
strong{{font-size:1.5rem;display:block}} table{{border-collapse:collapse;width:100%}}
td,th{{padding:.7rem;text-align:left;border-bottom:1px solid #7b8b93;vertical-align:top}}
code{{overflow-wrap:anywhere}} .scroll{{overflow-x:auto}} small{{opacity:.85}}
</style></head><body><header><h1>ActionReady</h1><p>Workflow readiness report · {e(__version__)}</p></header>
<p>{e(state)}</p><section class="summary" aria-label="Summary">
<div>Workflows<strong>{report.workflows}</strong></div><div>Errors<strong>{counts['error']}</strong></div>
<div>Warnings<strong>{counts['warning']}</strong></div><div>Information<strong>{counts['info']}</strong></div></section>
<h2>Findings</h2><div class="scroll"><table><thead><tr><th>Level</th><th>Rule</th><th>Location</th><th>Guidance</th></tr></thead>
<tbody>{rows or '<tr><td colspan="4">No findings reported.</td></tr>'}</tbody></table></div>
<p>Static offline checks only. This report does not prove that a workflow is safe or that live policies allow it.</p></body></html>"""
