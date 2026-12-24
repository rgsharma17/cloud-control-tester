"""Write results as a Markdown audit report."""
from collections import Counter

from .evaluate import EXCEPTION, FAIL, NOT_APPLICABLE, NOT_TESTED, PASS

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return lines + [""]


def render(results, scope, as_of, hashes):
    counts = Counter(r["status"] for r in results)
    lines = ["# AWS control test report", "",
             f"**Account:** {scope['account']}  ",
             f"**Region:** {scope['region']} (EC2 evidence covers this region only)  ",
             f"**Evidence collected:** {scope['collected_at']}  ",
             f"**Tested as of:** {as_of}", "", "## Summary", ""]
    lines += _table(["Result", "Controls"],
                    [(s, counts[s]) for s in (FAIL, EXCEPTION, NOT_TESTED, PASS, NOT_APPLICABLE)])
    lines += _table(
        ["Control", "Test", "Severity", "NIST 800-53", "ISO 27001:2022", "Tested", "Result"],
        [(r["control"]["id"], r["control"]["title"], r["control"]["severity"],
          ", ".join(r["control"]["nist_800_53"]), ", ".join(r["control"]["iso_27001_2022"]),
          r["population"], r["status"]) for r in results])

    failed = sorted((r for r in results if r["open"]),
                    key=lambda r: SEVERITY_ORDER.index(r["control"]["severity"]))
    if failed:
        lines += ["## Findings", ""]
    for r in failed:
        c = r["control"]
        lines += [f"### {c['id']}: {c['title']} ({c['severity']})", "",
                  f"**Criteria:** NIST 800-53 {', '.join(c['nist_800_53'])}; "
                  f"ISO 27001:2022 {', '.join(c['iso_27001_2022'])}", "",
                  f"**Condition:** {len(r['open'])} open deviation(s), {r['population']} item(s) tested.", ""]
        lines += _table(["Resource", "Observation"], r["open"])
        lines += [f"**Risk:** {c['risk']}", "", f"**Recommendation:** {c['recommendation']}", ""]

    excepted = [(r["control"]["id"], res, cond, e["reason"], e["approved_by"], e["expires"])
                for r in results for res, cond, e in r["excepted"]]
    if excepted:
        lines += ["## Approved exceptions", ""]
        lines += _table(["Control", "Resource", "Observation", "Reason", "Approved by", "Expires"], excepted)

    untested = [(r["control"]["id"], r["note"]) for r in results if r["status"] == NOT_TESTED]
    if untested:
        lines += ["## Not tested", "", "These controls have no conclusion. They are not passes.", ""]
        lines += _table(["Control", "Reason"], untested)

    lines += ["## Evidence", ""]
    lines += _table(["File", "SHA-256"], [(n, f"`{h}`") for n, h in sorted(hashes.items())])
    return "\n".join(lines).rstrip() + "\n"
