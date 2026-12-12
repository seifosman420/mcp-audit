import json

ORDER = {"high": 0, "medium": 1, "low": 2}


def sort_findings(findings):
    return sorted(findings, key=lambda f: (ORDER.get(f.severity, 9), f.tool))


def to_text(server, findings):
    if not findings:
        return f"[{server}] No findings."
    lines = [f"[{server}] {len(findings)} finding(s)", ""]
    for f in sort_findings(findings):
        lines.append(f"{f.severity.upper():<7} {f.tool}: {f.message}")
        lines.append(f"        check={f.check}  owasp={f.owasp}")
        if f.evidence:
            lines.append(f"        evidence: {f.evidence!r}")
    return "\n".join(lines)


def to_json(server, findings):
    return json.dumps({"server": server,
                       "findings": [f.to_dict() for f in sort_findings(findings)]}, indent=2)
