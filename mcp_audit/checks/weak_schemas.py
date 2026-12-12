"""Check 3: weak or missing argument constraints.

Unconstrained free-text parameters let a hijacked model (or attacker-controlled
content) pass arbitrary values. Maps to OWASP LLM06 / ASI02 and LLM05.
"""
from ..models import Finding

OWASP = "LLM06 / ASI02, LLM05"
RISKY_NAMES = {"path", "file", "filename", "filepath", "url", "uri", "command",
               "cmd", "sql", "script", "code", "query_string", "shell"}
CONSTRAINTS = ("enum", "const", "pattern", "format")


def _is_unconstrained_string(prop):
    if not isinstance(prop, dict) or prop.get("type") != "string":
        return False
    return not any(k in prop for k in CONSTRAINTS + ("maxLength",))


def run(tools):
    findings = []
    for tool in tools:
        name = tool.get("name", "<unnamed>")
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict) or not schema.get("properties"):
            findings.append(Finding(
                check="missing-schema", severity="low", tool=name,
                message="Tool declares no input schema or no properties", owasp=OWASP))
            continue
        loose, risky = [], []
        for pname, prop in schema["properties"].items():
            if not isinstance(prop, dict):
                continue
            if pname.lower() in RISKY_NAMES and prop.get("type") == "string" \
                    and not any(k in prop for k in CONSTRAINTS):
                risky.append(pname)
            elif _is_unconstrained_string(prop):
                loose.append(pname)
        if risky:
            findings.append(Finding(
                check="risky-unconstrained-param", severity="medium", tool=name,
                message="Sensitive-looking string parameter has no enum/pattern/format constraint",
                owasp=OWASP, evidence=", ".join(risky)))
        if loose:
            findings.append(Finding(
                check="unbounded-string-param", severity="low", tool=name,
                message="String parameter(s) have no maxLength, enum, pattern or format",
                owasp=OWASP, evidence=", ".join(loose)))
    return findings
