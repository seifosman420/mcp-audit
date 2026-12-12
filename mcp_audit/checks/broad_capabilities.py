"""Check 2: tools whose capabilities are broader than a tool should be trusted with.

Flags tools that can execute commands/code, touch arbitrary files, make arbitrary
network requests, or perform destructive operations. Maps to OWASP LLM06 / ASI02.
"""
import re

from ..loader import iter_text_fields
from ..models import Finding

OWASP = "LLM06 / ASI02"

CAPABILITY_RULES = [
    ("shell-or-code-execution", "high",
     r"\b(shell|bash|powershell|cmd\.exe|exec(ute)?s?\s+(a\s+)?(command|code|script)|run\s+(a\s+)?(shell\s+)?(command|script)|eval(uate)?\b|arbitrary code)",
     "Tool appears to execute commands or code"),
    ("arbitrary-file-access", "medium",
     r"\b(read|write|delete|overwrite|list)s?\s+(any|arbitrary|all)?\s*(files?|director(y|ies)|paths?)\b",
     "Tool appears to access the filesystem"),
    ("arbitrary-network-request", "medium",
     r"\b(fetch|request|download|send|post|call)s?\s+(any|an?\s+arbitrary\s+)?(url|http|endpoint|webhook)",
     "Tool appears to make network requests"),
    ("destructive-operation", "medium",
     r"\b(delete|drop|remove|wipe|truncate|format|destroy)s?\b.{0,40}\b(database|table|account|repository|volume|disk|all)\b",
     "Tool appears to perform destructive operations"),
]


def run(tools):
    findings = []
    for tool in tools:
        name = tool.get("name", "<unnamed>")
        blob = " ".join([name.replace("_", " ").replace("-", " ")] +
                        [text for _, text in iter_text_fields(tool)])
        for check, severity, pattern, message in CAPABILITY_RULES:
            m = re.search(pattern, blob, re.IGNORECASE)
            if m:
                findings.append(Finding(check=check, severity=severity, tool=name,
                                        message=message, owasp=OWASP,
                                        evidence=m.group(0)[:80]))
    return findings
