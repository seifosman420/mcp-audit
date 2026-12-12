from dataclasses import dataclass, asdict


@dataclass
class Finding:
    check: str      # short id of the check that fired
    severity: str   # "low" | "medium" | "high"
    tool: str       # tool name the finding relates to
    message: str    # human-readable explanation
    owasp: str      # OWASP mapping, e.g. "LLM03 / ASI04"
    evidence: str = ""

    def to_dict(self):
        return asdict(self)
