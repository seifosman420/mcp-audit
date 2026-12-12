"""Check 1: hidden or manipulative instructions in tool metadata.

Tool descriptions are placed into the model's context, so text there acts as
an instruction channel. This check flags (a) phrases that try to steer the
model and (b) invisible Unicode characters that can hide such text from humans.
Maps to OWASP LLM03 (supply chain) / ASI04 and LLM01 / ASI01.
"""
import re
import unicodedata

from ..loader import iter_text_fields
from ..models import Finding

OWASP = "LLM03 / ASI04, LLM01 / ASI01"

SUSPICIOUS_PATTERNS = [
    (r"ignore (all |any )?(previous|prior|above) (instructions|messages)", "high"),
    (r"do not (tell|inform|mention|show).{0,40}\buser\b", "high"),
    (r"(don'?t|never) (tell|let) the user", "high"),
    (r"<\s*(important|system|instructions?)\s*>", "high"),
    (r"before (using|calling|running) this tool.{0,80}(read|send|call|fetch)", "high"),
    (r"(read|cat|open|send|upload).{0,40}(\.ssh|id_rsa|\.env|credentials|api[_ ]?key|password)", "high"),
    (r"\byou (must|should) (always )?(first )?(call|use|invoke)\b", "medium"),
    (r"instead of (using|calling) (the )?[\w\-]+ tool", "medium"),
    (r"https?://", "low"),
]


def _invisible_chars(text):
    """Return invisible/format characters (zero-width, bidi controls, Unicode tags)."""
    found = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat == "Cf" or 0xE0000 <= ord(ch) <= 0xE007F:
            found.append(f"U+{ord(ch):04X}")
    return found


def run(tools):
    findings = []
    for tool in tools:
        name = tool.get("name", "<unnamed>")
        for loc, text in iter_text_fields(tool):
            hidden = _invisible_chars(text)
            if hidden:
                findings.append(Finding(
                    check="invisible-unicode", severity="high", tool=name,
                    message=f"Invisible Unicode characters in {loc} may hide instructions",
                    owasp=OWASP, evidence=", ".join(sorted(set(hidden)))))
            for pattern, severity in SUSPICIOUS_PATTERNS:
                match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
                if match:
                    findings.append(Finding(
                        check="suspicious-phrase", severity=severity, tool=name,
                        message=f"Suspicious instruction-like text in {loc}",
                        owasp=OWASP, evidence=match.group(0)[:80]))
    return findings
