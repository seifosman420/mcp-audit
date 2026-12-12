"""Definition drift ("rug pull") detection via hash pinning.

An MCP server can change a tool's name, description, or schema after an agent
was approved to trust it, quietly introducing new instructions or capabilities.
This module fingerprints each tool when the user approves it and compares later
scans against that stored baseline. Maps to OWASP ASI04 (supply chain).
"""
import hashlib
import json
from pathlib import Path

from .models import Finding

OWASP = "ASI04"
BASELINE_VERSION = 1


def tool_fingerprint(tool):
    """Return a stable SHA-256 hash of a tool's name, description, and schema."""
    payload = {
        "name": tool.get("name"),
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_baseline(server, tools):
    """Build an approval baseline mapping each tool name to its fingerprint."""
    return {
        "version": BASELINE_VERSION,
        "server": server,
        "tools": {(tool.get("name") or "<unnamed>"): tool_fingerprint(tool)
                  for tool in tools},
    }


def save_baseline(path, server, tools):
    baseline = build_baseline(server, tools)
    Path(path).write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
    return baseline


def load_baseline(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError("Unrecognized baseline: expected an object with a 'tools' mapping")
    if data.get("version") != BASELINE_VERSION:
        raise ValueError(f"Unsupported baseline version: {data.get('version')!r}")
    return data


def run(tools, baseline):
    """Compare current tools against an approved baseline and report drift."""
    approved = baseline.get("tools", {})
    current = {(tool.get("name") or "<unnamed>"): tool_fingerprint(tool)
               for tool in tools}
    findings = []

    for name, fingerprint in current.items():
        if name not in approved:
            findings.append(Finding(
                check="drift-new-tool", severity="medium", tool=name,
                message=f"Tool '{name}' was not present at approval",
                owasp=OWASP))
        elif fingerprint != approved[name]:
            findings.append(Finding(
                check="drift-changed", severity="high", tool=name,
                message=f"Tool '{name}' changed since approval",
                owasp=OWASP,
                evidence=f"{approved[name][:12]} -> {fingerprint[:12]}"))

    for name in sorted(set(approved) - set(current)):
        findings.append(Finding(
            check="drift-removed", severity="low", tool=name,
            message=f"Tool '{name}' was approved but is no longer present",
            owasp=OWASP))

    return findings
