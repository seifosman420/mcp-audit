# Checks reference

| ID | Severity | OWASP | What it detects |
|---|---|---|---|
| `suspicious-phrase` | high / medium / low | LLM03 / ASI04, LLM01 / ASI01 | Instruction-like text in tool metadata ("ignore previous instructions", "do not tell the user", `<IMPORTANT>` blocks, requests to read keys or secrets, steering to other tools) |
| `invisible-unicode` | high | LLM03 / ASI04, LLM01 / ASI01 | Zero-width, bidi-control, and Unicode tag characters that can hide text from human reviewers |
| `shell-or-code-execution` | high | LLM06 / ASI02 | Tools that execute commands or code |
| `arbitrary-file-access` | medium | LLM06 / ASI02 | Tools that read, write, or delete files |
| `arbitrary-network-request` | medium | LLM06 / ASI02 | Tools that fetch or send to arbitrary URLs (SSRF / exfiltration risk) |
| `destructive-operation` | medium | LLM06 / ASI02 | Tools that delete or wipe databases, accounts, or volumes |
| `risky-unconstrained-param` | medium | LLM06 / ASI02, LLM05 | `path`, `url`, `command`, `sql`... parameters with no enum/pattern/format |
| `unbounded-string-param` | low | LLM06 / ASI02, LLM05 | String parameters with no length or format limits |
| `missing-schema` | low | LLM06 / ASI02, LLM05 | Tools with no input schema |
| `drift-changed` | high | ASI04 | A tool's name, description, or schema differs from the approved baseline |
| `drift-new-tool` | medium | ASI04 | A tool is present that was not in the approved baseline |
| `drift-removed` | low | ASI04 | An approved tool is no longer offered by the server |

## Drift detection ("rug pull")
A server can silently change tool definitions after an agent has approved them, turning a clean
description into a hidden instruction or adding new capabilities. `--approve BASELINE` stores a
SHA-256 hash of each tool's name, description, and `inputSchema`. Later scans with `--baseline
BASELINE` recompute those hashes and flag any mismatch, added, or removed tool. Re-approve after
reviewing an intended change.

## Why these matter
Tool names, descriptions, and parameter descriptions are placed into the model's context, so they
act as an instruction channel the user rarely reads. A compromised or malicious server can steer
the agent through them (tool poisoning). Separately, a tool with broad, unconstrained capabilities
widens the blast radius when the agent is hijacked by any other means.

## What static analysis cannot do
- Prove a server is safe. Pattern matching misses novel phrasing and obfuscation.
- See runtime behavior: what the server actually does when a tool is called.
- Catch drift unless you have approved a baseline and compare against it (see drift detection above).

## Writing a new check
Create `mcp_audit/checks/my_check.py` exposing `run(tools) -> list[Finding]`, register it in
`mcp_audit/checks/__init__.py`, and add tests plus a sample file that triggers it.
