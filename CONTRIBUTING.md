# Contributing

Thanks for helping improve mcp-audit.

## Setup
    git clone https://github.com/YOUR_USERNAME/mcp-audit && cd mcp-audit
    python -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev]"
    pytest

## Adding a check
See `docs/checks.md`. Every check needs: a docstring with its OWASP mapping, at least one test
that fires it, and a test that proves the benign sample stays clean.

## Evasion reports
If you find phrasing or obfuscation that slips past a check, open an issue with a minimal
synthetic example. These are welcome and will be documented under Limitations.

## Ground rules
- Samples must be synthetic. Never commit real secrets or real malicious server definitions.
- Test only systems you own or are authorized to test.
