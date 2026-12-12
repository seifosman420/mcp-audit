from mcp_audit.checks import weak_schemas
from mcp_audit.loader import load_tools


def test_benign_clean(sample):
    _, tools = load_tools(sample("benign_server.json"))
    assert weak_schemas.run(tools) == []


def test_risky_params_flagged(sample):
    _, tools = load_tools(sample("overbroad_server.json"))
    risky = {f.tool for f in weak_schemas.run(tools) if f.check == "risky-unconstrained-param"}
    assert {"run_command", "fetch_url", "read_file"} <= risky


def test_missing_schema_flagged(sample):
    _, tools = load_tools(sample("overbroad_server.json"))
    assert any(f.check == "missing-schema" and f.tool == "ping" for f in weak_schemas.run(tools))
