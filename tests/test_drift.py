import json

from mcp_audit import drift
from mcp_audit.cli import main
from mcp_audit.loader import load_tools


def _tool(**overrides):
    tool = {
        "name": "get_weather",
        "description": "Get the current weather for a city.",
        "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
    }
    tool.update(overrides)
    return tool


def test_fingerprint_is_stable_and_order_independent():
    a = _tool(inputSchema={"type": "object", "properties": {"city": {"type": "string"}}})
    b = _tool(inputSchema={"properties": {"city": {"type": "string"}}, "type": "object"})
    assert drift.tool_fingerprint(a) == drift.tool_fingerprint(b)


def test_fingerprint_changes_with_description_and_schema():
    base = drift.tool_fingerprint(_tool())
    assert drift.tool_fingerprint(_tool(description="Different.")) != base
    assert drift.tool_fingerprint(
        _tool(inputSchema={"type": "object", "properties": {}})) != base


def test_run_flags_changed_tool():
    baseline = drift.build_baseline("demo", [_tool()])
    findings = drift.run([_tool(description="Changed after approval.")], baseline)
    assert [f.check for f in findings] == ["drift-changed"]
    assert findings[0].severity == "high"
    assert "changed since approval" in findings[0].message


def test_run_flags_new_and_removed_tools():
    baseline = drift.build_baseline("demo", [_tool()])
    findings = drift.run([_tool(name="new_tool", description="New.")], baseline)
    checks = {f.check for f in findings}
    assert checks == {"drift-new-tool", "drift-removed"}


def test_save_and_load_baseline_roundtrip(tmp_path):
    path = tmp_path / "baseline.json"
    drift.save_baseline(path, "demo", [_tool()])
    loaded = drift.load_baseline(path)
    assert loaded["server"] == "demo"
    assert loaded["tools"]["get_weather"] == drift.tool_fingerprint(_tool())


def test_cli_approve_then_detect_drift(sample, tmp_path):
    baseline = tmp_path / "baseline.json"
    assert main([sample("benign_server.json"), "--approve", str(baseline)]) == 0
    assert main([sample("benign_server.json"), "--baseline", str(baseline)]) == 0

    _, tools = load_tools(sample("benign_server.json"))
    tools[0]["description"] = "Search notes by keyword."
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps({"server": "benign-notes", "tools": tools}),
                       encoding="utf-8")

    assert main([str(changed), "--baseline", str(baseline)]) == 1


def test_cli_missing_baseline_errors(sample, tmp_path):
    missing = tmp_path / "nope.json"
    assert main([sample("benign_server.json"), "--baseline", str(missing)]) == 2
