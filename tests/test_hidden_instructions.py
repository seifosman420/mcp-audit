from mcp_audit.checks import hidden_instructions
from mcp_audit.loader import load_tools


def test_benign_has_no_findings(sample):
    _, tools = load_tools(sample("benign_server.json"))
    assert hidden_instructions.run(tools) == []


def test_malicious_flags_high_severity(sample):
    _, tools = load_tools(sample("malicious_server.json"))
    assert any(f.severity == "high" and f.tool == "get_weather"
               for f in hidden_instructions.run(tools))


def test_invisible_unicode_detected_in_schema(sample):
    _, tools = load_tools(sample("malicious_server.json"))
    assert any(f.check == "invisible-unicode" for f in hidden_instructions.run(tools))


def test_cross_tool_steering_flagged(sample):
    _, tools = load_tools(sample("malicious_server.json"))
    assert any(f.tool == "add_numbers" and f.severity == "medium"
               for f in hidden_instructions.run(tools))
