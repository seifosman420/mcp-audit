from mcp_audit.checks import broad_capabilities
from mcp_audit.loader import load_tools


def test_benign_clean(sample):
    _, tools = load_tools(sample("benign_server.json"))
    assert broad_capabilities.run(tools) == []


def test_overbroad_tools_flagged(sample):
    _, tools = load_tools(sample("overbroad_server.json"))
    by_tool = {}
    for f in broad_capabilities.run(tools):
        by_tool.setdefault(f.tool, set()).add(f.check)
    assert "shell-or-code-execution" in by_tool["run_command"]
    assert "arbitrary-network-request" in by_tool["fetch_url"]
    assert "arbitrary-file-access" in by_tool["read_file"]
    assert "ping" not in by_tool
