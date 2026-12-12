from mcp_audit.cli import main


def test_exit_zero_on_benign(sample):
    assert main([sample("benign_server.json")]) == 0


def test_exit_one_on_malicious(sample):
    assert main([sample("malicious_server.json")]) == 1


def test_fail_on_never(sample):
    assert main([sample("malicious_server.json"), "--fail-on", "never"]) == 0


def test_overbroad_fails_on_high(sample):
    assert main([sample("overbroad_server.json")]) == 1
