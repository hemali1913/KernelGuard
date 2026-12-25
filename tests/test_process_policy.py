import pytest
from policies.policy_engine import PolicyEngine

def test_check_process_allowed_executable():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_process("/usr/bin/python3")
    assert result["allowed"] is True
    assert result["reason"] == "executable_allowed"

def test_check_process_blocked_executable():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_process("/bin/sh")
    assert result["allowed"] is False
    assert result["reason"] == "executable_blocked"

def test_check_process_unknown_executable_denied():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_process("/usr/bin/unknown")
    assert result["allowed"] is False
    assert result["reason"] == "default_policy"

@pytest.mark.parametrize("invalid_path", ["", "   ", None, 123, True])
def test_check_process_invalid_executable_denied(invalid_path):
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_process(invalid_path)
    assert result["allowed"] is False
    assert result["action"] == "deny"
    assert result["reason"] == "invalid_executable"

@pytest.mark.parametrize("unsafe_path", ["python", "/usr/bin/python\x00"])
def test_check_process_unsafe_executable_denied(unsafe_path):
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_process(unsafe_path)
    assert result["allowed"] is False
    assert result["action"] == "deny"
    assert result["reason"] == "invalid_executable"
