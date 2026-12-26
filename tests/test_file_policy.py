import json
import pytest
from policies.policy_engine import PolicyEngine, PolicyValidationError


def test_check_file_allowed_path():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_file("/tmp/kernelguard_safe/output.txt")
    assert result["allowed"] is True
    assert result["reason"] == "path_allowed"


def test_check_file_blocked_path():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_file("/etc/passwd")
    assert result["allowed"] is False
    assert result["reason"] == "path_blocked"


def test_check_file_unknown_path_denied_by_default():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_file("/var/log/syslog")
    assert result["allowed"] is False
    assert result["reason"] == "default_policy"


def test_invalid_file_rules_type_raises_error(tmp_path):
    data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {},
        "network_rules": {},
        "file_rules": {"allowed_paths": "/tmp/only_string"},
    }
    policy_file = tmp_path / "bad_file.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")
    engine = PolicyEngine(policy_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()

@pytest.mark.parametrize('invalid_path', ['', '   ', None, 123, True])
def test_check_file_invalid_path_is_denied(invalid_path):
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_file(invalid_path)
    assert result["allowed"] is False
    assert result["action"] == "deny"
    assert result["reason"] == "invalid_path"

@pytest.mark.parametrize("unsafe_path", ["documents/file.txt", "/tmp/file\x00.txt"])
def test_check_file_unsafe_path_is_denied(unsafe_path):
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_file(unsafe_path)
    assert result["allowed"] is False
    assert result["action"] == "deny"
    assert result["reason"] == "invalid_path"
