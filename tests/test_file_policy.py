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

def test_blocked_path_overrides_allowed_path(tmp_path):
    data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {},
        "network_rules": {},
        "file_rules": {
            "allowed_paths": ["/tmp/kernelguard_safe/"],
            "blocked_paths": ["/tmp/kernelguard_safe/secret.txt"],
            "allow_unknown_paths": False,
        },
    }
    policy_file = tmp_path / "precedence.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")

    engine = PolicyEngine(policy_file)
    assert engine.check_file("/tmp/kernelguard_safe/ok.txt")["allowed"] is True
    assert engine.check_file("/tmp/kernelguard_safe/secret.txt")["reason"] == "path_blocked"


def test_audit_log_records_and_clears():
    engine = PolicyEngine("policies/default_policy.json")
    engine.check_process("/usr/bin/python3")
    engine.check_network("127.0.0.1", 443)

    logs = engine.get_audit_log()
    assert len(logs) == 2
    assert logs[0]["event_type"] == "process"
    assert logs[1]["target"] == "127.0.0.1:443"

    engine.clear_audit_log()
    assert engine.get_audit_log() == []
