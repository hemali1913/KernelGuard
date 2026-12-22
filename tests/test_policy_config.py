import json
import pytest
from policies.policy_engine import PolicyEngine, PolicyValidationError


def test_valid_default_policy():
    engine = PolicyEngine("policies/default_policy.json")
    loaded = engine.load_policy()
    assert loaded["default_action"] == "deny"
    assert "process_rules" in loaded


def test_missing_file_raises_error(tmp_path):
    missing_file = tmp_path / "nonexistent.json"
    engine = PolicyEngine(missing_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()


def test_invalid_json_raises_error(tmp_path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{invalid json", encoding="utf-8")
    engine = PolicyEngine(bad_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()


def test_missing_required_key_raises_error(tmp_path):
    incomplete = {"version": "1.0", "default_action": "deny"}
    policy_file = tmp_path / "incomplete.json"
    policy_file.write_text(json.dumps(incomplete), encoding="utf-8")
    engine = PolicyEngine(policy_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()


def test_invalid_process_rules_type_raises_error(tmp_path):
    data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {"allowed_executables": "not-a-list"},
        "network_rules": {},
        "file_rules": {},
    }
    policy_file = tmp_path / "bad_proc.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")
    engine = PolicyEngine(policy_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()


def test_check_process_allow_block_and_default():
    engine = PolicyEngine("policies/default_policy.json")
    assert engine.check_process("/usr/bin/python3")["allowed"] is True
    assert engine.check_process("/bin/bash")["allowed"] is False
    assert engine.check_process("/usr/bin/unknown_tool")["allowed"] is False

def test_evaluate_event_dispatch():
    engine = PolicyEngine("policies/default_policy.json")

    proc_res = engine.evaluate_event({"type": "process", "executable": "/usr/bin/python3"})
    assert proc_res["allowed"] is True
    assert proc_res["event_type"] == "process"

    net_res = engine.evaluate_event({"type": "network", "ip": "127.0.0.1", "port": 443})
    assert net_res["allowed"] is True
    assert net_res["event_type"] == "network"

    file_res = engine.evaluate_event({"type": "file", "path": "/etc/shadow"})
    assert file_res["allowed"] is False
    assert file_res["event_type"] == "file"

    unknown_res = engine.evaluate_event({"type": "unknown"})
    assert unknown_res["allowed"] is False
    assert unknown_res["reason"] == "unsupported_event_type"
@pytest.mark.parametrize("invalid_action", [
    ["allow"],
    {"action": "allow"},
    123,
])
def test_invalid_default_action_type_raises_error(tmp_path, invalid_action):
    data = {
        "version": "1.0",
        "default_action": invalid_action,
        "process_rules": {},
        "network_rules": {},
        "file_rules": {},
    }

    policy_file = tmp_path / "invalid_action.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")

    engine = PolicyEngine(policy_file)

    with pytest.raises(PolicyValidationError):
        engine.load_policy()
