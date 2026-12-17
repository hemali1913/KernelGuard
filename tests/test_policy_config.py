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
