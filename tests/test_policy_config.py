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


def test_invalid_version_raises_error(tmp_path):
    data = {
        "version": "",
        "default_action": "deny",
        "process_rules": {},
        "network_rules": {},
        "file_rules": {},
    }
    policy_file = tmp_path / "bad_version.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")
    engine = PolicyEngine(policy_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()

def test_get_policy_info_and_reload(tmp_path):
    policy_file = tmp_path / "policy.json"
    initial = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {"allowed_executables": ["/usr/bin/python3"], "blocked_executables": []},
        "network_rules": {"allowed_ips": ["127.0.0.1"], "blocked_ips": [], "allowed_ports": [443]},
        "file_rules": {"allowed_paths": ["/tmp/safe/"], "blocked_paths": []},
    }
    policy_file.write_text(json.dumps(initial), encoding="utf-8")

    engine = PolicyEngine(policy_file)
    info = engine.get_policy_info()
    assert info["version"] == "1.0"
    assert info["counts"]["allowed_ports"] == 1

    updated = {**initial, "version": "1.1"}
    policy_file.write_text(json.dumps(updated), encoding="utf-8")
    reloaded = engine.reload_policy()
    assert reloaded["version"] == "1.1"

    policy_file.write_text("{broken", encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        engine.reload_policy()
    assert engine.policy_data["version"] == "1.1"

def test_stats_and_audit_export(tmp_path):
    engine = PolicyEngine("policies/default_policy.json")
    engine.check_process("/usr/bin/python3")
    engine.check_process("/bin/bash")

    stats = engine.get_stats()
    assert stats == {"total": 2, "allowed": 1, "denied": 1}

    out_file = tmp_path / "audit.jsonl"
    written = engine.export_audit_log(out_file)
    assert written == 2
    lines = out_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2

def test_event_schema_validation_and_policy_export(tmp_path):
    engine = PolicyEngine("policies/default_policy.json")
    assert engine.validate_event_schema({"type": "process", "executable": "/usr/bin/python3"}) is True
    assert engine.validate_event_schema({"type": "network", "ip": "127.0.0.1", "port": 443}) is True
    assert engine.validate_event_schema({"type": "file", "path": "/tmp/safe.txt"}) is True
    assert engine.validate_event_schema({"type": "network", "port": "bad"}) is False

    exported = tmp_path / "exported_policy.json"
    engine.export_policy(exported)
    assert exported.exists()
    loaded_back = json.loads(exported.read_text(encoding="utf-8"))
    assert loaded_back["version"] == "1.0"

def test_explain_decision_and_policy_conflicts(tmp_path):
    engine = PolicyEngine("policies/default_policy.json")
    decision = engine.evaluate_event({"type": "file", "path": "/etc/passwd"})
    msg = engine.explain_decision(decision)
    assert msg.startswith("[BLOCKED]")
    assert "reason=path_blocked" in msg

    conflict_data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {
            "allowed_executables": ["/bin/sh"],
            "blocked_executables": ["/bin/sh"],
        },
        "network_rules": {
            "allowed_ips": ["127.0.0.1"],
            "blocked_ips": ["127.0.0.1"],
            "allowed_ports": [443],
        },
        "file_rules": {
            "allowed_paths": ["/tmp/x"],
            "blocked_paths": ["/tmp/x"],
        },
    }
    policy_file = tmp_path / "conflict.json"
    policy_file.write_text(json.dumps(conflict_data), encoding="utf-8")

    conflict_engine = PolicyEngine(policy_file)
    conflicts = conflict_engine.find_policy_conflicts()
    assert conflicts == {
        "executables": ["/bin/sh"],
        "ips": ["127.0.0.1"],
        "paths": ["/tmp/x"],
    }


def test_normalize_policy_and_evaluate_batch(tmp_path):
    data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {
            "allowed_executables": ["/usr/bin/python3", " /usr/bin/python3 "],
            "blocked_executables": ["/bin/bash"],
        },
        "network_rules": {
            "allowed_ips": ["127.0.0.1"],
            "blocked_ips": [],
            "allowed_ports": [443, 80, 443],
        },
        "file_rules": {
            "allowed_paths": ["/tmp/kernelguard_safe/"],
            "blocked_paths": ["/etc/"],
        },
    }
    policy_file = tmp_path / "dirty.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")

    engine = PolicyEngine(policy_file)
    normalized = engine.normalize_policy()
    assert normalized["process_rules"]["allowed_executables"] == ["/usr/bin/python3"]
    assert normalized["network_rules"]["allowed_ports"] == [80, 443]

    results = engine.evaluate_batch(
        [
            {"type": "process", "executable": "/usr/bin/python3"},
            {"type": "file", "path": "/etc/passwd"},
        ]
    )
    assert [r["allowed"] for r in results] == [True, False]
 

def test_audit_filter_and_rule_coverage():
    engine = PolicyEngine("policies/default_policy.json")
    engine.evaluate_batch(
        [
            {"type": "process", "executable": "/usr/bin/python3"},
            {"type": "network", "ip": "127.0.0.1", "port": 443},
            {"type": "file", "path": "/etc/passwd"},
            {"type": "custom"},
        ]
    )

    assert len(engine.get_audit_log_by_type("process")) == 1
    assert engine.get_rule_coverage() == {
        "process": 1,
        "network": 1,
        "file": 1,
        "other": 1,
    }
