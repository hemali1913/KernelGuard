import json
import pytest
from policies.policy_engine import PolicyEngine, PolicyValidationError


def test_check_network_allowed_ip_and_port():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_network("127.0.0.1", 443)
    assert result["allowed"] is True
    assert result["action"] == "allow"


def test_check_network_blocked_ip():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_network("0.0.0.0", 80)
    assert result["allowed"] is False
    assert result["reason"] == "ip_blocked"


def test_check_network_disallowed_port():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_network("127.0.0.1", 22)
    assert result["allowed"] is False
    assert result["reason"] == "port_not_allowed"


def test_check_network_unknown_ip_denied_by_default():
    engine = PolicyEngine("policies/default_policy.json")
    result = engine.check_network("8.8.8.8", 443)
    assert result["allowed"] is False
    assert result["reason"] == "default_policy"


def test_invalid_ip_raises_validation_error(tmp_path):
    data = {
        "version": "1.0",
        "default_action": "deny",
        "process_rules": {},
        "network_rules": {"allowed_ips": ["not-an-ip"]},
        "file_rules": {},
    }
    policy_file = tmp_path / "bad_net.json"
    policy_file.write_text(json.dumps(data), encoding="utf-8")
    engine = PolicyEngine(policy_file)
    with pytest.raises(PolicyValidationError):
        engine.load_policy()

@pytest.mark.parametrize('invalid_port', [-1, 70000, 'abc', True])
def test_check_network_invalid_port_is_denied(invalid_port):
    engine = PolicyEngine('policies/default_policy.json')
    result = engine.check_network('127.0.0.1', invalid_port)
    assert result['allowed'] is False
    assert result['action'] == 'deny'
    assert result['reason'] == 'invalid_port'

@pytest.mark.parametrize('invalid_ip', ['999.999.999.999', 'not-an-ip', None, 123, True])
def test_check_network_invalid_ip_is_denied(invalid_ip):
    engine = PolicyEngine('policies/default_policy.json')
    result = engine.check_network(invalid_ip, 443)
    assert result['allowed'] is False
    assert result['action'] == 'deny'
    assert result['reason'] == 'invalid_ip'
