import ipaddress
import json
from pathlib import Path, PurePosixPath
from typing import Any


class PolicyValidationError(Exception):
    pass


class PolicyEngine:
    REQUIRED_TOP_KEYS = {
        "version",
        "default_action",
        "process_rules",
        "network_rules",
        "file_rules",
    }

    def __init__(self, policy_path: str | Path) -> None:
        self.policy_path = Path(policy_path)
        self.policy_data: dict[str, Any] = {}

    def load_policy(self) -> dict[str, Any]:
        if not self.policy_path.exists():
            raise PolicyValidationError(f"Policy file not found: {self.policy_path}")

        try:
            raw_text = self.policy_path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise PolicyValidationError(f"Invalid JSON syntax: {exc}") from exc

        self.validate_policy(data)
        self.policy_data = data
        return self.policy_data

    def validate_policy(self, data: Any) -> None:
        if not isinstance(data, dict):
            raise PolicyValidationError("Policy root must be a JSON object")

        missing_keys = self.REQUIRED_TOP_KEYS - set(data.keys())
        if missing_keys:
            raise PolicyValidationError(f"Missing required keys: {sorted(missing_keys)}")
        if not isinstance(data["default_action"], str) or data["default_action"] not in {"allow", "deny"}:
            raise PolicyValidationError("default_action must be 'allow' or 'deny'")

        for section in ("process_rules", "network_rules", "file_rules"):
            if not isinstance(data[section], dict):
                raise PolicyValidationError(f"{section} must be a JSON object")

        self._validate_process_rules(data["process_rules"])
        self._validate_network_rules(data["network_rules"])
        self._validate_file_rules(data["file_rules"])

    def _validate_process_rules(self, rules: dict[str, Any]) -> None:
        for key in ("allowed_executables", "blocked_executables"):
            values = rules.get(key, [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise PolicyValidationError(f"{key} must be a list of strings")

        allow_unknown = rules.get("allow_unknown_executables", False)
        if not isinstance(allow_unknown, bool):
            raise PolicyValidationError("allow_unknown_executables must be a boolean")

    def _validate_network_rules(self, rules: dict[str, Any]) -> None:
        for key in ("allowed_ips", "blocked_ips"):
            ips = rules.get(key, [])
            if not isinstance(ips, list) or not all(isinstance(ip, str) for ip in ips):
                raise PolicyValidationError(f"{key} must be a list of IP strings")
            for ip in ips:
                try:
                    ipaddress.ip_address(ip)
                except ValueError as exc:
                    raise PolicyValidationError(f"Invalid IP address in {key}: {ip}") from exc

        ports = rules.get("allowed_ports", [])
        if not isinstance(ports, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports
        ):
            raise PolicyValidationError("allowed_ports must be a list of valid port numbers")

        allow_unknown = rules.get("allow_unknown_ips", False)
        if not isinstance(allow_unknown, bool):
            raise PolicyValidationError("allow_unknown_ips must be a boolean")

    def _validate_file_rules(self, rules: dict[str, Any]) -> None:
        for key in ("allowed_paths", "blocked_paths"):
            paths = rules.get(key, [])
            if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
                raise PolicyValidationError(f"{key} must be a list of path strings")

        allow_unknown = rules.get("allow_unknown_paths", False)
        if not isinstance(allow_unknown, bool):
            raise PolicyValidationError("allow_unknown_paths must be a boolean")

    def _matches_prefix(self, target: str, prefixes: list[str]) -> bool:
        target_norm = str(PurePosixPath(target))
        for prefix in prefixes:
            prefix_norm = str(PurePosixPath(prefix))
            if prefix.endswith("/"):
                prefix_norm = prefix_norm.rstrip("/") + "/"
                if target_norm == prefix_norm.rstrip("/") or target_norm.startswith(prefix_norm):
                    return True
            elif target_norm == prefix_norm:
                return True
        return False

    def check_process(self, executable_path: str) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        if not isinstance(executable_path, str) or not executable_path.strip() or "\x00" in executable_path or not PurePosixPath(executable_path).is_absolute():
            return {"allowed": False, "action": "deny", "reason": "invalid_executable"}

        rules = self.policy_data["process_rules"]
        blocked = set(rules.get("blocked_executables", []))
        allowed = set(rules.get("allowed_executables", []))
        allow_unknown = rules.get("allow_unknown_executables", False)

        if executable_path in blocked:
            return {"allowed": False, "action": "deny", "reason": "executable_blocked"}
        if executable_path in allowed:
            return {"allowed": True, "action": "allow", "reason": "executable_allowed"}
        if allow_unknown:
            return {"allowed": True, "action": "allow", "reason": "unknown_allowed"}

        return {"allowed": False, "action": "deny", "reason": "default_policy"}

    def check_network(self, ip: str, port: int | None = None) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
            return {"allowed": False, "action": "deny", "reason": "invalid_port"}

        if not isinstance(ip, str):
            return {"allowed": False, "action": "deny", "reason": "invalid_ip"}

        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"allowed": False, "action": "deny", "reason": "invalid_ip"}

        rules = self.policy_data["network_rules"]
        blocked_ips = set(rules.get("blocked_ips", []))
        allowed_ips = set(rules.get("allowed_ips", []))
        allowed_ports = set(rules.get("allowed_ports", []))
        allow_unknown = rules.get("allow_unknown_ips", False)

        if ip in blocked_ips:
            return {"allowed": False, "action": "deny", "reason": "ip_blocked"}

        if port is not None and allowed_ports and port not in allowed_ports:
            return {"allowed": False, "action": "deny", "reason": "port_not_allowed"}

        if ip in allowed_ips:
            return {"allowed": True, "action": "allow", "reason": "ip_allowed"}

        if allow_unknown:
            return {"allowed": True, "action": "allow", "reason": "unknown_ip_allowed"}

        return {"allowed": False, "action": "deny", "reason": "default_policy"}

    def check_file(self, file_path: str) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        if not isinstance(file_path, str) or not file_path.strip() or "\x00" in file_path or not PurePosixPath(file_path).is_absolute():
            return {"allowed": False, "action": "deny", "reason": "invalid_path"}

        rules = self.policy_data["file_rules"]
        blocked_paths = rules.get("blocked_paths", [])
        allowed_paths = rules.get("allowed_paths", [])
        allow_unknown = rules.get("allow_unknown_paths", False)

        if self._matches_prefix(file_path, blocked_paths):
            return {"allowed": False, "action": "deny", "reason": "path_blocked"}

        if self._matches_prefix(file_path, allowed_paths):
            return {"allowed": True, "action": "allow", "reason": "path_allowed"}

        if allow_unknown:
            return {"allowed": True, "action": "allow", "reason": "unknown_path_allowed"}

        return {"allowed": False, "action": "deny", "reason": "default_policy"}

    def evaluate_event(self, event: dict[str, Any]) -> dict[str, Any]:
        event_type = event.get("type")
        if event_type == "process":
            decision = self.check_process(event.get("executable", ""))
        elif event_type == "network":
            decision = self.check_network(event.get("ip", ""), event.get("port"))
        elif event_type == "file":
            decision = self.check_file(event.get("path", ""))
        else:
            return {"allowed": False, "action": "deny", "reason": "unsupported_event_type"}

        return {**decision, "event_type": event_type}
