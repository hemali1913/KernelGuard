import ipaddress
import json
from datetime import datetime, timezone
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

    def __init__(self, policy_path: str | Path, max_audit_entries: int = 500) -> None:
        self.policy_path = Path(policy_path)
        self.policy_data: dict[str, Any] = {}
        self.max_audit_entries = max_audit_entries
        self.audit_log: list[dict[str, Any]] = []

    def _record_decision(self, event_type: str, target: str, decision: dict[str, Any]) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "target": target,
            "allowed": decision["allowed"],
            "action": decision["action"],
            "reason": decision["reason"],
        }
        self.audit_log.append(entry)
        if len(self.audit_log) > self.max_audit_entries:
            self.audit_log = self.audit_log[-self.max_audit_entries :]

    def get_audit_log(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is None:
            return list(self.audit_log)
        return self.audit_log[-limit:] if limit > 0 else []

    def get_audit_log_by_type(self, event_type: str) -> list[dict[str, Any]]:
        return [entry for entry in self.audit_log if entry["event_type"] == event_type]

    def clear_audit_log(self) -> None:
        self.audit_log.clear()

    def export_audit_log(self, output_path: str | Path) -> int:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(entry) for entry in self.audit_log]
        dest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return len(lines)

    def export_policy(self, output_path: str | Path) -> None:
        if not self.policy_data:
            self.load_policy()
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(self.policy_data, indent=2) + "\n", encoding="utf-8")

    def normalize_policy(self) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        proc = self.policy_data["process_rules"]
        net = self.policy_data["network_rules"]
        files = self.policy_data["file_rules"]

        proc["allowed_executables"] = sorted({p.strip() for p in proc.get("allowed_executables", []) if p.strip()})
        proc["blocked_executables"] = sorted({p.strip() for p in proc.get("blocked_executables", []) if p.strip()})

        net["allowed_ips"] = sorted({ip.strip() for ip in net.get("allowed_ips", []) if ip.strip()})
        net["blocked_ips"] = sorted({ip.strip() for ip in net.get("blocked_ips", []) if ip.strip()})
        net["allowed_ports"] = sorted({int(p) for p in net.get("allowed_ports", [])})

        files["allowed_paths"] = sorted({p.strip() for p in files.get("allowed_paths", []) if p.strip()})
        files["blocked_paths"] = sorted({p.strip() for p in files.get("blocked_paths", []) if p.strip()})

        return self.policy_data

    def get_stats(self) -> dict[str, int]:
        allowed_count = sum(1 for entry in self.audit_log if entry["allowed"])
        denied_count = len(self.audit_log) - allowed_count
        return {
            "total": len(self.audit_log),
            "allowed": allowed_count,
            "denied": denied_count,
        }

    def get_rule_coverage(self) -> dict[str, int]:
        coverage = {"process": 0, "network": 0, "file": 0, "other": 0}
        for entry in self.audit_log:
            event_type = entry["event_type"]
            if event_type in coverage:
                coverage[event_type] += 1
            else:
                coverage["other"] += 1
        return coverage

    def explain_decision(self, decision: dict[str, Any]) -> str:
        status = "ALLOWED" if decision.get("allowed") else "BLOCKED"
        event_type = decision.get("event_type", "unknown")
        reason = decision.get("reason", "unspecified")
        return f"[{status}] event={event_type} action={decision.get('action', 'deny')} reason={reason}"

    def find_policy_conflicts(self) -> dict[str, list[str]]:
        if not self.policy_data:
            self.load_policy()

        proc_rules = self.policy_data["process_rules"]
        net_rules = self.policy_data["network_rules"]
        file_rules = self.policy_data["file_rules"]

        proc_overlap = sorted(
            set(proc_rules.get("allowed_executables", []))
            & set(proc_rules.get("blocked_executables", []))
        )
        net_overlap = sorted(
            set(net_rules.get("allowed_ips", [])) & set(net_rules.get("blocked_ips", []))
        )
        file_overlap = sorted(
            set(file_rules.get("allowed_paths", [])) & set(file_rules.get("blocked_paths", []))
        )

        return {
            "executables": proc_overlap,
            "ips": net_overlap,
            "paths": file_overlap,
        }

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

    def reload_policy(self) -> dict[str, Any]:
        previous_data = self.policy_data
        try:
            return self.load_policy()
        except PolicyValidationError:
            self.policy_data = previous_data
            raise

    def get_policy_info(self) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        return {
            "version": self.policy_data["version"],
            "default_action": self.policy_data["default_action"],
            "policy_path": str(self.policy_path),
            "counts": {
                "allowed_executables": len(self.policy_data["process_rules"].get("allowed_executables", [])),
                "blocked_executables": len(self.policy_data["process_rules"].get("blocked_executables", [])),
                "allowed_ips": len(self.policy_data["network_rules"].get("allowed_ips", [])),
                "blocked_ips": len(self.policy_data["network_rules"].get("blocked_ips", [])),
                "allowed_ports": len(self.policy_data["network_rules"].get("allowed_ports", [])),
                "allowed_paths": len(self.policy_data["file_rules"].get("allowed_paths", [])),
                "blocked_paths": len(self.policy_data["file_rules"].get("blocked_paths", [])),
            },
        }

    def validate_policy(self, data: Any) -> None:
        if not isinstance(data, dict):
            raise PolicyValidationError("Policy root must be a JSON object")

        missing_keys = self.REQUIRED_TOP_KEYS - set(data.keys())
        if missing_keys:
            raise PolicyValidationError(f"Missing required keys: {sorted(missing_keys)}")

        if not isinstance(data["version"], str) or not data["version"].strip():
            raise PolicyValidationError("version must be a non-empty string")

        if data["default_action"] not in {"allow", "deny"}:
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
                    ipaddress.ip_network(ip, strict=False)
                except ValueError as exc:
                    raise PolicyValidationError(f"Invalid IP or CIDR in {key}: {ip}") from exc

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

    def _matches_ip_list(self, ip: str, entries: list[str]) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False

        for entry in entries:
            net = ipaddress.ip_network(entry, strict=False)
            if addr.version == net.version and addr in net:
                return True
        return False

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

    def validate_event_schema(self, event: dict[str, Any]) -> bool:
        if not isinstance(event, dict):
            return False
        event_type = event.get("type")
        if event_type == "process":
            return isinstance(event.get("executable"), str)
        if event_type == "network":
            port = event.get("port")
            return isinstance(event.get("ip"), str) and (
                port is None or (isinstance(port, int) and not isinstance(port, bool))
            )
        if event_type == "file":
            return isinstance(event.get("path"), str)
        return False

    def check_process(self, executable_path: str) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        rules = self.policy_data["process_rules"]
        blocked = set(rules.get("blocked_executables", []))
        allowed = set(rules.get("allowed_executables", []))
        allow_unknown = rules.get("allow_unknown_executables", False)

        if executable_path in blocked:
            decision = {"allowed": False, "action": "deny", "reason": "executable_blocked"}
        elif executable_path in allowed:
            decision = {"allowed": True, "action": "allow", "reason": "executable_allowed"}
        elif allow_unknown:
            decision = {"allowed": True, "action": "allow", "reason": "unknown_allowed"}
        else:
            decision = {"allowed": False, "action": "deny", "reason": "default_policy"}

        self._record_decision("process", executable_path, decision)
        return decision

    def check_network(self, ip: str, port: int | None = None) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        rules = self.policy_data["network_rules"]
        blocked_ips = rules.get("blocked_ips", [])
        allowed_ips = rules.get("allowed_ips", [])
        allowed_ports = set(rules.get("allowed_ports", []))
        allow_unknown = rules.get("allow_unknown_ips", False)

        if self._matches_ip_list(ip, blocked_ips):
            decision = {"allowed": False, "action": "deny", "reason": "ip_blocked"}
        elif port is not None and allowed_ports and port not in allowed_ports:
            decision = {"allowed": False, "action": "deny", "reason": "port_not_allowed"}
        elif self._matches_ip_list(ip, allowed_ips):
            decision = {"allowed": True, "action": "allow", "reason": "ip_allowed"}
        elif allow_unknown:
            decision = {"allowed": True, "action": "allow", "reason": "unknown_ip_allowed"}
        else:
            decision = {"allowed": False, "action": "deny", "reason": "default_policy"}

        target = f"{ip}:{port}" if port is not None else ip
        self._record_decision("network", target, decision)
        return decision

    def check_file(self, file_path: str) -> dict[str, Any]:
        if not self.policy_data:
            self.load_policy()

        rules = self.policy_data["file_rules"]
        blocked_paths = rules.get("blocked_paths", [])
        allowed_paths = rules.get("allowed_paths", [])
        allow_unknown = rules.get("allow_unknown_paths", False)

        if self._matches_prefix(file_path, blocked_paths):
            decision = {"allowed": False, "action": "deny", "reason": "path_blocked"}
        elif self._matches_prefix(file_path, allowed_paths):
            decision = {"allowed": True, "action": "allow", "reason": "path_allowed"}
        elif allow_unknown:
            decision = {"allowed": True, "action": "allow", "reason": "unknown_path_allowed"}
        else:
            decision = {"allowed": False, "action": "deny", "reason": "default_policy"}

        self._record_decision("file", file_path, decision)
        return decision

    def evaluate_event(self, event: dict[str, Any]) -> dict[str, Any]:
        event_type = event.get("type")
        if event_type == "process":
            decision = self.check_process(event.get("executable", ""))
        elif event_type == "network":
            decision = self.check_network(event.get("ip", ""), event.get("port"))
        elif event_type == "file":
            decision = self.check_file(event.get("path", ""))
        else:
            decision = {"allowed": False, "action": "deny", "reason": "unsupported_event_type"}
            self._record_decision(str(event_type), "", decision)

        return {**decision, "event_type": event_type}

    def evaluate_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.evaluate_event(event) for event in events]
