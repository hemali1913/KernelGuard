import json
from pathlib import Path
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

        if data["default_action"] not in {"allow", "deny"}:
            raise PolicyValidationError("default_action must be 'allow' or 'deny'")

        for section in ("process_rules", "network_rules", "file_rules"):
            if not isinstance(data[section], dict):
                raise PolicyValidationError(f"{section} must be a JSON object")
