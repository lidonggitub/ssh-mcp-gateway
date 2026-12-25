from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_BLOCKED_PATTERNS: list[str] = [
    r"(^|[;&|\s])rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(\s|$|\*)",
    r"(^|[;&|\s])rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(\s|$|\*)",
    r"(^|[;&|\s])mkfs(\.[a-z0-9]+)?\b",
    r"(^|[;&|\s])dd\s+.*\bof=/dev/",
    r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;:",
    r"(^|[;&|\s])(shutdown|reboot|poweroff|halt|init\s+0|init\s+6)\b",
    r"(^|[;&|\s])chmod\s+-[a-zA-Z]*R[a-zA-Z]*\s+777\s+/(\s|$)",
]


@dataclass
class HostConfig:
    alias: str
    host: str
    username: str
    port: int = 22
    description: str = ""
    key_path: str | None = None
    key_passphrase_env: str | None = None
    password_env: str | None = None
    connect_timeout: int = 10
    readonly: bool = False
    allowed_write_paths: list[str] = field(default_factory=list)
    allowed_read_paths: list[str] = field(default_factory=list)
    allowed_command_prefixes: list[str] = field(default_factory=list)
    blocked_command_patterns: list[str] = field(default_factory=list)

    def resolve_password(self) -> str | None:
        if self.password_env:
            return os.getenv(self.password_env)
        return None

    def resolve_passphrase(self) -> str | None:
        if self.key_passphrase_env:
            return os.getenv(self.key_passphrase_env)
        return None


@dataclass
class GatewayConfig:
    api_token: str
    config_path: Path
    audit_log_path: Path
    default_timeout: int = 30
    max_timeout: int = 300
    max_output_bytes: int = 16384
    max_read_bytes: int = 65536
    max_upload_mb: int = 200
    blocked_command_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_PATTERNS))
    hosts: dict[str, HostConfig] = field(default_factory=dict)
    mcp_allowed_hosts: list[str] = field(default_factory=list)

    def get_host(self, alias: str) -> HostConfig:
        if alias not in self.hosts:
            available = ", ".join(sorted(self.hosts.keys())) or "(none)"
            raise KeyError(f"Unknown host alias '{alias}'. Available hosts: {available}")
        return self.hosts[alias]

    def validate_command(self, host_cfg: HostConfig, command: str) -> None:
        cmd = command.strip()
        if not cmd:
            raise ValueError("Command cannot be empty.")

        if host_cfg.allowed_command_prefixes:
            if not any(cmd == p or cmd.startswith(f"{p} ") for p in host_cfg.allowed_command_prefixes):
                raise PermissionError(
                    f"Command is not in allowed_command_prefixes for host '{host_cfg.alias}'."
                )

        patterns = self.blocked_command_patterns + host_cfg.blocked_command_patterns
        for pattern in patterns:
            if re.search(pattern, cmd):
                raise PermissionError(
                    f"Command blocked by security policy (matched pattern: {pattern})."
                )

    @staticmethod
    def _normalize_remote_path(remote_path: str) -> str:
        if not remote_path or not remote_path.startswith("/"):
            raise ValueError(f"Remote path must be an absolute POSIX path: '{remote_path}'")
        return posixpath.normpath(remote_path)

    @staticmethod
    def _is_under_prefix(norm_path: str, prefix: str) -> bool:
        norm_prefix = posixpath.normpath(prefix)
        if norm_prefix == "/":
            return True
        return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")

    def validate_write_path(self, host_cfg: HostConfig, remote_path: str) -> str:
        if host_cfg.readonly:
            raise PermissionError(f"Host '{host_cfg.alias}' is configured as readonly.")
        norm_path = self._normalize_remote_path(remote_path)
        if not host_cfg.allowed_write_paths:
            raise PermissionError(
                f"Write operations are disabled for host '{host_cfg.alias}' "
                f"(allowed_write_paths is empty)."
            )
        if not any(self._is_under_prefix(norm_path, p) for p in host_cfg.allowed_write_paths):
            raise PermissionError(
                f"Path '{norm_path}' is outside allowed_write_paths for host '{host_cfg.alias}': "
                f"{host_cfg.allowed_write_paths}"
            )
        return norm_path

    def validate_read_path(self, host_cfg: HostConfig, remote_path: str) -> str:
        norm_path = self._normalize_remote_path(remote_path)
        if host_cfg.allowed_read_paths:
            if not any(self._is_under_prefix(norm_path, p) for p in host_cfg.allowed_read_paths):
                raise PermissionError(
                    f"Path '{norm_path}' is outside allowed_read_paths for host '{host_cfg.alias}': "
                    f"{host_cfg.allowed_read_paths}"
                )
        return norm_path


def _parse_csv_env(name: str) -> list[str]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def load_config() -> GatewayConfig:
    api_token = os.getenv("API_TOKEN", "").strip()
    if not api_token:
        raise RuntimeError(
            "API_TOKEN environment variable is required. Refusing to start without authentication."
        )

    config_path = Path(os.getenv("HOSTS_CONFIG_PATH", "/config/hosts.yaml"))
    audit_log_path = Path(os.getenv("AUDIT_LOG_PATH", "/logs/audit.jsonl"))

    raw_data: dict[str, Any] = {}
    if config_path.exists():
        with config_path.open("r", encoding="utf-8") as f:
            raw_data = yaml.safe_load(f) or {}

    global_cfg = raw_data.get("global", {}) or {}
    blocked = list(DEFAULT_BLOCKED_PATTERNS)
    extra_blocked = global_cfg.get("blocked_command_patterns") or []
    for pat in extra_blocked:
        if pat not in blocked:
            blocked.append(pat)

    hosts: dict[str, HostConfig] = {}
    for alias, item in (raw_data.get("hosts", {}) or {}).items():
        if not isinstance(item, dict):
            continue
        hosts[alias] = HostConfig(
            alias=alias,
            host=str(item["host"]),
            port=int(item.get("port", 22)),
            username=str(item["username"]),
            description=str(item.get("description", "")),
            key_path=item.get("key_path"),
            key_passphrase_env=item.get("key_passphrase_env"),
            password_env=item.get("password_env"),
            connect_timeout=int(item.get("connect_timeout", 10)),
            readonly=bool(item.get("readonly", False)),
            allowed_write_paths=list(item.get("allowed_write_paths") or []),
            allowed_read_paths=list(item.get("allowed_read_paths") or []),
            allowed_command_prefixes=list(item.get("allowed_command_prefixes") or []),
            blocked_command_patterns=list(item.get("blocked_command_patterns") or []),
        )

    return GatewayConfig(
        api_token=api_token,
        config_path=config_path,
        audit_log_path=audit_log_path,
        default_timeout=int(global_cfg.get("default_timeout", 30)),
        max_timeout=int(global_cfg.get("max_timeout", 300)),
        max_output_bytes=int(global_cfg.get("max_output_bytes", 16384)),
        max_read_bytes=int(global_cfg.get("max_read_bytes", 65536)),
        max_upload_mb=int(global_cfg.get("max_upload_mb", 200)),
        blocked_command_patterns=blocked,
        hosts=hosts,
        mcp_allowed_hosts=_parse_csv_env("MCP_ALLOWED_HOSTS"),
    )
