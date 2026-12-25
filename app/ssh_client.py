from __future__ import annotations

import json
import logging
import posixpath
import shlex
import socket
import stat
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, BinaryIO, Iterator

import paramiko

from app.config import GatewayConfig, HostConfig

logger = logging.getLogger("ssh-mcp-gateway")


class AuditLogger:
    def __init__(self, config: GatewayConfig) -> None:
        self._path = config.audit_log_path

    def log(self, action: str, host: str, **details: Any) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "host": host,
            **details,
        }
        line = json.dumps(record, ensure_ascii=False)
        logger.info("AUDIT %s", line)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError as exc:
            logger.warning("Failed to write audit log: %s", exc)


class BoundedTailBuffer:
    """Keep up to max_bytes of the tail of a byte stream without unbounded memory growth."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max(1024, max_bytes)
        self._buf = bytearray()
        self.total_bytes = 0
        self.truncated = False

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.total_bytes += len(chunk)
        if len(chunk) >= self.max_bytes:
            self._buf = bytearray(chunk[-self.max_bytes :])
            self.truncated = True
            return
        self._buf.extend(chunk)
        if len(self._buf) > self.max_bytes:
            overflow = len(self._buf) - self.max_bytes
            del self._buf[:overflow]
            self.truncated = True

    def decode(self) -> str:
        return self._buf.decode("utf-8", errors="replace")


def _load_private_key(key_path: str, passphrase: str | None) -> paramiko.PKey:
    key_classes = [
        paramiko.Ed25519Key,
        paramiko.RSAKey,
        paramiko.ECDSAKey,
    ]
    last_err: Exception | None = None
    for cls in key_classes:
        try:
            return cls.from_private_key_file(key_path, password=passphrase)
        except Exception as exc:  # noqa: BLE001
            last_err = exc
    raise ValueError(f"Failed to load SSH private key '{key_path}': {last_err}")


class SSHService:
    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.audit = AuditLogger(config)

    def _open_client(self, host_cfg: HostConfig) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs: dict[str, Any] = {
            "hostname": host_cfg.host,
            "port": host_cfg.port,
            "username": host_cfg.username,
            "timeout": host_cfg.connect_timeout,
            "banner_timeout": host_cfg.connect_timeout,
            "auth_timeout": host_cfg.connect_timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }

        if host_cfg.key_path:
            connect_kwargs["pkey"] = _load_private_key(
                host_cfg.key_path, host_cfg.resolve_passphrase()
            )
        else:
            password = host_cfg.resolve_password()
            if not password:
                raise RuntimeError(
                    f"Host '{host_cfg.alias}' has neither key_path nor password_env configured."
                )
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        return client

    @contextmanager
    def _connect(self, host_cfg: HostConfig) -> Iterator[paramiko.SSHClient]:
        client = self._open_client(host_cfg)
        try:
            yield client
        finally:
            client.close()

    def list_hosts(self) -> list[dict[str, Any]]:
        result = []
        for alias, cfg in sorted(self.config.hosts.items()):
            result.append(
                {
                    "alias": alias,
                    "host": cfg.host,
                    "port": cfg.port,
                    "username": cfg.username,
                    "description": cfg.description,
                    "readonly": cfg.readonly,
                    "allowed_write_paths": cfg.allowed_write_paths,
                    "allowed_read_paths": cfg.allowed_read_paths,
                }
            )
        return result

    def exec_command(
        self,
        host_alias: str,
        command: str,
        cwd: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        host_cfg = self.config.get_host(host_alias)

        try:
            self.config.validate_command(host_cfg, command)
        except Exception as exc:
            self.audit.log("exec_blocked", host_alias, command=command, error=str(exc))
            raise

        effective_timeout = timeout if timeout is not None else self.config.default_timeout
        effective_timeout = max(1, min(effective_timeout, self.config.max_timeout))

        full_command = command
        if cwd:
            norm_cwd = self.config._normalize_remote_path(cwd)
            full_command = f"cd {shlex.quote(norm_cwd)} && {command}"

        stdout_buf = BoundedTailBuffer(self.config.max_output_bytes)
        stderr_buf = BoundedTailBuffer(self.config.max_output_bytes // 2)
        timed_out = False
        exit_code = -1

        with self._connect(host_cfg) as client:
            transport = client.get_transport()
            if transport is None:
                raise RuntimeError("SSH transport is not available.")

            chan = transport.open_session(timeout=host_cfg.connect_timeout)
            try:
                chan.settimeout(0.25)
                chan.exec_command(full_command)
                deadline = time.monotonic() + effective_timeout

                while True:
                    drained = False
                    while chan.recv_ready():
                        stdout_buf.append(chan.recv(4096))
                        drained = True
                    while chan.recv_stderr_ready():
                        stderr_buf.append(chan.recv_stderr(4096))
                        drained = True

                    if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                        exit_code = chan.recv_exit_status()
                        break

                    if time.monotonic() >= deadline:
                        timed_out = True
                        break

                    if not drained:
                        try:
                            chunk = chan.recv(4096)
                            if chunk:
                                stdout_buf.append(chunk)
                            else:
                                time.sleep(0.02)
                        except socket.timeout:
                            pass
            finally:
                chan.close()

        duration_ms = int((time.monotonic() - started) * 1000)
        self.audit.log(
            "exec",
            host_alias,
            command=command,
            cwd=cwd,
            exit_code=exit_code,
            timed_out=timed_out,
            duration_ms=duration_ms,
            stdout_bytes=stdout_buf.total_bytes,
            stderr_bytes=stderr_buf.total_bytes,
        )

        return {
            "host": host_alias,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "stdout": stdout_buf.decode(),
            "stderr": stderr_buf.decode(),
            "stdout_truncated": stdout_buf.truncated,
            "stderr_truncated": stderr_buf.truncated,
        }

    def list_dir(self, host_alias: str, path: str, max_entries: int = 200) -> dict[str, Any]:
        host_cfg = self.config.get_host(host_alias)
        norm_path = self.config.validate_read_path(host_cfg, path)
        max_entries = max(1, min(max_entries, 1000))

        with self._connect(host_cfg) as client:
            with client.open_sftp() as sftp:
                attrs = sftp.listdir_attr(norm_path)
                entries = []
                for attr in attrs:
                    is_dir = stat.S_ISDIR(attr.st_mode or 0)
                    entries.append(
                        {
                            "name": attr.filename,
                            "path": posixpath.join(norm_path, attr.filename),
                            "is_dir": is_dir,
                            "size": attr.st_size,
                            "mtime": datetime.fromtimestamp(
                                attr.st_mtime or 0, tz=timezone.utc
                            ).isoformat(),
                            "mode": oct(stat.S_IMODE(attr.st_mode or 0)),
                        }
                    )

        entries.sort(key=lambda e: (not e["is_dir"], e["name"]))
        truncated = len(entries) > max_entries
        entries = entries[:max_entries]
        self.audit.log("list_dir", host_alias, path=norm_path, count=len(entries))

        return {
            "host": host_alias,
            "path": norm_path,
            "count": len(entries),
            "truncated": truncated,
            "entries": entries,
        }

    def read_text(
        self,
        host_alias: str,
        path: str,
        tail_lines: int | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        host_cfg = self.config.get_host(host_alias)
        norm_path = self.config.validate_read_path(host_cfg, path)
        limit = min(max_bytes or self.config.max_read_bytes, self.config.max_read_bytes)

        with self._connect(host_cfg) as client:
            with client.open_sftp() as sftp:
                file_stat = sftp.stat(norm_path)
                file_size = int(file_stat.st_size or 0)

                with sftp.open(norm_path, "rb") as rf:
                    if tail_lines is not None and tail_lines > 0:
                        read_window = min(file_size, max(limit, tail_lines * 512))
                        if file_size > read_window:
                            rf.seek(file_size - read_window)
                        raw = rf.read(read_window)
                        text = raw.decode("utf-8", errors="replace")
                        lines = text.splitlines()
                        selected = lines[-tail_lines:]
                        content = "\n".join(selected)
                        truncated = file_size > read_window or len(lines) > tail_lines
                        if len(content.encode("utf-8")) > limit:
                            content = content.encode("utf-8")[-limit:].decode("utf-8", errors="replace")
                            truncated = True
                    else:
                        raw = rf.read(limit)
                        content = raw.decode("utf-8", errors="replace")
                        truncated = file_size > limit

        self.audit.log(
            "read_text",
            host_alias,
            path=norm_path,
            file_size=file_size,
            tail_lines=tail_lines,
            truncated=truncated,
        )

        return {
            "host": host_alias,
            "path": norm_path,
            "file_size": file_size,
            "truncated": truncated,
            "content": content,
        }

    @staticmethod
    def _ensure_remote_dirs(sftp: paramiko.SFTPClient, remote_dir: str) -> None:
        parts = remote_dir.strip("/").split("/")
        current = ""
        for part in parts:
            if not part:
                continue
            current = f"{current}/{part}"
            try:
                sftp.stat(current)
            except FileNotFoundError:
                sftp.mkdir(current)

    @staticmethod
    def _backup_if_exists(sftp: paramiko.SFTPClient, norm_path: str) -> str | None:
        try:
            sftp.stat(norm_path)
        except FileNotFoundError:
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        backup_path = f"{norm_path}.bak.{stamp}"
        with sftp.open(norm_path, "rb") as src, sftp.open(backup_path, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                dst.write(chunk)
        return backup_path

    def write_text(
        self,
        host_alias: str,
        path: str,
        content: str,
        backup: bool = True,
        create_dirs: bool = False,
    ) -> dict[str, Any]:
        host_cfg = self.config.get_host(host_alias)
        norm_path = self.config.validate_write_path(host_cfg, path)
        data = content.encode("utf-8")

        max_bytes = self.config.max_upload_mb * 1024 * 1024
        if len(data) > max_bytes:
            raise ValueError(f"Content exceeds max upload size ({self.config.max_upload_mb} MB).")

        backup_path: str | None = None
        with self._connect(host_cfg) as client:
            with client.open_sftp() as sftp:
                parent_dir = posixpath.dirname(norm_path)
                if create_dirs:
                    self._ensure_remote_dirs(sftp, parent_dir)
                if backup:
                    backup_path = self._backup_if_exists(sftp, norm_path)

                tmp_path = f"{norm_path}.tmp.{uuid.uuid4().hex[:8]}"
                with sftp.open(tmp_path, "wb") as wf:
                    wf.write(data)
                try:
                    sftp.posix_rename(tmp_path, norm_path)
                except OSError:
                    # Fallback if remote SFTP server does not support posix-rename@openssh.com
                    try:
                        sftp.remove(norm_path)
                    except FileNotFoundError:
                        pass
                    sftp.rename(tmp_path, norm_path)

        self.audit.log(
            "write_text",
            host_alias,
            path=norm_path,
            bytes=len(data),
            backup_path=backup_path,
        )

        return {
            "host": host_alias,
            "path": norm_path,
            "bytes_written": len(data),
            "backup_path": backup_path,
        }

    def upload_stream(
        self,
        host_alias: str,
        remote_path: str,
        stream: BinaryIO,
        backup: bool = False,
        create_dirs: bool = True,
    ) -> dict[str, Any]:
        started = time.monotonic()
        host_cfg = self.config.get_host(host_alias)
        norm_path = self.config.validate_write_path(host_cfg, remote_path)
        max_bytes = self.config.max_upload_mb * 1024 * 1024

        total_bytes = 0
        backup_path: str | None = None
        with self._connect(host_cfg) as client:
            with client.open_sftp() as sftp:
                parent_dir = posixpath.dirname(norm_path)
                if create_dirs:
                    self._ensure_remote_dirs(sftp, parent_dir)
                if backup:
                    backup_path = self._backup_if_exists(sftp, norm_path)

                tmp_path = f"{norm_path}.tmp.{uuid.uuid4().hex[:8]}"
                try:
                    with sftp.open(tmp_path, "wb") as wf:
                        wf.set_pipelined(True)
                        while True:
                            chunk = stream.read(65536)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > max_bytes:
                                raise ValueError(
                                    f"Upload exceeds limit of {self.config.max_upload_mb} MB."
                                )
                            wf.write(chunk)
                    try:
                        sftp.posix_rename(tmp_path, norm_path)
                    except OSError:
                        try:
                            sftp.remove(norm_path)
                        except FileNotFoundError:
                            pass
                        sftp.rename(tmp_path, norm_path)
                except Exception:
                    try:
                        sftp.remove(tmp_path)
                    except OSError:
                        pass
                    raise

        duration_ms = int((time.monotonic() - started) * 1000)
        self.audit.log(
            "upload",
            host_alias,
            path=norm_path,
            bytes=total_bytes,
            duration_ms=duration_ms,
            backup_path=backup_path,
        )

        return {
            "host": host_alias,
            "path": norm_path,
            "bytes_written": total_bytes,
            "duration_ms": duration_ms,
            "backup_path": backup_path,
        }

    def iter_download(self, host_alias: str, remote_path: str) -> tuple[str, int, Iterator[bytes]]:
        host_cfg = self.config.get_host(host_alias)
        norm_path = self.config.validate_read_path(host_cfg, remote_path)

        client = self._open_client(host_cfg)
        sftp = client.open_sftp()
        try:
            file_stat = sftp.stat(norm_path)
            file_size = int(file_stat.st_size or 0)
            rf = sftp.open(norm_path, "rb")
        except Exception:
            sftp.close()
            client.close()
            raise

        filename = posixpath.basename(norm_path) or "download.bin"

        def _generator() -> Iterator[bytes]:
            sent = 0
            try:
                while True:
                    chunk = rf.read(65536)
                    if not chunk:
                        break
                    sent += len(chunk)
                    yield chunk
            finally:
                rf.close()
                sftp.close()
                client.close()
                self.audit.log("download", host_alias, path=norm_path, bytes=sent)

        return filename, file_size, _generator()
