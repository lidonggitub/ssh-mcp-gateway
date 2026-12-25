from __future__ import annotations

import asyncio
import hmac
import json
import logging
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import StreamingResponse
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field

from app.config import GatewayConfig, load_config
from app.ssh_client import SSHService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("ssh-mcp-gateway")

config: GatewayConfig = load_config()
ssh_service = SSHService(config)


def _build_fastmcp(cfg: GatewayConfig) -> FastMCP:
    kwargs: dict[str, Any] = {
        "name": "ssh-mcp-gateway",
        "stateless_http": True,
        "streamable_http_path": "/mcp",
    }
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        if cfg.mcp_allowed_hosts and cfg.mcp_allowed_hosts != ["*"]:
            kwargs["transport_security"] = TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=cfg.mcp_allowed_hosts,
            )
        else:
            kwargs["transport_security"] = TransportSecuritySettings(
                enable_dns_rebinding_protection=False,
            )
    except ImportError:
        pass

    return FastMCP(**kwargs)


mcp = _build_fastmcp(config)


@mcp.tool()
async def ssh_list_hosts() -> dict[str, Any]:
    """List all configured SSH target host aliases, descriptions, readonly flags, and allowed paths."""
    hosts = await asyncio.to_thread(ssh_service.list_hosts)
    return {"hosts": hosts}


@mcp.tool()
async def ssh_exec(
    host: str,
    command: str,
    cwd: str | None = None,
    timeout: int | None = None,
) -> dict[str, Any]:
    """Execute a non-interactive shell command on a configured remote host via SSH.

    Returns exit_code, timed_out, duration_ms, stdout, stderr, and truncation flags.
    Avoid interactive commands (top, vim, less, tail -f); prefer bounded commands such as
    'docker logs --tail 200 <container>' or 'tail -n 200 <logfile>'.
    """
    return await asyncio.to_thread(
        ssh_service.exec_command,
        host,
        command,
        cwd,
        timeout,
    )


@mcp.tool()
async def sftp_list_dir(
    host: str,
    path: str,
    max_entries: int = 200,
) -> dict[str, Any]:
    """List files and subdirectories in a remote absolute POSIX directory via SFTP."""
    return await asyncio.to_thread(ssh_service.list_dir, host, path, max_entries)


@mcp.tool()
async def sftp_read_text(
    host: str,
    path: str,
    tail_lines: int | None = None,
    max_bytes: int | None = None,
) -> dict[str, Any]:
    """Read a remote UTF-8 text file (configs, scripts, logs) via SFTP.

    For large log files, pass tail_lines (e.g. 200) to efficiently read only the end of the file.
    For downloading large binary archives, use the HTTP GET /api/download endpoint instead.
    """
    return await asyncio.to_thread(
        ssh_service.read_text,
        host,
        path,
        tail_lines,
        max_bytes,
    )


@mcp.tool()
async def sftp_write_text(
    host: str,
    path: str,
    content: str,
    backup: bool = True,
    create_dirs: bool = False,
) -> dict[str, Any]:
    """Write a UTF-8 text file (such as docker-compose.yml, nginx.conf, or deploy scripts) via SFTP.

    Only paths inside the host's configured allowed_write_paths are permitted.
    When backup=True (default), any existing file is copied to <path>.bak.<timestamp> first.
    For large binary artifacts (.zip, .jar, .tar.gz), use HTTP POST /api/upload instead.
    """
    return await asyncio.to_thread(
        ssh_service.write_text,
        host,
        path,
        content,
        backup,
        create_dirs,
    )


class BearerAuthMiddleware:
    """Pure ASGI auth middleware that never buffers streaming/SSE responses."""

    def __init__(self, app: Any, api_token: str) -> None:
        self.app = app
        self.api_token = api_token

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/health":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        token = ""
        auth_header = headers.get(b"authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        elif b"x-api-key" in headers:
            token = headers[b"x-api-key"].strip()

        if not token or not hmac.compare_digest(token, self.api_token):
            body = json.dumps({"detail": "Unauthorized"}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"www-authenticate", b"Bearer"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info(
        "SSH MCP Gateway starting with %d configured host(s): %s",
        len(config.hosts),
        ", ".join(sorted(config.hosts.keys())) or "(none)",
    )
    async with mcp.session_manager.run():
        yield


app = FastAPI(
    title="SSH MCP Gateway",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.add_middleware(BearerAuthMiddleware, api_token=config.api_token)


class ExecRequest(BaseModel):
    host: str = Field(..., description="Configured host alias in hosts.yaml")
    command: str = Field(..., description="Shell command to run")
    cwd: str | None = Field(default=None, description="Optional absolute remote working directory")
    timeout: int | None = Field(default=None, ge=1, description="Timeout in seconds")


def _translate_error(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, PermissionError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, FileNotFoundError):
        return HTTPException(status_code=404, detail=f"Remote file not found: {exc}")
    return HTTPException(status_code=500, detail=str(exc))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/hosts")
def api_list_hosts() -> dict[str, Any]:
    return {"hosts": ssh_service.list_hosts()}


@app.post("/api/exec")
def api_exec(req: ExecRequest) -> dict[str, Any]:
    try:
        return ssh_service.exec_command(
            host_alias=req.host,
            command=req.command,
            cwd=req.cwd,
            timeout=req.timeout,
        )
    except Exception as exc:  # noqa: BLE001
        raise _translate_error(exc) from exc


@app.post("/api/upload")
def api_upload(
    host: str = Form(..., description="Configured host alias"),
    remote_path: str = Form(..., description="Absolute target path on remote host"),
    backup: bool = Form(default=False, description="Backup existing target file before overwrite"),
    create_dirs: bool = Form(default=True, description="Create parent directories if missing"),
    file: UploadFile = File(..., description="File to upload via streaming SFTP"),
) -> dict[str, Any]:
    try:
        return ssh_service.upload_stream(
            host_alias=host,
            remote_path=remote_path,
            stream=file.file,
            backup=backup,
            create_dirs=create_dirs,
        )
    except Exception as exc:  # noqa: BLE001
        raise _translate_error(exc) from exc
    finally:
        file.file.close()


@app.get("/api/download")
def api_download(
    host: str = Query(..., description="Configured host alias"),
    remote_path: str = Query(..., description="Absolute file path on remote host"),
) -> StreamingResponse:
    try:
        filename, file_size, chunks = ssh_service.iter_download(
            host_alias=host,
            remote_path=remote_path,
        )
    except Exception as exc:  # noqa: BLE001
        raise _translate_error(exc) from exc

    encoded_name = quote(filename)
    return StreamingResponse(
        chunks,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
            "Content-Length": str(file_size),
        },
    )


# Mount Streamable HTTP MCP endpoint (/mcp) at root so POST /mcp works without 307 redirect.
app.mount("/", mcp.streamable_http_app())
