# SSH MCP Gateway

面向 **Claude Code / Codex / Antigravity (AGY)** 的轻量级 HTTP-to-SSH / SFTP 网关（单 Docker 容器），用于线上服务器的**受控部署与问题排查**。

## 核心能力

- **标准 Streamable HTTP MCP (`/mcp`)**：一次部署，直接对接 Claude Code、Codex、AGY（无状态模式，重启容器不断链）。
  - `ssh_list_hosts`：查看已配置的目标主机别名、描述与权限边界
  - `ssh_exec`：非交互式执行命令，返回结构化 `exit_code`、`stdout`、`stderr`、`timed_out`、`truncated`
  - `sftp_list_dir`：查看远程目录
  - `sftp_read_text`：读取远程配置或高效读取大日志尾部（`tail_lines`）
  - `sftp_write_text`：写入远程文本配置/脚本（支持自动 `.bak` 备份）
- **流式 HTTP 文件接口（大部署包专用，不消耗模型 Token）**：
  - `POST /api/upload`：`multipart/form-data` 流式上传 `dist.zip`、`.jar`、`.tar.gz` 等大文件到目标机
  - `GET /api/download`：流式拉取远程日志文件到本地
  - `POST /api/exec` & `GET /api/hosts`：配套 REST 接口
- **线上安全护栏**：
  - 凭据不出容器（密钥与 IP 配在服务端，Agent 只传主机别名）
  - 强制 `API_TOKEN` Bearer 鉴权（未设置拒绝启动）
  - 强制单次命令超时 + 禁用 PTY + 输出尾部截断
  - 可写目录白名单（`allowed_write_paths`）+ 高危命令正则拦截 + 只读主机模式
  - 全量操作落盘 JSONL 审计日志（`./logs/audit.jsonl`）

---

## 一、服务器部署步骤

### 1. 准备配置与密钥

```bash
cd ssh-mcp-gateway

# 1) 生成环境变量文件，并填写强随机 API_TOKEN（例如用 openssl rand -hex 32）
cp .env.example .env

# 2) 生成主机配置文件，按实际修改主机 IP、用户名、密钥路径和允许写入的目录
cp config/hosts.example.yaml config/hosts.yaml

# 3) 放入 SSH 私钥（推荐专门为部署/排障生成独立低权限账号的 ed25519 密钥）
mkdir -p keys logs
cp /path/to/your_deploy_key keys/local_prod_id_ed25519
chmod 600 keys/local_prod_id_ed25519
```

> **提示**：如果容器就部署在目标线上机器本机，且需要连宿主机 SSH：
> 1. 在 `hosts.yaml` 中将 `host` 设为 `host.docker.internal`；
> 2. 确保宿主机 `sshd` 监听地址允许来自 Docker 网桥（如 `0.0.0.0` 或 `docker0` 网卡），且宿主机防火墙放行了 Docker 网桥到本机 `22` 端口的访问；
> 3. 将公钥 `local_prod_id_ed25519.pub` 写入宿主机对应账号的 `~/.ssh/authorized_keys`。

### 2. 启动 Docker 容器

```bash
docker compose up -d --build
```

验证健康检查与鉴权：

```bash
# 健康检查（免鉴权）
curl http://127.0.0.1:8765/health

# 列出已配置主机（需带 Bearer Token）
curl -H "Authorization: Bearer 你的API_TOKEN" http://127.0.0.1:8765/api/hosts
```

### 3. 配置 HTTPS 反代（强烈建议）

参考 [`deploy/nginx.example.conf`](./deploy/nginx.example.conf) 配置 Nginx：
- 开启 **HTTPS**
- 为 `/mcp` 关闭 `proxy_buffering`
- 强烈建议配置 **IP 白名单**，只放行你自己的出口 IP

---

## 二、三端智能体接入配置

假设你的反向代理域名为 `https://ops-mcp.example.com`，鉴权 Token 为 `YOUR_TOKEN`。

### 1. Claude Code

```bash
claude mcp add --transport http remote-ssh https://ops-mcp.example.com/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

### 2. OpenAI Codex

先在本地系统环境变量中设置 `SSH_MCP_TOKEN=YOUR_TOKEN`，然后在 `~/.codex/config.toml` 中添加：

```toml
[mcp_servers.remote_ssh]
url = "https://ops-mcp.example.com/mcp"
bearer_token_env_var = "SSH_MCP_TOKEN"
```

### 3. Antigravity (AGY)

编辑 `~/.gemini/config/mcp_config.json`。

> 注意：AGY 仅支持 **Streamable HTTP**（本服务 `/mcp` 已原生支持）。如果你通过静态 Bearer Token 鉴权，推荐使用 `mcp-remote` 作为轻量本地桥接来附加 `Authorization` 请求头（需本机有 Node.js / `npx`）：

```json
{
  "mcpServers": {
    "remote-ssh": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://ops-mcp.example.com/mcp",
        "--header",
        "Authorization: Bearer YOUR_TOKEN"
      ]
    }
  }
}
```

如果你的反代层改用 OAuth 或内网 mTLS 而无需静态 Bearer Header，也可直连 Streamable HTTP：

```json
{
  "mcpServers": {
    "remote-ssh": {
      "url": "https://ops-mcp.example.com/mcp"
    }
  }
}
```

---

## 三、部署与传文件常用用法

### 上传大部署包（如 `dist.zip` / `app.jar`）

本地构建完成后，直接通过 HTTP 流式上传（不经过大模型上下文）：

```bash
curl -X POST \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "host=local-prod" \
  -F "remote_path=/opt/apps/web/dist.zip" \
  -F "create_dirs=true" \
  -F "backup=false" \
  -F "file=@./dist.zip" \
  https://ops-mcp.example.com/api/upload
```

上传完成后，让 Agent 调用 `ssh_exec` 解压并重载服务、检查 `docker logs --tail 100` 即可。

### 下载远程大日志到本地

```bash
curl -G \
  -H "Authorization: Bearer YOUR_TOKEN" \
  --data-urlencode "host=local-prod" \
  --data-urlencode "remote_path=/opt/apps/web/logs/app.log" \
  -o ./app.log \
  https://ops-mcp.example.com/api/download
```

也可以直接使用配套脚本 [`scripts/rssh.sh`](./scripts/rssh.sh)。

---

## 四、线上安全建议

1. **不要直接开放 `root`**：在服务器上创建专用部署账号（如 `deploy`），仅对部署目录和需要重启的服务（或 `docker` 组）授权；纯排障场景可再配一个只读账号（`readonly: true`）。
2. **收紧 `allowed_write_paths`**：只填写部署目录（如 `/opt/apps`），避免误改系统配置。
3. **配合 Nginx IP 白名单 + HTTPS**：不要明文 HTTP 暴露到公网。
4. **定期查看审计日志**：所有命令与文件读写均记录在 `./logs/audit.jsonl`。
