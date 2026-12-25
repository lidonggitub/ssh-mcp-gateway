#!/usr/bin/env bash
set -euo pipefail

# 极简本地辅助脚本：方便直接命令行调用上传/下载/执行，也方便配合 Agent CLI 使用
# 需提前设置环境变量：
#   export SSH_GW_URL="https://ops-mcp.example.com"
#   export SSH_GW_TOKEN="your-api-token"

: "${SSH_GW_URL:?请设置环境变量 SSH_GW_URL（例如 https://ops-mcp.example.com）}"
: "${SSH_GW_TOKEN:?请设置环境变量 SSH_GW_TOKEN}"

cmd="${1:-}"
shift || true

case "$cmd" in
  hosts)
    curl -sS -H "Authorization: Bearer ${SSH_GW_TOKEN}" "${SSH_GW_URL}/api/hosts"
    echo
    ;;
  exec)
    host="${1:?用法: rssh.sh exec <host> <command> [cwd]}"
    remote_cmd="${2:?用法: rssh.sh exec <host> <command> [cwd]}"
    cwd="${3:-}"
    if [[ -n "$cwd" ]]; then
      payload=$(python3 -c 'import json,sys; print(json.dumps({"host":sys.argv[1],"command":sys.argv[2],"cwd":sys.argv[3]}))' "$host" "$remote_cmd" "$cwd")
    else
      payload=$(python3 -c 'import json,sys; print(json.dumps({"host":sys.argv[1],"command":sys.argv[2]}))' "$host" "$remote_cmd")
    fi
    curl -sS -X POST \
      -H "Authorization: Bearer ${SSH_GW_TOKEN}" \
      -H "Content-Type: application/json" \
      -d "$payload" \
      "${SSH_GW_URL}/api/exec"
    echo
    ;;
  upload)
    host="${1:?用法: rssh.sh upload <host> <local_file> <remote_path>}"
    local_file="${2:?用法: rssh.sh upload <host> <local_file> <remote_path>}"
    remote_path="${3:?用法: rssh.sh upload <host> <local_file> <remote_path>}"
    curl -sS -X POST \
      -H "Authorization: Bearer ${SSH_GW_TOKEN}" \
      -F "host=${host}" \
      -F "remote_path=${remote_path}" \
      -F "create_dirs=true" \
      -F "file=@${local_file}" \
      "${SSH_GW_URL}/api/upload"
    echo
    ;;
  download)
    host="${1:?用法: rssh.sh download <host> <remote_path> <local_file>}"
    remote_path="${2:?用法: rssh.sh download <host> <remote_path> <local_file>}"
    local_file="${3:?用法: rssh.sh download <host> <remote_path> <local_file>}"
    curl -sS -G \
      -H "Authorization: Bearer ${SSH_GW_TOKEN}" \
      --data-urlencode "host=${host}" \
      --data-urlencode "remote_path=${remote_path}" \
      -o "${local_file}" \
      "${SSH_GW_URL}/api/download"
    echo "Downloaded to ${local_file}"
    ;;
  *)
    echo "用法:"
    echo "  rssh.sh hosts"
    echo "  rssh.sh exec <host> <command> [cwd]"
    echo "  rssh.sh upload <host> <local_file> <remote_path>"
    echo "  rssh.sh download <host> <remote_path> <local_file>"
    exit 1
    ;;
esac
