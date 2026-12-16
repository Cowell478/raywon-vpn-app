#!/bin/bash
set -eu
cd "$(dirname "$0")"
umask 077
export PATH="$HOME/.local/bin:$PATH"
export ADMIN_TOKEN="$(openssl rand -hex 32)"
unset HS_TOKEN HS_USER_ID ACL_READY
export DB_PATH=preview.db
echo "本机预览 http://127.0.0.1:18791  管理密钥（仅本次有效）"
echo "$ADMIN_TOKEN"
echo "按 Ctrl+C 停止。预览数据与正式服务分离。"
exec uv run --no-project --with-requirements requirements.txt gunicorn -w 1 --threads 4 -b 127.0.0.1:18791 app:app
