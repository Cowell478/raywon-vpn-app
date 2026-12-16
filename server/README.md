# Raywon 企业专网 · 单企业版

## Mac 本地预览

安装 uv 后在终端执行 ./preview.command，打开 http://127.0.0.1:18791 ，粘贴终端生成的临时管理密钥。仅本机访问。Ctrl+C 退出。
预览库 preview.db 可创建和管理真实的本地授权记录，但不签发入网凭证，也不会把数据传到生产环境。

## 部署顺序（Ubuntu 24.04，独立 Headscale 实例）

1. 先核对 api 和 vpn 两条 DNS、现有隧道、端口与资源。备份已有服务配置和数据库，不要覆盖 sing-box 使用的 Nginx。建议独立主机。确认公司实际内网地址、可用子网路由器和允许访问的目标端口。
2. 按 Headscale 对应版本的示例配置安装独立控制器。此实现按 v0.29.8 的 REST 协议编写。server_url 为 https://vpn.raywon.top，listen_addr 为 127.0.0.1:8080，管理接口、指标仅限本机。创建 raywon 用户，记录其数字 ID。申请控制器 API 密钥并在到期前轮换。
3. 使用文件策略，参考 policy.example.json。示例使用文档地址，必须换成企业批准的目标。确认 tagOwners 与实际用户名匹配；审核子网路由公告、批准范围、正反向权限后才可启用签发。不要使用默认全通策略。控制器有在线节点不代表能访问公司内网。
4. 将本目录复制至 /opt/raywon，程序归 root 所有；在目录内执行 python3 -m venv .venv 和 .venv/bin/pip install -r requirements.txt。将 raywon.service 安装到 /etc/systemd/system/。使用单 worker，不要开启 preload，多进程会破坏同步。数据库在 /var/lib/raywon。管理员密钥仅在服务器本地用 openssl rand -hex 32 生成。
5. 创建 root 专用、权限 0600 的 /etc/raywon.env（不要提交或粘贴密钥）：

    ADMIN_TOKEN=替换为64位小写十六进制随机值
    HS_TOKEN=替换为控制器API密钥
    HS_USER_ID=替换为数字ID
    TENANT=企业名称
    ACL_READY=no

6. systemctl daemon-reload 后启动 raywon.service。Caddyfile.example 仅供独立入口使用，保留已有站点，先检查 TCP 80/443、UDP 443 和防火墙冲突，确认 DNS 指向入口并可签发证书。公网只转发 POST /api/v1/activate 和控制器客户端协议；在入口限制激活请求频率。禁止把管理端口对公网开放。
7. 管理员从自己的电脑建立 SSH 转发：ssh -N -L 18791:127.0.0.1:18791 用户名@服务器地址 。浏览器访问 http://127.0.0.1:18791 ，管理密钥仅在页面内存中使用。完成策略审核后把 ACL_READY 改成 yes 并重启 raywon.service。
8. 上线前用独立设备确认发码、首次入网、断开重连、权限隔离、换机解绑、停用及到期撤销。首登沿用原客户端协议，重连需要本分支客户端。既有激活码及设备绑定未导入。

## 运维边界

- 激活码仅展示一次，库中存摘要和尾号。设备指纹由客户端提供，不能防止伪造。每个授权绑定一台设备，换机先解绑再重新发码。
- 每 15 秒轮询 Headscale，按预授权 ID 关联节点。一次性凭证最长 90 秒；解绑等待凭证过期和节点删除。控制器不可达时拒绝签发，已有连接可能继续，恢复后再撤销；紧急情况需要在控制器或企业网络侧隔离。在线记录是采样，可能错过短连接。
- 定期加密备份授权库及对应控制器数据库，成对恢复，避免 ID 错配。控制器或授权库重建时勿与旧实例混用。操作记录包含姓名等个人信息，按企业规定设置保留期限。
- 回滚前先撤销试用设备，停用 raywon.service，恢复备份的入口配置。停止授权服务本身不会撤销已注册节点。

协议参考：https://github.com/juanfont/headscale/tree/v0.29.8/proto/headscale/v1
