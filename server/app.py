"""One Gunicorn process. All control-plane operations share one lock."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from flask import Flask, jsonify, request

os.umask(0o077)
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 2048
ADMIN = os.environ['ADMIN_TOKEN']
if not re.fullmatch('[a-f0-9]{64}', ADMIN):
    raise RuntimeError('ADMIN_TOKEN must be 32 random bytes in lowercase hex')
CONTROL = os.getenv('RAYWON_CONTROL_ORIGIN', 'https://vpn.raywon.top')
if not re.fullmatch(r'https://[a-z0-9.-]+(:[0-9]{1,5})?', CONTROL):
    raise RuntimeError('Expected an HTTPS control origin')
HS_PORT = int(os.getenv('HS_PORT', '8080'))
if not 1 <= HS_PORT <= 65535:
    raise RuntimeError('Invalid Headscale port')
HS = os.getenv('HS_TOKEN', '')
USER = os.getenv('HS_USER_ID', '')
READY = bool(HS and USER.isdecimal() and os.getenv('ACL_READY') == 'yes')
ROLES = {'staff': '员工', 'ops': '运维'}
lock = threading.RLock()
db = sqlite3.connect(os.getenv('DB_PATH', 'raywon.db'), check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS grants(
 id INTEGER PRIMARY KEY, person TEXT, role TEXT, digest TEXT UNIQUE,
 suffix TEXT, until INTEGER, hw TEXT UNIQUE, disabled INTEGER DEFAULT 0,
 pending INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tickets(
 kid TEXT PRIMARY KEY, gid INTEGER, deadline INTEGER, node TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY, at INTEGER, gid INTEGER, action TEXT);
""")
snapshot = {}
checked = 0
healthy = False

def now():
    return int(time.time())

def event(gid, action):
    db.execute('INSERT INTO events(at,gid,action) VALUES(?,?,?)', (now(), gid, action))

def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()

def failure(msg, status=400):
    return jsonify(ok=False, error=msg), status

def hs(method, path, body=None):
    response = requests.request(method, f'http://127.0.0.1:{HS_PORT}/api/v1/' + path,
        headers={'Authorization': 'Bearer ' + HS}, json=body,
        timeout=(2, 6), allow_redirects=False, proxies={'http': '', 'all': ''})
    if not 200 <= response.status_code < 300:
        raise RuntimeError('control plane rejected request')
    return response.json() if response.content else {}

def sync():
    global snapshot, checked, healthy
    nodes = hs('GET', 'node')['nodes']
    current = {}
    for n in nodes:
        kid = str((n.get('preAuthKey') or {}).get('id', ''))
        nid = str(int(n['id']))
        row = db.execute('SELECT * FROM tickets WHERE kid=? OR node=? ORDER BY kid=? DESC LIMIT 1',
                         (kid, nid, kid)).fetchone()
        if not row and any(tag in ('tag:rw-staff', 'tag:rw-ops') for tag in n.get('tags', [])):
            raise RuntimeError('unknown managed node')
        if not row:
            continue
        gid = row['gid']
        db.execute('UPDATE tickets SET node=? WHERE kid=?', (nid, row['kid']))
        current[nid] = dict(gid=gid, name=n.get('name'), online=n.get('online') is True,
                            last=n.get('lastSeen'), ips=n.get('ipAddresses', []))
        if nid not in snapshot or snapshot[nid]['online'] != current[nid]['online']:
            event(gid, '设备在线' if current[nid]['online'] else '设备离线')
    db.commit()
    failed = False
    for g in db.execute('SELECT * FROM grants WHERE pending=1 OR disabled=1 OR until<=?', (now(),)).fetchall():
        gid = g['id']
        for t in db.execute('SELECT * FROM tickets WHERE gid=? AND deadline>? AND revoked=0',
                            (gid, now())).fetchall():
            if not t['node']:
                try:
                    hs('POST', 'preauthkey/expire', {'id': t['kid']})
                except (requests.RequestException, RuntimeError):
                    failed = True
                    continue
            db.execute('UPDATE tickets SET revoked=1 WHERE kid=?', (t['kid'],))
            db.commit()
        for nid, node in list(current.items()):
            if node['gid'] == gid:
                try:
                    hs('DELETE', 'node/' + nid)
                except (requests.RequestException, RuntimeError):
                    failed = True
                    continue
                del current[nid]
                event(gid, '控制器已删除设备')
                db.commit()
        if g['pending'] and not any(n['gid']==gid for n in current.values()) and not db.execute(
                'SELECT 1 FROM tickets WHERE gid=? AND deadline>?', (gid, now())).fetchone():
            db.execute('UPDATE grants SET pending=0, hw=NULL WHERE id=?', (gid,))
            event(gid, '解绑完成，重新发码后可用')
            db.commit()
    snapshot, checked, healthy = current, now(), not failed

def monitor():
    global healthy
    while True:
        with lock:
            try:
                sync()
            except Exception as exc:
                db.rollback()
                healthy = False
                app.logger.warning('控制面同步中断：%s', type(exc).__name__)
        time.sleep(15)

@app.after_request
def headers(r):
    r.headers['Cache-Control'] = 'no-store'
    r.headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    r.headers['X-Content-Type-Options'] = 'nosniff'
    return r

@app.get('/')
def index():
    return app.send_static_file('index.html')

def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

@app.post('/api/v1/activate')
def activate():
    data = body()
    hw = str(data.get('hw_hash', '')).upper()
    code = str(data.get('code', '')).strip().upper()
    if not re.fullmatch('[0-9A-F]{24}', hw) or not re.fullmatch('RW(-[A-F0-9]{4}){4}', code):
        return failure('请检查激活码和设备指纹')
    with lock:
        g = db.execute('SELECT * FROM grants WHERE digest=?', (digest(code),)).fetchone()
        if not g or g['disabled'] or g['pending'] or g['until'] <= now():
            return failure('激活码无效、已停用或已过期，请联系管理员', 403)
        if g['hw'] and g['hw'] != hw:
            return failure('激活码已绑定其他设备', 403)
        if not healthy or now() - checked > 60:
            return failure('组网控制器尚未就绪，请联系管理员', 503)
        gid = g['id']
        iso = lambda ts: datetime.fromtimestamp(ts, timezone.utc).isoformat()
        if any(n['gid'] == gid for n in snapshot.values()):
            return jsonify(ok=True, resume=True, control_url=CONTROL,
                           tenant=os.getenv('TENANT','Raywon'), expires_at=iso(g['until']))
        if db.execute('SELECT 1 FROM tickets WHERE gid=? AND deadline>?', (gid, now())).fetchone():
            return failure('已签发短期凭证，请稍后重试', 429)
        expiry = min(now()+90, g['until'])
        try:
            with db:
                db.execute('UPDATE grants SET hw=? WHERE id=?', (hw, gid))
                key = hs('POST', 'preauthkey', dict(user=USER, reusable=False,
                    ephemeral=False, expiration=iso(expiry), aclTags=['tag:rw-'+g['role']]))['preAuthKey']
                kid = str(int(key['id']))
                secret = key['key']
                if not secret:
                    raise ValueError()
                db.execute('INSERT INTO tickets(kid,gid,deadline) VALUES(?,?,?)', (kid,gid,expiry))
                event(gid, '签发一次性组网凭证')
        except sqlite3.IntegrityError:
            return failure('本机已有授权，请联系管理员', 409)
        except Exception:
            return failure('组网凭证签发失败，请检查控制器配置', 503)
        return jsonify(ok=True, tenant=os.getenv('TENANT','Raywon'), expires_at=iso(g['until']),
                       control_url=CONTROL, auth_key=secret)


@app.route('/admin', methods=['GET','POST'])
def admin():
    if not hmac.compare_digest(request.headers.get('Authorization','').encode(), ('Bearer '+ADMIN).encode()):
        return failure('管理密钥不正确', 401)
    data = body()
    with lock, db:
        if request.method == 'GET':
            grants = [dict(row) for row in db.execute(
                'SELECT id,person,role,suffix,until,disabled,pending,substr(hw,-6) AS device FROM grants ORDER BY id DESC')]
            events = [dict(row) for row in db.execute(
                'SELECT at,person,action FROM events JOIN grants ON grants.id=events.gid ORDER BY events.id DESC LIMIT 200')]
            return jsonify(grants=grants, events=events, nodes=list(snapshot.values()),
                           checked=checked, live=healthy and now()-checked<60, roles=ROLES, now=now())
        op = data.get('op')
        code = 'RW-' + '-'.join(secrets.token_hex(2).upper() for _ in range(4))
        if op == 'create':
            name, role = str(data.get('person','')).strip(), str(data.get('role',''))
            days = data.get('days')
            if not 1 <= len(name) <= 48 or role not in ROLES or type(days)!=int or not 1<=days<=3650:
                return failure('请填写姓名、权限和有效期（1–3650 天）')
            gid = db.execute('INSERT INTO grants(person,role,digest,suffix,until) VALUES(?,?,?,?,?)',
                (name,role,digest(code),code[-4:],now()+86400*days)).lastrowid
            event(gid, '创建授权 · '+ROLES[role])
            return jsonify(code=code)
        gid = data.get('id')
        if type(gid)!=int:
            return failure('请选择授权')
        g = db.execute('SELECT * FROM grants WHERE id=?',(gid,)).fetchone()
        if not g or g['pending']:
            return failure('授权不存在或正在解绑')
        if op == 'disable':
            db.execute('UPDATE grants SET disabled=1 WHERE id=?',(gid,))
            event(gid,'停用授权，等待控制器同步')
        elif op == 'unbind':
            db.execute('UPDATE grants SET disabled=1,pending=?,digest=NULL WHERE id=?',
                       (int(bool(g['hw'])),gid))
            event(gid,'作废旧码并申请解绑')
        elif op == 'reissue' and not g['hw'] and g['until']>now():
            db.execute('UPDATE grants SET disabled=0,digest=?,suffix=? WHERE id=?',
                       (digest(code),code[-4:],gid))
            event(gid,'重新发码')
            return jsonify(code=code)
        else:
            return failure('请先解绑设备，过期授权需新建')
        return jsonify(ok=True)

if READY:
    threading.Thread(target=monitor,daemon=True).start()
