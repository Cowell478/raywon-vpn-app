"""Windows loopback console. No service registration or firewall changes."""
import os
import json
from pathlib import Path
import secrets
import sys
from waitress import serve

root = Path(__file__).resolve().parent
os.chdir(root)
for k in ('ADMIN_TOKEN','HS_TOKEN','HS_PORT','HS_USER_ID','ACL_READY','RAYWON_CONTROL_ORIGIN','TENANT'):
    os.environ.pop(k, None)
if sys.argv[1:] == ['preview']:
    token = secrets.token_hex(32)
    os.environ.update(ADMIN_TOKEN=token, DB_PATH=str(root / 'preview.db'))
    print('LOCAL PREVIEW ONLY - no VPN enrollment')
    print('Login token:', token, flush=True)
elif sys.argv[1:] == ['service']:
    cfg = json.loads((root/'local.json').read_text(encoding='utf-8-sig'))
    for name in ('ADMIN_TOKEN','HS_TOKEN','HS_PORT','HS_USER_ID','ACL_READY','RAYWON_CONTROL_ORIGIN','TENANT'):
        os.environ[name] = str(cfg[name])
    os.environ['DB_PATH'] = str(root / 'raywon.db')
else:
    sys.exit('Choose preview or service')
from app import app
print('http://127.0.0.1:18791/  Ctrl+C to exit', flush=True)
serve(app,host='127.0.0.1',port=18791,threads=4,max_request_body_size=4096)
