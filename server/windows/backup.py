"""Local SQLite snapshots only. Destination must already be admin-only."""
import sqlite3
import sys
import time
from pathlib import Path
from contextlib import closing
from shutil import copy2

root = Path('C:/vpn-saas')
dest = Path(sys.argv[1]).resolve()
if not dest.is_dir() or dest.drive.upper() != 'C:' or root in dest.parents or dest == root:
    raise SystemExit('Specify a separate restricted local backup directory on C:')
out = dest / time.strftime('raywon-%Y%m%d-%H%M%S')
out.mkdir()
for rel in ['billing/billing.db','headscale/db.sqlite']:
    dst = out / rel
    dst.parent.mkdir(exist_ok=True)
    with closing(sqlite3.connect((root / rel).as_uri() + '?mode=ro', uri=True)) as src, closing(sqlite3.connect(dst)) as target:
        src.backup(target,pages=128)
        if target.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise RuntimeError('Snapshot failed: '+rel)
for rel in ['billing/main.go','billing/go.mod','billing/go.sum','billing/billing-api.exe','caddy/Caddyfile','headscale/config.yaml','headscale/acl.json','headscale/derp.yaml']:
    dst = out / rel
    dst.parent.mkdir(exist_ok=True)
    copy2(root / rel, dst)
print('Snapshots complete, not a key backup:',out)
