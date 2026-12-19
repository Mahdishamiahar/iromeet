#!/bin/bash
# Deploy worker/irovan-meet.js to Cloudflare Workers (module worker).
#
# Usage:  CF_TOKEN=xxxx bash scripts/deploy_worker.sh [script_name]
#
# - account id is auto-discovered from the token
# - existing bindings are preserved via keep_bindings (type+name fetched
#   from the current script settings, so secrets/KV/D1/DO/AI survive)
set -e
SCRIPT_NAME=${1:-irovan-meet}
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC=$HERE/../worker/irovan-meet.js
[ -n "$CF_TOKEN" ] || { echo "CF_TOKEN env required"; exit 1; }

API=https://api.cloudflare.com/client/v4
H="Authorization: Bearer $CF_TOKEN"

ACCT=$(curl -s -H "$H" "$API/accounts" | python3 -c "import sys,json;d=json.load(sys.stdin);print(d['result'][0]['id'])")
echo "account: $ACCT"

# current bindings -> keep_bindings (binding TYPES to preserve; Cloudflare
# keeps the existing values for every binding of those types)
KEEP=$(curl -s -H "$H" "$API/accounts/$ACCT/workers/scripts/$SCRIPT_NAME/settings" \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
bs = (d.get('result') or {}).get('bindings') or []
seen, keep = set(), []
for b in bs:
    t = b.get('type')
    if t in ('secret_text','kv_namespace','d1','durable_object_namespace','ai','r2_bucket','analytics_engine') and t not in seen:
        seen.add(t); keep.append(t)
print(json.dumps(keep))
")
echo "keep_bindings: $KEEP"

cp "$SRC" /tmp/worker.js
META=$(python3 -c "
import json, sys
print(json.dumps({'main_module':'worker.js','keep_bindings':json.loads(sys.argv[1]),'compatibility_date':'2024-09-23'}))
" "$KEEP")

RES=$(curl -s -X PUT -H "$H" \
  -F "metadata=$META;type=application/json" \
  -F "worker.js=@/tmp/worker.js;type=application/javascript+module" \
  "$API/accounts/$ACCT/workers/scripts/$SCRIPT_NAME")
echo "$RES" | python3 -c "
import sys, json
d = json.load(sys.stdin)
if d.get('success'):
    r = d['result']
    print('DEPLOY_OK  modified:', r.get('modified_on'))
    print('deployed bindings:', [b.get('name') for b in (r.get('bindings') or [])])
else:
    print('DEPLOY_FAIL', json.dumps(d.get('errors', d))[:800]); sys.exit(1)
"

# v3.33: register the every-minute cron trigger that dispatches scheduled
# broadcasts (send_at <= now, sent=0 -> fanout). Idempotent.
SCH=$(curl -s -X PUT -H "$H" -H "Content-Type: application/json" \
  -d '[{"cron":"* * * * *"}]' \
  "$API/accounts/$ACCT/workers/scripts/$SCRIPT_NAME/schedules")
echo "$SCH" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print('SCHEDULES_OK' if d.get('success') else 'SCHEDULES_FAIL ' + json.dumps(d.get('errors', d))[:300])
"
