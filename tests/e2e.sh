#!/usr/bin/env bash
# ForgeProbe E2E: boot serve + --no-ui, auth, CRUD, checks, alerts,
# discovery deny, API key, RBAC. Usage: tests/e2e.sh [binary]
set -u
BIN="${1:-target/release/forgeprobe}"
DATA="$(mktemp -d)"
PORT=18420
BASE="http://127.0.0.1:$PORT"
PASS=0; FAIL=0
ok(){ if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "ok - $3"; else FAIL=$((FAIL+1)); echo "FAIL - $3 (got $1 want $2)"; fi }
contains(){ case "$1" in *"$2"*) PASS=$((PASS+1)); echo "ok - $3";; *) FAIL=$((FAIL+1)); echo "FAIL - $3: $1";; esac }

python3 -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1 &
PY=$!
FORGEPROBE_SETUP_TOKEN=testsetup123 "$BIN" serve --port $PORT --data-dir "$DATA" >"$DATA/log" 2>&1 &
SRV=$!
cleanup(){ kill $SRV $PY 2>/dev/null; }
trap cleanup EXIT
for i in $(seq 1 30); do curl -sf "$BASE/api/health" >/dev/null && break; sleep 0.5; done

ok "$(curl -s "$BASE/api/health" | grep -c '"status":"ok"')" 1 "health"
ok "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/")" 200 "GUI 200"
contains "$(curl -s "$BASE/")" "ForgeProbe" "GUI title"
ok "$(curl -s "$BASE/api/setup/status" | grep -c 'true')" 1 "setup required"
ok "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/devices")" 401 "unauth 401"

curl -sf -X POST "$BASE/api/setup" -H 'Content-Type: application/json' \
  -d '{"setup_token":"testsetup123","username":"admin","password":"adminpass123"}' >/dev/null
ok "$?" 0 "setup admin"
LOGIN=$(curl -sf -c "$DATA/cookies" -X POST "$BASE/api/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"adminpass123"}')
CSRF=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
contains "$LOGIN" '"role":"admin"' "login admin"
# CSRF enforced
ok "$(curl -s -b "$DATA/cookies" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/devices" -H 'Content-Type: application/json' -d '{"name":"x","host":"127.0.0.1"}')" 403 "CSRF blocks mutation without token"
AUTH=(-b "$DATA/cookies" -H "X-CSRF: $CSRF" -H 'Content-Type: application/json')
DEV=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/devices" -d '{"name":"local","host":"127.0.0.1","device_type":"server","site":"lab"}')
DEVID=$(echo "$DEV" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
contains "$DEV" "dev_" "device created"

mkcheck(){ curl -sf "${AUTH[@]}" -X POST "$BASE/api/checks" -d "$1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])'; }
runcheck(){ curl -sf "${AUTH[@]}" -X POST "$BASE/api/checks/$1/run" -d '{}'; }
C_TCP=$(mkcheck "{\"name\":\"tcp-http\",\"kind\":\"tcp\",\"target\":\"127.0.0.1:18099\",\"device_id\":\"$DEVID\",\"interval_s\":60,\"timeout_s\":5,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
contains "$(runcheck $C_TCP)" '"status":"OK"' "tcp check OK"
C_HTTP=$(mkcheck "{\"name\":\"http\",\"kind\":\"http\",\"target\":\"http://127.0.0.1:18099/\",\"device_id\":\"$DEVID\",\"interval_s\":60,\"timeout_s\":5,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
contains "$(runcheck $C_HTTP)" '"status":"OK"' "http check OK"
# GUI fix pack: check edit in place + allow self-signed (config.insecure)
contains "$(curl -s "$BASE/")" "data-edit-check" "GUI check Edit button"
contains "$(curl -s "$BASE/")" "Allow self-signed" "GUI allow self-signed checkbox"
contains "$(curl -s "$BASE/")" "data-edit-device" "GUI device Edit button"
curl -sf "${AUTH[@]}" -X PUT "$BASE/api/checks/$C_HTTP" -d "{\"name\":\"http\",\"kind\":\"http\",\"target\":\"http://127.0.0.1:18099/\",\"device_id\":\"$DEVID\",\"interval_s\":60,\"timeout_s\":5,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1,\"insecure\":true}}" >/dev/null
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/checks?limit=50")" '"insecure":true' "check edit insecure persisted"
contains "$(runcheck $C_HTTP)" "[insecure verify OFF]" "insecure label preserved in result"
C_BAD=$(mkcheck "{\"name\":\"tcp-closed\",\"kind\":\"tcp\",\"target\":\"127.0.0.1:9\",\"device_id\":\"$DEVID\",\"interval_s\":60,\"timeout_s\":2,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
contains "$(runcheck $C_BAD)" '"status":"PROBLEM"' "closed tcp PROBLEM"
C_DNS=$(mkcheck "{\"name\":\"dns\",\"kind\":\"dns\",\"target\":\"localhost\",\"device_id\":\"$DEVID\",\"interval_s\":60,\"timeout_s\":5,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
contains "$(runcheck $C_DNS)" '"status":"OK"' "dns check OK"
C_ICMP=$(mkcheck "{\"name\":\"ping\",\"kind\":\"icmp\",\"target\":\"127.0.0.1\",\"device_id\":\"$DEVID\",\"interval_s\":20,\"timeout_s\":2,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
ICMP_OUT=$(runcheck $C_ICMP); echo "icmp: $ICMP_OUT"
# alert ack
ALERTS=$(curl -sf "${AUTH[@]}" "$BASE/api/alerts")
contains "$ALERTS" "PROBLEM" "alert PROBLEM present"
AID=$(echo "$ALERTS" | python3 -c 'import sys,json;print([a["id"] for a in json.load(sys.stdin)["items"] if a["state"]=="PROBLEM"][0])')
contains "$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/alerts/$AID/ack" -d '{"minutes":60}')" '"ok":true' "alert ack"
# http POST method rejected
ok "$(curl -s "${AUTH[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/checks" -d '{"name":"bad","kind":"http","target":"http://127.0.0.1/","interval_s":60,"timeout_s":5,"config":{"method":"POST"}}')" 400 "http POST check rejected"
# discovery denied without allowlist
ok "$(curl -s "${AUTH[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/discovery/dry-run" -d '{"cidr":"127.0.0.0/30"}')" 403 "discovery dry-run denied no allowlist"
curl -sf "${AUTH[@]}" -X PUT "$BASE/api/settings" -d '{"discovery_allowlist":["127.0.0.0/30"]}' >/dev/null
contains "$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/discovery/dry-run" -d '{"cidr":"127.0.0.0/30"}')" '"target_count":2' "discovery dry-run allowed"
# regression: Configure > Discovery/Templates must not wedge server
# (h_settings_get self-deadlocked DB mutex via discovery_allowlist)
contains "$(curl -sf -m 5 "${AUTH[@]}" "$BASE/api/settings")" '"discovery_allowlist":["127.0.0.0/30"]' "settings GET responds (no deadlock)"
contains "$(curl -sf -m 5 "${AUTH[@]}" "$BASE/api/discovery/jobs")" '"items"' "discovery jobs after settings"
contains "$(curl -sf -m 5 "${AUTH[@]}" "$BASE/api/entities/templates")" '"items"' "templates after settings"
contains "$(curl -sf -m 5 "${AUTH[@]}" "$BASE/api/dashboard")" '"devices"' "dashboard after settings"
FWDEV=$(curl -sf -m 5 "${AUTH[@]}" -X POST "$BASE/api/devices" -d '{"name":"fw1","host":"127.0.0.1","device_type":"unknown"}')
FWID=$(echo "$FWDEV" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
contains "$FWDEV" 'dev_' "device created unknown type (edit target)"
# API key + RBAC
KEY=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/api-keys" -d '{"name":"e2e","role":"viewer","scopes":["read"]}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["api_key"])')
ok "$(curl -s -H "X-API-Key: $KEY" -o /dev/null -w '%{http_code}' "$BASE/api/devices")" 200 "api key read"
ok "$(curl -s -H "X-API-Key: $KEY" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/devices" -H 'Content-Type: application/json' -d '{"name":"y","host":"127.0.0.1"}')" 403 "api key viewer write denied"
# viewer user RBAC
curl -sf "${AUTH[@]}" -X POST "$BASE/api/users" -d '{"username":"viewer1","password":"viewerpass123","role":"viewer"}' >/dev/null
curl -sf -c "$DATA/cookies2" -X POST "$BASE/api/login" -H 'Content-Type: application/json' -d '{"username":"viewer1","password":"viewerpass123"}' > "$DATA/vlogin"
VCSRF=$(python3 -c 'import json;print(json.load(open("'$DATA'/vlogin"))["csrf"])')
ok "$(curl -s -b "$DATA/cookies2" -H "X-CSRF: $VCSRF" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/devices" -H 'Content-Type: application/json' -d '{"name":"z","host":"127.0.0.1"}')" 403 "viewer write denied"
ok "$(curl -s -b "$DATA/cookies2" -o /dev/null -w '%{http_code}' "$BASE/api/users")" 403 "viewer admin denied"
# secret never returned
SEC=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/secrets" -d '{"name":"snmp1","kind":"snmp","value":{"community":"topsecretvalue"}}')
SECLIST=$(curl -sf "${AUTH[@]}" "$BASE/api/secrets")
case "$SECLIST" in *topsecretvalue*) FAIL=$((FAIL+1)); echo "FAIL - secret leaked";; *) PASS=$((PASS+1)); echo "ok - secret not returned";; esac
# GUI fix pack: device edit in place type unknown->firewall + SNMP opt-in
SECID_EARLY=$(echo "$SEC" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
curl -sf "${AUTH[@]}" -X PUT "$BASE/api/devices/$FWID" -d "{\"name\":\"fw1\",\"host\":\"127.0.0.1\",\"device_type\":\"firewall\",\"snmp_version\":\"v2c\",\"snmp_optin\":true,\"secret_id\":\"$SECID_EARLY\"}" >/dev/null
FWGET=$(curl -sf "${AUTH[@]}" "$BASE/api/devices/$FWID")
contains "$FWGET" '"device_type":"firewall"' "device edit type firewall in place"
contains "$FWGET" '"snmp_version":"v2c"' "device edit snmp v2c"
contains "$FWGET" '"snmp_optin":true' "device edit snmp opt-in"
# openapi + metrics + dashboard + export
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/openapi.json")" '"openapi":"3.0.3"' "openapi"
contains "$(curl -sf "${AUTH[@]}" "$BASE/metrics")" "forgeprobe_devices" "prom metrics"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/dashboard")" '"devices":2' "dashboard"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/metrics/query?metric=value")" '"points"' "metrics query"
# SNMPv3 device via API: secret by ID, passwords never returned
V3SEC=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/secrets" -d '{"name":"v3switch","kind":"snmpv3","value":{"auth_password":"v3authpass123","priv_password":"v3privpass123"}}')
V3SECID=$(echo "$V3SEC" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
V3DEV=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/devices" -d "{\"name\":\"core-sw\",\"host\":\"127.0.0.1\",\"device_type\":\"switch\",\"snmp_version\":\"v3\",\"snmp_username\":\"monitor\",\"snmp_auth_protocol\":\"sha1\",\"snmp_priv_protocol\":\"aes128\",\"secret_id\":\"$V3SECID\"}")
V3DEVID=$(echo "$V3DEV" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/devices/$V3DEVID")" '"snmp_auth_protocol":"sha1"' "v3 device created sha1/aes128"
DEVLIST=$(curl -sf "${AUTH[@]}" "$BASE/api/devices?limit=50")
case "$DEVLIST" in *v3authpass123*|*v3privpass123*) FAIL=$((FAIL+1)); echo "FAIL - v3 password in device list";; *) PASS=$((PASS+1)); echo "ok - v3 passwords not in device list";; esac
EXPORT=$(curl -sf "${AUTH[@]}" "$BASE/api/export")
case "$EXPORT" in *v3authpass123*) FAIL=$((FAIL+1)); echo "FAIL - v3 password in export";; *) PASS=$((PASS+1)); echo "ok - v3 password not in export";; esac
contains "$EXPORT" '"snmp_username":"monitor"' "export carries v3 fields (secret ID only)"
ok "$(curl -s "${AUTH[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/devices" -d '{"name":"bad","host":"127.0.0.1","snmp_version":"v3","snmp_username":"m","snmp_priv_protocol":"aes128"}')" 400 "v3 priv without auth rejected"
contains "$(curl -s "$BASE/")" "v3 Username" "GUI has v3 username field"
contains "$(curl -s "$BASE/")" "aes256-blumenthal" "GUI has v3 priv options"
C_SNMP3=$(mkcheck "{\"name\":\"snmpv3\",\"kind\":\"snmp\",\"target\":\"127.0.0.1\",\"device_id\":\"$V3DEVID\",\"interval_s\":60,\"timeout_s\":2,\"config\":{\"fail_threshold\":1,\"recover_threshold\":1}}")
SNMP3_OUT=$(runcheck $C_SNMP3); echo "snmpv3 unreachable: $SNMP3_OUT"
case "$SNMP3_OUT" in *unsupported*) FAIL=$((FAIL+1)); echo "FAIL - v3 still unsupported";; *'"status":"OK"'*) FAIL=$((FAIL+1)); echo "FAIL - v3 unreachable reported OK";; *) PASS=$((PASS+1)); echo "ok - v3 unreachable not OK/unsupported";; esac
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/openapi.json")" "snmp_auth_protocol" "openapi v3 fields"


# --- trap + syslog receiver v0.3 ---
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/receivers")" '"state":"off"' "receivers default OFF"
SECID=$(echo "$SEC" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
curl -sf "${AUTH[@]}" -X PUT "$BASE/api/devices/$DEVID" -d "{\"name\":\"local\",\"host\":\"127.0.0.1\",\"device_type\":\"server\",\"snmp_version\":\"v2c\",\"snmp_optin\":true,\"secret_id\":\"$SECID\"}" >/dev/null
curl -sf "${AUTH[@]}" -X POST "$BASE/api/event-rules" -d '{"name":"syslog link down","kind":"syslog","action":"alert","priority":50,"severity_max":3,"pattern":"link.*down","pair_group":"syslog-link"}' >/dev/null
ok "$?" 0 "syslog rule created (regex compile-on-save)"
ok "$(curl -s "${AUTH[@]}" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/event-rules" -d '{"name":"bad","kind":"syslog","action":"alert","pattern":"([invalid"}')" 400 "bad regex rejected"
RECV=$(curl -sf "${AUTH[@]}" -X PUT "$BASE/api/receivers" -d '{"trap_enabled":true,"trap_bind":"127.0.0.1","trap_port":11620,"syslog_enabled":true,"syslog_bind":"127.0.0.1","syslog_udp_port":15514,"syslog_tcp_port":15514,"allowlist":["127.0.0.0/8"],"allow_unknown_sources":false,"rate_per_sec":10000,"queue_capacity":4096,"retention_days":30,"unknown_retention_days":7,"max_events":500000}')
contains "$RECV" '"state":"running"' "receivers running high ports"
sleep 1
python3 tests/send_trap_syslog.py trap-v2c --port 11620 --community topsecretvalue --trap linkDown --if-index 2 >/dev/null
python3 tests/send_trap_syslog.py trap-v2c --port 11620 --community topsecretvalue --trap linkDown --if-index 1 >/dev/null
python3 tests/send_trap_syslog.py trap-v2c --port 11620 --community topsecretvalue --trap linkUp --if-index 2 >/dev/null
python3 tests/send_trap_syslog.py trap-v1 --port 11620 --community topsecretvalue --generic 2 --if-index 3 >/dev/null
python3 tests/send_trap_syslog.py trap-v2c --port 11620 --community wrongcommunity --trap linkDown --if-index 9 >/dev/null
python3 tests/send_trap_syslog.py malformed --port 11620 --kind bad-length >/dev/null
python3 tests/send_trap_syslog.py trap-v2c --inform --port 11620 --community topsecretvalue --trap linkDown --if-index 4 --request-id 777 >/dev/null
python3 tests/send_trap_syslog.py trap-v2c --inform --port 11620 --community topsecretvalue --trap linkDown --if-index 4 --request-id 777 >/dev/null
python3 tests/send_trap_syslog.py syslog-udp --port 15514 --format 3164 --severity err -m 'link down eth0' >/dev/null
python3 tests/send_trap_syslog.py syslog-tcp --port 15514 --framing octet --severity err -m 'link down eth1' >/dev/null
python3 tests/send_trap_syslog.py syslog-tcp --port 15514 --framing lf --format 5424 --severity err -m 'link down eth2' >/dev/null
sleep 2
EVENTS=$(curl -sf "${AUTH[@]}" "$BASE/api/events?kind=trap&limit=50")
contains "$EVENTS" "linkDown" "trap events stored"
case "$EVENTS" in *topsecretvalue*|*wrongcommunity*) FAIL=$((FAIL+1)); echo "FAIL - community in events";; *) PASS=$((PASS+1)); echo "ok - community absent from events";; esac
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/events?kind=syslog&limit=50")" "link down" "syslog events stored UDP+TCP"
EALERTS=$(curl -sf "${AUTH[@]}" "$BASE/api/event-alerts?limit=50")
echo "event alerts: $EALERTS"
contains "$(echo "$EALERTS" | python3 -c 'import sys,json; a=json.load(sys.stdin)["items"]; print([x["state"] for x in a if x["instance_key"]=="ifIndex=1"][0])')" "PROBLEM" "linkDown if1 PROBLEM"
contains "$(echo "$EALERTS" | python3 -c 'import sys,json; a=json.load(sys.stdin)["items"]; print([x["state"] for x in a if x["instance_key"]=="ifIndex=2"][0])')" "OK" "linkUp if2 clears only if2"
EAID=$(echo "$EALERTS" | python3 -c 'import sys,json; print([x["id"] for x in json.load(sys.stdin)["items"] if x["instance_key"]=="ifIndex=1"][0])')
contains "$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/event-alerts/$EAID/ack" -d '{"minutes":60}')" '"ok":true' "event alert ack"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/event-alerts?limit=50" | python3 -c 'import sys,json; a=json.load(sys.stdin)["items"]; x=[x for x in a if x["instance_key"]=="ifIndex=1"][0]; print(x["state"], x["overlays"]["acked"])')" "PROBLEM True" "ack does not imply recovery"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/event-alerts/$EAID/lifecycle")" "PROBLEM" "alert lifecycle persisted"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/receivers")" '"auth_failed":1' "wrong community rejected counted"
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/receivers")" '"duplicate":1' "INFORM duplicate deduped (ack again, no second event)"
contains "$(curl -sf "${AUTH[@]}" "$BASE/metrics")" "forgeprobe_receiver_events" "receiver metrics"
contains "$(curl -s "$BASE/")" "Receivers (trap/syslog)" "GUI receivers section"
# flood burst: GUI/API must stay responsive
python3 tests/send_trap_syslog.py syslog-udp --port 15514 --severity info -m 'flood test' --flood 1000 --rate 5000 >/dev/null &
FLOODPID=$!
sleep 0.1
T0=$(python3 -c 'import time;print(time.time())')
contains "$(curl -sf -m 5 "$BASE/api/health")" '"status":"ok"' "health during flood"
T1=$(python3 -c 'import time;print(time.time())')
echo "health during flood seconds: $(python3 -c "print(round($T1-$T0,3))")"
wait $FLOODPID
sleep 2
contains "$(curl -sf -m 5 "${AUTH[@]}" "$BASE/api/dashboard")" '"devices"' "dashboard after flood"
# disable closes sockets
curl -sf "${AUTH[@]}" -X PUT "$BASE/api/receivers" -d '{"trap_enabled":false,"syslog_enabled":false,"allowlist":["127.0.0.0/8"]}' >/dev/null
sleep 1
contains "$(curl -sf "${AUTH[@]}" "$BASE/api/receivers")" '"state":"off"' "receivers disabled"
BEFORE=$(curl -sf "${AUTH[@]}" "$BASE/api/events?kind=trap&limit=1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["items"][0]["seq"])')
python3 tests/send_trap_syslog.py trap-v2c --port 11620 --community topsecretvalue --trap linkDown --if-index 7 >/dev/null 2>&1
sleep 1
AFTER=$(curl -sf "${AUTH[@]}" "$BASE/api/events?kind=trap&limit=1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["items"][0]["seq"])')
ok "$AFTER" "$BEFORE" "disable closes trap socket (no new event)"

# status page public projection
SP=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/entities/status_pages" -d '{"name":"Public","enabled":true}')
SLUG=$(echo "$SP" | python3 -c 'import sys,json;print(json.load(sys.stdin)["slug"])')
PUB=$(curl -sf "$BASE/api/status/$SLUG")
contains "$PUB" '"overall"' "status page public"
case "$PUB" in *127.0.0.1*) FAIL=$((FAIL+1)); echo "FAIL - status page leaks IP";; *) PASS=$((PASS+1)); echo "ok - status page no IP leak";; esac
# push heartbeat
PUSH=$(curl -sf "${AUTH[@]}" -X POST "$BASE/api/checks" -d '{"name":"hb","kind":"push","target":"","interval_s":60,"timeout_s":5,"config":{"fail_threshold":1,"recover_threshold":1}}')
HBID=$(echo "$PUSH" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
HBTOK=$(echo "$PUSH" | python3 -c 'import sys,json;print(json.load(sys.stdin)["heartbeat_token"])')
ok "$(curl -s -H "X-Heartbeat-Token: $HBTOK" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/heartbeat/$HBID")" 200 "heartbeat accepted"
ok "$(curl -s -H "X-Heartbeat-Token: wrong" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/heartbeat/$HBID")" 401 "heartbeat wrong token denied"
# backup / restore / rotate-key (offline commands on same data dir after stop)
kill $SRV 2>/dev/null; sleep 1
"$BIN" backup --data-dir "$DATA" --out "$DATA/backup.db" >/dev/null && PASS=$((PASS+1)) && echo "ok - backup" || { FAIL=$((FAIL+1)); echo "FAIL - backup"; }
"$BIN" rotate-key --data-dir "$DATA" >/dev/null && PASS=$((PASS+1)) && echo "ok - rotate-key" || { FAIL=$((FAIL+1)); echo "FAIL - rotate-key"; }
DATA2="$(mktemp -d)"
"$BIN" restore --data-dir "$DATA2" --in "$DATA/backup.db" >/dev/null && PASS=$((PASS+1)) && echo "ok - restore" || { FAIL=$((FAIL+1)); echo "FAIL - restore"; }
cp "$DATA/master.key" "$DATA2/master.key" 2>/dev/null
# --no-ui mode
FORGEPROBE_ADMIN_USER=admin FORGEPROBE_ADMIN_PASSWORD=adminpass123 "$BIN" serve --no-ui --port $((PORT+1)) --data-dir "$DATA2" >"$DATA/log2" 2>&1 &
SRV2=$!
for i in $(seq 1 30); do curl -sf "http://127.0.0.1:$((PORT+1))/api/health" >/dev/null && break; sleep 0.5; done
ok "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((PORT+1))/")" 404 "no-ui GUI 404"
ok "$(curl -s "http://127.0.0.1:$((PORT+1))/api/health" | grep -c '"no_ui":true')" 1 "no-ui health"
kill $SRV2 2>/dev/null
echo "E2E: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = 0 ]
