#!/usr/bin/env bash
set -euo pipefail
trap 'echo "CI HTTP smoke failed at ${BASH_SOURCE[0]} line ${LINENO}" >&2' ERR
mkdir -p storage
cat >storage/config.php <<'EOF'
<?php return ['db_host'=>'127.0.0.1','db_port'=>3306,'db_name'=>'phonehub_ci','db_user'=>'root','db_pass'=>'ci_password'];
EOF
PHONEHUB_PERF_SAMPLE_PERCENT=100 PHONEHUB_AUTOMATION_TEST_ALLOW_HTTP=1 php -S 127.0.0.1:18765 -t . >/tmp/phonehub-ci-server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" ${server2_pid:-} 2>/dev/null || true; rm -f storage/config.php' EXIT
for i in $(seq 1 40); do
  if curl -fsS 'http://127.0.0.1:18765/api/phonehub.php?action=health' >/dev/null 2>&1; then break; fi
  sleep 0.5
done
# Public startup discovery is GET-only, authenticates no customer,
# and caches only the ZIP URL metadata (not the actual archive).
scrcpyBody=$(mktemp);scrcpyHeaders=$(mktemp)
scrcpyPath='http://127.0.0.1:18765/api/phonehub.php?action=scrcpy_download'
curl -fsS -D "$scrcpyHeaders" "$scrcpyPath" -o "$scrcpyBody"
TEST_BODY="$scrcpyBody" python3 -c 'import os,json;j=json.load(open(os.environ["TEST_BODY"]));assert j=={"ok":True,"download_url":"https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip","cache_ttl_seconds":300},j'
grep -qi '^cache-control: public, max-age=300, must-revalidate' "$scrcpyHeaders"
etag=$(awk 'tolower($1)=="etag:" {gsub(/\\r/,"",$2);print $2}' "$scrcpyHeaders")
test -n "$etag"
unchanged=$(curl -sS -H "If-None-Match: $etag" -o "$scrcpyBody" -w '%{http_code}' "$scrcpyPath")
test "$unchanged" = 304 || { echo "scrcpy conditional GET did not return 304 ($unchanged)" >&2;exit 1; }
weakScrcpy=$(curl -sS -H "If-None-Match: W/$etag" -o "$scrcpyBody" -w '%{http_code}' "$scrcpyPath")
test "$weakScrcpy" = 304
methodRejected=$(curl -sS -X POST -o "$scrcpyBody" -w '%{http_code}' "$scrcpyPath")
test "$methodRejected" = 405 || { echo "scrcpy POST unexpectedly allowed" >&2;exit 1; }
rm -f "$scrcpyBody" "$scrcpyHeaders"
# Separate public endpoint for the main program, initially using a ZIP
# placeholder. Its conditional requests must work independently of scrcpy.
mainBody=$(mktemp);mainHeaders=$(mktemp)
mainPath='http://127.0.0.1:18765/api/phonehub.php?action=main_program_download'
curl -fsS -D "$mainHeaders" "$mainPath" -o "$mainBody"
TEST_BODY="$mainBody" python3 -c 'import os,json;j=json.load(open(os.environ["TEST_BODY"]));assert j=={"ok":True,"download_url":"https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip","cache_ttl_seconds":300},j'
grep -qi '^cache-control: public, max-age=300, must-revalidate' "$mainHeaders"
mainEtag=$(awk 'tolower($1)=="etag:" {gsub(/\r/,"",$2);print $2}' "$mainHeaders")
test -n "$mainEtag"
unchangedMain=$(curl -sS -H "If-None-Match: $mainEtag" -o "$mainBody" -w '%{http_code}' "$mainPath")
test "$unchangedMain" = 304 || { echo "main program conditional GET returned $unchangedMain" >&2;exit 1; }
weakMain=$(curl -sS -H "If-None-Match: \"different-tag\", W/$mainEtag" -o "$mainBody" -w '%{http_code}' "$mainPath")
test "$weakMain" = 304
existingMain=$(curl -sS -H 'If-None-Match: *' -o "$mainBody" -w '%{http_code}' "$mainPath")
test "$existingMain" = 304
wrongMainMethod=$(curl -sS -X POST -o "$mainBody" -w '%{http_code}' "$mainPath")
test "$wrongMainMethod" = 405 || { echo "main program POST unexpectedly allowed" >&2;exit 1; }
rm -f "$mainBody" "$mainHeaders"
# Render the PHP management entry point and authenticated update page. This catches
# the class of post-update 500 errors caused by a missing app/accounts.php.
adminHtml=$(mktemp)
adminCookies=$(mktemp)
curl -fsS -c "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q '登录管理后台' "$adminHtml"
CSRF=$(python3 -c 'import re,sys; s=open(sys.argv[1],encoding="utf-8").read(); m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",s); assert m; print(m.group(1))' "$adminHtml")
# An unrelated old attempt must not be deleted by the owner's login.
php -r 'require "app/core.php";sql("INSERT INTO phonehub_admin_attempts(bucket,attempted_at) VALUES(?,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 DAY))",[hash("sha256","ci-unrelated-admin-bucket")]);'
adminLogin=$(curl -fsS -b "$adminCookies" -c "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=login" \
  --data-urlencode "username=ci_ai_owner" --data-urlencode "password=ci-owner-test-123456")
TEST_RESPONSE="$adminLogin" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
php -r 'require "app/core.php";if((int)sql("SELECT COUNT(*) FROM phonehub_admin_attempts WHERE bucket=?",[hash("sha256","ci-unrelated-admin-bucket")])->fetchColumn()!==1)exit(1);sql("DELETE FROM phonehub_admin_attempts WHERE bucket=?",[hash("sha256","ci-unrelated-admin-bucket")]);'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q '系统维护' "$adminHtml"
# Self registration: closed by default, server-side template, no privilege escalation.
regBase='http://127.0.0.1:18765/api/phonehub.php?action='
regDevice=$(printf '%064d' 7)
regBody="{\"username\":\"ci_self_registered\",\"password\":\"123456789\",\"device_id\":\"$regDevice\",\"device_limit\":99,\"ai_enabled\":1,\"entitlements\":[\"mcp\"]}"
regStatus=$(curl -fsS -X POST "${regBase}registration_status" -H 'Content-Type: application/json' -d '{}')
TEST_RESPONSE="$regStatus" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and not j["registration_enabled"],j'
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
test "$regCode" = 403
regPlan=$(php -r 'require "app/core.php"; echo sql("SELECT plan_code FROM phonehub_plan_templates WHERE enabled=1 ORDER BY id LIMIT 1")->fetchColumn();')
regSave=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=registration_save' --data-urlencode 'enabled=1' --data-urlencode "plan_code=$regPlan")
TEST_RESPONSE="$regSave" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
regStatus=$(curl -fsS -X POST "${regBase}registration_status" -H 'Content-Type: application/json' -d '{}')
TEST_RESPONSE="$regStatus" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["registration_enabled"]'
shortRegBody="{\"username\":\"ci_short_password\",\"password\":\"12345678\",\"device_id\":\"$regDevice\"}"
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$shortRegBody")
test "$regCode" = 400
# Leave more than one bounded cleanup batch; old rows must not count toward limits.
php -r 'require "app/core.php";$s=db()->prepare("INSERT INTO phonehub_registration_attempts(ip_hash,device_hash,attempted_at) VALUES(?,?,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 DAY))");for($i=0;$i<505;$i++)$s->execute([hash("sha256","ci-old-reg-ip"),hash("sha256","ci-old-reg-device")]);'
regHanBody="{\"username\":\"ci_han_password\",\"password\":\"Valid-length-漢字\",\"device_id\":\"$regDevice\"}"
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regHanBody")
test "$regCode" = 400
python3 -c 'import json;assert json.load(open("/tmp/ph-registration-result"))["error_code"]=="INVALID_REGISTRATION"'
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
test "$regCode" = 201
php -r 'require "app/core.php";if((int)sql("SELECT COUNT(*) FROM phonehub_registration_attempts WHERE ip_hash=?",[hash("sha256","ci-old-reg-ip")])->fetchColumn()!==305)exit(1);'
php -r 'require "app/core.php"; $u=sql("SELECT u.*,m.mobile_limit,m.opening_plan_code,p.device_limit AS plan_pc,p.mobile_limit AS plan_mobile FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id JOIN phonehub_plan_templates p ON p.plan_code=m.opening_plan_code WHERE u.username=?",["ci_self_registered"])->fetch(); if(!$u || !password_verify("123456789",$u["password_hash"]) || (int)$u["device_limit"]!==(int)$u["plan_pc"] || (int)$u["mobile_limit"]!==(int)$u["plan_mobile"] || (int)$u["ai_enabled"]!==0 || json_decode($u["entitlements"],true)!==[]) exit(1);'
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
test "$regCode" = 409
for i in 1 2 3; do
  regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
  test "$regCode" = 409
done
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
test "$regCode" = 429
regSave=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=registration_save' --data-urlencode "plan_code=$regPlan")
TEST_RESPONSE="$regSave" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
regCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$regBody")
test "$regCode" = 403
# Authenticated announcement scopes and plain text feedback.
comAdmin() {
  curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" "$@"
}
comGroup=$(php -r 'require "app/core.php";sql("INSERT INTO phonehub_groups(name) VALUES(?)",["ci_announcement_group"]);echo db()->lastInsertId();')
comGroup2=$(php -r 'require "app/core.php";sql("INSERT INTO phonehub_groups(name) VALUES(?)",["ci_announcement_group_2"]);echo db()->lastInsertId();')
comGlobal=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI global' --data-urlencode 'content=Global plain text' --data-urlencode 'scope=global' --data-urlencode 'enabled=1')
comGlobalId=$(TEST_RESPONSE="$comGlobal" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"];print(j["id"])')
comGroupResult=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI group' --data-urlencode 'content=Group only' --data-urlencode 'scope=group' --data-urlencode "group_ids[]=$comGroup" --data-urlencode "group_ids[]=$comGroup2" --data-urlencode 'pinned=1' --data-urlencode 'starts_at=2020-01-01T00:00' --data-urlencode 'expires_at=2099-01-01T00:00' --data-urlencode 'enabled=1')
comGroupId=$(TEST_RESPONSE="$comGroupResult" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"];print(j["id"])')
comDraft=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI draft' --data-urlencode 'content=Not published' --data-urlencode 'scope=global')
comExpired=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI expired' --data-urlencode 'content=Expired' --data-urlencode 'scope=global' --data-urlencode 'expires_at=2020-01-01T00:00' --data-urlencode 'enabled=1')
comFuture=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI future' --data-urlencode 'content=Not yet visible' --data-urlencode 'scope=global' --data-urlencode 'starts_at=2099-01-01T00:00' --data-urlencode 'enabled=1')
comNewest=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI newest global' --data-urlencode 'content=Newest global' --data-urlencode 'scope=global' --data-urlencode 'enabled=1')
TEST_RESPONSE="$comDraft" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
comLogin=$(curl -fsS -X POST "${regBase}login" -H 'Content-Type: application/json' -d "$regBody")
comToken=$(TEST_RESPONSE="$comLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"];print(j["token"])')
comApi() {
  local action="$1";shift
  curl -sS -X POST "${regBase}$action" -H 'Content-Type: application/json' -H "Authorization: Bearer $comToken" -d "$*"
}
# The logged-in client gets the current display label in every policy response.
regPlanName=$(PLAN_CODE="$regPlan" php -r 'require "app/core.php"; echo sql("SELECT name FROM phonehub_plan_templates WHERE plan_code=?",[getenv("PLAN_CODE")])->fetchColumn();')
for action in license_status capabilities client_config client_heartbeat; do
  planResponse=$(comApi "$action" "{\"device_id\":\"$regDevice\"}")
  TEST_RESPONSE="$planResponse" EXPECTED_PLAN="$regPlanName" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["plan_name"]==os.environ["EXPECTED_PLAN"],j'
done
php -r 'require "app/core.php";sql("INSERT INTO phonehub_plan_templates(plan_code,name,device_limit,mobile_limit,enabled) VALUES(?,?,?,?,0)",["ci_plan_response","已停用的测试套餐",1,1]);'
for planCase in 'ci_plan_response:已停用的测试套餐' 'custom:自定义' ':原有授权' 'ci_missing_plan:已停用或未知套餐'; do
  PLAN_CODE="${planCase%%:*}" php -r 'require "app/core.php";$code=getenv("PLAN_CODE");sql("UPDATE phonehub_user_meta SET opening_plan_code=? WHERE user_id=(SELECT id FROM phonehub_users WHERE username=?)",[$code===""?null:$code,"ci_self_registered"]);'
  planResponse=$(comApi client_heartbeat "{\"device_id\":\"$regDevice\"}")
  TEST_RESPONSE="$planResponse" EXPECTED_PLAN="${planCase#*:}" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["plan_name"]==os.environ["EXPECTED_PLAN"],j'
done
PLAN_CODE="$regPlan" php -r 'require "app/core.php";sql("UPDATE phonehub_user_meta SET opening_plan_code=? WHERE user_id=(SELECT id FROM phonehub_users WHERE username=?)",[getenv("PLAN_CODE"),"ci_self_registered"]);sql("DELETE FROM phonehub_plan_templates WHERE plan_code=?",["ci_plan_response"]);'
comHeartbeat=$(comApi client_heartbeat "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comHeartbeat" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["last_active_at"]>0 and j["settings"]["client_heartbeat_seconds"]==120,j'
COM_USER="ci_self_registered" php -r 'require "app/core.php";$u=sql("SELECT last_active_at FROM phonehub_users WHERE username=?",[getenv("COM_USER")])->fetchColumn();$s=sql("SELECT MAX(last_seen) FROM phonehub_sessions WHERE user_id=(SELECT id FROM phonehub_users WHERE username=?)",[getenv("COM_USER")])->fetchColumn();if(!$u || !$s)exit(1);'
comConfig=$(comApi client_config "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comConfig" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and "client_heartbeat_seconds" not in j["settings"],j'
activityHtml=$(mktemp)
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&status=enabled&activity=active7' -o "$activityHtml"
grep -q '最后活跃（北京时间）' "$activityHtml"
grep -q 'ci_self_registered' "$activityHtml"
rm -f "$activityHtml"
comList=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and [x["title"] for x in j["announcements"]]==["CI newest global","CI global"],j'
COM_GROUP="$comGroup" php -r 'require "app/core.php";sql("UPDATE phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id SET m.group_id=? WHERE u.username=?",[(int)getenv("COM_GROUP"),"ci_self_registered"]);'
comList=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and [x["title"] for x in j["announcements"]]==["CI newest global","CI group","CI global"],j'
comPinList=$(comApi announcements "{\"device_id\":\"$regDevice\",\"sort\":\"pinned\"}")
TEST_RESPONSE="$comPinList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["announcements"][0]["title"]=="CI group" and j["announcements"][0]["pinned"] and j["announcements"][0]["expires_at"]>0 and all(x["title"] not in ["CI expired","CI future"] for x in j["announcements"]),j'
COM_GROUP="$comGroup2" php -r 'require "app/core.php";sql("UPDATE phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id SET m.group_id=? WHERE u.username=?",[(int)getenv("COM_GROUP"),"ci_self_registered"]);'
comList2=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList2" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert any(x["title"]=="CI group" for x in j["announcements"]),j'
COM_GROUP="$comGroup" php -r 'require "app/core.php";sql("UPDATE phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id SET m.group_id=? WHERE u.username=?",[(int)getenv("COM_GROUP"),"ci_self_registered"]);'
comEdit=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode "id=$comGlobalId" --data-urlencode 'title=CI edited' --data-urlencode 'content=Edited' --data-urlencode 'scope=global' --data-urlencode 'enabled=1')
TEST_RESPONSE="$comEdit" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
comList=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert any(x["title"]=="CI edited" and x["revision"]==2 for x in j["announcements"]),j'
comOff=$(comAdmin --data-urlencode 'action=announcement_toggle' --data-urlencode "id=$comGroupId" --data-urlencode 'enabled=0')
TEST_RESPONSE="$comOff" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
comList=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert [x["title"] for x in j["announcements"]]==["CI newest global","CI edited"],j'
comInvalid=$(comApi feedback_submit "{\"device_id\":\"$regDevice\",\"content\":[]}")
TEST_RESPONSE="$comInvalid" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
comBody="{\"device_id\":\"$regDevice\",\"content\":\"CI <script>alert(1)</script> feedback\",\"username\":\"spoofed\"}"
comRequest="${comBody%?},\"request_id\":\"0123456789abcdef0123456789abcdef\"}"
comFeedback=$(comApi feedback_submit "$comRequest")
comFeedbackId=$(TEST_RESPONSE="$comFeedback" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"];print(j["id"])')
comReplay=$(comApi feedback_submit "$comRequest")
printf '%s' "$comReplay" | php -r '$x=json_decode(stream_get_contents(STDIN),true);if((string)($x["id"]??0)!==$argv[1])exit(1);' "$comFeedbackId"
comHtml=$(mktemp)
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=communications&tab=feedback' -o "$comHtml"
grep -q 'ci_self_registered' "$comHtml"
grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' "$comHtml"
if grep -q '<script>alert(1)</script>' "$comHtml"; then exit 1;fi
comHandled=$(comAdmin --data-urlencode 'action=feedback_handle' --data-urlencode "id=$comFeedbackId" --data-urlencode 'handled_note=已联系客户，确认修复方案')
TEST_RESPONSE="$comHandled" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
COM_ID="$comFeedbackId" php -r 'require "app/core.php";$f=sql("SELECT username,handled_at,handled_note FROM phonehub_feedback WHERE id=?",[(int)getenv("COM_ID")])->fetch();if(!$f || $f["username"]!=="ci_self_registered" || !$f["handled_at"] || $f["handled_note"]!=="已联系客户，确认修复方案") exit(1);'
comSearchHtml=$(mktemp)
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=communications&tab=feedback&status=all&q=CI%20%3Cscript%3Ealert' -o "$comSearchHtml"
grep -q '处理备注' "$comSearchHtml"
grep -q 'CI &lt;script&gt;alert(1)&lt;/script&gt; feedback' "$comSearchHtml"
comReopen=$(comAdmin --data-urlencode 'action=feedback_reopen' --data-urlencode "id=$comFeedbackId")
TEST_RESPONSE="$comReopen" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
COM_ID="$comFeedbackId" php -r 'require "app/core.php";$f=sql("SELECT handled_at,handled_note FROM phonehub_feedback WHERE id=?",[(int)getenv("COM_ID")])->fetch();if($f["handled_at"]!==null || $f["handled_note"]!=="已联系客户，确认修复方案")exit(1);'
rm -f "$comSearchHtml"
for i in 1 2 3 4; do
  comFeedback=$(comApi feedback_submit "$comBody")
  TEST_RESPONSE="$comFeedback" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
done
comFeedback=$(comApi feedback_submit "$comBody")
TEST_RESPONSE="$comFeedback" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["error_code"]=="FEEDBACK_RATE_LIMIT",j'
# Anonymous feedback must not link a claimed username to an existing customer.
guestBody="{\"device_id\":\"$regDevice\",\"username\":\"ci_self_registered\",\"contact\":\"CI contact <test>\",\"content\":\"CI guest feedback\"}"
guestRequest="${guestBody%?},\"request_id\":\"0123456789abcdef0123456789abcdef\"}"
guestResponse=$(curl -fsS -X POST "${regBase}feedback_submit" -H 'Content-Type: application/json' -d "$guestRequest")
guestId=$(TEST_RESPONSE="$guestResponse" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["id"])')
guestReplay=$(curl -fsS -X POST "${regBase}feedback_submit" -H 'Content-Type: application/json' -d "$guestRequest")
printf '%s' "$guestReplay" | php -r '$x=json_decode(stream_get_contents(STDIN),true);if((string)($x["id"]??0)!==$argv[1])exit(1);' "$guestId"
GUEST_ID="$guestId" php -r 'require "app/core.php";$f=sql("SELECT * FROM phonehub_feedback WHERE id=?",[(int)getenv("GUEST_ID")])->fetch();if(!$f || $f["user_id"]!==null || $f["username"]!=="ci_self_registered" || $f["contact"]!=="CI contact <test>" || strlen($f["guest_ip_hash"])!==64 || strlen($f["guest_device_hash"])!==64)exit(1);'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=communications&tab=feedback&source=guest' -o "$comHtml"
grep -q '未登录（账号未验证）' "$comHtml"
grep -q 'CI contact &lt;test&gt;' "$comHtml"
if grep -q 'CI &lt;script&gt;' "$comHtml"; then echo 'authenticated feedback leaked into guest filter' >&2;exit 1;fi
badGuest=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${regBase}feedback_submit" -H 'Content-Type: application/json' -H 'Authorization: Bearer invalid' -d "$guestBody")
test "$badGuest" = 401
for i in 1 2; do
  curl -fsS -X POST "${regBase}feedback_submit" -H 'Content-Type: application/json' -d "$guestBody" >/dev/null
done
guestLimited=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${regBase}feedback_submit" -H 'Content-Type: application/json' -d "$guestBody")
test "$guestLimited" = 429
php -r 'require "app/core.php";sql("DELETE FROM phonehub_feedback WHERE user_id IS NULL AND content=?",["CI guest feedback"]);'
comUnauthorized=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${regBase}announcements" -H 'Content-Type: application/json' -d "{}")
test "$comUnauthorized" = 401
comPublic=$(comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI public' --data-urlencode 'content=Guest can read this' --data-urlencode 'scope=public' --data-urlencode 'enabled=1')
TEST_RESPONSE="$comPublic" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI public draft' --data-urlencode 'content=Still a draft' --data-urlencode 'scope=public' >/dev/null
comAdmin --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI public expired' --data-urlencode 'content=Already expired' --data-urlencode 'scope=public' --data-urlencode 'expires_at=2020-01-01T00:00' --data-urlencode 'enabled=1' >/dev/null
comAdmin --data-urlencode 'action=announcement_toggle' --data-urlencode "id=$comGroupId" --data-urlencode 'enabled=1' >/dev/null
comGuest=$(curl -fsS -X POST "${regBase}public_announcements" -H 'Content-Type: application/json' -d "{\"group_id\":$comGroup2}")
TEST_RESPONSE="$comGuest" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and [(x["title"],x["content"]) for x in j["announcements"]]==[("CI public","Guest can read this")],j'
comList=$(comApi announcements "{\"device_id\":\"$regDevice\"}")
TEST_RESPONSE="$comList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert {"CI public","CI group","CI newest global"}<={x["title"] for x in j["announcements"]},j'
php -r 'require "app/core.php";sql("UPDATE phonehub_users SET password_hash=? WHERE username=?",[password_hash_safe("Legacy-中文-12345"),"ci_self_registered"]);'
badLogin=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${regBase}login" -H 'Content-Type: application/json' -d "{\"username\":\"ci_self_registered\",\"password\":\"Legacy-中文-12345\",\"device_id\":\"$regDevice\"}")
test "$badLogin" = 400
badChange=$(comApi password "{\"device_id\":\"$regDevice\",\"old_password\":\"Legacy-中文-12345\",\"new_password\":\"New-password-中文\"}")
TEST_RESPONSE="$badChange" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "中文" in j["error"],j'
goodChange=$(comApi password "{\"device_id\":\"$regDevice\",\"old_password\":\"Legacy-中文-12345\",\"new_password\":\"Valid-new-password-123\"}")
TEST_RESPONSE="$goodChange" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=communications' -o "$comHtml"
grep -q 'CI edited' "$comHtml"
rm -f "$comHtml"
COM_GROUP="$comGroup" COM_GROUP2="$comGroup2" php -r 'require "app/core.php";$id=sql("SELECT id FROM phonehub_users WHERE username=?",["ci_self_registered"])->fetchColumn();sql("DELETE FROM phonehub_feedback WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_announcement_groups WHERE announcement_id IN (SELECT id FROM phonehub_announcements WHERE title LIKE ?)",["CI %"]);sql("DELETE FROM phonehub_announcements WHERE title LIKE ?",["CI %"]);sql("UPDATE phonehub_user_meta SET group_id=NULL WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_groups WHERE id IN (?,?)",[(int)getenv("COM_GROUP"),(int)getenv("COM_GROUP2")]);sql("DELETE FROM phonehub_sessions WHERE user_id=?",[$id]);'
php -r 'require "app/core.php"; $id=sql("SELECT id FROM phonehub_users WHERE username=?",["ci_self_registered"])->fetchColumn(); sql("DELETE FROM phonehub_account_change_events WHERE user_id=?",[$id]); sql("DELETE FROM phonehub_user_meta WHERE user_id=?",[$id]); sql("DELETE FROM phonehub_users WHERE id=?",[$id]); sql("DELETE FROM phonehub_registration_attempts"); sql("UPDATE phonehub_registration_settings SET enabled=0,plan_code=NULL WHERE id=1");'
# Configured registration grants only server-defined policy, and default group deletion closes registration.
policyGroup=$(php -r 'require "app/core.php";sql("INSERT INTO phonehub_groups(name) VALUES(?)",["ci_registration_policy"]);echo db()->lastInsertId();')
policyBad=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=registration_save' --data-urlencode 'enabled=1' --data-urlencode "plan_code=$regPlan" --data-urlencode 'entitlements[]=mcp-codex')
TEST_RESPONSE="$policyBad" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
policySave=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=registration_save' --data-urlencode 'enabled=1' --data-urlencode "plan_code=$regPlan" --data-urlencode "group_id=$policyGroup" --data-urlencode 'license_days=7' --data-urlencode 'entitlements[]=douyin' --data-urlencode 'entitlements[]=mcp' --data-urlencode 'entitlements[]=mcp-codex' --data-urlencode 'ai_enabled=1' --data-urlencode 'ai_daily_limit=25')
TEST_RESPONSE="$policySave" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
policyBody="{\"username\":\"ci_policy_registered\",\"password\":\"123456789\",\"device_id\":\"$regDevice\",\"group_id\":99999,\"license_days\":0,\"entitlements\":[\"skill\"],\"allow_client_ai_key\":1,\"ai_daily_limit\":5000}"
policyCode=$(curl -sS -o /tmp/ph-registration-result -w '%{http_code}' -X POST "${regBase}register" -H 'Content-Type: application/json' -d "$policyBody")
test "$policyCode" = 201
POLICY_GROUP="$policyGroup" php -r 'require "app/core.php";$u=sql("SELECT u.*,m.group_id FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.username=?",["ci_policy_registered"])->fetch();if(!$u || (int)$u["group_id"]!==(int)getenv("POLICY_GROUP") || json_decode($u["entitlements"],true)!==["douyin","mcp","mcp-codex"] || (int)$u["ai_enabled"]!==1 || (int)$u["allow_client_ai_key"]!==0 || (int)$u["ai_daily_limit"]!==25 || abs(strtotime($u["license_until"]." UTC")-time()-604800)>30)exit(1);$id=$u["id"];sql("DELETE FROM phonehub_account_change_events WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_user_meta WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_users WHERE id=?",[$id]);'
policyDelete=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_delete' --data-urlencode "id=$policyGroup")
TEST_RESPONSE="$policyDelete" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
regStatus=$(curl -fsS -X POST "${regBase}registration_status" -H 'Content-Type: application/json' -d '{}')
TEST_RESPONSE="$regStatus" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["registration_enabled"]'
php -r 'require "app/core.php";sql("UPDATE phonehub_registration_settings SET enabled=0,plan_code=NULL,group_id=NULL,license_days=0,entitlements=NULL,ai_enabled=0,allow_client_ai_key=0,ai_daily_limit=0 WHERE id=1");sql("DELETE FROM phonehub_registration_attempts");'
rm -f /tmp/ph-registration-result

grep -q '运行环境自检' "$adminHtml"
grep -q 'href="?view=performance"' "$adminHtml"
grep -q 'href="?view=audit"' "$adminHtml"
grep -q '更新与回滚说明' "$adminHtml"
grep -q 'Curve25519 备份密钥' "$adminHtml"
if grep -q 'href="?view=gateway"\|href="?view=backup_keys"\|href="?view=group_bulk"' "$adminHtml"; then
  echo 'obsolete duplicate or gateway menu still visible' >&2; exit 1
fi
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=groups' -o "$adminHtml"
grep -q '<h1>客户分组</h1>' "$adminHtml"
grep -q 'id="group-bulk-form"' "$adminHtml"
grep -q 'id="group-list"' "$adminHtml"
for retired_alias in group_bulk backup_keys ai mobiles sessions; do
  retired_status=$(curl -sS -b "$adminCookies" -o /dev/null -w '%{http_code}' "http://127.0.0.1:18765/index.php?view=$retired_alias")
  test "$retired_status" = 404 || { echo "Retired route $retired_alias still reachable" >&2;exit 1; }
done
retired_page_status=$(curl -sS -b "$adminCookies" -o "$adminHtml" -w '%{http_code}' 'http://127.0.0.1:18765/index.php?view=gateway')
test "$retired_page_status" = 404 || { echo 'Retired gateway route still reachable' >&2;exit 1; }
retired_action_status=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
    --data-urlencode "csrf=$CSRF" --data-urlencode 'action=gateway_install' -o "$adminHtml" -w '%{http_code}')
test "$retired_action_status" = 403 || { echo 'Retired gateway action still callable' >&2;exit 1; }
python3 -c 'import json,sys; j=json.load(open(sys.argv[1]));assert not j["ok"],j' "$adminHtml"
# Current combined views render; retained package read-only access stays compatible.
packageRedirect=$(curl -sS -b "$adminCookies" -o /dev/null -w '%{http_code} %{redirect_url}' 'http://127.0.0.1:18765/index.php?view=packages')
[[ "$packageRedirect" == 302*releases* ]] || { echo 'Legacy package owner view did not redirect' >&2; exit 1; }
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=cloud_features' -o "$adminHtml"
grep -q '客户端能力与 AI' "$adminHtml"
grep -q '服务端 AI 中转' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases' -o "$adminHtml"
grep -q '操作包管理中心' "$adminHtml"
grep -q 'data-ajax="package_publish"' "$adminHtml"
grep -q 'id="scrcpy-download-settings"' "$adminHtml"
grep -q 'name="download_url"' "$adminHtml"
grep -q 'api/phonehub.php?action=scrcpy_download' "$adminHtml"
grep -q 'id="main-program-download-settings"' "$adminHtml"
grep -q 'data-ajax="main_program_url_save"' "$adminHtml"
grep -q 'api/phonehub.php?action=main_program_download' "$adminHtml"
# Changing the address updates the next server GET and its ETag;
# clients already caching a response may retain it for at most 300 seconds.
scrcpyBeforeHeaders=$(mktemp);scrcpyAfterHeaders=$(mktemp);scrcpyBody=$(mktemp)
curl -fsS -D "$scrcpyBeforeHeaders" 'http://127.0.0.1:18765/api/phonehub.php?action=scrcpy_download' -o "$scrcpyBody"
scrcpyBeforeEtag=$(awk 'tolower($1)=="etag:" {gsub(/\\r/,"",$2);print $2}' "$scrcpyBeforeHeaders")
scrcpyChanged=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=scrcpy_url_save' \
  --data-urlencode 'download_url=https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.2.zip')
TEST_RESPONSE="$scrcpyChanged" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -D "$scrcpyAfterHeaders" -H "If-None-Match: $scrcpyBeforeEtag" 'http://127.0.0.1:18765/api/phonehub.php?action=scrcpy_download' -o "$scrcpyBody"
TEST_BODY="$scrcpyBody" python3 -c 'import os,json;j=json.load(open(os.environ["TEST_BODY"]));assert j["download_url"]=="https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.2.zip",j'
scrcpyAfterEtag=$(awk 'tolower($1)=="etag:" {gsub(/\\r/,"",$2);print $2}' "$scrcpyAfterHeaders")
test "$scrcpyBeforeEtag" != "$scrcpyAfterEtag"
for badUrl in 'http://down.tmd.pet/a.zip' 'https://127.0.0.1/a.zip' 'https://example.com/a.exe' 'https://user:secret@example.com/a.zip'; do
  invalidScrcpy=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
    --data-urlencode "csrf=$CSRF" --data-urlencode 'action=scrcpy_url_save' --data-urlencode "download_url=$badUrl")
  TEST_RESPONSE="$invalidScrcpy" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
done
scrcpyRestored=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=scrcpy_url_save' \
  --data-urlencode 'download_url=https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')
TEST_RESPONSE="$scrcpyRestored" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
rm -f "$scrcpyBeforeHeaders" "$scrcpyAfterHeaders" "$scrcpyBody"
# Main program and scrcpy are independent settings, including cache validators.
mainFirstHeaders=$(mktemp);mainNextHeaders=$(mktemp);mainResponse=$(mktemp)
curl -fsS -D "$mainFirstHeaders" 'http://127.0.0.1:18765/api/phonehub.php?action=main_program_download' -o "$mainResponse"
mainFirstEtag=$(awk 'tolower($1)=="etag:" {gsub(/\r/,"",$2);print $2}' "$mainFirstHeaders")
mainSaved=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=main_program_url_save' \
  --data-urlencode 'download_url=https://example.com/PhoneHub-v2.0.0.exe')
TEST_RESPONSE="$mainSaved" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -D "$mainNextHeaders" -H "If-None-Match: $mainFirstEtag" \
  'http://127.0.0.1:18765/api/phonehub.php?action=main_program_download' -o "$mainResponse"
TEST_BODY="$mainResponse" python3 -c 'import os,json;j=json.load(open(os.environ["TEST_BODY"]));assert j["download_url"]=="https://example.com/PhoneHub-v2.0.0.exe",j'
mainNextEtag=$(awk 'tolower($1)=="etag:" {gsub(/\r/,"",$2);print $2}' "$mainNextHeaders")
test "$mainFirstEtag" != "$mainNextEtag"
curl -fsS 'http://127.0.0.1:18765/api/phonehub.php?action=scrcpy_download' -o "$mainResponse"
TEST_BODY="$mainResponse" python3 -c 'import os,json;j=json.load(open(os.environ["TEST_BODY"]));assert j["download_url"]=="https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip",j'
invalidMain=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=main_program_url_save' \
  --data-urlencode 'download_url=http://localhost/PhoneHub.zip')
TEST_RESPONSE="$invalidMain" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
restoredMain=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=main_program_url_save' \
  --data-urlencode 'download_url=https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')
TEST_RESPONSE="$restoredMain" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
rm -f "$mainFirstHeaders" "$mainNextHeaders" "$mainResponse"
# Keep the package summary and history in separate non-overlapping layout sections.
grep -q 'class="table-scroll package-summary-table"' "$adminHtml"
grep -q 'class="card-head package-subsection-head package-history-head"' "$adminHtml"
grep -q 'class="table-scroll package-history-table"' "$adminHtml"
grep -q 'package-summary-table' assets/app.css
# Owner uploads encrypted JSON (not a ZIP) without exposing the 32-byte key.
operationFixture=$(mktemp)
invalidFixture=$(mktemp)
python3 - "$operationFixture" <<'PY'
import base64,json,os,sys
b=lambda data:base64.b64encode(data).decode('ascii')
payload={
  'package_id':'douyin','version':2,
  'envelope':{
    'manifest':b(b'{"format":1,"platform":"douyin","version":2}'),
    'signature':b(os.urandom(64)),'nonce':b(os.urandom(24)),
    'ciphertext':b(os.urandom(96))
  },
  'content_key':b(os.urandom(32))
}
open(sys.argv[1],'w').write(json.dumps(payload))
PY
printf '{"envelope":"not-an-object","content_key":"unsafe"}' > "$invalidFixture"
operationCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --form "csrf=$CSRF" --form 'action=package_publish' \
  --form 'package_id=douyin' --form 'version=2' \
  --form "file=@$operationFixture;filename=ci-encrypted.json;type=application/json")
export TEST_RESPONSE="$operationCreated"
operationId=$(python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["package_id"]=="douyin" and j["version"]==2 and j["id"]>0 and "content_key" not in str(j) and "envelope" not in j,j;print(j["id"])')
operationDuplicate=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --form "csrf=$CSRF" --form 'action=package_publish' \
  --form 'package_id=douyin' --form 'version=2' \
  --form "file=@$operationFixture;filename=ci-encrypted.json;type=application/json")
TEST_RESPONSE="$operationDuplicate" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "已存在" in j["error"],j'
operationBad=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --form "csrf=$CSRF" --form 'action=package_publish' \
  --form 'package_id=douyin' --form 'version=3' \
  --form "file=@$invalidFixture;filename=broken.json;type=application/json")
TEST_RESPONSE="$operationBad" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
rm -f "$operationFixture" "$invalidFixture"
operationDisabled=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=package_toggle' \
  --data-urlencode "id=$operationId")
TEST_RESPONSE="$operationDisabled" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["enabled"]==0,j'
operationEnabled=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=package_toggle' \
  --data-urlencode "id=$operationId")
TEST_RESPONSE="$operationEnabled" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["enabled"]==1,j'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases' -o "$adminHtml"
grep -q 'v2' "$adminHtml"
grep -q '停用' "$adminHtml"
php -r '
require "app/core.php";
$insert=db()->prepare("INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?,?,1)");
for($i=1001;$i<=1055;$i++)$insert->execute(["ci-history",$i,"{}","ci-placeholder"]);
'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases&pkg_q=ci-history&pkg_page=1' -o "$adminHtml"
grep -q '共 55 个版本' "$adminHtml"
grep -q '第 1 / 6 页' "$adminHtml"
grep -q '版本总数' "$adminHtml"
grep -q 'v1055' "$adminHtml"
if grep -q 'v1045' "$adminHtml"; then echo 'package history exceeds ten rows' >&2; exit 1; fi
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases&pkg_q=ci-history&pkg_page=6' -o "$adminHtml"
grep -q '第 6 / 6 页' "$adminHtml"
grep -q 'v1001' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases&release_q=ci-nonexistent-release' -o "$adminHtml"
grep -q '0 个版本' "$adminHtml"
grep -q '没有符合条件的发布版本' "$adminHtml"
if grep -q 'name="content_key"\|name="envelope"' "$adminHtml"; then
  echo 'Encrypted secrets must not be editable or visible in admin HTML' >&2; exit 1
fi
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=releases&download_q=ci-nonexistent-download' -o "$adminHtml"
grep -q '没有符合条件的下载记录' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices' -o "$adminHtml"
if grep -q '<th>IMEI</th>\|<th>手机号</th>\|name="phone_number"\|name="imei"\|data-action="device-reveal"' "$adminHtml"; then
  echo 'Sensitive device controls were not removed' >&2; exit 1
fi

runtimeJson=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=update_diagnostics")
TEST_RESPONSE="$runtimeJson" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and isinstance(j.get("checks"),list) and isinstance(j.get("summary"),dict),j'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q '运行环境自检' "$adminHtml"
if grep -q '复制故障报告' "$adminHtml"; then echo 'legacy diagnostic link is still present' >&2; exit 1; fi
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=diagnostics' -o "$adminHtml"
if grep -q '<h1>故障诊断</h1>' "$adminHtml"; then echo 'diagnostic page is still available' >&2; exit 1; fi
removedReport=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=diagnostic_report")
TEST_RESPONSE="$removedReport" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"],j'
planCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "username=ci_open_plan_user" --data-urlencode "opening_plan=personal" \
  --data-urlencode "device_limit=99" --data-urlencode "mobile_limit=999" \
  --data-urlencode "enabled=on" --data-urlencode "entitlements[]=douyin")
TEST_RESPONSE="$planCreated" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["id"]>0 and len(j["password"])>=12,j'
PLAN_ID=$(TEST_RESPONSE="$planCreated" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["id"])')
CREATION_PASSWORD=$(TEST_RESPONSE="$planCreated" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["password"])')
PLAN_ID="$PLAN_ID" CREATION_PASSWORD="$CREATION_PASSWORD" php -r '
require "app/core.php";
$row=sql("SELECT source,actor_name,changes_json FROM phonehub_account_change_events WHERE user_id=? ORDER BY id",[(int)getenv("PLAN_ID")])->fetchAll();
if(count($row)!==1 || $row[0]["source"]!=="create" || $row[0]["actor_name"]!=="ci_ai_owner")exit(11);
$changes=json_decode($row[0]["changes_json"],true);
if(($changes["opening_plan_code"]["after"]??null)!=="personal" ||
   ($changes["device_limit"]["after"]??null)!==1 ||
   ($changes["mobile_limit"]["after"]??null)!==1 ||
   ($changes["entitlements"]["after"]??[])!==["douyin"])exit(12);
if(str_contains($row[0]["changes_json"],getenv("CREATION_PASSWORD")) ||
   str_contains($row[0]["changes_json"],"password_hash"))exit(13);
'
# Creation can optionally use a user-chosen initial password; editing still
# cannot mutate passwords. Blank retains the random-password behavior above.
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts' -o "$adminHtml"
grep -q 'id="customer-create-password"' "$adminHtml"
customInitialPassword='Ab12!xyZ9'
chosenCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=account_save' \
 --data-urlencode 'username=ci_custom_password' --data-urlencode 'opening_plan=personal' \
 --data-urlencode 'enabled=on' --data-urlencode 'entitlements[]=douyin' \
 --data-urlencode "password=$customInitialPassword")
TEST_RESPONSE="$chosenCreated" EXPECTED_PASSWORD="$customInitialPassword" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["password"]==os.environ["EXPECTED_PASSWORD"],j'
INITIAL_PASSWORD="$customInitialPassword" php -r '
require "app/core.php";
$hash=sql("SELECT password_hash FROM phonehub_users WHERE username=?",["ci_custom_password"])->fetchColumn();
if(!$hash || $hash===getenv("INITIAL_PASSWORD") || !password_verify(getenv("INITIAL_PASSWORD"),$hash))exit(10);
'
customLogin=$(curl -sS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' \
 --data '{"username":"ci_custom_password","password":"Ab12!xyZ9","device_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}')
TEST_RESPONSE="$customLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["username"]=="ci_custom_password",j'
# Dashboard alerts and exact database-backed 80% quota filters. Fixtures
# are isolated to the ephemeral CI database, never production accounts.
php -r '
require "app/core.php";
$id=(int)sql("SELECT id FROM phonehub_users WHERE username=?",["ci_open_plan_user"])->fetchColumn();
sql("UPDATE phonehub_users SET license_until=DATE_ADD(UTC_TIMESTAMP(),INTERVAL 6 DAY) WHERE id=?",[$id]);
sql("INSERT INTO phonehub_mobile_devices(user_id,phone_id,display_name,enabled,last_seen) VALUES(?,?,?,1,UTC_TIMESTAMP())",
 [$id,str_repeat("e",64),"CI quota alert"]);
'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=dashboard' -o "$adminHtml"
grep -q '到期与名额提醒' "$adminHtml"
grep -q '7 天内到期' "$adminHtml"
grep -q '电脑名额 ≥ 80%' "$adminHtml"
grep -q '手机名额 ≥ 80%' "$adminHtml"
# Every displayed alert must match its destination's independent count.
dashboardCounts=$(php -r '
require "app/core.php";
$filters=["status=enabled&expiry=due7","status=enabled&expiry=due30","status=enabled&expiry=expired",
    "usage=pc80","usage=mobile80","status=enabled&activity=active7",
    "status=enabled&activity=inactive30","status=enabled&activity=never"];
$counts=[];
foreach($filters as $query){
    parse_str($query,$args);
    $filter=phonehub_account_filters($args);
    $from=" FROM phonehub_users u".($filter["needs_meta"]?" LEFT JOIN phonehub_user_meta m ON m.user_id=u.id":"");
    $counts[$query]=(int)sql("SELECT COUNT(*)".$from.$filter["where"],$filter["params"])->fetchColumn();
}
echo json_encode($counts,JSON_THROW_ON_ERROR);
')
DASHBOARD_COUNTS="$dashboardCounts" python3 - "$adminHtml" <<'PY'
import html, json, os, re, sys
from pathlib import Path
expected = json.loads(os.environ["DASHBOARD_COUNTS"])
markup = Path(sys.argv[1]).read_text(encoding="utf-8")
for query, count in expected.items():
    href = html.escape("index.php?view=accounts&" + query, quote=True)
    match = re.search(r'<a\s+class="stat"\s+href="' + re.escape(href) + r'">.*?<strong>(\d+)</strong>.*?</a>', markup, re.S)
    assert match is not None and int(match.group(1)) == count, (query, count, match.group(1) if match else "missing")
PY
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&expiry=due7' -o "$adminHtml"
grep -q 'ci_open_plan_user' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&usage=pc80' -o "$adminHtml"
grep -q 'ci_custom_password' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&usage=mobile80' -o "$adminHtml"
grep -q 'ci_open_plan_user' "$adminHtml"
weakCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=account_save' \
 --data-urlencode 'username=ci_weak_pw' --data-urlencode 'opening_plan=personal' \
 --data-urlencode 'enabled=on' --data-urlencode 'password=12345678')
TEST_RESPONSE="$weakCreated" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "密码长度" in j["error"],j'
php -r 'require "app/core.php";if((int)sql("SELECT COUNT(*) FROM phonehub_users WHERE username=?",["ci_weak_pw"])->fetchColumn()!==0)exit(3);'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->query("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.username=CHAR(99,105,95,111,112,101,110,95,112,108,97,110,95,117,115,101,114)");
$row=$s->fetch(PDO::FETCH_ASSOC);
if (!$row || (int)$row["device_limit"]!==1 || (int)$row["mobile_limit"]!==1 || $row["opening_plan_code"]!=="personal") exit(2);
'
# Role regression: two selectable roles; old viewers never become writers automatically.
globalCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=admin_create' --data-urlencode 'username=ci_global_operator' --data-urlencode 'role=global')
globalPassword=$(TEST_RESPONSE="$globalCreated" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and len(j["password"])>=12,j;print(j["password"])')
normalCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=admin_create' --data-urlencode 'username=ci_normal_operator' --data-urlencode 'role=admin')
normalPassword=$(TEST_RESPONSE="$normalCreated" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and len(j["password"])>=12,j;print(j["password"])')
viewerAttempt=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=admin_create' --data-urlencode 'username=ci_new_viewer_blocked' --data-urlencode 'role=viewer')
TEST_RESPONSE="$viewerAttempt" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'

login_operator() {
  local username="$1" password="$2" cookie="$3" html="$4"
  curl -fsS -c "$cookie" 'http://127.0.0.1:18765/index.php' -o "$html"
  local operator_csrf
  operator_csrf=$(python3 -c 'import re,sys;s=open(sys.argv[1]).read();m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",s);assert m;print(m.group(1))' "$html")
  local login_result
  login_result=$(curl -sS -b "$cookie" -c "$cookie" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$operator_csrf" --data-urlencode 'action=login' --data-urlencode "username=$username" --data-urlencode "password=$password")
  TEST_RESPONSE="$login_result" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
  printf '%s' "$operator_csrf"
}
globalCookies=$(mktemp);globalHtml=$(mktemp)
globalCsrf=$(login_operator ci_global_operator "$globalPassword" "$globalCookies" "$globalHtml")
normalCookies=$(mktemp);normalHtml=$(mktemp)
normalCsrf=$(login_operator ci_normal_operator "$normalPassword" "$normalCookies" "$normalHtml")
for page in releases cloud_features admins audit update groups performance; do
  status=$(curl -sS -b "$globalCookies" -o "$globalHtml" -w '%{http_code}' "http://127.0.0.1:18765/index.php?view=$page")
  test "$status" = 200 || { echo "global GET denied $page ($status)" >&2; exit 1; }
done
# Global administrators can edit the public URL; ordinary administrators cannot.
globalMain=$(curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=main_program_url_save' --data-urlencode 'download_url=https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')
TEST_RESPONSE="$globalMain" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
globalScrcpy=$(curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=scrcpy_url_save' --data-urlencode 'download_url=https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')
TEST_RESPONSE="$globalScrcpy" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
# Sensitive owner functions must remain inaccessible even to global admins.
for action in admin_create admin_role_change backup_key_generate update_apply signing_generate automation_token_create automation_token_revoke automation_token_rotate automation_release_approve automation_release_reject release_delete release_cleanup_preview release_cleanup_apply github_cleanup_save github_cleanup_remove github_cleanup_preview github_cleanup_status github_cleanup_apply github_cleanup_auto history_cleanup_schedule logs_purge; do
  status=$(curl -sS -b "$globalCookies" -o "$globalHtml" -w '%{http_code}' -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode "action=$action")
  test "$status" = 403 || { echo "global POST allowed $action ($status)" >&2; exit 1; }
done
for page in accounts devices plans client_logs; do
  status=$(curl -sS -b "$normalCookies" -o "$normalHtml" -w '%{http_code}' "http://127.0.0.1:18765/index.php?view=$page")
  test "$status" = 200 || { echo "ordinary GET denied $page ($status)" >&2; exit 1; }
done
for page in group_bulk backup_keys ai mobiles sessions gateway; do
  status=$(curl -sS -b "$normalCookies" -o "$normalHtml" -w '%{http_code}' "http://127.0.0.1:18765/index.php?view=$page")
  test "$status" = 404 || { echo "ordinary retired route $page returned $status" >&2; exit 1; }
done
for page in dashboard groups packages releases cloud_features update admins audit performance account_history; do
  status=$(curl -sS -b "$normalCookies" -o "$normalHtml" -w '%{http_code}' "http://127.0.0.1:18765/index.php?view=$page")
  test "$status" = 403 || { echo "ordinary GET allowed $page ($status)" >&2; exit 1; }
done
ordinaryExport=$(curl -sS -b "$normalCookies" -o "$normalHtml" -w '%{http_code}'  'http://127.0.0.1:18765/index.php?view=account_history&user_id=1&export=csv')
test "$ordinaryExport" = 403
for action in account_delete account_bulk announcement_delete feedback_delete group_rename group_create group_bulk_preview group_bulk_job_status group_bulk_job_step group_bulk_job_cancel release_publish release_toggle package_publish package_toggle logs_purge release_delete release_cleanup_preview release_cleanup_apply scrcpy_url_save main_program_url_save history_cleanup_preview history_cleanup_apply history_cleanup_all admin_create backup_key_generate update_apply cloud_features_save; do
  status=$(curl -sS -b "$normalCookies" -o "$normalHtml" -w '%{http_code}' -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$normalCsrf" --data-urlencode "action=$action")
  test "$status" = 403 || { echo "ordinary POST allowed $action ($status)" >&2; exit 1; }
done
normalPlan=$(curl -sS -b "$normalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$normalCsrf" --data-urlencode 'action=plan_save' --data-urlencode 'name=CI Normal Plan' --data-urlencode 'device_limit=2' --data-urlencode 'mobile_limit=3' --data-urlencode 'sort_order=8')
TEST_RESPONSE="$normalPlan" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["id"]>0,j'
normalProtected=$(curl -sS -b "$normalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$normalCsrf" --data-urlencode 'action=account_save' --data-urlencode 'username=ci_forbidden_entitlement' --data-urlencode 'opening_plan=personal' --data-urlencode 'entitlements[]=mcp')
TEST_RESPONSE="$normalProtected" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "全局管理员" in j["error"],j'
# Customer deletion and group rename preserve historical rows and relationships.
fixtureGroup=$(php -r 'require "app/core.php";sql("INSERT INTO phonehub_groups(name) VALUES(?)",["CI deletion group"]);echo db()->lastInsertId();')
fixtureOtherGroup=$(php -r 'require "app/core.php";sql("INSERT INTO phonehub_groups(name) VALUES(?)",["CI existing group"]);echo db()->lastInsertId();')
fixtureUser=$(FIXTURE_GROUP="$fixtureGroup" php -r 'require "app/core.php";sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,entitlements) VALUES(?,?,1,2,?)",["ci_delete_customer",password_hash_safe("CI-delete-pass-123"),"[]"]);$id=db()->lastInsertId();sql("INSERT INTO phonehub_user_meta(user_id,group_id,mobile_limit) VALUES(?,?,1)",[$id,(int)getenv("FIXTURE_GROUP")]);sql("INSERT INTO phonehub_mobile_devices(user_id,phone_id,enabled) VALUES(?,?,1)",[$id,str_repeat("c",64)]);sql("INSERT INTO phonehub_package_downloads(user_id,package_id,device_id) VALUES(?,?,?)",[$id,"douyin",str_repeat("b",64)]);sql("INSERT INTO phonehub_feedback(user_id,username,content) VALUES(?,?,?)",[$id,"ci_delete_customer","CI retained feedback"]);echo $id;')
fixtureLogin=$(curl -fsS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' -d '{"username":"ci_delete_customer","password":"CI-delete-pass-123","device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}')
fixtureToken=$(TEST_RESPONSE="$fixtureLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["token"])')
renameDuplicate=$(curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=group_rename' --data-urlencode "id=$fixtureGroup" --data-urlencode 'name=CI existing group')
TEST_RESPONSE="$renameDuplicate" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
renameResult=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=group_rename' --data-urlencode "id=$fixtureGroup" --data-urlencode 'name=CI renamed group')
TEST_RESPONSE="$renameResult" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
FIXTURE_GROUP="$fixtureGroup" FIXTURE_USER="$fixtureUser" php -r 'require "app/core.php";$g=sql("SELECT g.id,g.name FROM phonehub_user_meta m JOIN phonehub_groups g ON g.id=m.group_id WHERE m.user_id=?",[(int)getenv("FIXTURE_USER")])->fetch();if(!$g || (int)$g["id"]!==(int)getenv("FIXTURE_GROUP") || $g["name"]!=="CI renamed group")exit(1);'
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_delete_customer' -o "$globalHtml"
grep -q 'data-action="delete-account"' "$globalHtml"
curl -fsS -b "$normalCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_delete_customer' -o "$normalHtml"
if grep -q 'data-action="delete-account"' "$normalHtml"; then echo 'ordinary admin sees delete button' >&2;exit 1;fi
FIXTURE_USER="$fixtureUser" php -r 'require "app/core.php";$id=(int)getenv("FIXTURE_USER");$hash=hash("sha256","ci-delete-legacy");sql("UPDATE phonehub_mobile_devices SET imei_hash=? WHERE user_id=?",[$hash,$id]);sql("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by) VALUES(?,?,?,1,0)",["imei_hash",$hash,"CI delete legacy"]);sql("INSERT INTO phonehub_client_logs(user_id,device_id,level,event,message) VALUES(?,?,?,?,?)",[$id,str_repeat("b",64),"error","ci_deleted_log","CI retained log"]);'
# Explicit selection, confirmation and authorization via the admin HTTP entry point.
bulkPost() {
  curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_bulk' --data-urlencode "ids[]=$fixtureUser" "$@"
}
peer=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_save' --data-urlencode 'username=ci_bulk_peer' --data-urlencode 'opening_plan=personal' --data-urlencode 'enabled=1' --data-urlencode "group_id=$fixtureGroup" --data-urlencode 'password=CI-peer-pass-123')
peerId=$(TEST_RESPONSE="$peer" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["id"])')
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_delete_customer' -o "$globalHtml"
grep -q 'id="customer-bulk-form"' "$globalHtml"
grep -q 'data-account-select-all' "$globalHtml"
grep -q 'class="account-more"' "$globalHtml"
curl -fsS -b "$normalCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_delete_customer' -o "$normalHtml"
if grep -q 'id="customer-bulk-form"' "$normalHtml"; then exit 1;fi
bulkMissing=$(bulkPost --data-urlencode 'operation=disable')
TEST_RESPONSE="$bulkMissing" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
bulkBad=$(bulkPost --data-urlencode 'operation=disable' --data-urlencode 'confirmed=1' --data-urlencode 'ids[]=999999999')
TEST_RESPONSE="$bulkBad" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
bulkMove=$(bulkPost --data-urlencode "ids[]=$peerId" --data-urlencode 'operation=move' --data-urlencode 'confirmed=1' --data-urlencode "group_id=$fixtureOtherGroup")
TEST_RESPONSE="$bulkMove" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==2,j'
FIXTURE_USER="$fixtureUser" FIXTURE_OTHER="$fixtureOtherGroup" php -r 'require "app/core.php";$m=sql("SELECT group_id,mobile_limit FROM phonehub_user_meta WHERE user_id=?",[(int)getenv("FIXTURE_USER")])->fetch();if((int)$m["group_id"]!==(int)getenv("FIXTURE_OTHER") || (int)$m["mobile_limit"]!==1)exit(1);'
bulkDisable=$(bulkPost --data-urlencode "ids[]=$peerId" --data-urlencode 'operation=disable' --data-urlencode 'confirmed=1')
TEST_RESPONSE="$bulkDisable" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==2 and j["revoked_sessions"]==1,j'
oldBulkSession=$(curl -sS -o /dev/null -w '%{http_code}' -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=session' -H 'Content-Type: application/json' -H "Authorization: Bearer $fixtureToken" -d '{"device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}')
test "$oldBulkSession" = 401
bulkEnable=$(bulkPost --data-urlencode "ids[]=$peerId" --data-urlencode 'operation=enable' --data-urlencode 'confirmed=1')
TEST_RESPONSE="$bulkEnable" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==2,j'
bulkRestore=$(bulkPost --data-urlencode 'operation=move' --data-urlencode 'confirmed=1' --data-urlencode "group_id=$fixtureGroup")
TEST_RESPONSE="$bulkRestore" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
fixtureLogin=$(curl -fsS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' -d '{"username":"ci_delete_customer","password":"CI-delete-pass-123","device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}')
fixtureToken=$(TEST_RESPONSE="$fixtureLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["token"])')
peerLogin=$(curl -fsS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' -d '{"username":"ci_bulk_peer","password":"CI-peer-pass-123","device_id":"9e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d21"}')
peerToken=$(TEST_RESPONSE="$peerLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["token"])')
wrongDelete=$(curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_delete' --data-urlencode "id=$fixtureUser" --data-urlencode 'confirm_username=wrong')
TEST_RESPONSE="$wrongDelete" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
deleteResult=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_delete' --data-urlencode "id=$fixtureUser" --data-urlencode 'confirm_username=ci_delete_customer')
TEST_RESPONSE="$deleteResult" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["revoked_sessions"]==1 and j["removed_mobiles"]==1,j'
deletedSession=$(curl -sS -o /dev/null -w '%{http_code}' -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=session' -H 'Content-Type: application/json' -H "Authorization: Bearer $fixtureToken" -d '{"device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}')
test "$deletedSession" = 401
curl -fsS -b "$globalCookies" "http://127.0.0.1:18765/index.php?view=account_history&user_id=$fixtureUser" -o "$globalHtml"
grep -q '客户已删除' "$globalHtml"
curl -fsS -b "$globalCookies" "http://127.0.0.1:18765/index.php?view=account_history&user_id=$fixtureUser&export=csv" -o "$globalHtml"
grep -q '客户已删除' "$globalHtml"
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=client_logs&search_by=username&q=ci_delete_customer' -o "$globalHtml"
grep -q 'CI retained log' "$globalHtml"
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=account_history&q=ci_delete_customer' -o "$globalHtml"
grep -q 'ci_delete_customer' "$globalHtml"
# A new client account must still be unable to bind the formerly banned phone.
peerBind=$(curl -sS -o "$globalHtml" -w '%{http_code}' -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=mobile_bind' -H 'Content-Type: application/json' -H "Authorization: Bearer $peerToken" -d '{"device_id":"9e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d21","phone_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}')
test "$peerBind" = 403
python3 -c 'import sys,json;j=json.load(open(sys.argv[1]));assert j["error_code"]=="DEVICE_BLACKLISTED",j' "$globalHtml"
curl -fsS -b "$globalCookies" "http://127.0.0.1:18765/index.php?view=client_logs&user_id=$fixtureUser" -o "$globalHtml"
grep -q 'CI retained log' "$globalHtml"
FIXTURE_USER="$fixtureUser" php -r 'require "app/core.php";require "app/mobile.php";if(!mobile_blacklist_match(db(),str_repeat("c",64),null))exit(1);sql("DELETE FROM phonehub_mobile_blacklist WHERE identifier_hash IN (?,?)",[str_repeat("c",64),hash("sha256","ci-delete-legacy")]);sql("DELETE FROM phonehub_client_logs WHERE user_id=?",[(int)getenv("FIXTURE_USER")]);'
# A group-only announcement must remain group-only after the last target is removed.
fixtureAnnouncement=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI group removal' --data-urlencode 'content=Group only' --data-urlencode 'scope=group' --data-urlencode "group_ids[]=$fixtureGroup" --data-urlencode "group_ids[]=$fixtureOtherGroup" --data-urlencode 'enabled=1')
fixtureAnnouncementId=$(TEST_RESPONSE="$fixtureAnnouncement" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["id"])')
for group in "$fixtureGroup" "$fixtureOtherGroup"; do
  if [ "$group" = "$fixtureOtherGroup" ]; then
    movedPeer=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_bulk' --data-urlencode "ids[]=$peerId" --data-urlencode 'operation=move' --data-urlencode 'group_id=0' --data-urlencode 'confirmed=1')
    TEST_RESPONSE="$movedPeer" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
  fi
  result=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=group_delete' --data-urlencode "id=$group")
  TEST_RESPONSE="$result" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
  FIXTURE_A="$fixtureAnnouncementId" FIXTURE_G="$group" FIXTURE_OTHER="$fixtureOtherGroup" php -r 'require "app/core.php";$id=(int)getenv("FIXTURE_A");$a=sql("SELECT scope,enabled,group_id FROM phonehub_announcements WHERE id=?",[$id])->fetch();if($a["scope"]!=="group")exit(1);if(getenv("FIXTURE_G")===getenv("FIXTURE_OTHER")){if((int)$a["enabled"]!==0 || $a["group_id"]!==null)exit(2);}else{if((int)$a["enabled"]!==1 || (int)$a["group_id"]!==(int)getenv("FIXTURE_OTHER"))exit(3);}if((int)sql("SELECT COUNT(*) FROM phonehub_announcement_groups WHERE group_id=?",[(int)getenv("FIXTURE_G")])->fetchColumn())exit(4);'
  visible=$(curl -fsS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=announcements' -H 'Content-Type: application/json' -H "Authorization: Bearer $peerToken" -d '{"device_id":"9e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d219e5f3d21"}')
  TEST_RESPONSE="$visible" GROUP="$group" OTHER="$fixtureOtherGroup" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and any(x["title"]=="CI group removal" for x in j["announcements"])==(os.environ["GROUP"]!=os.environ["OTHER"]),j'
done
peerDeleted=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=account_delete' --data-urlencode "id=$peerId" --data-urlencode 'confirm_username=ci_bulk_peer')
TEST_RESPONSE="$peerDeleted" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
FIXTURE_A="$fixtureAnnouncementId" php -r 'require "app/core.php";sql("DELETE FROM phonehub_announcements WHERE id=?",[(int)getenv("FIXTURE_A")]);'
FIXTURE_GROUP="$fixtureGroup" FIXTURE_OTHER_GROUP="$fixtureOtherGroup" FIXTURE_USER="$fixtureUser" php -r 'require "app/core.php";$id=(int)getenv("FIXTURE_USER");if(sql("SELECT id FROM phonehub_users WHERE id=?",[$id])->fetch())exit(1);foreach(["phonehub_sessions","phonehub_mobile_devices","phonehub_user_meta"] as $t)if((int)sql("SELECT COUNT(*) FROM ".$t." WHERE user_id=?",[$id])->fetchColumn())exit(2);foreach(["phonehub_package_downloads","phonehub_feedback"] as $t)if((int)sql("SELECT COUNT(*) FROM ".$t." WHERE user_id=?",[$id])->fetchColumn()!==1)exit(3);if(!(int)sql("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action=? AND target=?",["account_delete","id=".$id." username=ci_delete_customer"])->fetchColumn())exit(4);sql("DELETE FROM phonehub_feedback WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_package_downloads WHERE user_id=?",[$id]);sql("DELETE FROM phonehub_groups WHERE id IN (?,?)",[(int)getenv("FIXTURE_GROUP"),(int)getenv("FIXTURE_OTHER_GROUP")]);'
# Stopped-only announcement deletion, explicit feedback deletion and preview-bound cleanup.
managePost() {
  curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" "$@"
}
activeAnnouncement=$(managePost --data-urlencode 'action=announcement_save' --data-urlencode 'title=CI management active' --data-urlencode 'content=CI test' --data-urlencode 'scope=global' --data-urlencode 'enabled=1')
activeId=$(TEST_RESPONSE="$activeAnnouncement" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;print(j["id"])')
badDelete=$(managePost --data-urlencode 'action=announcement_delete' --data-urlencode "id=$activeId" --data-urlencode 'confirmed=1')
TEST_RESPONSE="$badDelete" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
managePost --data-urlencode 'action=announcement_toggle' --data-urlencode "id=$activeId" --data-urlencode 'enabled=0' >/dev/null
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=communications' -o "$globalHtml"
if grep -q 'CI management active' "$globalHtml"; then exit 1;fi
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=communications&announcement_status=all&announcement_q=CI%20management' -o "$globalHtml"
grep -q 'CI management active' "$globalHtml"
grep -q 'data-action="delete-announcement"' "$globalHtml"
badDelete=$(managePost --data-urlencode 'action=announcement_delete' --data-urlencode "id=$activeId")
TEST_RESPONSE="$badDelete" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
goodDelete=$(managePost --data-urlencode 'action=announcement_delete' --data-urlencode "id=$activeId" --data-urlencode 'confirmed=1')
TEST_RESPONSE="$goodDelete" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
cleanupIds=$(php -r 'require "app/core.php";$ids=[];foreach([["CI old feedback 1","2020-01-01 00:00:00"],["CI old feedback 2","2020-01-02 00:00:00"],["CI pending feedback",null],["CI recent feedback",gmdate("Y-m-d H:i:s")]] as [$msg,$handled]) {sql("INSERT INTO phonehub_feedback(user_id,username,content,created_at,handled_at) VALUES(NULL,?,?,?,?)",["ci-cleanup",$msg,"2020-01-01 00:00:00",$handled]);$ids[]=db()->lastInsertId();}echo implode(" ",$ids);')
read -r old1 old2 pending recent <<< "$cleanupIds"
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=communications&tab=feedback&q=ci-cleanup' -o "$globalHtml"
grep -q 'data-action="delete-feedback"' "$globalHtml"
curl -fsS -b "$globalCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$globalHtml"
grep -q 'value="handled_feedback"' "$globalHtml"
badFeedback=$(managePost --data-urlencode 'action=feedback_delete' --data-urlencode "id=$pending")
TEST_RESPONSE="$badFeedback" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
previewFeedback() {
  managePost --data-urlencode 'action=history_cleanup_preview' --data-urlencode 'kind=handled_feedback' --data-urlencode 'days=30'
}
applyFeedback() {
  local preview="$1"
  local p_at p_count p_token
  p_at=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_at"])')
  p_count=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_count"])')
  p_token=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_token"])')
  managePost --data-urlencode 'action=history_cleanup_apply' --data-urlencode 'kind=handled_feedback' --data-urlencode 'days=30' --data-urlencode "preview_at=$p_at" --data-urlencode "preview_count=$p_count" --data-urlencode "preview_token=$p_token"
}
preview=$(previewFeedback)
TEST_RESPONSE="$preview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["eligible"]==2,j'
reopened=$(managePost --data-urlencode 'action=feedback_reopen' --data-urlencode "id=$old1")
TEST_RESPONSE="$reopened" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
stale=$(applyFeedback "$preview")
TEST_RESPONSE="$stale" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
preview=$(previewFeedback)
TEST_RESPONSE="$preview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["eligible"]==1,j'
applied=$(applyFeedback "$preview")
TEST_RESPONSE="$applied" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["removed"]==1,j'
goodFeedback=$(managePost --data-urlencode 'action=feedback_delete' --data-urlencode "id=$pending" --data-urlencode 'confirmed=1')
TEST_RESPONSE="$goodFeedback" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
OLD1="$old1" OLD2="$old2" PENDING="$pending" RECENT="$recent" php -r 'require "app/core.php";foreach(["OLD1","RECENT"] as $k)if(!sql("SELECT id FROM phonehub_feedback WHERE id=?",[(int)getenv($k)])->fetch())exit(1);foreach(["OLD2","PENDING"] as $k)if(sql("SELECT id FROM phonehub_feedback WHERE id=?",[(int)getenv($k)])->fetch())exit(2);sql("DELETE FROM phonehub_feedback WHERE id IN (?,?)",[(int)getenv("OLD1"),(int)getenv("RECENT")]);'
# Legacy viewers may be reassigned by the protected owner, with session invalidation.
php -r 'require "app/core.php"; db()->prepare("INSERT INTO phonehub_admins(username,password_hash,role,enabled) VALUES(?,?,?,1)")->execute(["ci_legacy_viewer",password_hash("ci-viewer-test-123456",PASSWORD_BCRYPT),"viewer"]);'
viewerCookies=$(mktemp);viewerHtml=$(mktemp)
viewerCsrf=$(login_operator ci_legacy_viewer ci-viewer-test-123456 "$viewerCookies" "$viewerHtml")
curl -fsS -b "$viewerCookies" 'http://127.0.0.1:18765/index.php?view=packages' -o "$viewerHtml"
grep -q '操作包管理中心' "$viewerHtml"
grep -q 'aria-current="page" href="?view=packages"' "$viewerHtml"
if grep -q 'href="?view=releases"' "$viewerHtml"; then echo "Legacy viewer received release administration link" >&2;exit 1; fi
grep -q 'name="view" value="packages"' "$viewerHtml"
curl -fsS -b "$viewerCookies" 'http://127.0.0.1:18765/index.php?view=packages&pkg_q=ci-history&pkg_page=1' -o "$viewerHtml"
grep -q 'view=packages&amp;pkg_q=ci-history&amp;pkg_page=2#legacy-operation-packages' "$viewerHtml"
grep -q 'v1055' "$viewerHtml"
curl -fsS -b "$viewerCookies" 'http://127.0.0.1:18765/index.php?view=packages&pkg_q=ci-history&pkg_page=6' -o "$viewerHtml"
grep -q 'v1001' "$viewerHtml"
if grep -q 'data-ajax="package_publish"\|data-action="package-toggle"' "$viewerHtml"; then echo 'Read-only package page exposed write controls' >&2;exit 1; fi
status=$(curl -sS -b "$viewerCookies" -o "$viewerHtml" -w '%{http_code}' -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$viewerCsrf" --data-urlencode 'action=plan_save')
test "$status" = 403 || { echo "Legacy viewer can write plan" >&2;exit 1; }
viewerId=$(php -r 'require "app/core.php"; $s=db()->prepare("SELECT id FROM phonehub_admins WHERE username=?");$s->execute(["ci_legacy_viewer"]);echo $s->fetchColumn();')
changed=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=admin_role_change' --data-urlencode "id=$viewerId" --data-urlencode 'role=admin')
TEST_RESPONSE="$changed" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -b "$viewerCookies" 'http://127.0.0.1:18765/index.php?view=plans' -o "$viewerHtml"
if grep -q '新增套餐' "$viewerHtml"; then echo "Old viewer session survived privilege change" >&2;exit 1; fi
rm -f "$globalCookies" "$globalHtml" "$normalCookies" "$normalHtml" "$viewerCookies" "$viewerHtml"
# Owner-managed templates apply only to newly created accounts; edits and
# deactivations must not retroactively alter existing authorizations.
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=plans' -o "$adminHtml"
grep -q '套餐管理' "$adminHtml"
newPlan=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=plan_save" \
  --data-urlencode "name=CI Enterprise" --data-urlencode "device_limit=7" \
  --data-urlencode "mobile_limit=11" --data-urlencode "sort_order=90")
planId=$(TEST_RESPONSE="$newPlan" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j; print(j["id"])')
planCode=$(PLAN_ID="$planId" php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT plan_code FROM phonehub_plan_templates WHERE id=?");
$s->execute([(int)getenv("PLAN_ID")]);echo $s->fetchColumn();
')
newAccount=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "username=ci_dynamic_plan_user" --data-urlencode "opening_plan=$planCode" \
  --data-urlencode "device_limit=99" --data-urlencode "mobile_limit=999" \
  --data-urlencode "enabled=on")
TEST_RESPONSE="$newAccount" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["id"]>0,j'
planEdited=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=plan_save" \
  --data-urlencode "id=$planId" --data-urlencode "name=CI Enterprise Renamed" \
  --data-urlencode "device_limit=12" --data-urlencode "mobile_limit=19" --data-urlencode "sort_order=91")
TEST_RESPONSE="$planEdited" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
PLAN_CODE="$planCode" php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.username=?");
$s->execute(["ci_dynamic_plan_user"]);$row=$s->fetch(PDO::FETCH_ASSOC);
if(!$row || (int)$row["device_limit"]!==7 || (int)$row["mobile_limit"]!==11 || $row["opening_plan_code"]!==getenv("PLAN_CODE"))exit(2);
'
planToggle=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=plan_toggle" --data-urlencode "id=$planId")
TEST_RESPONSE="$planToggle" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
disabledPlanAttempt=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "username=ci_disabled_plan_user" --data-urlencode "opening_plan=$planCode")
TEST_RESPONSE="$disabledPlanAttempt" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "套餐" in j["error"],j'
# Filtered customer listing: real server SQL filtering, not a browser-only hide.
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_open_plan_user&plan=personal' -o "$adminHtml"
grep -q 'ci_open_plan_user' "$adminHtml"
grep -q '每页 30 位' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_nonexistent_user' -o "$adminHtml"
grep -q '没有符合条件的客户' "$adminHtml"


# Existing customer plan reassignment: only a changed preset overrides forged quotas.
# The account_save path remains usable for clients that omit opening_plan.
planSwitchId=$(TEST_RESPONSE="$planCreated" python3 -c 'import os,json; print(json.loads(os.environ["TEST_RESPONSE"])["id"])')
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=accounts&q=ci_open_plan_user' -o "$adminHtml"
grep -q 'for="opening-plan">客户套餐</label>' "$adminHtml"
grep -q 'opening_plan_code' "$adminHtml"
switchedAccount=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$planSwitchId" --data-urlencode "username=ci_open_plan_user" \
  --data-urlencode "opening_plan=standard" --data-urlencode "device_limit=99" \
  --data-urlencode "mobile_limit=999" --data-urlencode "enabled=on" \
  --data-urlencode "entitlements[]=douyin")
TEST_RESPONSE="$switchedAccount" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
PLAN_USER_ID="$planSwitchId" php -r '
require "app/core.php";
$events=sql("SELECT actor_name,source,changes_json FROM phonehub_account_change_events
 WHERE user_id=? ORDER BY id DESC LIMIT 1",[(int)getenv("PLAN_USER_ID")])->fetch();
$diff=json_decode((string)$events["changes_json"],true);
if(!$events || $events["source"]!=="update" || $events["actor_name"]!=="ci_ai_owner" ||
   ($diff["opening_plan_code"]["before"]??null)!=="personal" ||
   ($diff["opening_plan_code"]["after"]??null)!=="standard" ||
   ($diff["device_limit"]["before"]??null)!==1 ||
   ($diff["device_limit"]["after"]??null)!==3 ||
   ($diff["mobile_limit"]["before"]??null)!==1 ||
   ($diff["mobile_limit"]["after"]??null)!==5)exit(14);
'
curl -fsS -b "$adminCookies" "http://127.0.0.1:18765/index.php?view=account_history&user_id=$planSwitchId" -o "$adminHtml"
grep -q '客户授权变更明细' "$adminHtml"
grep -q '开户套餐' "$adminHtml"
grep -q 'ci_ai_owner' "$adminHtml"
grep -q '变更明细' "$adminHtml"
grep -q '导出 CSV' "$adminHtml"
historyCsv=$(mktemp);historyCsvHeaders=$(mktemp)
curl -fsS -b "$adminCookies" -D "$historyCsvHeaders"  "http://127.0.0.1:18765/index.php?view=account_history&user_id=$planSwitchId&export=csv" -o "$historyCsv"
grep -qi '^content-type: text/csv' "$historyCsvHeaders"
grep -qi '^cache-control: private, no-store' "$historyCsvHeaders"
grep -q '开户套餐' "$historyCsv"
grep -q 'ci_ai_owner' "$historyCsv"
grep -q 'standard' "$historyCsv"
if grep -q 'Ab12!xyZ9' "$historyCsv"; then
 echo 'CSV leaked password' >&2;exit 1
fi
noCsv=$(curl -sS -b "$adminCookies" -o "$historyCsv" -w '%{http_code}'  'http://127.0.0.1:18765/index.php?view=account_history&user_id=0&export=csv')
test "$noCsv" = 404
rm -f "$historyCsv" "$historyCsvHeaders"
# Stable customer IDs, not usernames or untrusted query strings, bind history.
missingHistory=$(curl -sS -b "$adminCookies" -o "$adminHtml" -w '%{http_code}' 'http://127.0.0.1:18765/index.php?view=account_history&user_id=0')
test "$missingHistory" = 404
PLAN_USER_ID="$planSwitchId" php -r '
$cfg=require "storage/config.php";$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code,u.entitlements FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=?");$s->execute([(int)getenv("PLAN_USER_ID")]);$r=$s->fetch(PDO::FETCH_ASSOC);
if(!$r || (int)$r["device_limit"]!==3 || (int)$r["mobile_limit"]!==5 || $r["opening_plan_code"]!=="standard" || json_decode($r["entitlements"],true)!==["douyin"])exit(2);
$s=$p->prepare("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action=? AND target LIKE ?");$s->execute(["account_plan_change","ci_open_plan_user personal -> standard%"]);if((int)$s->fetchColumn()<1) {
  $rows=$p->query("SELECT action,target FROM phonehub_admin_audit ORDER BY id DESC LIMIT 8")->fetchAll(PDO::FETCH_ASSOC);
  fwrite(STDERR,"Missing expected plan audit: ".json_encode($rows,JSON_UNESCAPED_UNICODE)."\n");
  exit(3);
}
'
# Same-plan saves allow manual quota edits, and legacy edits with the field
# omitted must preserve the current stored plan label.
samePlanEdit=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$planSwitchId" --data-urlencode "username=ci_open_plan_user" \
  --data-urlencode "opening_plan=standard" --data-urlencode "device_limit=4" \
  --data-urlencode "mobile_limit=6" --data-urlencode "enabled=on" \
  --data-urlencode "entitlements[]=douyin")
TEST_RESPONSE="$samePlanEdit" python3 -c 'import os,json; assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
legacyEdit=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$planSwitchId" --data-urlencode "username=ci_open_plan_user" \
  --data-urlencode "device_limit=4" --data-urlencode "mobile_limit=6" \
  --data-urlencode "enabled=on" --data-urlencode "entitlements[]=douyin")
TEST_RESPONSE="$legacyEdit" python3 -c 'import os,json; assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
PLAN_USER_ID="$planSwitchId" php -r '
$cfg=require "storage/config.php";$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=?");$s->execute([(int)getenv("PLAN_USER_ID")]);$r=$s->fetch(PDO::FETCH_ASSOC);
if(!$r || (int)$r["device_limit"]!==4 || (int)$r["mobile_limit"]!==6 || $r["opening_plan_code"]!=="standard")exit(2);
'
# A disabled template cannot be assigned to another customer by forged POST.
illegalPlanEdit=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$planSwitchId" --data-urlencode "username=ci_open_plan_user" \
  --data-urlencode "opening_plan=$planCode" --data-urlencode "device_limit=1" \
  --data-urlencode "mobile_limit=1" --data-urlencode "enabled=on")
TEST_RESPONSE="$illegalPlanEdit" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "套餐" in j["error"],j'
# Historical disabled plan may remain on the same user without resetting quota.
originalDynamicId=$(TEST_RESPONSE="$newAccount" python3 -c 'import os,json; print(json.loads(os.environ["TEST_RESPONSE"])["id"])')
inactivePlanEdit=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$originalDynamicId" --data-urlencode "username=ci_dynamic_plan_user" \
  --data-urlencode "opening_plan=$planCode" --data-urlencode "device_limit=7" \
  --data-urlencode "mobile_limit=11" --data-urlencode "enabled=on")
TEST_RESPONSE="$inactivePlanEdit" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
# Custom means intentionally user-specified limits and updated plan label.
customPlanEdit=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=account_save" \
  --data-urlencode "id=$planSwitchId" --data-urlencode "username=ci_open_plan_user" \
  --data-urlencode "opening_plan=custom" --data-urlencode "device_limit=2" \
  --data-urlencode "mobile_limit=8" --data-urlencode "enabled=on" \
  --data-urlencode "entitlements[]=douyin")
TEST_RESPONSE="$customPlanEdit" python3 -c 'import os,json; assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
PLAN_USER_ID="$planSwitchId" php -r '
$cfg=require "storage/config.php";$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=?");$s->execute([(int)getenv("PLAN_USER_ID")]);$r=$s->fetch(PDO::FETCH_ASSOC);
if(!$r || (int)$r["device_limit"]!==2 || (int)$r["mobile_limit"]!==8 || $r["opening_plan_code"]!=="custom")exit(2);
'

# Bulk authorization: server preview, reject stale member snapshot, then apply
# the same request after fresh preview. No production data is used.
groupCreated=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=group_create" \
  --data-urlencode "name=CI Bulk Preview Group")
TEST_RESPONSE="$groupCreated" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"],j'
groupId=$(php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->query("SELECT id FROM phonehub_groups WHERE name=CHAR(67,73,32,66,117,108,107,32,80,114,101,118,105,101,119,32,71,114,111,117,112)");
echo $s->fetchColumn();
')
GROUP_ID="$groupId" php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("UPDATE phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id SET m.group_id=? WHERE u.username=?");
$s->execute([(int)getenv("GROUP_ID"),"ci_open_plan_user"]);
'
preview=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=group_bulk_preview" \
  --data-urlencode "group_id=$groupId" --data-urlencode "apply_device_limit=on" --data-urlencode "device_limit=6")
snapshot=$(TEST_RESPONSE="$preview" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["members"]==1 and j["changed"]==1 and "电脑名额" in j["fields"] and len(j["snapshot"])==64 and not j["revoke_sessions"] and j["examples"][0]["changes"][0]["before"]=="2" and j["examples"][0]["changes"][0]["after"]=="6",j; print(j["snapshot"])')
# Change membership between preview and apply: must reject and not update.
GROUP_ID="$groupId" php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("UPDATE phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id SET m.group_id=? WHERE u.username=?");
$s->execute([(int)getenv("GROUP_ID"),"ci_dynamic_plan_user"]);
'
stale=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=group_bulk" \
  --data-urlencode "group_id=$groupId" --data-urlencode "apply_device_limit=on" \
  --data-urlencode "device_limit=6" --data-urlencode "preview_snapshot=$snapshot")
TEST_RESPONSE="$stale" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "分组成员" in j["error"],j'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$r=$p->query("SELECT username,device_limit FROM phonehub_users WHERE username IN (CHAR(99,105,95,111,112,101,110,95,112,108,97,110,95,117,115,101,114),CHAR(99,105,95,100,121,110,97,109,105,99,95,112,108,97,110,95,117,115,101,114)) ORDER BY username")->fetchAll(PDO::FETCH_KEY_PAIR);
if ((int)$r["ci_open_plan_user"]!==2 || (int)$r["ci_dynamic_plan_user"]!==7) exit(3);
'
fresh=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=group_bulk_preview" \
  --data-urlencode "group_id=$groupId" --data-urlencode "apply_device_limit=on" --data-urlencode "device_limit=6")
freshSnapshot=$(TEST_RESPONSE="$fresh" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["members"]==2 and j["changed"]==2,j; print(j["snapshot"])')
# Even with the same member IDs, a newly edited authorization invalidates
# a stale preview. No user quota is overwritten by the rejected operation.
GROUP_ID="$groupId" php -r '
require "app/core.php";
sql("UPDATE phonehub_users SET device_limit=5 WHERE username=?",["ci_open_plan_user"]);
'
staleValues=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk' \
  --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' \
  --data-urlencode 'device_limit=6' --data-urlencode "preview_snapshot=$freshSnapshot")
TEST_RESPONSE="$staleValues" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "授权配置" in j["error"],j'
fresh=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk_preview' \
 --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=6')
freshSnapshot=$(TEST_RESPONSE="$fresh" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==2,j;print(j["snapshot"])')
# Add live computer sessions. Increasing allowance MUST keep all online.
GROUP_ID="$groupId" php -r '
require "app/core.php";
$ids=sql("SELECT u.id FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE m.group_id=? ORDER BY u.id",[(int)getenv("GROUP_ID")])->fetchAll(PDO::FETCH_COLUMN);
foreach($ids as $index=>$id)for($k=0;$k<=($index===0?2:0);$k++)
  sql("INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 DAY))",
    [$id,hash("sha256","group-session-$id-$k"),hash("sha256","group-token-$id-$k")]);
'
applied=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=group_bulk" \
  --data-urlencode "group_id=$groupId" --data-urlencode "apply_device_limit=on" \
  --data-urlencode "device_limit=6" --data-urlencode "preview_snapshot=$freshSnapshot")
TEST_RESPONSE="$applied" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and "2" in j["message"],j'
GROUP_ID="$groupId" php -r '
require "app/core.php";
$rows=sql("SELECT e.user_id,e.source,e.actor_name,e.changes_json
 FROM phonehub_account_change_events e
 JOIN phonehub_user_meta m ON m.user_id=e.user_id
 WHERE m.group_id=? AND e.source=? ORDER BY e.user_id",[(int)getenv("GROUP_ID"),"group_bulk"])->fetchAll();
if(count($rows)!==2)exit(15);
foreach($rows as $row){
 $diff=json_decode($row["changes_json"],true);
 if($row["actor_name"]!=="ci_ai_owner" || ($diff["device_limit"]["after"]??null)!==6 ||
    count($diff)!==1)exit(16);
}
'
GROUP_ID="$groupId" php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$p->prepare("SELECT u.device_limit FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE m.group_id=?");
$s->execute([(int)getenv("GROUP_ID")]);
$v=$s->fetchAll(PDO::FETCH_COLUMN);
if(count($v)!==2 || array_filter($v,static fn($x)=>(int)$x!==6)) exit(4);
'
GROUP_ID="$groupId" php -r '
require "app/core.php";
$n=(int)sql("SELECT COUNT(*) FROM phonehub_sessions s JOIN phonehub_user_meta m ON m.user_id=s.user_id WHERE m.group_id=? AND s.expires_at>UTC_TIMESTAMP()",[(int)getenv("GROUP_ID")])->fetchColumn();
if($n!==4)exit(21);
'
# A repeated save with no differences must be safe and not revoke sessions.
noChangePreview=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk_preview' \
 --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=6')
noChangeSnapshot=$(TEST_RESPONSE="$noChangePreview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==0 and not j["revoke_sessions"],j;print(j["snapshot"])')
noChangeApply=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk' \
 --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' \
 --data-urlencode 'device_limit=6' --data-urlencode "preview_snapshot=$noChangeSnapshot")
TEST_RESPONSE="$noChangeApply" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==0 and j["revoke_session_count"]==0,j'
GROUP_ID="$groupId" php -r '
require "app/core.php";
if((int)sql("SELECT COUNT(*) FROM phonehub_sessions s JOIN phonehub_user_meta m ON m.user_id=s.user_id WHERE m.group_id=? AND s.expires_at>UTC_TIMESTAMP()",[(int)getenv("GROUP_ID")])->fetchColumn()!==4)exit(22);
'
# Reduction to 2: one member is using 3 devices, the other only 1.
limitPreview=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk_preview' \
 --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=2')
limitSnapshot=$(TEST_RESPONSE="$limitPreview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["changed"]==2 and j["revoke_users"]==1 and j["revoke_session_count"]==3,j;print(j["snapshot"])')
limitApplied=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$CSRF" --data-urlencode 'action=group_bulk' \
 --data-urlencode "group_id=$groupId" --data-urlencode 'apply_device_limit=on' \
 --data-urlencode 'device_limit=2' --data-urlencode "preview_snapshot=$limitSnapshot")
TEST_RESPONSE="$limitApplied" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["revoke_users"]==1 and j["revoke_session_count"]==3,j'
GROUP_ID="$groupId" php -r '
require "app/core.php";
$rows=sql("SELECT u.id,COUNT(s.id) AS sessions FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id LEFT JOIN phonehub_sessions s ON s.user_id=u.id AND s.expires_at>UTC_TIMESTAMP() WHERE m.group_id=? GROUP BY u.id ORDER BY u.id",[(int)getenv("GROUP_ID")])->fetchAll();
if(count($rows)!==2 || (int)$rows[0]["sessions"]!==0 || (int)$rows[1]["sessions"]!==1)exit(23);
'
# Durable 105-person group job: 40-at-a-time commits, browser interruption,
# stale customer conflicts, cross-operator denial, safe resume and cancel.
echo 'CI HTTP smoke: durable group bulk progress, conflict isolation and resume'
largeGroupId=$(php -r '
require "app/core.php";
sql("INSERT INTO phonehub_groups(name) VALUES(?)",["CI durable batch 105"]);
$group=(int)db()->lastInsertId();
$hash=(string)sql("SELECT password_hash FROM phonehub_users WHERE username=?",["ci_open_plan_user"])->fetchColumn();
for($i=1;$i<=105;$i++){
 $name=sprintf("ci_batch_%03d",$i);
 sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements)
      VALUES(?,?,1,1,NULL,?)",[$name,$hash,"[\"douyin\"]"]);
 $id=(int)db()->lastInsertId();
 sql("INSERT INTO phonehub_user_meta(user_id,group_id,mobile_limit,notes,opening_plan_code)
      VALUES(?,?,1,\"\",\"personal\")",[$id,$group]);
}
echo $group;
')
bulkRequest(){
  local action="$1"
  shift
  curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
    --data-urlencode "csrf=$CSRF" --data-urlencode "action=$action" "$@"
}
largePreview=$(bulkRequest group_bulk_preview \
  --data-urlencode "group_id=$largeGroupId" --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=5')
largeSnapshot=$(TEST_RESPONSE="$largePreview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["members"]==105 and j["changed"]==105 and len(j["snapshot"])==64,j;print(j["snapshot"])')
largeStart=$(bulkRequest group_bulk --data-urlencode "group_id=$largeGroupId" \
  --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=5' \
  --data-urlencode "preview_snapshot=$largeSnapshot")
largeJobId=$(TEST_RESPONSE="$largeStart" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["job_created"] and j["total"]==105,j;print(j["job_id"])')
# UNIQUE live-group constraint rejects an accidental second click.
doubleStart=$(bulkRequest group_bulk --data-urlencode "group_id=$largeGroupId" \
  --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=5' \
  --data-urlencode "preview_snapshot=$largeSnapshot")
TEST_RESPONSE="$doubleStart" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "未完成" in j["error"],j'
# Re-authenticate a separate global operator; older scenarios may have
# removed/replaced the original test cookie.
foreignCookies=$(mktemp);foreignHtml=$(mktemp)
foreignCsrf=$(login_operator ci_global_operator "$globalPassword" "$foreignCookies" "$foreignHtml")
foreignCode=$(curl -sS -b "$foreignCookies" -o "$foreignHtml" -w '%{http_code}' -X POST \
 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$foreignCsrf" \
 --data-urlencode 'action=group_bulk_job_step' --data-urlencode "job_id=$largeJobId")
test "$foreignCode" = 403 || { echo "foreign operator got $foreignCode (expected 403)" >&2; cat "$foreignHtml" >&2; exit 1; }
curl -fsS -b "$foreignCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$foreignHtml"
if grep -q "data-job-id=\"$largeJobId\"" "$foreignHtml"; then echo 'Foreign task exposed in maintenance' >&2; exit 1; fi
rm -f "$foreignCookies" "$foreignHtml"
firstStep=$(bulkRequest group_bulk_job_step --data-urlencode "job_id=$largeJobId")
TEST_RESPONSE="$firstStep" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and not j["terminal"] and j["processed"]==40 and j["changed"]==40 and j["remaining"]==65,j'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=groups' -o "$adminHtml"
grep -q '分批任务' "$adminHtml"
grep -q '继续执行' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q "data-job-id=\"$largeJobId\"" "$adminHtml"
# Closing the browser is simulated by using later independent POSTs.
stalledStatus=$(bulkRequest group_bulk_job_status --data-urlencode "job_id=$largeJobId")
TEST_RESPONSE="$stalledStatus" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["processed"]==40 and j["status"]=="running",j'
# Two unprocessed customers now diverge: one gets a direct quota edit, one
# leaves the group. Neither must be overwritten by stale job expectations.
LARGE_GROUP_ID="$largeGroupId" php -r '
require "app/core.php";
$ids=sql("SELECT u.id FROM phonehub_users u
 JOIN phonehub_user_meta m ON m.user_id=u.id
 WHERE m.group_id=? ORDER BY u.id DESC LIMIT 2",[(int)getenv("LARGE_GROUP_ID")])->fetchAll(PDO::FETCH_COLUMN);
sql("UPDATE phonehub_users SET device_limit=7 WHERE id=?",[(int)$ids[1]]);
sql("UPDATE phonehub_user_meta SET group_id=NULL WHERE user_id=?",[(int)$ids[0]]);
'
secondStep=$(bulkRequest group_bulk_job_step --data-urlencode "job_id=$largeJobId")
TEST_RESPONSE="$secondStep" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["processed"]==80 and j["remaining"]==25,j'
thirdStep=$(bulkRequest group_bulk_job_step --data-urlencode "job_id=$largeJobId")
TEST_RESPONSE="$thirdStep" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["terminal"] and j["status"]=="partial" and j["processed"]==103 and j["changed"]==103 and j["conflicts"]==2 and j["remaining"]==0,j'
replayedStep=$(bulkRequest group_bulk_job_step --data-urlencode "job_id=$largeJobId")
TEST_RESPONSE="$replayedStep" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["processed"]==103 and j["conflicts"]==2 and j["terminal"],j'
LARGE_GROUP_ID="$largeGroupId" JOB_ID="$largeJobId" php -r '
require "app/core.php";
$group=(int)getenv("LARGE_GROUP_ID");$job=(int)getenv("JOB_ID");
$byLimit=sql("SELECT u.device_limit,COUNT(*) AS n FROM phonehub_users u
 JOIN phonehub_bulk_job_items i ON i.user_id=u.id WHERE i.job_id=?
 GROUP BY u.device_limit",[$job])->fetchAll(PDO::FETCH_KEY_PAIR);
if((int)($byLimit[5]??0)!==103 || (int)($byLimit[7]??0)!==1 ||
  (int)($byLimit[1]??0)!==1)exit(21);
$conflicts=sql("SELECT reason_code FROM phonehub_bulk_job_items
 WHERE job_id=? AND state=? ORDER BY reason_code",[$job,"conflict"])->fetchAll(PDO::FETCH_COLUMN);
sort($conflicts);
if($conflicts!==["authorization_changed","left_group_or_missing"])exit(22);
$count=(int)sql("SELECT COUNT(*) FROM phonehub_account_change_events e
 JOIN phonehub_bulk_job_items i ON i.user_id=e.user_id
 WHERE i.job_id=? AND e.source=?",[$job,"group_bulk"])->fetchColumn();
if($count!==103)exit(23);
'
# After a partial job, a fresh preview starts a new task; cancelling it
# preserves the prior 103 committed changes and releases the active group key.
retryPreview=$(bulkRequest group_bulk_preview \
  --data-urlencode "group_id=$largeGroupId" --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=6')
retrySnapshot=$(TEST_RESPONSE="$retryPreview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["members"]==104 and j["changed"]==104,j;print(j["snapshot"])')
retryStarted=$(bulkRequest group_bulk --data-urlencode "group_id=$largeGroupId" \
  --data-urlencode 'apply_device_limit=on' --data-urlencode 'device_limit=6' \
  --data-urlencode "preview_snapshot=$retrySnapshot")
retryJobId=$(TEST_RESPONSE="$retryStarted" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["job_created"],j;print(j["job_id"])')
cancelled=$(bulkRequest group_bulk_job_cancel --data-urlencode "job_id=$retryJobId")
TEST_RESPONSE="$cancelled" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["status"]=="cancelled" and j["processed"]==0 and j["remaining"]==104,j'
postCancel=$(bulkRequest group_bulk_job_step --data-urlencode "job_id=$retryJobId")
TEST_RESPONSE="$postCancel" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["status"]=="cancelled" and j["terminal"],j'
LARGE_GROUP_ID="$largeGroupId" php -r '
require "app/core.php";
$n=(int)sql("SELECT COUNT(*) FROM phonehub_users u
 JOIN phonehub_user_meta m ON m.user_id=u.id
 WHERE m.group_id=? AND u.device_limit=6",[(int)getenv("LARGE_GROUP_ID")])->fetchColumn();
if($n!==0)exit(25);
'
echo 'CI HTTP smoke: durable bulk 105 users, resume, stale conflicts, idempotence, cancellation passed'
# A backup decryption key can be downloaded only once by the owner.
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q 'Curve25519' "$adminHtml"
downloadedKey=$(mktemp)
downloadHeaders=$(mktemp)
curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=backup_key_generate" \
  -D "$downloadHeaders" -o "$downloadedKey"
test "$(wc -c < "$downloadedKey")" -eq 32
test "$(wc -c < storage/backup-recipient.pub)" -eq 32
grep -qi 'application/octet-stream' "$downloadHeaders"
BACKUP_KEY_FILE="$downloadedKey" php -r '
$public=file_get_contents("storage/backup-recipient.pub");
$secret=file_get_contents(getenv("BACKUP_KEY_FILE"));
$sample="ci-backup-roundtrip";
$sealed=sodium_crypto_box_seal($sample,$public);
$pair=sodium_crypto_box_keypair_from_secretkey_and_publickey($secret,$public);
if(sodium_crypto_box_seal_open($sealed,$pair)!==$sample)exit(3);
'
secondAttempt=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode "action=backup_key_generate")
TEST_RESPONSE="$secondAttempt" python3 -c 'import json,os; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"],j'
rm -f "$downloadedKey" "$downloadHeaders" storage/backup-recipient.pub
echo 'CI HTTP smoke: entering automation scenarios'
source tests/automation-smoke.sh
echo 'CI HTTP smoke: client log filters and 50-record pagination'
source tests/client-log-smoke.sh
echo 'CI HTTP smoke: explicit retention preview, bounded cleanup and preservation'
php -r '
require "app/core.php";
$user=sql("SELECT id FROM phonehub_users WHERE username=?",["phonehub_ci_user"])->fetchColumn();
$stmt=db()->prepare("INSERT INTO phonehub_computer_replacement_events(user_id,replaced_count,created_at) VALUES(?,1,?)");
for($i=0;$i<505;$i++)$stmt->execute([$user,"2020-01-01 00:00:00"]);
$stmt->execute([$user,gmdate("Y-m-d H:i:s")]);
$logs=db()->prepare("INSERT INTO phonehub_client_logs(user_id,device_id,level,event,message,created_at) VALUES(?,?,?,?,?,?)");
for($i=0;$i<505;$i++)$logs->execute([$user,str_repeat("a",64),"INFO","ci_old","old log","2020-01-01 00:00:00"]);
$logs->execute([$user,str_repeat("a",64),"INFO","ci_new","new log",gmdate("Y-m-d H:i:s")]);
$downloads=db()->prepare("INSERT INTO phonehub_package_downloads(user_id,package_id,device_id,downloaded_at) VALUES(?,?,?,?)");
for($i=0;$i<505;$i++)$downloads->execute([$user,"ci-cleanup",str_repeat("b",64),"2020-01-01 00:00:00"]);
$downloads->execute([$user,"ci-cleanup",str_repeat("b",64),gmdate("Y-m-d H:i:s")]);
'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=update' -o "$adminHtml"
grep -q '历史记录清理' "$adminHtml"
invalidRetention=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_preview' --data-urlencode 'kind=admin_audit' --data-urlencode 'days=30')
TEST_RESPONSE="$invalidRetention" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
preview=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_preview' --data-urlencode 'kind=replacement_events' --data-urlencode 'days=180')
TEST_RESPONSE="$preview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["eligible"]>=505 and j["batch_limit"]==500,j'
p_at=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_at"])')
p_count=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_count"])')
p_token=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_token"])')
applied=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_apply' --data-urlencode 'kind=replacement_events' --data-urlencode 'days=180' --data-urlencode "preview_at=$p_at" --data-urlencode "preview_count=$p_count" --data-urlencode "preview_token=$p_token")
TEST_RESPONSE="$applied" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["removed"]==500 and j["remaining"]>=5,j'
php -r '
require "app/core.php";
$old=(int)sql("SELECT COUNT(*) FROM phonehub_computer_replacement_events WHERE created_at=?",["2020-01-01 00:00:00"])->fetchColumn();
$new=(int)sql("SELECT COUNT(*) FROM phonehub_computer_replacement_events WHERE created_at>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 DAY)")->fetchColumn();
$users=(int)sql("SELECT COUNT(*) FROM phonehub_users WHERE username=?",["phonehub_ci_user"])->fetchColumn();
if($old!==5 || $new<1 || $users!==1)exit(8);
'
for spec in 'client_logs 30' 'package_downloads 90'; do
  read -r kind days <<< "$spec"
  preview=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_preview' --data-urlencode "kind=$kind" --data-urlencode "days=$days")
  TEST_RESPONSE="$preview" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["eligible"]>=505 and j["batch_limit"]==500,j'
  p_at=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_at"])')
  p_count=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_count"])')
  p_token=$(TEST_RESPONSE="$preview" python3 -c 'import os,json;print(json.loads(os.environ["TEST_RESPONSE"])["preview_token"])')
  applied=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_apply' --data-urlencode "kind=$kind" --data-urlencode "days=$days" --data-urlencode "preview_at=$p_at" --data-urlencode "preview_count=$p_count" --data-urlencode "preview_token=$p_token")
  TEST_RESPONSE="$applied" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["removed"]==500 and j["remaining"]>=5,j'
done
php -r '
require "app/core.php";
$oldLogs=(int)sql("SELECT COUNT(*) FROM phonehub_client_logs WHERE event=?",["ci_old"])->fetchColumn();
$newLogs=(int)sql("SELECT COUNT(*) FROM phonehub_client_logs WHERE event=?",["ci_new"])->fetchColumn();
$oldDownloads=(int)sql("SELECT COUNT(*) FROM phonehub_package_downloads WHERE package_id=? AND downloaded_at=?",["ci-cleanup","2020-01-01 00:00:00"])->fetchColumn();
$newDownloads=(int)sql("SELECT COUNT(*) FROM phonehub_package_downloads WHERE package_id=? AND downloaded_at>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 DAY)",["ci-cleanup"])->fetchColumn();
if($oldLogs!==5 || $newLogs!==1 || $oldDownloads!==5 || $newDownloads!==1)exit(9);
'
# One-click history cleanup uses the defaults, never deletes current records,
# and never gives a global admin owner-only audit or release cleanup access.
globalCookies=$(mktemp);globalHtml=$(mktemp)
globalCsrf=$(login_operator ci_global_operator "$globalPassword" "$globalCookies" "$globalHtml")
unconfirmed=$(curl -sS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=history_cleanup_all')
TEST_RESPONSE="$unconfirmed" python3 -c 'import os,json;assert not json.loads(os.environ["TEST_RESPONSE"])["ok"]'
sweep=$(curl -fsS -b "$globalCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$globalCsrf" --data-urlencode 'action=history_cleanup_all' --data-urlencode 'confirmed=1')
TEST_RESPONSE="$sweep" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);r={x["kind"]:x for x in j["results"]};assert j["ok"] and j["errors"]==0 and j["versions"] is None and "admin_audit" not in r and r["client_logs"]["removed"]>=5 and r["replacement_events"]["removed"]>=5 and r["package_downloads"]["removed"]>=5,j'
rm -f "$globalCookies" "$globalHtml"
# Default scheduled cleanup must not delete anything until explicitly enabled.
php index.php --maintenance-cron
schedule=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_schedule' --data-urlencode 'enabled=1')
TEST_RESPONSE="$schedule" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
# A scheduled sweep must preserve the operator's most recent manual receipt.
php -r 'require "app/core.php";$id=(int)sql("SELECT id FROM phonehub_admins WHERE role=?",["owner"])->fetchColumn();sql("INSERT INTO phonehub_ai_settings(setting_key,setting_value) VALUES(?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)",["local_cleanup_".$id,json_encode(["state"=>"complete","time"=>123456789])]);'
php index.php --maintenance-cron
firstReceipt=$(php -r 'require "app/core.php";echo sql("SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?",["local_cleanup_cron_result"])->fetchColumn();')
php index.php --maintenance-cron
secondReceipt=$(php -r 'require "app/core.php";echo sql("SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?",["local_cleanup_cron_result"])->fetchColumn();')
test "$firstReceipt" = "$secondReceipt"
TEST_RESPONSE="$firstReceipt" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["state"]=="complete" and j["batches"]>=1 and j["remaining"]==0,j'
php -r 'require "app/core.php";$id=(int)sql("SELECT id FROM phonehub_admins WHERE role=?",["owner"])->fetchColumn();$r=json_decode((string)sql("SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?",["local_cleanup_".$id])->fetchColumn(),true);if($r!==["state"=>"complete","time"=>123456789])exit(9);'
schedule=$(curl -fsS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$CSRF" --data-urlencode 'action=history_cleanup_schedule')
TEST_RESPONSE="$schedule" python3 -c 'import os,json;assert json.loads(os.environ["TEST_RESPONSE"])["ok"]'
php -r '
require "app/core.php";
if((int)sql("SELECT COUNT(*) FROM phonehub_client_logs WHERE event=?",["ci_old"])->fetchColumn()!==0 ||
   (int)sql("SELECT COUNT(*) FROM phonehub_client_logs WHERE event=?",["ci_new"])->fetchColumn()!==1 ||
   (int)sql("SELECT COUNT(*) FROM phonehub_package_downloads WHERE package_id=? AND downloaded_at=?",["ci-cleanup","2020-01-01 00:00:00"])->fetchColumn()!==0 ||
   (int)sql("SELECT COUNT(*) FROM phonehub_package_downloads WHERE package_id=?",["ci-cleanup"])->fetchColumn()!==1)exit(9);
sql("DELETE FROM phonehub_client_logs WHERE event IN (?,?)",["ci_old","ci_new"]);
sql("DELETE FROM phonehub_package_downloads WHERE package_id=?",["ci-cleanup"]);
'
echo 'CI HTTP smoke: hidden password POST, grouped device revoke and searchable pagination'
clientAccountId=$(php -r 'require "app/core.php";echo sql("SELECT id FROM phonehub_users WHERE username=?",["phonehub_ci_user"])->fetchColumn();')
beforeHash=$(CLIENT_ACCOUNT_ID="$clientAccountId" php -r 'require "app/core.php";echo sql("SELECT password_hash FROM phonehub_users WHERE id=?",[(int)getenv("CLIENT_ACCOUNT_ID")])->fetchColumn();')
passwordOverride=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=account_save' \
  --data-urlencode "id=$clientAccountId" --data-urlencode 'username=phonehub_ci_user' \
  --data-urlencode 'device_limit=3' --data-urlencode 'mobile_limit=1' \
  --data-urlencode 'password=attacker-injected-password-123')
TEST_RESPONSE="$passwordOverride" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "密码重置" in j["error"],j'
afterHash=$(CLIENT_ACCOUNT_ID="$clientAccountId" php -r 'require "app/core.php";echo sql("SELECT password_hash FROM phonehub_users WHERE id=?",[(int)getenv("CLIENT_ACCOUNT_ID")])->fetchColumn();')
test "$beforeHash" = "$afterHash"
# Grouped device cards must revoke every token for the selected computer.
CLIENT_ACCOUNT_ID="$clientAccountId" php -r '
require "app/core.php";
$uid=(int)getenv("CLIENT_ACCOUNT_ID");
for($i=0;$i<2;$i++)
    sql("INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))",
      [$uid,str_repeat("9",64),hash("sha256","ci-multiple-session-".$i)]);
sql("INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))",
  [$uid,str_repeat("8",64),hash("sha256","ci-other-computer")]);
'
revokeId=$(CLIENT_ACCOUNT_ID="$clientAccountId" php -r 'require "app/core.php";echo sql("SELECT MIN(id) FROM phonehub_sessions WHERE user_id=? AND device_id=?",
  [(int)getenv("CLIENT_ACCOUNT_ID"),str_repeat("9",64)])->fetchColumn();')
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=computers&device_q=phonehub_ci_user' -o "$adminHtml"
# Combined summary query must retain the original independent predicates.
deviceCounts=$(php -r '
require "app/core.php";
echo json_encode([
    (int)sql("SELECT COUNT(DISTINCT user_id,device_id) FROM phonehub_sessions WHERE expires_at>UTC_TIMESTAMP()")->fetchColumn(),
    (int)sql("SELECT COUNT(*) FROM phonehub_mobile_devices")->fetchColumn(),
    (int)sql("SELECT COUNT(*) FROM phonehub_mobile_blacklist WHERE enabled=1 AND identifier_type IN (?,?)",["computer_id","phone_id"])->fetchColumn()
],JSON_THROW_ON_ERROR);
')
DEVICE_COUNTS="$deviceCounts" python3 - "$adminHtml" <<'PY'
import json, os, re, sys
from pathlib import Path
markup = Path(sys.argv[1]).read_text(encoding="utf-8")
actual = [int(value) for value in re.findall(r'<div class="device-summary-card"><span>[^<]+</span><strong>(\d+)</strong>', markup)]
assert actual == json.loads(os.environ["DEVICE_COUNTS"]), actual
PY
grep -q '撤销该电脑全部会话' "$adminHtml"
revokeComputer=$(curl -sS -b "$adminCookies" -X POST 'http://127.0.0.1:18765/index.php' \
  --data-urlencode "csrf=$CSRF" --data-urlencode 'action=revoke_session' --data-urlencode "id=$revokeId")
TEST_RESPONSE="$revokeComputer" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["revoked_sessions"]==2,j'
CLIENT_ACCOUNT_ID="$clientAccountId" php -r '
require "app/core.php";$uid=(int)getenv("CLIENT_ACCOUNT_ID");
$a=(int)sql("SELECT COUNT(*) FROM phonehub_sessions WHERE user_id=? AND device_id=?",[$uid,str_repeat("9",64)])->fetchColumn();
$b=(int)sql("SELECT COUNT(*) FROM phonehub_sessions WHERE user_id=? AND device_id=?",[$uid,str_repeat("8",64)])->fetchColumn();
if($a!==0 || $b!==1)exit(9);
'
# Device pages must use filtered server-side pagination rather than first N records.
php -r '
require "app/core.php";
sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements) VALUES(?,?,1,99,NULL,?)",
  ["ci_device_pages",password_hash_safe("ci-device-page-123456"),"[]"]);
$id=(int)db()->lastInsertId();
for($i=1;$i<=35;$i++)
  sql("INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))",
    [$id,str_pad(dechex($i),64,"0",STR_PAD_LEFT),hash("sha256","ci-device-page-".$i)]);
'
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=computers&device_q=ci_device_pages&device_page=1' -o "$adminHtml"
grep -q '匹配 35 条' "$adminHtml"
grep -q '第 1 / 2 页' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=computers&device_q=ci_device_pages&device_page=2' -o "$adminHtml"
grep -q '第 2 / 2 页' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=computers&device_q=ci_device_pages&device_page=999' -o "$adminHtml"
grep -q '第 2 / 2 页' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=mobiles&mobile_customer_q=ci_device_pages' -o "$adminHtml"
grep -q '输入至少两个字符' "$adminHtml"
grep -q 'ci_device_pages（' "$adminHtml"
curl -fsS -b "$adminCookies" 'http://127.0.0.1:18765/index.php?view=devices&device_tab=mobiles&mobile_customer_q=zzz-no-match' -o "$adminHtml"
grep -q '未找到匹配客户' "$adminHtml"
for tab in mobiles blacklist; do
  curl -fsS -b "$adminCookies" "http://127.0.0.1:18765/index.php?view=devices&device_tab=$tab&device_q=ci_device_pages" -o "$adminHtml"
  grep -q 'device-search-form' "$adminHtml"
done
for tab in computers mobiles blacklist; do
  curl -fsS -b "$adminCookies" "http://127.0.0.1:18765/index.php?view=devices&device_tab=$tab&device_q=ci-no-such-device-0579" -o "$adminHtml"
  grep -q 'device-search-form' "$adminHtml"
  grep -q '匹配 0 条' "$adminHtml"
  grep -q '没有符合条件的' "$adminHtml"
done
rm -f "$adminCookies" "$adminHtml"
BASE='http://127.0.0.1:18765/api/phonehub.php?action='
# Automatic computer replacement: oldest distinct computer is evicted by default,
# explicit replacement takes priority, and failed login never evicts sessions.
php -r '
require "app/core.php";
sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements) VALUES(?,?,1,2,NULL,?)",
  ["ci_autoreplace_user",password_hash_safe("ci-automatic-replace-123456"),"[]"]);
'
quotaUser='ci_autoreplace_user'
quotaPassword='ci-automatic-replace-123456'
PC_A=$(printf '1%.0s' {1..64})
PC_B=$(printf '2%.0s' {1..64})
PC_C=$(printf '3%.0s' {1..64})
PC_D=$(printf '4%.0s' {1..64})
PC_E=$(printf '5%.0s' {1..64})
PC_F=$(printf '6%.0s' {1..64})
quota_login() {
  local computer="$1" extra="${2:-}"
  local body
  body=$(printf '{"username":"%s","password":"%s","device_id":"%s"%s}' "$quotaUser" "$quotaPassword" "$computer" "$extra")
  curl -sS -X POST "${BASE}login" -H 'Content-Type: application/json' --data "$body"
}
quota_session() {
  local computer="$1" token="$2"
  curl -sS -X POST "${BASE}session" -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
    --data "{\"device_id\":\"$computer\"}"
}
# Login must not perform a global DELETE of other customers' expired
# throttle history, nor ignore this bucket's recent attempts.
php -r '
require "app/core.php";
sql("INSERT INTO phonehub_login_attempts(bucket,attempted_at) VALUES(?,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 DAY))",[hash("sha256","unrelated-ci-expired-login")]);
$bucket=hash("sha256","ci_autoreplace_user|127.0.0.1");
sql("INSERT INTO phonehub_login_attempts(bucket,attempted_at) VALUES(?,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 2 HOUR))",[$bucket]);
'
quotaA=$(quota_login "$PC_A")
php -r '
require "app/core.php";
if((int)sql("SELECT COUNT(*) FROM phonehub_login_attempts WHERE bucket=?",[hash("sha256","unrelated-ci-expired-login")])->fetchColumn()!==1)exit(19);
if((int)sql("SELECT COUNT(*) FROM phonehub_login_attempts WHERE bucket=?",[hash("sha256","ci_autoreplace_user|127.0.0.1")])->fetchColumn()!==0)exit(20);
sql("DELETE FROM phonehub_login_attempts WHERE bucket=?",[hash("sha256","unrelated-ci-expired-login")]);
'
TOKEN_A=$(TEST_RESPONSE="$quotaA" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==0,j;print(j["token"])')
quotaB=$(quota_login "$PC_B")
TOKEN_B=$(TEST_RESPONSE="$quotaB" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==0,j;print(j["token"])')
wrongLogin=$(curl -sS -X POST "${BASE}login" -H 'Content-Type: application/json' \
  --data "{\"username\":\"$quotaUser\",\"password\":\"wrong-password\",\"device_id\":\"$PC_C\"}")
TEST_RESPONSE="$wrongLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
TEST_RESPONSE="$(quota_session "$PC_A" "$TOKEN_A")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
quotaC=$(quota_login "$PC_C")
TOKEN_C=$(TEST_RESPONSE="$quotaC" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==1,j;print(j["token"])')
TEST_RESPONSE="$(quota_session "$PC_A" "$TOKEN_A")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
TEST_RESPONSE="$(quota_session "$PC_B" "$TOKEN_B")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
# Same computer refreshes its token but must not kick out another computer.
quotaCRelogin=$(quota_login "$PC_C")
TOKEN_C_NEW=$(TEST_RESPONSE="$quotaCRelogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==0,j;print(j["token"])')
TEST_RESPONSE="$(quota_session "$PC_C" "$TOKEN_C")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
TEST_RESPONSE="$(quota_session "$PC_B" "$TOKEN_B")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
# Explicit target is still honored, even when it is not the oldest login.
quotaD=$(quota_login "$PC_D" ",\"replace_device_id\":\"$PC_C\"")
TOKEN_D=$(TEST_RESPONSE="$quotaD" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==1,j;print(j["token"])')
TEST_RESPONSE="$(quota_session "$PC_C" "$TOKEN_C_NEW")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
TEST_RESPONSE="$(quota_session "$PC_B" "$TOKEN_B")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
# If admin reduces quota below the number of active computers, enough oldest
# sessions must be removed to meet the new quota in a single login.
php -r 'require "app/core.php";sql("UPDATE phonehub_users SET device_limit=1 WHERE username=?",["ci_autoreplace_user"]);'
quotaE=$(quota_login "$PC_E")
TOKEN_E=$(TEST_RESPONSE="$quotaE" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==2,j;print(j["token"])')
TEST_RESPONSE="$(quota_session "$PC_B" "$TOKEN_B")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
TEST_RESPONSE="$(quota_session "$PC_D" "$TOKEN_D")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
php -r '
require "app/core.php";
$u=sql("SELECT id,device_limit FROM phonehub_users WHERE username=?",["ci_autoreplace_user"])->fetch();
$rows=sql("SELECT DISTINCT device_id FROM phonehub_sessions WHERE user_id=? AND expires_at>UTC_TIMESTAMP()",[(int)$u["id"]])->fetchAll(PDO::FETCH_COLUMN);
if((int)$u["device_limit"]!==1 || count($rows)!==1 || $rows[0]!==str_repeat("5",64)) exit(17);
'
# Forbidden computers, invalid authorization and zero quotas cannot evict.
php -r '
require "app/core.php";require "app/devices.php";
device_insert_blacklist(db(),"computer_id",str_repeat("6",64),"CI blocked login",0);
'
blockedQuota=$(quota_login "$PC_F")
TEST_RESPONSE="$blockedQuota" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "禁止" in j["error"],j'
TEST_RESPONSE="$(quota_session "$PC_E" "$TOKEN_E")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
php -r 'require "app/core.php";sql("UPDATE phonehub_users SET device_limit=0 WHERE username=?",["ci_autoreplace_user"]);'
zeroQuota=$(quota_login "$PC_A")
TEST_RESPONSE="$zeroQuota" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and "名额" in j["error"],j'
TEST_RESPONSE="$(quota_session "$PC_E" "$TOKEN_E")" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
# Count replacement events without logging device identity, and detect
# repeated replacements within a 15-minute period without auto-banning.
php -r 'require "app/core.php";sql("UPDATE phonehub_users SET device_limit=1 WHERE username=?",["ci_autoreplace_user"]);'
quotaFifth=$(quota_login "$PC_A")
TEST_RESPONSE="$quotaFifth" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["replaced_devices"]==1,j'
quotaSixth=$(quota_login "$PC_B")
TEST_RESPONSE="$quotaSixth" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["frequent_replacement"],j'
php -r '
require "app/core.php";
$user=sql("SELECT id FROM phonehub_users WHERE username=?",["ci_autoreplace_user"])->fetchColumn();
$events=sql("SELECT COUNT(*) FROM phonehub_computer_replacement_events WHERE user_id=?",[$user])->fetchColumn();
if((int)$events!==5)exit(3);
'
# Exercise concurrent logins on two different PHP processes against one MySQL
# user row, with an admin quota reduction while the row is locked.
php -r '
require "app/core.php";
sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements) VALUES(?,?,1,2,NULL,?)",
 ["ci_parallel_user",password_hash_safe("ci-parallel-test-123456"),"[]"]);
'
PHONEHUB_AUTOMATION_TEST_ALLOW_HTTP=1 php -S 127.0.0.1:18766 -t . >/tmp/phonehub-ci-server2.log 2>&1 &
server2_pid=$!
for i in $(seq 1 30); do
  if curl -fsS 'http://127.0.0.1:18766/api/phonehub.php?action=health' >/dev/null 2>&1; then break; fi
  sleep 0.2
done
lockMarker=$(mktemp);rm -f "$lockMarker"
LOCK_MARKER="$lockMarker" php -r '
require "app/core.php";
$p=db();$p->beginTransaction();
$u=sql("SELECT id FROM phonehub_users WHERE username=? FOR UPDATE",["ci_parallel_user"])->fetch();
if(!$u)exit(7);
file_put_contents(getenv("LOCK_MARKER"),"1");
usleep(350000);
sql("UPDATE phonehub_users SET device_limit=1 WHERE id=?",[$u["id"]]);
$p->commit();
' &
quotaChangePid=$!
for i in $(seq 1 40); do test -f "$lockMarker" && break;sleep 0.05;done
test -f "$lockMarker"
parallelOne=$(mktemp);parallelTwo=$(mktemp)
curl -sS -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' \
  --data '{"username":"ci_parallel_user","password":"ci-parallel-test-123456","device_id":"7777777777777777777777777777777777777777777777777777777777777777"}' >"$parallelOne" &
loginPid1=$!
curl -sS -X POST 'http://127.0.0.1:18766/api/phonehub.php?action=login' -H 'Content-Type: application/json' \
  --data '{"username":"ci_parallel_user","password":"ci-parallel-test-123456","device_id":"8888888888888888888888888888888888888888888888888888888888888888"}' >"$parallelTwo" &
loginPid2=$!
wait "$loginPid1";wait "$loginPid2";wait "$quotaChangePid"
PARALLEL_ONE="$parallelOne" PARALLEL_TWO="$parallelTwo" php -r '
require "app/core.php";
foreach([getenv("PARALLEL_ONE"),getenv("PARALLEL_TWO")] as $file){
 $j=json_decode(file_get_contents($file),true);
 if(!is_array($j) || !$j["ok"] || strlen((string)($j["token"]??""))!==64)exit(8);
}
$u=sql("SELECT id,device_limit FROM phonehub_users WHERE username=?",["ci_parallel_user"])->fetch();
$count=(int)sql("SELECT COUNT(DISTINCT device_id) FROM phonehub_sessions WHERE user_id=? AND expires_at>UTC_TIMESTAMP()",[$u["id"]])->fetchColumn();
if((int)$u["device_limit"]!==1 || $count!==1)exit(9);
'
rm -f "$lockMarker" "$parallelOne" "$parallelTwo"
# Two independent PHP workers compete for the tenth attempt in the same
# bucket. Exactly one may verify a password; the other is throttled.
php -r '
require "app/core.php";
$bucket=hash("sha256","ci_throttle_unknown|127.0.0.1");
for($i=0;$i<9;$i++)sql("INSERT INTO phonehub_login_attempts(bucket,attempted_at) VALUES(?,UTC_TIMESTAMP())",[$bucket]);
'
throttleOne=$(mktemp);throttleTwo=$(mktemp)
throttleBody='{"username":"ci_throttle_unknown","password":"incorrect","device_id":"7777777777777777777777777777777777777777777777777777777777777777"}'
curl -sS -o /dev/null -w '%{http_code}' -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' --data "$throttleBody" >"$throttleOne" &
throttlePid1=$!
curl -sS -o /dev/null -w '%{http_code}' -X POST 'http://127.0.0.1:18766/api/phonehub.php?action=login' -H 'Content-Type: application/json' --data "$throttleBody" >"$throttleTwo" &
throttlePid2=$!
wait "$throttlePid1";wait "$throttlePid2"
test "$(cat "$throttleOne" "$throttleTwo")" = 401429 || test "$(cat "$throttleOne" "$throttleTwo")" = 429401
php -r '
require "app/core.php";
$bucket=hash("sha256","ci_throttle_unknown|127.0.0.1");
if((int)sql("SELECT COUNT(*) FROM phonehub_login_attempts WHERE bucket=?",[$bucket])->fetchColumn()!==10)exit(21);
sql("DELETE FROM phonehub_login_attempts WHERE bucket=?",[$bucket]);
'
rm -f "$throttleOne" "$throttleTwo"
invalidLoginType=$(curl -sS -o /dev/null -w '%{http_code}' -X POST 'http://127.0.0.1:18765/api/phonehub.php?action=login' -H 'Content-Type: application/json' --data '{"username":[],"password":"incorrect","device_id":"7777777777777777777777777777777777777777777777777777777777777777"}')
test "$invalidLoginType" = 400
kill "$server2_pid" 2>/dev/null || true;wait "$server2_pid" 2>/dev/null || true
server2_pid=''
echo 'CI HTTP smoke: replacement audit, anomaly detection and concurrent quota enforcement passed'
DEVICE='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
PHONE='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
login=$(curl -fsS -X POST "$BASE""login" -H 'Content-Type: application/json' \
  --data "{\"username\":\"phonehub_ci_user\",\"password\":\"test-secret-123456\",\"device_id\":\"$DEVICE\"}")
export TEST_LOGIN="$login"
TOKEN=$(python3 -c 'import os,json; x=json.loads(os.environ["TEST_LOGIN"]); assert x["ok"]; print(x["token"])')
api() {
  local action="$1"; shift
  curl -sS -X POST "$BASE$action" -H 'Content-Type: application/json' \
    -H "Authorization: Bearer $TOKEN" --data "$*"
}
before=$(api package "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin\"}")
TEST_RESPONSE="$before" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] is False and "绑定" in j["error"],j'
bound=$(api mobile_bind "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\",\"display_name\":\"CI Android\",\"phone_model\":\"Test Galaxy\",\"phone_number\":\"+8613912345678\",\"imei\":\"490154203237518\"}")
TEST_RESPONSE="$bound" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["bound"] and "imei_bound" not in j and "phone_number_bound" not in j,j'
# Douyin family: the notification package is a separate ID/version, while
# authorization uses the same douyin parent. No arbitrary douyin-* wildcard.
php -r '
require "app/core.php";
$envelope=json_encode(["manifest"=>base64_encode("notification-ci"),
 "signature"=>base64_encode(random_bytes(64)),"nonce"=>base64_encode(random_bytes(24)),
 "ciphertext"=>base64_encode("notification-ci-data")],JSON_THROW_ON_ERROR);
$key=base64_encode(random_bytes(32));
sql("INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?,?,1)",
 ["douyin-notification",1,$envelope,$key]);
sql("INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?,?,1)",
 ["douyin-other",1,$envelope,$key]);
'
notificationList=$(api package_list "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$notificationList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);ids={p["package_id"] for p in j["packages"]};assert j["ok"] and "douyin" in ids and "douyin-notification" in ids and "douyin-other" not in ids,j'
notificationCheck=$(api package_check "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin-notification\"}")
TEST_RESPONSE="$notificationCheck" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["version"]==1 and j["download_allowed"],j'
otherDenied=$(api package_check "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin-other\"}")
TEST_RESPONSE="$otherDenied" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and j["error_code"]=="NOT_ENTITLED",j'
notificationDownload=$(api package "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin-notification\"}")
TEST_RESPONSE="$notificationDownload" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["envelope"] and j["content_key"],j'
notificationBatch=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0,\"douyin-notification\":0}}}")
TEST_RESPONSE="$notificationBatch" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j.get("ok") and "batch" in j,j;packs={x["package_id"]:x for x in j["batch"]["packages"]};assert j["ok"] and "douyin-notification" in packs and packs["douyin-notification"]["update_available"] and packs["douyin-notification"]["download_allowed"] and "douyin-other" not in packs,j'
# Regression: host version must not be overwritten by a preceding package version.
CI_BATCH_TOKEN="$TOKEN" php -r 'require "app/core.php";$u=sql("SELECT user_id FROM phonehub_sessions WHERE token_hash=?",[hash("sha256",getenv("CI_BATCH_TOKEN"))])->fetchColumn();if(!$u)exit(1);sql("UPDATE phonehub_users SET entitlements=? WHERE id=?",["[\"douyin\",\"xiaohongshu\"]",$u]);foreach([[71,"0.17.33"],[72,"0.17.40"]] as [$v,$host]){$manifest=json_encode(["package_id"=>"xiaohongshu","version"=>$v,"min_host"=>$host]);$envelope=json_encode(["manifest"=>base64_encode($manifest)]);sql("INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?,?,1)",["xiaohongshu",$v,$envelope,base64_encode(random_bytes(32))]);}'
mixedHost=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"client_version\":\"0.17.34\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0,\"douyin-notification\":0,\"xiaohongshu\":70}}}")
TEST_RESPONSE="$mixedHost" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;packs={x["package_id"]:x for x in j["batch"]["packages"]};assert packs["xiaohongshu"]["version"]==71 and packs["xiaohongshu"]["update_available"] is True,j'
mixedLegacy=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0,\"xiaohongshu\":71}}}")
TEST_RESPONSE="$mixedLegacy" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j;packs={x["package_id"]:x for x in j["batch"]["packages"]};assert packs["xiaohongshu"]["version"]==71 and packs["xiaohongshu"]["update_available"] is False,j'
CI_BATCH_TOKEN="$TOKEN" php -r 'require "app/core.php";$u=sql("SELECT user_id FROM phonehub_sessions WHERE token_hash=?",[hash("sha256",getenv("CI_BATCH_TOKEN"))])->fetchColumn();sql("UPDATE phonehub_users SET entitlements=? WHERE id=?",["[\"douyin\"]",$u]);sql("DELETE FROM phonehub_packages WHERE package_id=? AND version IN (71,72)",["xiaohongshu"]);'
# Earlier scenarios intentionally remove the owner cookie. Re-authenticate
# for this late UI check rather than accidentally testing the login page.
groupingCookies=$(mktemp);groupingHtml=$(mktemp)
curl -fsS -c "$groupingCookies" 'http://127.0.0.1:18765/index.php' -o "$groupingHtml"
groupingCsrf=$(python3 -c 'import re,sys;s=open(sys.argv[1]).read();m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",s);assert m;print(m.group(1))' "$groupingHtml")
groupingLogin=$(curl -sS -b "$groupingCookies" -c "$groupingCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$groupingCsrf" --data-urlencode 'action=login' --data-urlencode 'username=ci_ai_owner' --data-urlencode 'password=ci-owner-test-123456')
TEST_RESPONSE="$groupingLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -b "$groupingCookies" 'http://127.0.0.1:18765/index.php?view=releases&pkg_q=douyin' -o "$groupingHtml"
grep -q '抖音' "$groupingHtml"
grep -q 'douyin-notification' "$groupingHtml"
grep -q '通知操作包' "$groupingHtml"
rm -f "$groupingCookies" "$groupingHtml"
# New binding and repeated legacy heartbeat must ignore sensitive fields.
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$r=$p->query("SELECT imei_hash,imei_encrypted,phone_number_hash,phone_number_encrypted,phone_model FROM phonehub_mobile_devices WHERE phone_id=REPEAT(CHAR(98),64) LIMIT 1")->fetch(PDO::FETCH_ASSOC);
if (!$r || $r["phone_model"]!=="Test Galaxy" || $r["imei_hash"]!==null || $r["imei_encrypted"]!==null ||
    $r["phone_number_hash"]!==null || $r["phone_number_encrypted"]!==null) exit(3);
'
legacyIdentityHeartbeat=$(api mobile_heartbeat "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\",\"imei\":\"490154203237518\",\"phone_number\":\"13912345678\"}")
TEST_RESPONSE="$legacyIdentityHeartbeat" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["bound"] and "imei_bound" not in j and "phone_number_bound" not in j,j'
legacyIdentityCheck=$(api mobile_check "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\",\"imei\":\"490154203237520\"}")
TEST_RESPONSE="$legacyIdentityCheck" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["bound"] and "imei_bound" not in j,j'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$r=$p->query("SELECT imei_hash,imei_encrypted,phone_number_hash,phone_number_encrypted FROM phonehub_mobile_devices WHERE phone_id=REPEAT(CHAR(98),64) LIMIT 1")->fetch(PDO::FETCH_ASSOC);
if (!$r || array_filter(array_values($r),static fn($v)=>$v!==null)) exit(4);
'

after=$(api package "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin\"}")
TEST_RESPONSE="$after" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and "envelope" in j,j'
TEST_RESPONSE="$after" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and len(j["envelope"]["nonce"])>12 and len(j["content_key"])>=43,j'
# Download record filters: show records for the matching customer/package
# without revealing device identity; compact pages show 10 records.
php -r '
require "app/core.php";
$id=sql("SELECT id FROM phonehub_users WHERE username=?",["phonehub_ci_user"])->fetchColumn();
$ins=db()->prepare("INSERT INTO phonehub_package_downloads(user_id,package_id,device_id,downloaded_at) VALUES(?,?,?,UTC_TIMESTAMP())");
for($i=0;$i<51;$i++)$ins->execute([$id,"ci-download-history",str_repeat("a",64)]);
'
historyCookies=$(mktemp);historyHtml=$(mktemp)
curl -fsS -c "$historyCookies" 'http://127.0.0.1:18765/index.php' -o "$historyHtml"
historyCsrf=$(python3 -c 'import re,sys;m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",open(sys.argv[1]).read());assert m;print(m.group(1))' "$historyHtml")
historyLogin=$(curl -fsS -b "$historyCookies" -c "$historyCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$historyCsrf" --data-urlencode 'action=login' --data-urlencode 'username=ci_ai_owner' --data-urlencode 'password=ci-owner-test-123456')
TEST_RESPONSE="$historyLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -b "$historyCookies" 'http://127.0.0.1:18765/index.php?view=releases&download_q=ci-download-history&download_page=2' -o "$historyHtml"
grep -q '操作包下载记录' "$historyHtml"
grep -q '共 51 条' "$historyHtml"
grep -q '第 2 / 6 页' "$historyHtml"
TEST_HTML="$historyHtml" python3 -c 'import os,re;s=open(os.environ["TEST_HTML"]).read();section=re.search(r"<section[^>]+id=\"operation-download-history\"[^>]*>(.*?)</section>",s,re.S);assert section and len(re.findall(r"<td>ci-download-history</td>",section.group(1)))==10'
if grep -q 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' "$historyHtml"; then
  echo 'Downloads page displayed device fingerprint' >&2;exit 1
fi
# Release tasks are compact, prepared tasks first; historical tasks remain paginated.
php -r '
require "app/core.php";
$ins=db()->prepare("INSERT INTO phonehub_automation_releases(token_id,idempotency_key,platform,channel,version,min_client,filename,storage_name,size_bytes,sha256,status) VALUES(0,?,\"core\",\"stable\",?,\"0.0.0\",\"fixture.zip\",?,1,?,?)");
for($i=1;$i<=24;$i++){
  $ins->execute(["ci-compact-stage-".$i,"99.58.".$i,"ci-compact-stage-".$i.".zip",str_repeat("a",64),$i<=12?"prepared":"published"]);
}
'
curl -fsS -b "$historyCookies" 'http://127.0.0.1:18765/index.php?view=releases' -o "$historyHtml"
TEST_HTML="$historyHtml" python3 -c 'import os,re;s=open(os.environ["TEST_HTML"]).read();m=re.search(r"<section[^>]+id=\"automation-release-tasks\"[^>]*>(.*?)</section>",s,re.S);assert m;section=m.group(1);assert len(re.findall(r"<tr><td>",section))==10;assert "99.58.12" in section and "99.58.24" not in section and "批准 stable" in section and "全部记录" in section'
curl -fsS -b "$historyCookies" 'http://127.0.0.1:18765/index.php?view=releases&stage_status=all' -o "$historyHtml"
TEST_HTML="$historyHtml" python3 -c 'import os,re;s=open(os.environ["TEST_HTML"]).read();m=re.search(r"<section[^>]+id=\"automation-release-tasks\"[^>]*>(.*?)</section>",s,re.S);assert m;section=m.group(1);assert len(re.findall(r"<tr><td>",section))==10 and "99.58.24" in section and "已发布" in section'
curl -fsS -b "$historyCookies" 'http://127.0.0.1:18765/index.php?view=releases&stage_status=pending&stage_page=2' -o "$historyHtml"
TEST_HTML="$historyHtml" python3 -c 'import os,re;s=open(os.environ["TEST_HTML"]).read();m=re.search(r"<section[^>]+id=\"automation-release-tasks\"[^>]*>(.*?)</section>",s,re.S);assert m and "99.58.1" in m.group(1) and "99.58.12" not in m.group(1)'
php -r 'require "app/core.php";sql("DELETE FROM phonehub_automation_releases WHERE token_id=0 AND idempotency_key LIKE ?",["ci-compact-stage-%"]);'
curl -fsS -b "$historyCookies" 'http://127.0.0.1:18765/index.php?view=audit&audit_q=ci_open_plan_user' -o "$historyHtml"
grep -q '查询审计记录' "$historyHtml"
grep -q 'account_plan_change' "$historyHtml"
rm -f "$historyCookies" "$historyHtml"
# The download audit is keyed by package ID; older records do not identify version.
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$count=$p->query("SELECT COUNT(*) FROM phonehub_package_downloads WHERE package_id=CHAR(100,111,117,121,105,110)")->fetchColumn();
if ((int)$count<1) exit(4);
'

# Old heartbeat keeps its legacy field names, new batch validates each phone.
legacyHeartbeat=$(api client_heartbeat "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$legacyHeartbeat" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and "batch" not in j and "features" in j,j'
batchHeartbeat=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$batchHeartbeat" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); b=j["batch"]; p=b["phones"]; a=b["ai"]; packs=b["packages"]; assert j["ok"] and "computer" in j and "session_expires_at" in j and len(p)==1 and p[0]["bound"] and p[0]["status"]=="bound",j; assert any(x["package_id"]=="douyin" and x["download_allowed"] and x["update_available"] for x in packs),j; assert set(a)=={"enabled","server_mode_available","client_key_allowed"},j; assert "content_key" not in str(b) and "envelope" not in str(b) and "api_key" not in str(b),j'
batchNoPhone=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$batchNoPhone" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["batch"]["phones"]==[] and not any(x["download_allowed"] for x in j["batch"]["packages"]),j'
unknownPhone=$(printf 'd%.0s' {1..64})
batchUnknown=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$unknownPhone\"}],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$batchUnknown" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and not j["batch"]["phones"][0]["bound"] and j["batch"]["phones"][0]["status"]=="not_bound" and not any(x["download_allowed"] for x in j["batch"]["packages"]),j'
# Retired identity fields in old batch payloads are ignored.
legacyBatch=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\",\"imei\":\"490154203237520\",\"phone_number\":\"13912345679\"}],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$legacyBatch" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); p=j["batch"]["phones"][0]; assert j["ok"] and p["bound"] and p["status"]=="bound" and "imei_bound" not in p,j'
batchDuplicate=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"},{\"phone_id\":\"$PHONE\"}]}}")
TEST_RESPONSE="$batchDuplicate" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="DUPLICATE_PHONE_ID",j'
batchBadVersion=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[],\"package_versions\":{\"douyin\":\"not-an-int\"}}}")
TEST_RESPONSE="$batchBadVersion" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="INVALID_PACKAGE_VERSION",j'
tooMany=$(python3 -c 'import json; print(json.dumps({"device_id":"a"*64,"batch":{"phones":[{"phone_id":format(i,"064x")} for i in range(9)]}}))')
batchTooMany=$(api client_heartbeat "$tooMany")
TEST_RESPONSE="$batchTooMany" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="HEARTBEAT_BATCH_LIMIT",j'
listed=$(api mobile_list "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$listed" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["active_count"]==1 and "imei_bound" not in j["devices"][0],j'
# Historical hashed bans on existing rows continue to work without
# exposing old IMEI/number creation APIs.
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$hash=hash("sha256","historical-row-fixture");
$p->prepare("UPDATE phonehub_mobile_devices SET phone_number_hash=? WHERE phone_id=?")
  ->execute([$hash,str_repeat("b",64)]);
$p->prepare("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by) VALUES(?,?,?,1,0)")
  ->execute(["phone_hash",$hash,"CI historical block"]);
'
numberBlocked=$(api mobile_check "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\"}")
TEST_RESPONSE="$numberBlocked" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="DEVICE_BLACKLISTED",j'
batchBlocked=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$batchBlocked" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); p=j["batch"]["phones"][0]; assert j["ok"] and not p["bound"] and p["status"]=="blacklisted",j'
# A mixed eight-phone batch preserves input order and matches both legacy
# stored hash bans and direct bans on unbound phones; unrelated identifier
# types must not block a phone.
php -r '
require "app/core.php";
$s=db()->prepare("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by) VALUES(?,?,?,1,0)");
$s->execute(["phone_id",hash("sha256","ci-batch-direct-ban"),"CI mixed batch"]);
$s->execute(["computer_id",hash("sha256","ci-batch-other-type"),"CI mixed batch"]);
'
mixedBatchBody=$(TEST_DEVICE="$DEVICE" TEST_PHONE="$PHONE" python3 -c 'import os,json,hashlib;h=lambda s:hashlib.sha256(s.encode()).hexdigest();ids=[os.environ["TEST_PHONE"],h("ci-batch-direct-ban"),h("ci-batch-other-type")]+[h("ci-batch-unbound-"+str(i)) for i in range(5)];print(json.dumps({"device_id":os.environ["TEST_DEVICE"],"batch":{"phones":[{"phone_id":p} for p in ids],"package_versions":{"douyin":0}}}))')
mixedBatch=$(api client_heartbeat "$mixedBatchBody")
TEST_RESPONSE="$mixedBatch" TEST_BODY="$mixedBatchBody" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);req=json.loads(os.environ["TEST_BODY"]);p=j["batch"]["phones"];assert j["ok"] and [x["phone_id"] for x in p]==[x["phone_id"] for x in req["batch"]["phones"]] and [x["status"] for x in p]==["blacklisted","blacklisted"]+["not_bound"]*6 and not any(x["bound"] for x in p) and not any(x["download_allowed"] for x in j["batch"]["packages"]),j'
php -r 'require "app/core.php";sql("DELETE FROM phonehub_mobile_blacklist WHERE reason=?",["CI mixed batch"]);'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$p->prepare("UPDATE phonehub_mobile_blacklist SET enabled=0 WHERE identifier_type=? AND reason=?")->execute(["phone_hash","CI historical block"]);
'
# Lowering a mobile quota must prevent excess, newer devices from passing mobile_check.
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$account=$p->prepare("SELECT id FROM phonehub_users WHERE username=?");
$account->execute(["phonehub_ci_user"]);
$customerId=(int)$account->fetchColumn();
if($customerId<1) exit(2);
$p->prepare("UPDATE phonehub_user_meta SET mobile_limit=1 WHERE user_id=?")->execute([$customerId]);
$s=$p->prepare("INSERT INTO phonehub_mobile_devices(user_id,phone_id,display_name,enabled,last_seen) VALUES(?,?,?,1,UTC_TIMESTAMP())");
$s->execute([$customerId,str_repeat("c",64),"CI excess phone"]);
'
firstAllowed=$(api mobile_check "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\"}")
TEST_RESPONSE="$firstAllowed" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["bound"],j'
excessDenied=$(api mobile_check "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$(printf 'c%.0s' {1..64})\"}")
TEST_RESPONSE="$excessDenied" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and not j["bound"],j'

excessPhone=$(printf 'c%.0s' {1..64})
batchQuota=$(api client_heartbeat "{\"device_id\":\"$DEVICE\",\"batch\":{\"phones\":[{\"phone_id\":\"$PHONE\"},{\"phone_id\":\"$excessPhone\"}],\"package_versions\":{\"douyin\":0}}}")
TEST_RESPONSE="$batchQuota" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); p=j["batch"]["phones"]; assert j["ok"] and len(p)==2 and p[0]["bound"] and p[0]["status"]=="bound" and not p[1]["bound"] and p[1]["status"]=="quota_exceeded",j'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$account=$p->prepare("SELECT id FROM phonehub_users WHERE username=?");
$account->execute(["phonehub_ci_user"]);
$customerId=(int)$account->fetchColumn();
if($customerId<1) exit(2);
$p->prepare("UPDATE phonehub_user_meta SET mobile_limit=8 WHERE user_id=?")->execute([$customerId]);
$p->prepare("DELETE FROM phonehub_mobile_devices WHERE phone_id=? AND user_id=?")->execute([str_repeat("c",64),$customerId]);
'
# Capability discovery returns only true-valued fields; disabled keys are omitted.
for action in license_status capabilities client_config client_heartbeat; do
  cap=$(api "$action" "{\"device_id\":\"$DEVICE\"}")
  TEST_RESPONSE="$cap" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); f=j["features"]; assert j["ok"] and all(v is True for v in f.values()),j; assert not any(k in f for k in ("mcp_available","skill_available","mcp_codex_available","mcp_harness_available")),j'
done
# Positive permissions must appear as true; ungranted features remain entirely absent.
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$p->exec("UPDATE phonehub_users SET entitlements=\x27[\x22douyin\x22,\x22mcp\x22,\x22mcp-codex\x22]\x27 WHERE username=\x27phonehub_ci_user\x27");
$p->exec("UPDATE phonehub_feature_settings SET setting_value=\x271\x27 WHERE setting_key IN (\x27mcp_enabled\x27,\x27mcp_codex_enabled\x27)");
'
capEnabled=$(api capabilities "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$capEnabled" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); f=j["features"]; assert f["mcp_available"] is True and f["mcp_codex_available"] is True and "mcp_harness_available" not in f and "skill_available" not in f and all(v is True for v in f.values()),j'
php -r '
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$p->exec("UPDATE phonehub_users SET entitlements=\x27[\x22douyin\x22]\x27 WHERE username=\x27phonehub_ci_user\x27");
$p->exec("UPDATE phonehub_feature_settings SET setting_value=\x270\x27 WHERE setting_key IN (\x27mcp_enabled\x27,\x27mcp_codex_enabled\x27)");
'
mcpDisabled=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"mcp\",\"channel\":\"stable\",\"current_version\":\"0.0.0\"}")
TEST_RESPONSE="$mcpDisabled" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="FEATURE_DISABLED",j'
for platform in mcp-codex mcp-harness; do
  denied=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"$platform\",\"channel\":\"stable\",\"current_version\":\"0.0.0\"}")
  TEST_RESPONSE="$denied" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="FEATURE_DISABLED",j'
done
aiStatus=$(api ai_status "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$aiStatus" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["enabled"] is True and "client_key_allowed" not in j and "server_mode_available" not in j and "server_key_configured" not in j,j'
byokDenied=$(api ai_chat "{\"device_id\":\"$DEVICE\",\"credential_mode\":\"client\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}")
TEST_RESPONSE="$byokDenied" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="CLIENT_KEY_FORBIDDEN",j'
serverMissing=$(api ai_chat "{\"device_id\":\"$DEVICE\",\"credential_mode\":\"server\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}")
TEST_RESPONSE="$serverMissing" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="AI_NOT_CONFIGURED",j'
logs=$(api log_batch "{\"device_id\":\"$DEVICE\",\"logs\":[{\"level\":\"info\",\"event\":\"ci\",\"message\":\"hello\"}]}")
TEST_RESPONSE="$logs" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["received"]==1,j'
update=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\",\"current_version\":\"0.7.1\"}")
TEST_RESPONSE="$update" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and not j["available"],j'
read -r releaseId releaseHash <<< "$(php tests/seed-release.php | tr '|' ' ')"
# Login extensions are opt-in, bounded and advisory. Never print login payloads.
login_offer() {
  curl -fsS -X POST "$BASE""login" -H 'Content-Type: application/json' \
    --data "{\"username\":\"phonehub_ci_user\",\"password\":\"test-secret-123456\",\"device_id\":\"$DEVICE\"$1}"
}
loginLegacy=$(login_offer '')
TEST_LOGIN="$loginLegacy" python3 -c 'import os,json;j=json.loads(os.environ["TEST_LOGIN"]);assert j["ok"] and "login_core" not in j and "login_bootstrap" not in j'
loginMissing=$(login_offer ',"login_core_channel":"beta"')
TEST_LOGIN="$loginMissing" python3 -c 'import os,json;j=json.loads(os.environ["TEST_LOGIN"]);assert j["ok"] and j["login_core"]=={"ok":False,"error_code":"CORE_UNAVAILABLE"}'
read -r betaId betaHash <<< "$(php tests/seed-release.php beta | tr '|' ' ')"
PHONE_ID="$PHONE" php -r 'require "app/core.php";sql("UPDATE phonehub_mobile_devices SET last_seen=? WHERE phone_id=?",["2020-01-01 00:00:00",getenv("PHONE_ID")]);'
loginCombined=$(login_offer ",\"login_core_channel\":\"beta\",\"client_version\":\"0.17.89\",\"login_bootstrap\":{\"phones\":[{\"phone_id\":\"$PHONE\"}],\"package_versions\":{\"douyin\":0}}")
TEST_LOGIN="$loginCombined" PHONE_ID="$PHONE" BETA_ID="$betaId" php -r '
require "app/core.php";require "app/releases.php";
$j=json_decode(getenv("TEST_LOGIN"),true);$o=$j["login_core"]??[];$r=$o["release"]??[];$b=$j["login_bootstrap"]??[];
$keys=array_keys($r);sort($keys);$expected=["id","platform","channel","version","min_client","manifest","signature","sha256","size_bytes","filename"];sort($expected);
if(!$j["ok"]||!($o["ok"]??false)||$o["latest_version"]!=="0.8.0"||(int)$r["id"]!==(int)getenv("BETA_ID")||$r["channel"]!=="beta"||$keys!==$expected){fwrite(STDERR,"Login core offer contract mismatch\n");exit(1);}
if(!sodium_crypto_sign_verify_detached(base64_decode($r["signature"],true),base64_decode($r["manifest"],true),base64_decode(release_public_key(),true)))exit(2);
if(empty($b["plan_name"])||!isset($b["computer"]["device_limit"],$b["mobile"]["mobile_limit"],$b["features"],$b["batch"]["ai"]))exit(3);
$p=$b["batch"]["phones"][0]??[];if(($p["phone_id"]??null)!==getenv("PHONE_ID")||empty($p["bound"]))exit(4);
$pk=array_column($b["batch"]["packages"],null,"package_id");if(empty($pk["douyin"]["download_allowed"])||!$pk["douyin"]["update_available"])exit(5);
if(sql("SELECT last_seen FROM phonehub_mobile_devices WHERE phone_id=?",[getenv("PHONE_ID")])->fetchColumn()!=="2020-01-01 00:00:00")exit(6);
'
TOKEN=$(TEST_LOGIN="$loginCombined" python3 -c 'import os,json;print(json.loads(os.environ["TEST_LOGIN"])["token"])')
freshLicense=$(api license_status "{\"device_id\":\"$DEVICE\"}")
TEST_LOGIN="$loginCombined" TEST_RESPONSE="$freshLicense" python3 -c 'import os,json;b=json.loads(os.environ["TEST_LOGIN"])["login_bootstrap"];f=json.loads(os.environ["TEST_RESPONSE"]);assert f["ok"];assert all(b[k]==f[k] for k in ("plan_name","license_until","computer","mobile","entitlements","features","session_expires_at"))'
# A login offer does not replace authenticated release download checks.
wrongDevice=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE""update_download" -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" --data "{\"device_id\":\"$(printf 'f%.0s' {1..64})\",\"release_id\":$betaId}")
test "$wrongDevice" = 403
curl -fsS -X POST "$BASE""update_download" -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" --data "{\"device_id\":\"$DEVICE\",\"release_id\":$betaId}" -o /tmp/phonehub-ci-login-beta.zip
test "$(sha256sum /tmp/phonehub-ci-login-beta.zip | cut -d ' ' -f1)" = "$betaHash"
rm -f /tmp/phonehub-ci-login-beta.zip
loginStable=$(login_offer ',"login_core_channel":"stable","login_bootstrap":true')
TEST_LOGIN="$loginStable" python3 -c 'import os,json;j=json.loads(os.environ["TEST_LOGIN"]);assert j["ok"] and j["login_core"]["release"]["channel"]=="stable" and all(not p["download_allowed"] for p in j["login_bootstrap"]["batch"]["packages"])'
# An oversized signed beta manifest must omit the core offer (fallback).
BETA_ID="$betaId" php -r 'require "app/core.php";require "app/releases.php";$id=(int)getenv("BETA_ID");$m=json_decode(sql("SELECT manifest FROM phonehub_releases WHERE id=?",[$id])->fetchColumn(),true);$m["notes"]=str_repeat("x",10000);$raw=json_encode($m,JSON_THROW_ON_ERROR);[$secret,$public]=release_keypair();sql("UPDATE phonehub_releases SET manifest=?,signature=? WHERE id=?",[$raw,base64_encode(sodium_crypto_sign_detached($raw,$secret)),$id]);'
loginLarge=$(login_offer ',"login_core_channel":"beta","login_bootstrap":{"phones":[{"phone_id":"invalid"}]}')
TEST_LOGIN="$loginLarge" python3 -c 'import os,json;j=json.loads(os.environ["TEST_LOGIN"]);assert j["ok"] and "login_core" not in j and "login_bootstrap" not in j'
TOKEN=$(TEST_LOGIN="$loginLarge" python3 -c 'import os,json;print(json.loads(os.environ["TEST_LOGIN"])["token"])')
BETA_ID="$betaId" php -r 'require "app/core.php";require "app/releases.php";$id=(int)getenv("BETA_ID");$name=sql("SELECT storage_name FROM phonehub_releases WHERE id=?",[$id])->fetchColumn();sql("DELETE FROM phonehub_releases WHERE id=?",[$id]);if(is_string($name)&&preg_match("/^[a-f0-9]{40}\\.zip$/D",$name))unlink(release_store()."/".$name);'
unset loginLegacy loginMissing loginCombined loginStable loginLarge TEST_LOGIN

# Regression: hundreds of recently inserted *lower* versions must not hide
# the signed 0.8.0 release from either latest or top-30 version lookups.
php -r '
require "app/core.php";
$pdo=db();$pdo->beginTransaction();
$statement=$pdo->prepare("INSERT INTO phonehub_releases
 (platform,channel,version,min_client,notes,filename,storage_name,size_bytes,sha256,manifest,signature,enabled)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,1)");
for($i=1;$i<=520;$i++){
 $v="0.1.".$i;
 $statement->execute(["core","stable",$v,"0.7.1","CI older version",
 "ci-$v.zip",bin2hex(random_bytes(20)).".zip",10,str_repeat("c",64),"{}",base64_encode(random_bytes(64))]);
}
$pdo->commit();
'
releaseList=$(api update_list "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\"}")
TEST_RESPONSE="$releaseList" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and len(j["releases"])==30 and j["releases"][0]["version"]=="0.8.0",j'

compatOld=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\",\"current_version\":\"0.7.1\",\"client_version\":\"0.6.0\"}")
TEST_RESPONSE="$compatOld" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["available"] and j["client_upgrade_required"] and j["minimum_client_version"]=="0.7.1" and j["server_protocol_version"]==1,j'
compatNew=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\",\"current_version\":\"0.7.1\",\"client_version\":\"0.7.1\"}")
TEST_RESPONSE="$compatNew" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and not j["client_upgrade_required"],j'
invalidVersion=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\",\"current_version\":\"0.7.1\",\"client_version\":\"not-a-version\"}")
TEST_RESPONSE="$invalidVersion" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"] and j["error_code"]=="INVALID_CLIENT_VERSION",j'
blockedDownload=$(curl -sS -w '\n%{http_code}' -X POST "$BASE""update_download" -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" --data "{\"device_id\":\"$DEVICE\",\"release_id\":$releaseId,\"client_version\":\"0.6.0\"}")
TEST_RESPONSE="$blockedDownload" python3 -c 'import os,json;s=os.environ["TEST_RESPONSE"].splitlines();j=json.loads(s[0]);assert s[-1]=="409" and not j["ok"] and j["error_code"]=="CLIENT_UPGRADE_REQUIRED",s'
newer=$(api update_check "{\"device_id\":\"$DEVICE\",\"platform\":\"core\",\"channel\":\"stable\",\"current_version\":\"0.7.1\"}")
TEST_RESPONSE="$newer" php -r '$j=json_decode(getenv("TEST_RESPONSE"),true);if(!$j["ok"]||!$j["available"]||$j["latest_version"]!=="0.8.0")exit(1);$r=$j["release"];$pub=base64_decode($r["public_key"],true);$raw=base64_decode($r["manifest"],true);$signature=base64_decode($r["signature"],true);if(!sodium_crypto_sign_verify_detached($signature,$raw,$pub))exit(2);'
curl -fsS -X POST "$BASE""update_download" -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $TOKEN" -o /tmp/phonehub-ci-update.zip \
  --data "{\"device_id\":\"$DEVICE\",\"release_id\":$releaseId}"
actualHash=$(sha256sum /tmp/phonehub-ci-update.zip | cut -d ' ' -f1)
[ "$actualHash" = "$releaseHash" ] || { echo 'Signed update download has wrong SHA256';exit 1; }
rangeCode=$(curl -sS -w '%{http_code}' -X POST "$BASE""update_download" \
  -H 'Content-Type: application/json' -H 'Range: bytes=0-9' \
  -H "Authorization: Bearer $TOKEN" -o /tmp/phonehub-ci-range.bin \
  --data "{\"device_id\":\"$DEVICE\",\"release_id\":$releaseId}")
[ "$rangeCode" = 206 ] && [ "$(wc -c </tmp/phonehub-ci-range.bin)" = 10 ]
# Range errors must remain JSON rather than ZIP, and valid ranges must match
# the verified full file. Same-size corruption must still fail closed.
cmp -n 10 /tmp/phonehub-ci-update.zip /tmp/phonehub-ci-range.bin
for invalidRange in 'bytes=0-1,3-4' 'bytes=-10' 'bytes=999999999999-'; do
  rangeError=$(curl -sS -w '\n%{http_code}' -X POST "$BASE""update_download" \
    -H 'Content-Type: application/json' -H "Range: $invalidRange" \
    -H "Authorization: Bearer $TOKEN" --data "{\"device_id\":\"$DEVICE\",\"release_id\":$releaseId}")
  TEST_RESPONSE="$rangeError" python3 -c 'import os,json;s=os.environ["TEST_RESPONSE"].splitlines();assert s[-1]=="416" and json.loads(s[0])["error_code"]=="INVALID_RANGE"'
done
CI_RELEASE_ID="$releaseId" php -r 'require "app/core.php";require "app/releases.php";$p=release_store()."/".sql("SELECT storage_name FROM phonehub_releases WHERE id=?",[(int)getenv("CI_RELEASE_ID")])->fetchColumn();$s=file_get_contents($p);$s[0]=chr(ord($s[0])^1);file_put_contents($p,$s);'
corruptRange=$(curl -sS -w '\n%{http_code}' -X POST "$BASE""update_download" \
  -H 'Content-Type: application/json' -H 'Range: bytes=0-9' \
  -H "Authorization: Bearer $TOKEN" --data "{\"device_id\":\"$DEVICE\",\"release_id\":$releaseId}")
CI_RELEASE_ID="$releaseId" php -r 'require "app/core.php";require "app/releases.php";$p=release_store()."/".sql("SELECT storage_name FROM phonehub_releases WHERE id=?",[(int)getenv("CI_RELEASE_ID")])->fetchColumn();copy("/tmp/phonehub-ci-update.zip",$p);'
TEST_RESPONSE="$corruptRange" python3 -c 'import os,json;s=os.environ["TEST_RESPONSE"].splitlines();assert s[-1]=="503" and json.loads(s[0])["error_code"]=="FILE_CORRUPT"'

# Owner can delete only disabled old core whose channel still has a newer
# enabled version; verified ZIP and latest signed release remain untouched.
coreOwnerCookies=$(mktemp);coreOwnerHtml=$(mktemp)
curl -fsS -c "$coreOwnerCookies" 'http://127.0.0.1:18765/index.php' -o "$coreOwnerHtml"
coreOwnerCsrf=$(python3 -c 'import re,sys;s=open(sys.argv[1]).read();m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",s);assert m;print(m.group(1))' "$coreOwnerHtml")
coreOwnerLogin=$(curl -sS -b "$coreOwnerCookies" -c "$coreOwnerCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$coreOwnerCsrf" --data-urlencode 'action=login' --data-urlencode 'username=ci_ai_owner' --data-urlencode 'password=ci-owner-test-123456')
TEST_RESPONSE="$coreOwnerLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
legacyCoreInfo=$(php -r '
require "app/core.php";require "app/releases.php";
$filename=bin2hex(random_bytes(20)).".zip";
$path=release_store()."/".$filename;
file_put_contents($path,"ci-obsolete-core-archive");
sql("INSERT INTO phonehub_releases
 (platform,channel,version,min_client,notes,filename,storage_name,size_bytes,sha256,manifest,signature,enabled)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
 ["core","stable","0.7.0","0.7.0","ci obsolete","ci-old-core.zip",
  $filename,filesize($path),hash_file("sha256",$path),"{}",base64_encode(random_bytes(64))]);
echo db()->lastInsertId()."|".$path;
')
oldCoreId="${legacyCoreInfo%%|*}"
oldCorePath="${legacyCoreInfo#*|}"
curl -fsS -b "$coreOwnerCookies" 'http://127.0.0.1:18765/index.php?view=releases&release_q=0.7.0' -o "$coreOwnerHtml"
grep -q 'data-action="release-delete"' "$coreOwnerHtml"
newestDelete=$(curl -sS -b "$coreOwnerCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$coreOwnerCsrf" --data-urlencode 'action=release_delete' \
 --data-urlencode "id=$releaseId")
TEST_RESPONSE="$newestDelete" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert not j["ok"],j'
removedCore=$(curl -sS -b "$coreOwnerCookies" -X POST 'http://127.0.0.1:18765/index.php' \
 --data-urlencode "csrf=$coreOwnerCsrf" --data-urlencode 'action=release_delete' \
 --data-urlencode "id=$oldCoreId")
TEST_RESPONSE="$removedCore" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"] and j["deleted"] and not j["file_cleanup_pending"],j'
test ! -f "$oldCorePath"
OLD_CORE_ID="$oldCoreId" LATEST_CORE_ID="$releaseId" EXPECTED_HASH="$releaseHash" php -r '
require "app/core.php";require "app/releases.php";
if((int)sql("SELECT COUNT(*) FROM phonehub_releases WHERE id=?",[(int)getenv("OLD_CORE_ID")])->fetchColumn()!==0)exit(4);
$latest=sql("SELECT storage_name FROM phonehub_releases WHERE id=?",[(int)getenv("LATEST_CORE_ID")])->fetch();
if(!$latest || !hash_equals(getenv("EXPECTED_HASH"),hash_file("sha256",release_store()."/".$latest["storage_name"])))exit(5);
if((int)sql("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action=?",["release_delete"])->fetchColumn()<1)exit(6);
'
echo 'CI HTTP smoke: obsolete core deletion protected active latest and signed archive'
rm -f "$coreOwnerCookies" "$coreOwnerHtml"
rm -f /tmp/phonehub-ci-update.zip /tmp/phonehub-ci-range.bin
# New blacklist action uses only phone fingerprint, not IMEI/SIM number.
php -r '
$cfg=require "storage/config.php";
$pdo=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
$s=$pdo->prepare("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by) VALUES(?,?,?,1,0)");
$s->execute(["phone_id",str_repeat("b",64),"CI fingerprint blacklist"]);
'
blocked=$(api mobile_check "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\"}")
TEST_RESPONSE="$blocked" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error_code"]=="DEVICE_BLACKLISTED",j'
rebind=$(api mobile_bind "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\"}")
TEST_RESPONSE="$rebind" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "拉黑" in j["error"],j'
blockedPackage=$(api package "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin\"}")
TEST_RESPONSE="$blockedPackage" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "绑定" in j["error"],j'
unbound=$(api mobile_unbind "{\"device_id\":\"$DEVICE\",\"phone_id\":\"$PHONE\"}")
TEST_RESPONSE="$unbound" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and j["unbound"],j'
again=$(api package "{\"device_id\":\"$DEVICE\",\"package_id\":\"douyin\"}")
TEST_RESPONSE="$again" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] is False and "绑定" in j["error"],j'
devices=$(api device_list "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$devices" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert j["ok"] and len(j["devices"])>=1,j'
# Blacklisting a computer ID immediately rejects existing sessions and future logins.
php -r '
require "app/core.php"; require "app/devices.php";
$cfg=require "storage/config.php";
$p=new PDO("mysql:host=".$cfg["db_host"].";port=".$cfg["db_port"].";dbname=".$cfg["db_name"].";charset=utf8mb4",$cfg["db_user"],$cfg["db_pass"]);
device_insert_blacklist($p,"computer_id",str_repeat("a",64),"CI computer block",0);
'
pcBlocked=$(api session "{\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$pcBlocked" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and j["error"],j'
loginBlocked=$(curl -sS -X POST "$BASE""login" -H 'Content-Type: application/json' --data "{\"username\":\"phonehub_ci_user\",\"password\":\"test-secret-123456\",\"device_id\":\"$DEVICE\"}")
TEST_RESPONSE="$loginBlocked" python3 -c 'import os,json; j=json.loads(os.environ["TEST_RESPONSE"]); assert not j["ok"] and "禁止" in j["error"],j'
# PHP timing telemetry must be opt-in, structured and free of client secrets.
grep -q 'PhoneHub heartbeat_perf status=200 ' /tmp/phonehub-ci-server.log
grep -q 'connect_ms=.*auth_ms=.*db_ms=.*package_ms=.*response_ms=' /tmp/phonehub-ci-server.log
grep -q 'PhoneHub heartbeat_perf status=200 action=license_status ' /tmp/phonehub-ci-server.log
grep -q 'PhoneHub heartbeat_perf status=200 action=client_heartbeat ' /tmp/phonehub-ci-server.log
grep -q 'PhoneHub heartbeat_perf status=200 action=login .*password_ms=.*transaction_ms=' /tmp/phonehub-ci-server.log
echo 'CI HTTP smoke: stored anonymized telemetry and global performance dashboard'
php -r '
require "app/core.php";
$rows=sql("SELECT action,http_status,total_ms,db_ms,query_count FROM phonehub_api_perf_samples")->fetchAll();
$types=array_column($rows,"action");
if(count($rows)<2 || !in_array("license_status",$types,true) || !in_array("client_heartbeat",$types,true) || !in_array("login",$types,true))exit(10);
'
perfCookies=$(mktemp);perfHtml=$(mktemp)
curl -fsS -c "$perfCookies" 'http://127.0.0.1:18765/index.php' -o "$perfHtml"
perfCsrf=$(python3 -c 'import re,sys;m=re.search(r"name=.csrf. content=.([0-9a-f]{64}).",open(sys.argv[1]).read());assert m;print(m.group(1))' "$perfHtml")
perfLogin=$(curl -fsS -b "$perfCookies" -c "$perfCookies" -X POST 'http://127.0.0.1:18765/index.php' --data-urlencode "csrf=$perfCsrf" --data-urlencode 'action=login' --data-urlencode 'username=ci_ai_owner' --data-urlencode 'password=ci-owner-test-123456')
TEST_RESPONSE="$perfLogin" python3 -c 'import os,json;j=json.loads(os.environ["TEST_RESPONSE"]);assert j["ok"],j'
curl -fsS -b "$perfCookies" 'http://127.0.0.1:18765/index.php?view=performance' -o "$perfHtml"
grep -q '接口性能监控' "$perfHtml"
grep -q '数据库 P95' "$perfHtml"
grep -q 'client_heartbeat' "$perfHtml"
grep -q 'license_status' "$perfHtml"
rm -f "$perfCookies" "$perfHtml"
if grep -Fq "$TOKEN" /tmp/phonehub-ci-server.log; then echo 'Bearer leaked to timing logs' >&2; exit 10; fi
# Client password changes use the same Argon2id/PASSWORD_DEFAULT fallback as registration.
oldClientPassword='ci-api-old-password-123'
newClientPassword='abcdefghi'
passwordDevice='ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
php -r 'require "app/core.php";sql("INSERT INTO phonehub_users(username,password_hash,entitlements,device_limit) VALUES(?,?,?,2)",["ci_api_password",password_hash_safe("ci-api-old-password-123"),"[]"]);'
passwordLoginBody=$(printf '{"username":"ci_api_password","password":"%s","device_id":"%s"}' "$oldClientPassword" "$passwordDevice")
passwordLogin=$(curl -fsS -X POST "$BASE""login" -H 'Content-Type: application/json' --data "$passwordLoginBody")
TOKEN=$(TEST_LOGIN="$passwordLogin" python3 -c 'import os,json;x=json.loads(os.environ["TEST_LOGIN"]);assert x["ok"],x;print(x["token"])')
passwordOtherDevice=$(php -r 'echo hash("sha256","ci-password-other-device");')
passwordOtherBody=$(printf '{"username":"ci_api_password","password":"%s","device_id":"%s"}' "$oldClientPassword" "$passwordOtherDevice")
passwordOtherLogin=$(curl -fsS -X POST "$BASE""login" -H 'Content-Type: application/json' --data "$passwordOtherBody")
passwordOtherToken=$(TEST_LOGIN="$passwordOtherLogin" python3 -c 'import os,json;x=json.loads(os.environ["TEST_LOGIN"]);assert x["ok"],x;print(x["token"])')
invalidPasswordBody=$(printf '{"device_id":"%s","old_password":"%s","new_password":[]}' "$passwordDevice" "$oldClientPassword")
invalidPassword=$(curl -sS -X POST "$BASE""password" -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" --data "$invalidPasswordBody")
TEST_RESPONSE="$invalidPassword" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert not x["ok"],x'
shortChangeBody=$(printf '{"device_id":"%s","old_password":"%s","new_password":"12345678"}' "$passwordDevice" "$oldClientPassword")
shortChange=$(api password "$shortChangeBody")
TEST_RESPONSE="$shortChange" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert not x["ok"],x'
passwordChangeBody=$(printf '{"device_id":"%s","old_password":"%s","new_password":"%s"}' "$passwordDevice" "$oldClientPassword" "$newClientPassword")
passwordChanged=$(api password "$passwordChangeBody")
TEST_RESPONSE="$passwordChanged" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert x["ok"],x'
passwordCurrentSession=$(api session "$(printf '{"device_id":"%s"}' "$passwordDevice")")
TEST_RESPONSE="$passwordCurrentSession" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert x["ok"],x'
passwordOtherSession=$(curl -sS -X POST "$BASE""session" -H 'Content-Type: application/json' -H "Authorization: Bearer $passwordOtherToken" --data "$(printf '{"device_id":"%s"}' "$passwordOtherDevice")")
TEST_RESPONSE="$passwordOtherSession" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert not x["ok"],x'
PASSWORD_USER='ci_api_password' NEW_PASSWORD="$newClientPassword" php -r 'require "app/core.php";$h=(string)sql("SELECT password_hash FROM phonehub_users WHERE username=?",[getenv("PASSWORD_USER")])->fetchColumn();if(!$h || $h===getenv("NEW_PASSWORD") || !password_verify(getenv("NEW_PASSWORD"),$h))exit(1);'
oldPasswordLogin=$(curl -sS -X POST "$BASE""login" -H 'Content-Type: application/json' --data "$passwordLoginBody")
TEST_RESPONSE="$oldPasswordLogin" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert not x["ok"],x'
newPasswordLoginBody=$(printf '{"username":"ci_api_password","password":"%s","device_id":"%s"}' "$newClientPassword" "$passwordDevice")
newPasswordLogin=$(curl -fsS -X POST "$BASE""login" -H 'Content-Type: application/json' --data "$newPasswordLoginBody")
TEST_RESPONSE="$newPasswordLogin" python3 -c 'import os,json;x=json.loads(os.environ["TEST_RESPONSE"]);assert x["ok"],x'
echo 'PASS: client password change, new hash verification and old-password rejection'
echo 'PASS: authenticated mobile/model/IMEI/phone ciphertext, phone and computer blacklist, authorization, logs and signed updates + automation'
