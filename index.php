<?php
declare(strict_types=1);
require __DIR__.'/app/core.php';
if(PHP_SAPI==='cli'&&($argv[1]??'')==='--maintenance-cron'){
    try{require_once __DIR__.'/app/features.php';exit(phonehub_cleanup_cron());}
    catch(Throwable $e){fwrite(STDERR,"PhoneHub scheduled cleanup failed: ".get_class($e)."\n");exit(1);}
}
// Keep login and self-update available if a legacy updater missed accounts.php.
if (is_file(__DIR__.'/app/accounts.php'))
    require_once __DIR__.'/app/accounts.php';
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
if (!installed()) { header('Location: install.php'); exit; }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        check_csrf();
        $action = $_POST['action'] ?? '';
        if(!is_string($action)||!preg_match('/^[a-z_]{1,80}$/D',$action))
            throw new RuntimeException('无效的管理操作');
        if ($action === 'login') {
            $rawName=$_POST['username']??null;$pass=$_POST['password']??null;
            if (!is_string($rawName) || !is_string($pass) || strlen($rawName)>256 || strlen($pass)>1024)
                throw new RuntimeException('管理员账号或密码格式错误');
            $name=trim($rawName);
            $bucket=hash('sha256',strtolower($name).'|'.($_SERVER['REMOTE_ADDR']??''));
            $lock=hash('sha256','phonehub-admin-login|'.db()->query('SELECT DATABASE()')->fetchColumn().'|'.$bucket);
            if ((int)sql('SELECT GET_LOCK(?,2)',[$lock])->fetchColumn()!==1)
                throw new RuntimeException('登录繁忙，请稍后再试');
            try {
                sql("DELETE FROM phonehub_admin_attempts WHERE bucket=? AND attempted_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 HOUR) LIMIT 200",[$bucket]);
                if ((int)sql("SELECT COUNT(*) FROM phonehub_admin_attempts WHERE bucket=? AND attempted_at>DATE_SUB(UTC_TIMESTAMP(), INTERVAL 15 MINUTE)",[$bucket])->fetchColumn()>=10)
                    throw new RuntimeException('尝试次数过多，请 15 分钟后再试');
                sql('INSERT INTO phonehub_admin_attempts(bucket,attempted_at) VALUES(?,UTC_TIMESTAMP())',[$bucket]);
                $attemptId=(string)db()->lastInsertId();
            } finally { sql('SELECT RELEASE_LOCK(?)',[$lock]); }
            $admin = sql('SELECT id,password_hash,enabled,auth_version FROM phonehub_admins WHERE username=?',[$name])->fetch();
            $dummy = '$2y$12$Opl.I2mSCM0yvkJqMD4I1eTUpr3Z1dPRqaY51Jcz9OqJRDCqTWX7i';
            $verified=password_verify($pass,(string)($admin['password_hash']??$dummy));
            if (!$admin || !(int)$admin['enabled'] || !$verified) throw new RuntimeException('管理员账号或密码错误');
            // Preserve attempts that started after this successful request.
            try { sql('DELETE FROM phonehub_admin_attempts WHERE bucket=? AND id<=?',[$bucket,$attemptId]); }
            catch(Throwable $e) { error_log('PhoneHub admin login cleanup: '.get_class($e)); }
            session_regenerate_id(true); $_SESSION['admin_id']=(int)$admin['id']; $_SESSION['admin_user']=$name; $_SESSION['auth_version']=(int)$admin['auth_version'];
            json_response(['ok'=>true]);
        }
        phonehub_require_action($action);
        if ($action === 'logout') {
            $_SESSION=[]; session_regenerate_id(true);
            json_response(['ok'=>true]);
        }
        if ($action === 'group_create') {
            $name = trim((string)($_POST['name'] ?? ''));
            if ($name==='' || utf8_length($name)>100) throw new RuntimeException('请输入 1–100 字的分组名称');
            sql('INSERT INTO phonehub_groups(name) VALUES(?)',[$name]);
            audit('group_create',$name);
            json_response(['ok'=>true,'message'=>'分组已创建']);
        }
        if ($action === 'group_rename') {
            $id=filter_var($_POST['id']??null,FILTER_VALIDATE_INT);
            $raw=$_POST['name']??null;
            if (!is_int($id) || $id<1 || !is_string($raw) || !preg_match('//u',$raw))
                throw new RuntimeException('分组参数无效');
            $name=trim($raw);
            if ($name==='' || utf8_length($name)>100 || preg_match('/[\x00-\x1F\x7F]/',$name))
                throw new RuntimeException('请输入 1–100 字的有效分组名称');
            $pdo=db();$pdo->beginTransaction();
            try {
                $old=sql('SELECT name FROM phonehub_groups WHERE id=? FOR UPDATE',[$id])->fetch();
                if (!$old) throw new RuntimeException('分组不存在');
                if ((string)$old['name']!==$name) {
                    if (sql('SELECT id FROM phonehub_groups WHERE name=? AND id<>?',[$name,$id])->fetch())
                        throw new RuntimeException('分组名称已存在');
                    try { sql('UPDATE phonehub_groups SET name=? WHERE id=?',[$name,$id]); }
                    catch(PDOException $e) {
                        if ((string)$e->getCode()==='23000') throw new RuntimeException('分组名称已存在');
                        throw $e;
                    }
                    audit('group_rename','id='.$id.' '.$old['name'].' -> '.$name);
                }
                $pdo->commit();
            } catch(Throwable $e) {if ($pdo->inTransaction()) $pdo->rollBack();throw $e;}
            json_response(['ok'=>true,'message'=>'分组名称已保存']);
        }
        if ($action === 'group_delete') {
            $id=(int)($_POST['id'] ?? 0);
            if ($id<1) throw new RuntimeException('分组无效');
            db()->beginTransaction();
            try {
                // Registration and settings changes take policy lock before group lock.
                sql('SELECT id FROM phonehub_registration_settings WHERE id=1 FOR UPDATE')->fetch();
                if (!sql('SELECT id FROM phonehub_groups WHERE id=? FOR UPDATE',[$id])->fetch()) throw new RuntimeException('分组不存在');
                if ((int)sql('SELECT COUNT(*) FROM phonehub_user_meta WHERE group_id=?',[$id])->fetchColumn()>0) throw new RuntimeException('请先将客户移出此分组');
                $closed=sql('UPDATE phonehub_registration_settings SET enabled=0,group_id=NULL WHERE id=1 AND group_id=?',[$id])->rowCount();
                if($closed) audit('registration_auto_close','group='.$id);
                $affected=sql("SELECT a.id FROM phonehub_announcements a WHERE a.scope='group'
                    AND (a.group_id=? OR EXISTS(SELECT 1 FROM phonehub_announcement_groups ag WHERE ag.announcement_id=a.id AND ag.group_id=?))
                    ORDER BY a.id FOR UPDATE",[$id,$id])->fetchAll(PDO::FETCH_COLUMN);
                sql('DELETE FROM phonehub_announcement_groups WHERE group_id=?',[$id]);
                foreach($affected as $announcementId) {
                    $next=sql('SELECT MIN(ag.group_id) FROM phonehub_announcement_groups ag JOIN phonehub_groups g ON g.id=ag.group_id WHERE ag.announcement_id=?',[$announcementId])->fetchColumn();
                    sql("UPDATE phonehub_announcements SET group_id=?,enabled=IF(? IS NULL,0,enabled),revision=revision+1,updated_at=UTC_TIMESTAMP() WHERE id=? AND scope='group'",
                        [$next,$next,$announcementId]);
                }
                sql('DELETE FROM phonehub_groups WHERE id=?',[$id]);
                audit('group_delete',(string)$id);
                db()->commit();
            } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
            json_response(['ok'=>true,'message'=>'分组已删除']);
        }
        if ($action === 'account_save') {
            $id=(int)($_POST['id'] ?? 0);
            $creating=$id===0;
            $name=trim((string)($_POST['username'] ?? ''));
            validate_user($name);
            $limit=(int)($_POST['device_limit'] ?? 3);
            $mobile=(int)($_POST['mobile_limit'] ?? 1);
            // Explicit plan reassignment for existing customers; omitted/blank
            // opening_plan keeps the old label and all manually edited quotas.
            $openingPlan=null;
            $rawPlan=$_POST['opening_plan']??'';
            if (!is_string($rawPlan) || strlen($rawPlan)>24 ||
                ($rawPlan!=='' && !preg_match('/^[A-Za-z0-9_-]{1,24}$/D',$rawPlan)))
                throw new RuntimeException('客户套餐参数格式不正确');
            $requestedPlan=$rawPlan;
            $planChanged=false;
            if ($creating) {
                if ($requestedPlan==='') throw new RuntimeException('创建客户时请选择开户套餐');
                if ($requestedPlan==='custom') $openingPlan='custom';
                else {
                    $plans=phonehub_opening_plans();
                    if (!isset($plans[$requestedPlan])) throw new RuntimeException('开户套餐不存在或已停用');
                    $openingPlan=$requestedPlan;
                    $limit=(int)$plans[$requestedPlan]['device_limit'];
                    $mobile=(int)$plans[$requestedPlan]['mobile_limit'];
                }
            }
            $aiEnabled=isset($_POST['ai_enabled'])?1:0;
            $allowClientAiKey=isset($_POST['allow_client_ai_key'])?1:0;
            $isGlobalOperator=in_array(admin_role(),['owner','global'],true);
            $alreadyAllowed=$id?(int)sql('SELECT allow_client_ai_key FROM phonehub_users WHERE id=?',[$id])->fetchColumn():0;
            if ($allowClientAiKey && !$alreadyAllowed) require_global_admin();
            // A staff edit must not revoke an existing global-only BYOK grant.
            if (!$isGlobalOperator) $allowClientAiKey=$alreadyAllowed;
            $aiDailyLimit=(int)($_POST['ai_daily_limit']??100);
            if ($aiDailyLimit<0 || $aiDailyLimit>5000) throw new RuntimeException('AI 每日请求额度必须为 0–5000');
            if ($allowClientAiKey && !$aiEnabled) throw new RuntimeException('关闭 AI 功能时不能单独开放客户端自带 Key');
            $group=(int)($_POST['group_id'] ?? 0);
            $enabled=isset($_POST['enabled']) ? 1 : 0;
            if ($limit<1 || $limit>100 || $mobile<0 || $mobile>1000) throw new RuntimeException('电脑限额为 1–100，手机限额为 0–1000');
            if ($group && !(int)sql('SELECT COUNT(*) FROM phonehub_groups WHERE id=?',[$group])->fetchColumn()) throw new RuntimeException('分组不存在');
            $entitlements=array_values(array_intersect(['douyin','xiaohongshu','mcp','skill','mcp-codex','mcp-harness'],(array)($_POST['entitlements'] ?? [])));
            if (array_intersect($entitlements,['mcp-codex','mcp-harness']) && !in_array('mcp',$entitlements,true))
                throw new RuntimeException('Codex、DeepSeek Harness MCP 必须同时授予 MCP 上级权限');
            $previousEntitlements=$id?(json_decode((string)sql('SELECT entitlements FROM phonehub_users WHERE id=?',[$id])->fetchColumn(),true)?:[]):[];
            $protectedEntitlements=['mcp','skill','mcp-codex','mcp-harness'];
            if (array_diff(array_intersect($protectedEntitlements,$entitlements),$previousEntitlements))
                require_global_admin();
            if (!$isGlobalOperator) {
                // A staff edit must preserve previously granted advanced scopes.
                $entitlements=array_values(array_unique(array_merge(
                    $entitlements,array_values(array_intersect($protectedEntitlements,$previousEntitlements))
                )));
            }
            $until=input_to_utc(trim((string)($_POST['license_until'] ?? '')));
            $notes=trim((string)($_POST['notes'] ?? ''));
            if (utf8_length($notes)>500) throw new RuntimeException('备注不能超过 500 字');
            // A password may be selected at creation time only. Editing an
            // existing customer never changes its password; reset remains
            // exclusively available through account_password.
            $submittedPassword=$_POST['password']??'';
            if (!is_string($submittedPassword))
                throw new RuntimeException('客户密码格式不正确');
            if (!$creating && $submittedPassword!=='')
                throw new PhoneHubPermissionException('已有客户密码请使用独立的密码重置功能修改');
            if (preg_match('/\p{Han}/u',$submittedPassword))
                throw new RuntimeException('客户密码不能包含中文');
            // Empty on creation retains existing secure random generation.
            $newPassword=$creating
                ? ($submittedPassword!==''?$submittedPassword:random_password())
                : '';
            $newPasswordHash=$creating?password_hash_safe($newPassword):'';
            db()->beginTransaction();
            if ($group && !sql('SELECT id FROM phonehub_groups WHERE id=? FOR UPDATE',[$group])->fetch())
                throw new RuntimeException('分组不存在');
            $historyBefore=[];
            if ($id) {
                $old=sql('SELECT username,enabled,device_limit FROM phonehub_users WHERE id=? FOR UPDATE',[$id])->fetch();
                if (!$old) throw new RuntimeException('账号不存在');
                $oldMeta=sql('SELECT opening_plan_code FROM phonehub_user_meta WHERE user_id=? FOR UPDATE',[$id])->fetch();
                $previousPlan=$oldMeta?($oldMeta['opening_plan_code']??null):null;
                // Fetch after acquiring the customer lock to avoid stale
                // before/after comparisons with concurrent admin changes.
                $historyBefore=phonehub_account_history_snapshots([$id])[$id]??[];
                if ($requestedPlan!=='' && $requestedPlan!==$previousPlan) {
                    if ($requestedPlan!=='custom') {
                        // Lock the currently enabled preset; never trust a
                        // browser-supplied quota or a disabled plan code.
                        $preset=sql('SELECT device_limit,mobile_limit FROM phonehub_plan_templates WHERE plan_code=? AND enabled=1 FOR UPDATE',[$requestedPlan])->fetch();
                        if (!$preset) throw new RuntimeException('目标套餐不存在或已停用，请刷新后重新选择');
                        $limit=(int)$preset['device_limit'];
                        $mobile=(int)$preset['mobile_limit'];
                    }
                    $openingPlan=$requestedPlan;
                    $planChanged=true;
                }
                if ($limit<1 || $limit>100 || $mobile<0 || $mobile>1000)
                    throw new RuntimeException('套餐额度无效，请联系管理员检查套餐配置');
                sql('UPDATE phonehub_users SET username=?,enabled=?,device_limit=?,license_until=?,entitlements=?,ai_enabled=?,allow_client_ai_key=?,ai_daily_limit=? WHERE id=?',
                    [$name,$enabled,$limit,$until,json_encode($entitlements),$aiEnabled,$allowClientAiKey,$aiDailyLimit,$id]);
                if (!$enabled || $limit<(int)$old['device_limit'])
                    sql('DELETE FROM phonehub_sessions WHERE user_id=?',[$id]);
            } else {
                sql('INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements,ai_enabled,allow_client_ai_key,ai_daily_limit) VALUES(?,?,?,?,?,?,?,?,?)',
                    [$name,$newPasswordHash,$enabled,$limit,$until,json_encode($entitlements),$aiEnabled,$allowClientAiKey,$aiDailyLimit]);
                $id=(int)db()->lastInsertId();
            }
            sql('INSERT INTO phonehub_user_meta(user_id,group_id,mobile_limit,notes,opening_plan_code) VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE group_id=VALUES(group_id),mobile_limit=VALUES(mobile_limit),notes=VALUES(notes),opening_plan_code=COALESCE(VALUES(opening_plan_code),opening_plan_code)',
                [$id,$group?:null,$mobile,$notes,$openingPlan]);
            $historyAfter=phonehub_account_history_snapshots([$id])[$id]??[];
            phonehub_account_history_record($id,$creating?'create':'update',$historyBefore,$historyAfter);
            audit('account_save',$name);
            if ($planChanged)
                audit('account_plan_change',$name.' '.($previousPlan??'legacy').' -> '.$openingPlan);
            db()->commit();
            json_response(array_merge(['ok'=>true,'message'=>'授权已保存','id'=>$id],$creating?['password'=>$newPassword,'username'=>$name]:[]));
        }
        if ($action==='account_bulk') {
            if (!function_exists('account_bulk')) throw new RuntimeException('客户管理模块缺失');
            $result=account_bulk($_POST);
            json_response(['ok'=>true,'message'=>($_POST['operation']??null)==='delete'?'已删除 '.$result['changed'].' 位客户，撤销 '.$result['revoked_sessions'].' 个会话':'批量操作完成，变更 '.$result['changed'].' 位客户']+$result);
        }
        if ($action==='account_delete') {
            $id=filter_var($_POST['id']??null,FILTER_VALIDATE_INT);
            $confirmedName=$_POST['confirm_username']??null;
            if (!is_int($id) || $id<1 || !is_string($confirmedName))
                throw new RuntimeException('请确认要删除的客户账号');
            if (!function_exists('account_delete'))
                throw new RuntimeException('客户管理模块缺失；请在系统更新中补齐 app/accounts.php');
            $result=account_delete($id,$confirmedName);
            json_response(['ok'=>true,'message'=>'客户已删除，电脑会话及手机绑定已清理']+$result);
        }
        if ($action === 'reset_sessions') {
            $id=(int)($_POST['id'] ?? 0);
            if ($id<1) throw new RuntimeException('账号无效');
            sql('DELETE FROM phonehub_sessions WHERE user_id=?',[$id]);
            audit('sessions_revoke',(string)$id);
            json_response(['ok'=>true,'message'=>'该客户会话已撤销']);
        }
        if ($action === 'revoke_session') {
            $id=(int)($_POST['id'] ?? 0);
            if ($id<1) throw new RuntimeException('电脑会话无效');
            $pdo=db();
            $pdo->beginTransaction();
            try {
                $candidate=sql('SELECT user_id FROM phonehub_sessions WHERE id=?',[$id])->fetch();
                if (!$candidate) throw new RuntimeException('电脑会话已过期或撤销，请刷新页面');
                // Preserve login lock ordering (customer row -> session rows).
                sql('SELECT id FROM phonehub_users WHERE id=? FOR UPDATE',[$candidate['user_id']])->fetch();
                $target=sql('SELECT user_id,device_id FROM phonehub_sessions WHERE id=? FOR UPDATE',[$id])->fetch();
                if (!$target || (int)$target['user_id']!==(int)$candidate['user_id'])
                    throw new RuntimeException('电脑会话状态已变化，请刷新页面');
                $revoked=sql('DELETE FROM phonehub_sessions WHERE user_id=? AND device_id=?',
                    [$target['user_id'],$target['device_id']])->rowCount();
                audit('computer_sessions_revoke','user='.$target['user_id'].' sessions='.$revoked);
                $pdo->commit();
            } catch(Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                throw $e;
            }
            json_response(['ok'=>true,'revoked_sessions'=>$revoked,
                'message'=>'已撤销该电脑全部 '.$revoked.' 个有效会话']);
        }
        if ($action==='account_password') {
            if (!function_exists('account_reset_password'))
                throw new RuntimeException('客户管理模块缺失；请在系统更新中补齐 app/accounts.php');
            $result=account_reset_password((int)($_POST['id']??0));
            json_response(['ok'=>true,'message'=>'客户密码已重置，原电脑会话已撤销','username'=>$result['username'],'password'=>$result['password']]);
        }
        if (in_array($action,['signing_generate','signing_activate'],true)) {
            require_owner();
            if (!is_file(__DIR__.'/app/signing_admin.php'))
                throw new RuntimeException('签名管理模块缺失；请先在系统更新中补齐必要文件');
            require_once __DIR__.'/app/signing_admin.php';
            if ($action==='signing_generate')
                json_response(['ok'=>true]+signing_generate_and_publish(trim((string)($_POST['github_token']??''))));
            json_response(['ok'=>true]+signing_activate_trust());
        }
        if (in_array($action,['plan_save','plan_toggle','registration_save'],true)) {
            require_once __DIR__.'/app/features.php';
            plan_admin_action($action);
        }
        if ($action==='backup_key_generate') {
            require_owner();
            require_once __DIR__.'/app/features.php';
            backup_admin_download_once();
        }
        if (in_array($action,['update_check','update_apply','update_diagnostics'],true)) {
            if ($action==='update_apply') require_owner();
            else require_global_admin();
            require __DIR__.'/app/updater.php';
            if ($action==='update_check' || $action==='update_diagnostics') {
                // Authentication and CSRF have already been verified. These
                // read-only operations never mutate the session; release the
                // session lock before contacting the mirror or running checks.
                if (session_status()===PHP_SESSION_ACTIVE && !session_write_close())
                    throw new RuntimeException('无法释放登录会话，请重试');
                json_response(['ok'=>true]+($action==='update_check'?check_update():update_diagnostics()));
            }
            $result=apply_update();
            audit('system_update',(string)($result['version'] ?? ''));
            json_response(['ok'=>true]+$result);
        }
        if (str_starts_with($action,'automation_')) {
            require __DIR__.'/app/automation.php';
            automation_admin_action($action);
        }
        if (str_starts_with($action,'github_cleanup_')) {
            require __DIR__.'/app/release_admin.php';
            gh_maint_action($action);
        }
        if (in_array($action,['release_publish','release_toggle','release_delete','release_cleanup_preview','release_cleanup_apply','package_publish','package_toggle','scrcpy_url_save','main_program_url_save'],true)) {
            require __DIR__.'/app/release_admin.php';
            release_admin_action($action);
        }
        if ($action==='ai_settings_save') {
            require __DIR__.'/app/ai.php';
            ai_admin_action($action);
        }
        require __DIR__.'/app/features.php';
        feature_action($action);
        throw new RuntimeException('未知操作');
    } catch (Throwable $e) {
        [$status,$message]=phonehub_admin_error_response($e);
        try {
            if(db_safe_in_transaction())db()->rollBack();
        } catch(Throwable $rollback) {
            error_log('PhoneHub admin rollback: '.get_class($rollback));
            $status=500;$message='操作结果未核实，请刷新页面后检查';
        }
        error_log('PhoneHub admin: '.get_class($e));
        json_response(['ok'=>false,'error'=>$message],$status);
    }
}
function db_safe_in_transaction(): bool {
    try {return installed() && db()->inTransaction();} catch (Throwable $e) {return false;}
}
if (admin_id()) {
    try { require_admin(); } catch (Throwable $e) { $_SESSION=[];session_regenerate_id(true); }
}
if (!admin_id()) {
?>
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>登录 · PhoneHub</title><link rel="stylesheet" href="assets/app.css?v=<?=rawurlencode(app_version())?>"><meta name="csrf" content="<?=h(csrf())?>"></head>
<body class="auth-body"><main class="auth-card"><div class="auth-theme"><div class="theme-choice" role="group" aria-label="界面主题"><button type="button" data-theme-choice="auto" aria-pressed="true" aria-label="跟随系统">系统</button><button type="button" data-theme-choice="light" aria-pressed="false" aria-label="浅色主题">浅色</button><button type="button" data-theme-choice="dark" aria-pressed="false" aria-label="深色主题">深色</button></div></div>
<div class="brand"><span class="brand-mark">P</span><div><strong>PhoneHub</strong><small>License Console</small></div></div>
<h1>登录管理后台</h1>
<form data-ajax="login"><input type="hidden" name="action" value="login"><div class="field"><label for="login-username">管理员账号</label><input id="login-username" name="username" autocomplete="username" required autofocus></div><div class="field"><label for="login-password">管理员密码</label><input id="login-password" type="password" name="password" autocomplete="current-password" required></div>
<button class="btn primary full">登录</button></form><p id="message" class="footnote" role="status" aria-live="polite"></p></main><script src="assets/app.js?v=<?=rawurlencode(app_version())?>" defer></script></body></html>
<?php exit; }
$adminRole=admin_role();
$view=(string)($_GET['view'] ?? ($adminRole==='admin'?'accounts':'dashboard'));
if (in_array($view,['mobiles','sessions','gateway','group_bulk','backup_keys','ai'],true)) {
    http_response_code(404);exit('页面已合并，请使用当前后台菜单');
}
if (!in_array($view,['dashboard','accounts','groups','devices','packages','plans','client_logs','releases','update','admins','audit','cloud_features','performance','account_history','communications'],true))
    $view=$adminRole==='admin'?'accounts':'dashboard';
if ($view==='packages' && in_array($adminRole,['owner','global'],true)) { header('Location: index.php?view=releases#legacy-operation-packages',true,302);exit; }
if (!phonehub_role_can_view($adminRole,$view)) { http_response_code(403); exit('当前管理员无权访问此页面'); }
// Stream a customer-scoped CSV only after role and customer-ID validation.
// Cursor pagination keeps memory bounded even for long-lived customers.
if ($view==='account_history' && ($_GET['export']??'')==='csv') {
    require_global_admin();
    $customerId=filter_var($_GET['user_id']??null,FILTER_VALIDATE_INT);
    if(!is_int($customerId) || $customerId<1 ||
       !phonehub_history_customer($customerId)) {
        http_response_code(404);exit('客户记录不存在');
    }
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="phonehub-account-'.$customerId.'-history-'.gmdate('Ymd').'.csv"');
    header('Cache-Control: private, no-store, max-age=0');
    header('X-Content-Type-Options: nosniff');
    $output=fopen('php://output','w');
    if($output===false) throw new RuntimeException('无法创建历史数据导出');
    fwrite($output,"\xEF\xBB\xBF");
    $csvCell=static function(mixed $value): string {
        $result=(string)$value;
        // Prevent CSV formula injection in Excel-compatible spreadsheet apps.
        return preg_match('/^\\s*[=+\\-@]/u',$result)?"'".$result:$result;
    };
    $csvWrite=static function(array $row) use($output,$csvCell): void {
        fputcsv($output,array_map($csvCell,$row));
    };
    $csvWrite(['记录ID','北京时间','操作管理员','操作类型','变更字段','修改前','修改后']);
    $labels=phonehub_account_history_fields();
    $types=['create'=>'创建客户','client_register'=>'客户端注册','update'=>'编辑授权',
        'group_bulk'=>'分组批量修改','account_bulk'=>'客户批量管理','delete'=>'删除客户','password_reset'=>'密码重置'];
    $beforeId=PHP_INT_MAX;
    do {
        $events=sql('SELECT id,source,actor_name,created_at,changes_json
            FROM phonehub_account_change_events
            WHERE user_id=? AND id<? ORDER BY id DESC LIMIT 200',[$customerId,$beforeId])->fetchAll();
        foreach($events as $event) {
            $beforeId=(int)$event['id'];
            $prefix=[$event['id'],utc_to_cn((string)$event['created_at']),
                $event['actor_name'],$types[$event['source']]??$event['source']];
            $changes=json_decode((string)$event['changes_json'],true);
            if(!is_array($changes) || !$changes) {
                $csvWrite(array_merge($prefix,[$event['source']==='delete'?'客户已删除':'密码重置（不记录凭据）','','']));
                continue;
            }
            foreach($changes as $field=>$change) {
                if($field==='notes') {
                    $csvWrite(array_merge($prefix,['备注（内容隐藏）','不展示','已修改']));
                    continue;
                }
                if(!isset($labels[$field]) || !is_array($change)) continue;
                $old=in_array($event['source'],['create','client_register'],true)?'—':
                    phonehub_account_history_value($field,$change['before']??null);
                $next=phonehub_account_history_value($field,$change['after']??null);
                $csvWrite(array_merge($prefix,[$labels[$field],$old,$next]));
            }
        }
    } while(count($events)===200);
    fclose($output);
    exit;
}
$groups=match($view) {
    'groups'=>sql('SELECT id,name,(SELECT COUNT(*) FROM phonehub_user_meta m WHERE m.group_id=g.id) AS users FROM phonehub_groups g ORDER BY id DESC')->fetchAll(),
    'accounts'=>sql('SELECT id,name FROM phonehub_groups ORDER BY id DESC')->fetchAll(),
    default=>[]
};
$accounts=[];
$accountTotal=0;$accountPage=1;$accountPages=1;
$accountFilters=['q'=>'','group'=>'all','status'=>'all','expiry'=>'all','usage'=>'all','plan'=>'all','activity'=>'all','page'=>1];
$accountPlanTemplates=$view==='accounts'?phonehub_opening_plans(false):[];
$accountFields="SELECT u.id,u.username,u.enabled,u.device_limit,u.license_until,u.entitlements,
    u.ai_enabled,u.allow_client_ai_key,u.ai_daily_limit,m.group_id,COALESCE(m.mobile_limit,0) AS mobile_limit,
    m.opening_plan_code,COALESCE(m.notes,'') AS notes,g.name AS group_name,u.last_active_at,
    (SELECT COUNT(DISTINCT s.device_id) FROM phonehub_sessions s
      WHERE s.user_id=u.id AND s.expires_at>UTC_TIMESTAMP()) AS active_devices,
    (SELECT COUNT(*) FROM phonehub_mobile_devices d
      WHERE d.user_id=u.id AND d.enabled=1) AS active_mobiles";
if ($view==='dashboard') {
    // Customer, expiry, activity and quota counters share one user scan and UTC snapshot.
    $dashboardSummary=sql("SELECT COUNT(*) AS total,
       COALESCE(SUM(CASE WHEN u.enabled=1 THEN 1 ELSE 0 END),0) AS enabled,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.license_until>=UTC_TIMESTAMP()
         AND u.license_until<=DATE_ADD(UTC_TIMESTAMP(),INTERVAL 7 DAY) THEN 1 ELSE 0 END),0) AS due7,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.license_until>=UTC_TIMESTAMP()
         AND u.license_until<=DATE_ADD(UTC_TIMESTAMP(),INTERVAL 30 DAY) THEN 1 ELSE 0 END),0) AS due30,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.license_until<UTC_TIMESTAMP() THEN 1 ELSE 0 END),0) AS expired,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.last_active_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 7 DAY) THEN 1 ELSE 0 END),0) AS active7,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.last_active_at IS NOT NULL AND u.last_active_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY) THEN 1 ELSE 0 END),0) AS inactive30,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND u.last_active_at IS NULL THEN 1 ELSE 0 END),0) AS never_active,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP())
         AND u.device_limit>0 AND COALESCE(s.used_pc,0)*5>=u.device_limit*4 THEN 1 ELSE 0 END),0) AS pc80,
       COALESCE(SUM(CASE WHEN u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP())
         AND m.mobile_limit>0 AND COALESCE(d.used_mobile,0)*5>=m.mobile_limit*4 THEN 1 ELSE 0 END),0) AS mobile80
       FROM phonehub_users u
       LEFT JOIN phonehub_user_meta m ON m.user_id=u.id
       LEFT JOIN (SELECT user_id,COUNT(DISTINCT device_id) AS used_pc FROM phonehub_sessions
         WHERE expires_at>UTC_TIMESTAMP() GROUP BY user_id) s ON s.user_id=u.id
       LEFT JOIN (SELECT user_id,COUNT(*) AS used_mobile FROM phonehub_mobile_devices
         WHERE enabled=1 GROUP BY user_id) d ON d.user_id=u.id")->fetch();
    $total=(int)$dashboardSummary['total'];
    $enabled=(int)$dashboardSummary['enabled'];
    $expiryAlerts=$activitySummary=$dashboardSummary;
    $groupCount=(int)sql('SELECT COUNT(*) FROM phonehub_groups')->fetchColumn();
    $devices=(int)sql('SELECT COUNT(DISTINCT user_id,device_id) FROM phonehub_sessions WHERE expires_at>UTC_TIMESTAMP()')->fetchColumn();
    // The dashboard does not render notes, AI permissions, plan or mobile quotas.
    $dashboardFields="SELECT u.username,u.enabled,u.device_limit,u.license_until,u.last_active_at,g.name AS group_name,
        (SELECT COUNT(DISTINCT s.device_id) FROM phonehub_sessions s
          WHERE s.user_id=u.id AND s.expires_at>UTC_TIMESTAMP()) AS active_devices";
    $accounts=$total>0?sql($dashboardFields.' FROM '.phonehub_admin_page_ids('u.id',' FROM phonehub_users u',8,0).
        ' JOIN phonehub_users u ON u.id=page_ids.page_id LEFT JOIN phonehub_user_meta m ON m.user_id=u.id LEFT JOIN phonehub_groups g ON g.id=m.group_id ORDER BY u.id DESC')->fetchAll():[];
    $quotaAlerts=$dashboardSummary;
}
if ($view==='accounts') {
    $accountFilters=phonehub_account_filters($_GET);
    $where=$accountFilters['where'];$params=$accountFilters['params'];
    $filterFrom=' FROM phonehub_users u';
    if ($accountFilters['needs_meta']) $filterFrom.=' LEFT JOIN phonehub_user_meta m ON m.user_id=u.id';
    $accountTotal=(int)sql('SELECT COUNT(*)'.$filterFrom.$where,$params)->fetchColumn();
    $accountPages=max(1,(int)ceil($accountTotal/30));
    $accountPage=min($accountFilters['page'],$accountPages);
    $offset=($accountPage-1)*30;
    // Materialize matching primary keys first; hydrate only the visible rows.
    $pageIds=phonehub_admin_page_ids('u.id',$filterFrom.$where,30,$offset);
    $accounts=$accountTotal>0?sql($accountFields.' FROM '.$pageIds.
        ' JOIN phonehub_users u ON u.id=page_ids.page_id LEFT JOIN phonehub_user_meta m ON m.user_id=u.id LEFT JOIN phonehub_groups g ON g.id=m.group_id ORDER BY u.id DESC',$params)->fetchAll():[];
}
// Keep old URLs and permission checks; group only the navigation.
$navGroups=[
 'dashboard'=>['概览',['dashboard'=>'运营概览']],
 'accounts'=>['客户管理',['accounts'=>'客户授权','groups'=>'客户分组','plans'=>'套餐管理','account_history'=>'已删除客户']],
 'devices'=>['设备管理',['devices'=>'设备管理']],
 'releases'=>['版本管理',['releases'=>'版本与操作包','packages'=>'历史操作包']],
 'cloud_features'=>['功能配置',['cloud_features'=>'客户端能力与 AI']],
 'communications'=>['公告反馈',['communications'=>'公告与反馈']],
 'update'=>['系统管理',['update'=>'系统维护','client_logs'=>'客户端日志','performance'=>'接口性能','audit'=>'操作记录','admins'=>'管理员管理']],
];
$nav=[];$subNav=[];$activeNav='';$pageLabel='管理控制台';
foreach($navGroups as $group=>[$label,$routes]){
    $allowed=array_filter($routes,static fn($name,$route)=>phonehub_role_can_view($adminRole,$route)&&
        !($route==='packages'&&phonehub_role_can_view($adminRole,'releases')),ARRAY_FILTER_USE_BOTH);
    if(!$allowed)continue;
    $landing=array_key_first($allowed);$nav[$landing]=$landing==='packages'?'历史操作包':$label;
    if(isset($allowed[$view])){
        $activeNav=$landing;$subNav=$allowed;$pageLabel=$allowed[$view];
    }
}
?>
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf" content="<?=h(csrf())?>"><title><?=h($pageLabel)?> · PhoneHub</title><link rel="stylesheet" href="assets/app.css?v=<?=rawurlencode(app_version())?>"></head>
<body><a class="skip-link" href="#content">跳到主内容</a><div class="app"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">P</span><strong>PhoneHub</strong></div>
<nav aria-label="后台主导航"><?php foreach ($nav as $route=>$label): if (!phonehub_role_can_view($adminRole,$route)) continue; ?><a class="<?= $activeNav===$route?'active':'' ?>" <?=$activeNav===$route?'aria-current="'.($view===$route?'page':'location').'"':''?> href="?view=<?=h($route)?>"><?=h($label)?></a><?php endforeach ?></nav>
</aside>
<div class="main"><header class="topbar"><div class="admin-context"><?=h(phonehub_role_label($adminRole))?> <small>v<?=h(app_version())?></small></div><div class="top-right"><div class="theme-choice" role="group" aria-label="界面主题"><button type="button" data-theme-choice="auto" aria-pressed="true" aria-label="跟随系统">系统</button><button type="button" data-theme-choice="light" aria-pressed="false" aria-label="浅色主题">浅色</button><button type="button" data-theme-choice="dark" aria-pressed="false" aria-label="深色主题">深色</button></div><span class="admin-name" title="<?=h($_SESSION['admin_user']??'管理员')?>"><?=h($_SESSION['admin_user']??'管理员')?></span><button class="text-button" data-action="logout">退出</button></div></header>
<main id="content" class="content" tabindex="-1">
<?php if(count($subNav)>1):
    $sectionTabs=[];
    foreach($subNav as $route=>$label)$sectionTabs[$route]=[$label,'?view='.$route];
    phonehub_admin_tabs('功能分组导航',$view,$sectionTabs);
endif ?>

<?php if ($view==='dashboard'): ?>
<div class="page-title"><div><h1>运营概览</h1></div><a class="btn primary" href="?view=accounts">查看客户</a></div>
<div class="stats"><div class="stat"><span>客户总数</span><strong><?=$total?></strong></div><div class="stat"><span>已启用账号</span><strong><?=$enabled?></strong></div><div class="stat"><span>在线电脑</span><strong><?=$devices?></strong></div><div class="stat"><span>客户分组</span><strong><?=$groupCount?></strong></div></div>
<div class="card" id="license-usage-alerts">
<div class="card-head"><h2>到期与名额提醒</h2></div>
<details class="help-details" data-refresh-key="license-alert-help"><summary>提醒规则</summary><p>仅供查看，不自动停用或解绑；名额使用率阈值为 80%。</p></details>
<div class="stats">
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;expiry=due7"><span>7 天内到期</span><strong><?=(int)($expiryAlerts['due7']??0)?></strong></a>
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;expiry=due30"><span>30 天内到期</span><strong><?=(int)($expiryAlerts['due30']??0)?></strong><small>含 7 天内</small></a>
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;expiry=expired"><span>已过期</span><strong><?=(int)($expiryAlerts['expired']??0)?></strong></a>
  <a class="stat" href="index.php?view=accounts&amp;usage=pc80"><span>电脑名额 ≥ 80%</span><strong><?=(int)($quotaAlerts['pc80']??0)?></strong><small>有效授权</small></a>
  <a class="stat" href="index.php?view=accounts&amp;usage=mobile80"><span>手机名额 ≥ 80%</span><strong><?=(int)($quotaAlerts['mobile80']??0)?></strong><small>有效授权</small></a>
</div></div>
<div class="card" id="client-activity"><div class="card-head"><h2>客户活跃度</h2></div><div class="stats">
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;activity=active7"><span>7 天内活跃</span><strong><?=(int)$activitySummary['active7']?></strong><small>有登录或心跳记录</small></a>
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;activity=inactive30"><span>超过 30 天未活跃</span><strong><?=(int)$activitySummary['inactive30']?></strong><small>不含从未登录</small></a>
  <a class="stat" href="index.php?view=accounts&amp;status=enabled&amp;activity=never"><span>从未记录活跃</span><strong><?=(int)$activitySummary['never_active']?></strong><small>首次登录或心跳后开始统计</small></a>
</div></div>
<div class="card"><div class="card-head"><h2>最近客户</h2><span class="table-timezone">北京时间</span><a class="small-link" href="?view=accounts">查看全部</a></div><div data-scroll-key="recent-customers" class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>客户账号</th><th>分组</th><th>电脑名额</th><th>最后活跃</th><th>授权期限</th><th>状态</th></tr></thead><tbody><?php foreach (array_slice($accounts,0,8) as $a): ?><tr><td><b><?=h($a['username'])?></b></td><td><?=h($a['group_name']??'未分组')?></td><td><?= (int)$a['active_devices']?> / <?= (int)$a['device_limit']?></td><td><?=!empty($a['last_active_at'])?h(utc_to_cn($a['last_active_at'])):'从未活跃'?></td><td><?=h(utc_to_cn($a['license_until']))?></td><td><span class="pill <?= (int)$a['enabled']?'ok':'off'?>"><?= (int)$a['enabled']?'启用':'停用'?></span></td></tr><?php endforeach ?><?php if(!$accounts): ?><tr><td colspan="6" class="empty-result">暂无客户</td></tr><?php endif ?></tbody></table></div></div>
<?php elseif ($view==='accounts'): ?>
<div class="page-title"><div><h1>客户授权</h1></div><?php if(phonehub_role_can_action($adminRole,'account_save')): ?><button class="btn primary" data-action="new-account">+ 创建客户</button><?php else: ?><span class="pill off">只读</span><?php endif ?></div>
<?php if(phonehub_role_can_action($adminRole,'account_save')): ?>
<div class="card editor" id="account-editor" hidden><div class="card-head"><h2 id="editor-title">创建客户</h2><button class="text-button" data-action="close-editor">关闭</button></div>
<form data-ajax="account_save"><input name="action" type="hidden" value="account_save"><input name="id" type="hidden" value="0">
<div class="form-grid account-editor-grid">
<h3 class="form-section-heading">基础授权</h3>
<div class="field span2" id="opening-plan-field"><label for="opening-plan">客户套餐</label><select id="opening-plan" name="opening_plan" required><option value="">请选择客户套餐</option><?php foreach($accountPlanTemplates as $code=>$plan): ?><option value="<?=h($code)?>" data-pc="<?=(int)$plan['device_limit']?>" data-mobile="<?=(int)$plan['mobile_limit']?>" data-enabled="<?=(int)$plan['enabled']?>" <?=$plan['enabled']?'':'disabled'?>><?=h($plan['label'])?><?=$plan['enabled']?'':'（已停用）'?> · <?=(int)$plan['device_limit']?> 台电脑 / <?=(int)$plan['mobile_limit']?> 台手机</option><?php endforeach ?><option value="custom">自定义授权额度</option></select><span class="footnote">切换套餐将更新电脑与手机额度，其他权限不变。</span></div>
<div class="field"><label for="account-username">客户账号</label><input id="account-username" name="username" required minlength="3" maxlength="64"></div>
<div class="field" id="customer-create-password-field"><label for="customer-create-password">初始密码（可选）</label>
<input id="customer-create-password" name="password" type="password" autocomplete="new-password"
  minlength="9" maxlength="128" placeholder="留空自动生成；自设至少 9 位，不含中文">
</div>
<div class="field"><label for="account-group">客户分组</label><select id="account-group" name="group_id"><option value="0">未分组</option><?php foreach($groups as $g): ?><option value="<?=(int)$g['id']?>"><?=h($g['name'])?></option><?php endforeach ?></select></div>
<div class="field"><label for="account-license_until">到期时间（留空永久，北京时间）</label><input id="account-license_until" name="license_until" type="datetime-local" step="1"></div>
<div class="field"><label for="account-device_limit">电脑授权名额（1–100）</label><input id="account-device_limit" name="device_limit" type="number" min="1" max="100" value="3"></div>
<div class="field"><label for="account-mobile_limit">安卓手机名额（0 表示禁止绑定）</label><input id="account-mobile_limit" name="mobile_limit" type="number" min="0" max="1000" value="1"></div>
<h3 class="form-section-heading">使用权限</h3>
<fieldset class="field span2 entitlement-field"><legend>平台与扩展权限</legend><?php phonehub_admin_entitlement_options(['douyin'],$adminRole==='admin'?['mcp','skill','mcp-codex','mcp-harness']:[]); ?><small class="muted">MCP / Skill 须同时开启全局权限。</small></fieldset>
<div class="field"><label class="check-row"><input type="checkbox" name="enabled" checked> 启用账号</label></div>
<div class="field"><label class="check-row"><input type="checkbox" name="ai_enabled" checked> 允许使用 AI</label></div>
<div class="field"><label for="account-ai_daily_limit">AI 日额度（0–5000）</label><input id="account-ai_daily_limit" name="ai_daily_limit" type="number" min="0" max="5000" value="100"></div>
<div class="field"><label class="check-row"><input type="checkbox" name="allow_client_ai_key" <?=$adminRole==='admin'?'disabled':''?>> 允许自带 Key（需全局开启）</label></div>
<div class="field span2 account-notes-field"><label for="account-notes">内部备注</label><input id="account-notes" name="notes" maxlength="500" placeholder="可填写客户联系方式、购买产品等"></div>
</div><div class="editor-actions"><button type="button" class="btn" data-action="close-editor">取消</button><button class="btn primary">保存授权</button></div></form></div>
<?php endif ?>
<div class="card account-filter-card">
<form method="get" action="index.php" class="account-filter-form" aria-label="筛选客户" data-preserve-customer-filters>
<input type="hidden" name="view" value="accounts">
<div class="field"><label for="account-filter-q">客户账号</label><input id="account-filter-q" name="q" maxlength="64" value="<?=h($accountFilters['q'])?>" placeholder="按账号搜索"></div>
<div class="field"><label for="account-filter-group">分组</label><select id="account-filter-group" name="group">
<option value="all">全部分组</option><option value="none" <?=$accountFilters['group']==='none'?'selected':''?>>未分组</option>
<?php foreach($groups as $g): ?><option value="<?=(int)$g['id']?>" <?=$accountFilters['group']===(string)$g['id']?'selected':''?>><?=h($g['name'])?></option><?php endforeach ?>
</select></div>
<div class="field"><label for="account-filter-status">状态</label><select id="account-filter-status" name="status">
<?php foreach(['all'=>'全部状态','enabled'=>'已启用','disabled'=>'已停用'] as $value=>$label): ?><option value="<?=h($value)?>" <?=$accountFilters['status']===$value?'selected':''?>><?=h($label)?></option><?php endforeach ?>
</select></div>
<div class="account-filter-actions"><button class="btn primary" type="submit">查询</button><a class="btn" href="?view=accounts">重置</a></div>
<?php $extraFilterCount=count(array_filter([$accountFilters['expiry'],$accountFilters['usage'],$accountFilters['activity'],$accountFilters['plan']],static fn($value)=>$value!=='all')); ?>
<details class="account-filter-extra" data-refresh-key="account-filter-extra" <?=$extraFilterCount?'open':''?>>
<summary>更多筛选<?php if($extraFilterCount): ?>（<?=$extraFilterCount?>）<?php endif ?></summary>
<div class="account-filter-extra-grid">
<div class="field"><label for="account-filter-expiry">到期情况</label><select id="account-filter-expiry" name="expiry">
<?php foreach(['all'=>'全部期限','expired'=>'已过期','due7'=>'未来 7 天到期','due30'=>'未来 30 天到期','permanent'=>'永久','valid'=>'未过期（含永久）'] as $value=>$label): ?><option value="<?=h($value)?>" <?=$accountFilters['expiry']===$value?'selected':''?>><?=h($label)?></option><?php endforeach ?>
</select></div>
<div class="field"><label for="account-filter-usage">名额使用率</label><select id="account-filter-usage" name="usage">
<?php foreach(['all'=>'全部使用情况','pc80'=>'电脑名额 ≥ 80%','mobile80'=>'手机名额 ≥ 80%'] as $value=>$label): ?><option value="<?=h($value)?>" <?=$accountFilters['usage']===$value?'selected':''?>><?=h($label)?></option><?php endforeach ?>
</select></div>
<div class="field"><label for="account-filter-activity">最后活跃</label><select id="account-filter-activity" name="activity">
<?php foreach(['all'=>'全部活跃情况','active7'=>'7 天内活跃','active30'=>'30 天内活跃','inactive30'=>'超过 30 天未活跃','never'=>'从未记录活跃'] as $value=>$label): ?><option value="<?=h($value)?>" <?=$accountFilters['activity']===$value?'selected':''?>><?=h($label)?></option><?php endforeach ?>
</select></div>
<div class="field"><label for="account-filter-plan">客户套餐</label><select id="account-filter-plan" name="plan">
<option value="all">全部套餐</option><option value="legacy" <?=$accountFilters['plan']==='legacy'?'selected':''?>>旧授权（无套餐）</option><option value="custom" <?=$accountFilters['plan']==='custom'?'selected':''?>>自定义授权</option>
<?php foreach($accountPlanTemplates as $code=>$p): ?><option value="<?=h($code)?>" <?=$accountFilters['plan']===$code?'selected':''?>><?=h($p['label'])?><?=$p['enabled']?'':'（已停用）'?></option><?php endforeach ?>
</select></div>
</div></details>
<small class="filter-draft" data-filter-draft role="status" hidden>筛选条件已修改，点击查询生效</small>
</form></div>
<?php
$accountPageLink=static function(int $page) use($accountFilters): string {
    return 'index.php?'.http_build_query(['view'=>'accounts','q'=>$accountFilters['q'],
      'group'=>$accountFilters['group'],'status'=>$accountFilters['status'],
      'expiry'=>$accountFilters['expiry'],'usage'=>$accountFilters['usage'],'plan'=>$accountFilters['plan'],
      'activity'=>$accountFilters['activity'],'page'=>$page],
      '', '&', PHP_QUERY_RFC3986);
};
?>
<div class="card" id="customer-list"><div class="card-head"><h2>客户列表</h2><span class="table-timezone">北京时间</span><?php if(phonehub_role_can_view($adminRole,'account_history')): ?><a class="small-link" href="?view=account_history">已删除客户</a><?php endif ?><span class="count">共 <?=$accountTotal?> 位</span></div>
<?php $canBulk=phonehub_role_can_action($adminRole,'account_bulk'); if($canBulk): ?>
<form id="customer-bulk-form" class="inline-form customer-bulk-form" data-ajax="account_bulk">
<input type="hidden" name="action" value="account_bulk">
<select name="operation" aria-label="批量操作"><option value="disable">批量停用</option><option value="enable">批量启用</option><option value="move">移动分组</option><?php if(phonehub_role_can_action($adminRole,'account_delete')): ?><option value="delete">批量删除</option><?php endif ?></select>
<select name="group_id" aria-label="目标分组" hidden disabled><option value="0">未分组</option><?php foreach($groups as $g): ?><option value="<?=(int)$g['id']?>"><?=h($g['name'])?></option><?php endforeach ?></select>
<output class="bulk-selection-count" aria-live="polite" data-account-selection-count>已选 0 位</output><button class="btn" type="submit" disabled>执行</button><button class="small-link" type="button" data-account-clear hidden>取消选择</button><?php if(phonehub_role_can_view($adminRole,'group_bulk')): ?><a class="small-link" href="<?=h('?view=groups'.(ctype_digit((string)$accountFilters['group'])?'&bulk_group='.(int)$accountFilters['group']:'').'#group-bulk')?>">按分组批量授权</a><?php endif ?></form><?php endif ?>
<div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="customers"><table><thead><tr><?php if($canBulk): ?><th><input type="checkbox" data-account-select-all aria-label="选择本页全部客户"></th><?php endif ?><th>客户账号</th><th>套餐</th><th>分组</th><th title="已用 / 电脑名额">电脑<br><span class="table-column-note">已用 / 名额</span></th><th title="已用 / 手机额度">手机<br><span class="table-column-note">已用 / 额度</span></th><th title="最后活跃（北京时间）" aria-label="最后活跃（北京时间）">最后活跃</th><th title="授权截止（北京时间）" aria-label="授权截止（北京时间）">授权截止</th><th>平台权限</th><th>状态</th><?php if(phonehub_role_can_action($adminRole,'account_save')): ?><th>操作</th><?php endif ?></tr></thead><tbody>
<?php foreach($accounts as $a): $payload=['id'=>(int)$a['id'],'username'=>$a['username'],'group_id'=>(int)$a['group_id'],'device_limit'=>(int)$a['device_limit'],'mobile_limit'=>(int)$a['mobile_limit'],'opening_plan_code'=>$a['opening_plan_code']??null,'license_until'=>utc_to_input($a['license_until']),'entitlements'=>json_decode((string)$a['entitlements'],true)?:[],'notes'=>$a['notes'],'enabled'=>(bool)$a['enabled'],'ai_enabled'=>(bool)$a['ai_enabled'],'allow_client_ai_key'=>(bool)$a['allow_client_ai_key'],'ai_daily_limit'=>(int)$a['ai_daily_limit']]; ?>
<tr><?php if($canBulk): ?><td><input type="checkbox" form="customer-bulk-form" name="ids[]" value="<?=(int)$a['id']?>" data-customer-name="<?=h($a['username'])?>" aria-label="选择 <?=h($a['username'])?>"></td><?php endif ?><td class="customer-name"><b><?=h($a['username'])?></b></td><td><?=h(phonehub_plan_label($a['opening_plan_code']??null,$accountPlanTemplates))?></td><td><?=h($a['group_name']??'未分组')?></td><td><?= (int)$a['active_devices']?> / <?= (int)$a['device_limit']?></td><td><?= (int)$a['active_mobiles']?> / <?= (int)$a['mobile_limit']?></td><td><?=!empty($a['last_active_at'])?h(utc_to_cn($a['last_active_at'])):'从未活跃'?></td><td><?=h(utc_to_cn($a['license_until']))?></td><td class="table-wrap-cell"><?=h(implode('、',array_map(static fn($x)=>phonehub_admin_entitlement_labels()[$x]??$x,$payload['entitlements'])))?></td>
<td><span class="pill <?= (int)$a['enabled']?'ok':'off'?>"><?= (int)$a['enabled']?'启用':'停用'?></span></td><?php if(phonehub_role_can_action($adminRole,'account_save')): ?><td class="actions"><div class="row-actions">
<button class="small-link" data-edit="<?=h(json_encode($payload,JSON_UNESCAPED_UNICODE|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP|JSON_HEX_TAG))?>">编辑</button>
<details class="account-more" data-refresh-key="account-more-<?=(int)$a['id']?>"><summary>更多</summary><div class="account-more-actions"><button class="small-link" data-action="reset-account-password" data-id="<?=(int)$a['id']?>">重置密码</button>
<button class="small-link" data-action="revoke-account" data-id="<?=(int)$a['id']?>">踢下线</button>
<?php if(phonehub_role_can_view($adminRole,'devices')): ?><a class="small-link" href="?view=devices&amp;user_id=<?=(int)$a['id']?>">设备</a><?php endif ?>
<?php if(phonehub_role_can_view($adminRole,'client_logs')): ?><a class="small-link" href="?view=client_logs&amp;user_id=<?=(int)$a['id']?>">日志</a><?php endif ?>
<?php if(phonehub_role_can_action($adminRole,'account_delete')): ?><button class="small-link danger-action" data-action="delete-account" data-id="<?=(int)$a['id']?>" data-label="<?=h($a['username'])?>">删除</button><?php endif ?>
<?php if(in_array($adminRole,['owner','global'],true)): ?><a class="small-link" href="<?=h('index.php?'.http_build_query(['view'=>'account_history','user_id'=>(int)$a['id']]))?>">变更明细</a><?php endif ?>
</div></details></div></td><?php endif ?></tr><?php endforeach ?>
<?php if (!$accounts): ?><tr><td colspan="<?=(phonehub_role_can_action($adminRole,'account_save')?10:9)+($canBulk?1:0)?>" class="empty-result">没有符合条件的客户</td></tr><?php endif ?>
</tbody></table></div>
<?php phonehub_admin_pagination($accountPage,$accountPages,$accountPageLink,'客户列表分页',edges:true,caption:"第 $accountPage 页 / 共 $accountPages 页 · 每页 30 位"); ?></div>
<?php elseif($view==='groups'): ?>
<div class="page-title"><div><h1>客户分组</h1></div><?php if(phonehub_role_can_view($adminRole,'group_bulk')): ?><a class="btn primary" href="#group-bulk">批量配置授权</a><?php endif ?></div><?php if(phonehub_role_can_action($adminRole,'group_create')): ?><div class="card"><form class="inline-form" data-ajax="group_create"><input type="hidden" name="action" value="group_create"><input name="name" aria-label="新建分组名称" placeholder="新建分组名称" maxlength="100" required><button class="btn primary">创建分组</button></form></div><?php endif ?>
<div class="card" id="group-list"><div class="card-head"><h2>分组列表</h2><span class="count">共 <?=count($groups)?> 组</span></div><div data-scroll-key="groups" class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>分组名称</th><th>客户数</th><th>操作</th></tr></thead><tbody><?php foreach($groups as $g): ?><tr><td><b><?=h($g['name'])?></b></td><td><a class="small-link" href="?view=accounts&amp;group=<?=(int)$g['id']?>"><?=(int)$g['users']?></a></td><td><?php if(phonehub_role_can_view($adminRole,'group_bulk')): ?><a class="small-link" href="?view=groups&amp;bulk_group=<?=(int)$g['id']?>#group-bulk">批量授权</a> <?php endif ?><?php if(phonehub_role_can_action($adminRole,'group_delete')): ?><button class="small-link" data-action="rename-group" data-id="<?=(int)$g['id']?>" data-label="<?=h($g['name'])?>">改名</button> <button class="small-link danger-action" data-action="delete-group" data-id="<?=(int)$g['id']?>">删除</button><?php else: ?>只读<?php endif ?></td></tr><?php endforeach ?><?php if(!$groups): ?><tr><td colspan="3" class="empty-result">暂无分组</td></tr><?php endif ?></tbody></table></div></div>
<?php if(phonehub_role_can_view($adminRole,'group_bulk')): require_once __DIR__.'/app/features.php'; feature_view('group_bulk',$groups); endif; ?>
<?php elseif($view==='plans'): require_once __DIR__.'/app/features.php'; plan_admin_view(); ?>
<?php elseif($view==='packages'): require_once __DIR__.'/app/release_admin.php'; ?>
<div class="page-title"><div><h1>历史操作包</h1></div></div>
<?php release_package_overview(); ?>
<?php elseif($view==='update'): ?>
<div class="page-title"><div><h1>系统维护</h1></div><nav class="section-links" aria-label="系统维护导航"><?php if($adminRole==='owner'): ?><a href="#github-maintenance">发布资源</a><?php endif ?><a href="#maintenance-history">历史清理</a><a href="#maintenance-tasks">任务中心</a><a href="?view=performance">接口性能</a><a href="?view=audit">操作记录</a><?php if($adminRole==='owner'): ?><a href="#maintenance-backup">备份密钥</a><?php endif ?></nav></div>
<div class="card update-card" id="maintenance-update">
<div class="card-head"><h2>程序更新 <span class="version-label">v<?=h(app_version())?></span></h2><div class="maintenance-actions"><button class="btn primary" data-action="check-update">检查更新</button><button class="btn" data-action="diagnose-update" aria-label="运行环境自检">环境自检</button><?php if($adminRole==='owner'): ?><button class="btn" id="apply-update" data-action="apply-update" disabled hidden>安装更新</button><?php endif ?></div></div>
<p id="update-status" class="update-status" role="status" aria-live="polite">尚未检查</p><div id="update-diagnostics" class="update-status" role="status" aria-live="polite"></div></div>
<?php
$signingModuleReady=is_file(__DIR__.'/app/signing_admin.php');
if ($signingModuleReady) {
    require_once __DIR__.'/app/signing_admin.php';
    $signing=signing_status();
} else {
    $signing=['state'=>'unavailable'];
}
?>
<?php if (!$signingModuleReady): ?>
<div class="card"><h2>更新模块尚未补齐</h2>
<p class="muted">缺少签名模块。检查更新后补齐缺失文件，保留数据与配置。</p>
</div>
<?php else: ?>
<div class="card">
 <div class="card-head"><h2>更新签名</h2><span class="pill <?=$signing['state']==='active'?'ok':'off'?>"><?=$signing['state']==='active'?'强制验签已启用':($signing['state']==='pending'?'等待发布签名':'尚未初始化')?></span></div>
 <details class="help-details" data-refresh-key="signing-help"><summary>签名信息</summary>
 <?php if(isset($signing['fingerprint'])): ?><p>SHA-256：<code><?=h($signing['fingerprint'])?></code></p><?php endif ?>
 <p>首次配置需一次性 GitHub Token；服务器仅保留固定公钥。不要共享 Token 或私钥。</p></details>
 <?php if($adminRole!=='owner'): ?>
 <span class="muted">仅主账号可修改</span>
 <?php elseif($signing['state']==='unconfigured'): ?>
 <form data-ajax="signing_generate"><input type="hidden" name="action" value="signing_generate">
  <div class="field"><label>GitHub 临时访问 Token（须有 popowk/data 仓库 Actions Secrets 写入权限）</label><input type="password" name="github_token" autocomplete="off" required placeholder="只用于本次安全配置，不保存"></div>
  <p class="footnote">镜像验签成功后才启用固定公钥。</p>
  <button class="btn primary" type="submit">生成密钥并自动配置签名</button>
 </form>
 <?php elseif($signing['state']==='pending'): ?>
 <div class="update-actions"><button class="btn primary" data-action="signing-activate">验证镜像并启用签名</button></div>
 <p class="muted">镜像未同步时请稍后重试，不会覆盖已有公钥。</p>
 <?php endif ?>
 </div>
<?php endif ?>
<details class="help-details help-card" data-refresh-key="update-help"><summary>更新与回滚说明</summary><p>仅更新程序，保留数据与配置；安装前备份，写入失败尝试回滚。</p><p>镜像：<code>https://git.wksite.cn/popowk/data</code></p></details>
<?php
require_once __DIR__.'/app/features.php';
if($adminRole==='owner')require_once __DIR__.'/app/release_admin.php';
$cleanupSnapshot=phonehub_maintenance_cleanup_snapshot();
phonehub_maintenance_task_view($cleanupSnapshot);
if($adminRole==='owner')gh_maint_view();
history_cleanup_admin_view($cleanupSnapshot);
if($adminRole==='owner') backup_admin_view();
?>
<?php elseif($view==='account_history' && !isset($_GET['user_id'])):
phonehub_require_view('account_history');
$archiveQ=phonehub_admin_search_text($_GET['q']??null,64);
$archiveWhere=$archiveQ!==''?" WHERE username LIKE ? ESCAPE '!'":'';
$archiveParams=$archiveQ!==''?[phonehub_admin_like($archiveQ)]:[];
$archiveTotal=(int)sql('SELECT COUNT(*) FROM phonehub_deleted_customers'.$archiveWhere,$archiveParams)->fetchColumn();
$archivePages=max(1,(int)ceil($archiveTotal/30));$archivePage=min($archivePages,phonehub_admin_page($_GET['page']??1));
$archiveRows=sql('SELECT user_id,username,deleted_at FROM phonehub_deleted_customers'.$archiveWhere.' ORDER BY user_id DESC LIMIT 30 OFFSET '.(($archivePage-1)*30),$archiveParams)->fetchAll();
$archiveLink=static fn($page)=>'index.php?'.http_build_query(['view'=>'account_history','q'=>$archiveQ,'page'=>$page]);
?>
<div class="page-title"><div><h1>已删除客户</h1></div><a class="btn" href="?view=accounts">返回客户列表</a></div>
<div class="card"><div class="card-head"><h2>删除档案</h2><span class="table-timezone">北京时间</span><span class="count">共 <?=$archiveTotal?> 位</span></div><form class="inline-form admin-search-form compact-search" method="get" aria-label="搜索已删除客户"><input type="hidden" name="view" value="account_history"><input aria-label="原客户账号" name="q" value="<?=h($archiveQ)?>" placeholder="搜索原客户账号"><button class="btn primary">查询</button><?php if($archiveQ!==''): ?><a class="btn" href="?view=account_history">重置</a><?php endif ?></form>
<div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="deleted-customers"><table><thead><tr><th>原账号</th><th>删除时间</th><th>历史记录</th></tr></thead><tbody>
<?php foreach($archiveRows as $row): ?><tr><td><?=h($row['username'])?> #<?=(int)$row['user_id']?></td><td><?=h(utc_to_cn($row['deleted_at']))?></td><td><div class="row-actions"><a class="small-link" href="?view=account_history&amp;user_id=<?=(int)$row['user_id']?>">授权明细</a><a class="small-link" href="?view=client_logs&amp;user_id=<?=(int)$row['user_id']?>">运行日志</a></div></td></tr><?php endforeach ?>
<?php if(!$archiveRows): ?><tr><td colspan="3">暂无删除档案</td></tr><?php endif ?></tbody></table></div>
<?php phonehub_admin_pagination($archivePage,$archivePages,$archiveLink,'已删除客户分页',edges:true,caption:"$archivePage / $archivePages"); ?></div>
<?php elseif($view==='account_history'):
phonehub_require_view('account_history');
$historyUserId=filter_var($_GET['user_id']??null,FILTER_VALIDATE_INT);
if(!is_int($historyUserId) || $historyUserId<1) {http_response_code(404);exit('客户记录不存在');}
$historyUser=phonehub_history_customer($historyUserId);
if(!$historyUser) {http_response_code(404);exit('客户记录不存在');}
$historyBefore=max(0,(int)($_GET['before']??0));
$historyParams=[$historyUserId];
$historyWhere=' WHERE e.user_id=?';
if($historyBefore>0) {$historyWhere.=' AND e.id<?';$historyParams[]=$historyBefore;}
$historyEvents=sql('SELECT e.id,e.source,e.actor_name,e.changes_json,e.created_at
    FROM phonehub_account_change_events e'.$historyWhere.
    ' ORDER BY e.id DESC LIMIT 26',$historyParams)->fetchAll();
$hasMoreHistory=count($historyEvents)>25;
if($hasMoreHistory)array_pop($historyEvents);
$historyNext=$historyEvents?(int)$historyEvents[count($historyEvents)-1]['id']:0;
$historyLink=static fn(int $id): string=>'index.php?'.http_build_query([
    'view'=>'account_history','user_id'=>$historyUserId,'before'=>$id]);
$historySources=['create'=>'创建客户','client_register'=>'客户端注册','update'=>'编辑授权',
  'group_bulk'=>'分组批量修改','account_bulk'=>'客户批量管理','delete'=>'删除客户','password_reset'=>'密码重置'];
$historyLabels=phonehub_account_history_fields();
?>
<div class="page-title"><div>
  <h1>客户授权变更明细</h1>
  <p><?=h($historyUser['username'])?><?=$historyUser['deleted']?'（已删除）':''?> · 客户 ID #<?=(int)$historyUserId?> · 每页最多 25 条事件</p>
</div><div class="editor-actions"><a class="btn" href="<?=h('index.php?'.http_build_query(['view'=>'account_history','user_id'=>$historyUserId,'export'=>'csv']))?>">导出 CSV</a><a class="btn" href="index.php?view=accounts">返回客户列表</a></div></div>
<div class="card"><details class="help-details history-help" data-refresh-key="account-history-help"><summary>记录范围</summary><p>记录 v0.5.32 及之后的授权变更；密码、密钥和备注内容不会保存。</p></details>
  <?php if(!$historyEvents): ?><p class="footnote">暂无可查询的授权变更记录。</p><?php endif ?>
  <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table class="account-history-table"><thead>
  <tr><th>时间（北京时间）/ 操作者</th><th>变更字段</th><th>修改前</th><th>修改后</th></tr>
  </thead><tbody>
  <?php foreach($historyEvents as $event):
    $changes=json_decode((string)$event['changes_json'],true);
    if(!is_array($changes))$changes=[];
    $first=true;
    $count=max(1,count($changes));
  ?>
    <?php if(!$changes): ?>
      <tr><td><b><?=h(utc_to_cn($event['created_at']))?></b>
        <div class="muted"><?=h($event['actor_name'])?> · <?=h($historySources[$event['source']]??$event['source'])?></div></td>
        <td colspan="3"><?=$event['source']==='delete'?'客户已删除；历史授权记录保留。':'密码已重置；不记录密码、密码哈希或密钥。'?></td></tr>
    <?php else: ?>
      <?php foreach($changes as $field=>$delta):
        $redacted=$field==='notes' && is_array($delta) && !empty($delta['redacted']);
        if(!isset($historyLabels[$field]) && !$redacted)continue;
      ?>
      <tr>
        <?php if($first): ?><td rowspan="<?=$count?>" class="account-history-meta">
            <b><?=h(utc_to_cn($event['created_at']))?></b>
            <div class="muted"><?=h($event['actor_name'])?></div>
            <div class="muted"><?=h($historySources[$event['source']]??$event['source'])?></div>
          </td><?php $first=false; endif ?>
        <td><?=h($redacted?'内部备注（内容隐藏）':$historyLabels[$field])?></td>
        <?php if($redacted): ?>
          <td>不展示</td><td>已修改</td>
        <?php else: ?>
          <td><?=h(in_array($event['source'],['create','client_register'],true)?'—':phonehub_account_history_value($field,$delta['before']??null))?></td>
          <td><?=h(phonehub_account_history_value($field,$delta['after']??null))?></td>
        <?php endif ?>
      </tr>
      <?php endforeach ?>
    <?php endif ?>
  <?php endforeach ?>
  </tbody></table></div>
  <?php if($hasMoreHistory && $historyNext>0): ?><div class="editor-actions">
    <a class="btn" href="<?=h($historyLink($historyNext))?>">更早的变更记录</a>
  </div><?php endif ?>
  <?php if($historyBefore>0): ?><div class="editor-actions">
    <a class="btn" href="<?=h($historyLink(0))?>">返回最新记录</a>
  </div><?php endif ?>
</div>
<?php elseif($view==='audit'):
$before=max(0,(int)($_GET['before']??0));
$auditQ=phonehub_admin_search_text($_GET['audit_q']??null,80);
$auditWhere=[];$auditParams=[];
if($auditQ!=='') {
    $auditLike=phonehub_admin_like($auditQ);
    $auditWhere[]="(a.target LIKE ? ESCAPE '!' OR a.action LIKE ? ESCAPE '!')";
    $auditParams[]=$auditLike;$auditParams[]=$auditLike;
}
if($before>0) {$auditWhere[]='a.id < ?';$auditParams[]=$before;}
$auditSql="SELECT a.id,a.action,a.target,a.ip,a.created_at,m.username
    FROM phonehub_admin_audit a LEFT JOIN phonehub_admins m ON m.id=a.admin_id".
    ($auditWhere?' WHERE '.implode(' AND ',$auditWhere):'')." ORDER BY a.id DESC LIMIT 51";
$audits=sql($auditSql,$auditParams)->fetchAll();
$hasOlder=count($audits)>50;if($hasOlder)array_pop($audits);
$nextBefore=$audits?(int)$audits[count($audits)-1]['id']:0;
$auditPageLink=static fn(int $id):string=>'index.php?'.http_build_query([
    'view'=>'audit','audit_q'=>$auditQ,'before'=>$id]);
?>
<div class="page-title"><div><h1>操作记录</h1></div><?php if($before>0): ?><a class="btn" href="<?=h($auditPageLink(0))?>">返回最新记录</a><?php endif ?></div>
<div class="card">
<div class="card-head"><h2>审计列表</h2><span class="table-timezone">北京时间</span><span class="count">每页最多 50 条</span></div>
<form class="inline-form admin-search-form compact-search" method="get" action="index.php"><input type="hidden" name="view" value="audit">
<input id="admin-audit-q" aria-label="客户账号、操作名称或目标摘要" name="audit_q" maxlength="80" value="<?=h($auditQ)?>" placeholder="搜索账号、操作或目标">
<button type="submit" class="btn primary" aria-label="查询审计记录">查询</button>
<?php if($auditQ!==''): ?><a class="btn" href="?view=audit">清除筛选</a><?php endif ?>
</form>
<details class="help-details" data-refresh-key="audit-help"><summary>记录说明</summary><p>旧记录可能只有概要，无法还原字段差异。</p></details>
<div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th aria-label="时间（北京时间）" title="时间（北京时间）">时间</th><th>管理员</th><th>操作</th><th>目标</th><th>IP</th></tr></thead><tbody><?php foreach($audits as $a): ?><tr><td><?=h(utc_to_cn($a['created_at']))?></td><td><?=h($a['username'])?></td><td><?=h($a['action'])?></td><td class="table-wrap-cell"><?=h($a['target'])?></td><td><?=h($a['ip'])?></td></tr><?php endforeach ?><?php if(!$audits): ?><tr><td colspan="5" class="empty-result">没有符合条件的操作记录</td></tr><?php endif ?></tbody></table></div><?php if($hasOlder && $nextBefore>0): ?><div class="editor-actions"><a class="btn" href="<?=h($auditPageLink($nextBefore))?>">更早记录</a></div><?php endif ?></div>
<?php elseif ($view==='releases'): require __DIR__.'/app/release_admin.php'; release_admin_view(); ?>
<?php elseif (in_array($view,['admins','devices','client_logs','cloud_features','performance','communications'],true)): require __DIR__.'/app/features.php'; feature_view($view); ?>
<?php endif ?>
</main></div></div><div class="toast" id="toast"><span id="toast-message" role="status" aria-live="polite" aria-atomic="true"></span><button type="button" class="toast-dismiss" data-action="dismiss-toast" aria-label="关闭提示" hidden>×</button></div><script src="assets/app.js?v=<?=rawurlencode(app_version())?>" defer></script></body></html>
