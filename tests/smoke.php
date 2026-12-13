<?php
declare(strict_types=1);
require dirname(__DIR__).'/app/core.php';
require dirname(__DIR__).'/app/ai.php';
require dirname(__DIR__).'/app/mobile.php';
require dirname(__DIR__).'/app/releases.php';
require_once dirname(__DIR__).'/app/release_admin.php';
require dirname(__DIR__).'/app/accounts.php';
require_once dirname(__DIR__).'/app/features.php';
require dirname(__DIR__).'/app/updater.php';
require_once dirname(__DIR__).'/api/extensions.php';

// Admin error classification must retain actionable validation messages
// without returning database statements, stack traces or internal PHP paths.
foreach([
    [new RuntimeException('输入格式无效'),400,'输入格式无效'],
    [new PhoneHubPermissionException('无权访问'),403,'无权访问'],
    [new PDOException('private SQL detail'),400,'数据库操作失败，请检查是否重复或数据格式不正确'],
    [new TypeError('private implementation detail'),500,'服务器内部异常，请刷新页面核对操作结果']
] as [$exception,$status,$message]){
    if(phonehub_admin_error_response($exception)!==[$status,$message])
        throw new RuntimeException('admin error classification failed');
}

// The update lock is shared by checks, installs and offline recovery.
// Exercise isolated lock contention without downloading or replacing files.
$lockDir=sys_get_temp_dir().'/phonehub-update-lock-'.bin2hex(random_bytes(8));
if(!mkdir($lockDir,0700))throw new RuntimeException('cannot create lock fixture');
try {
    $held=update_acquire_lock($lockDir);
    try {
        $blocked=false;
        try {$duplicate=update_acquire_lock($lockDir);update_release_lock($duplicate);}
        catch(RuntimeException $e){$blocked=str_contains($e->getMessage(),'另一个更新检查或安装任务');}
        if(!$blocked)throw new RuntimeException('parallel updater lock was accepted');
    } finally {update_release_lock($held);}
    $again=update_acquire_lock($lockDir);update_release_lock($again);
    unlink($lockDir.'/update.lock');
    if(!symlink($lockDir.'/missing',$lockDir.'/update.lock'))throw new RuntimeException('lock symlink fixture failed');
    $blocked=false;
    try {$unsafe=update_acquire_lock($lockDir);update_release_lock($unsafe);}
    catch(RuntimeException $e){$blocked=true;}
    if(!$blocked)throw new RuntimeException('symlink updater lock was accepted');
} finally {
    if(file_exists($lockDir.'/update.lock')||is_link($lockDir.'/update.lock'))unlink($lockDir.'/update.lock');
    rmdir($lockDir);
}

// Only old, recognized update staging trees can be reclaimed; never backups.
$stageStore=sys_get_temp_dir().'/phonehub-stage-prune-'.bin2hex(random_bytes(8));
if(!mkdir($stageStore,0700))throw new RuntimeException('cannot create staging fixture');
$now=time();$old=$now-90000;
$stages=['update-stage-aaaaaaaaaaaa','update-stage-bbbbbbbbbbbb','update-stage-cccccccccccc','update-stage-dddddddddddd'];
try {
    foreach($stages as $name)mkdir($stageStore.'/'.$name,0700);
    file_put_contents($stageStore.'/'.$stages[0].'/version.json','old stage');
    file_put_contents($stageStore.'/'.$stages[1].'/version.json','recent stage');
    file_put_contents($stageStore.'/'.$stages[2].'/unknown.txt','unknown content');
    symlink($stageStore.'/'.$stages[0].'/version.json',$stageStore.'/'.$stages[3].'/version.json');
    mkdir($stageStore.'/backups',0700);
    file_put_contents($stageStore.'/backups/keep.txt','retained backup');
    foreach([0,2] as $i){
        touch($stageStore.'/'.$stages[$i].'/'.($i===0?'version.json':'unknown.txt'),$old);
        touch($stageStore.'/'.$stages[$i],$old);
    }
    touch($stageStore.'/'.$stages[3],$old);
    $lock=update_acquire_lock($stageStore);
    try {
        file_put_contents($stageStore.'/update-recovery.json','pending');
        if(update_prune_stale_stages($stageStore,$now)!==0||!is_dir($stageStore.'/'.$stages[0]))
            throw new RuntimeException('staging cleanup ignored pending recovery');
        unlink($stageStore.'/update-recovery.json');
        if(update_prune_stale_stages($stageStore,$now)!==1||is_dir($stageStore.'/'.$stages[0]))
            throw new RuntimeException('abandoned staging cleanup failed');
        foreach(array_slice($stages,1) as $name)
            if(!is_dir($stageStore.'/'.$name))throw new RuntimeException('unsafe or recent staging tree removed');
        if(!is_file($stageStore.'/backups/keep.txt'))throw new RuntimeException('backup was removed');
    } finally {update_release_lock($lock);}
} finally {
    $iter=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($stageStore,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($iter as $item){if($item->isDir()&&!$item->isLink())rmdir($item->getPathname());else unlink($item->getPathname());}
    rmdir($stageStore);
}

// Shared pagination preserves the caller's query and anchor, escapes HTML, and
// retains the existing single-page, edge-link and page-caption conventions.
$pagerLink=static fn(int $n):string=>'index.php?view=accounts&q=a%26b&page='.$n.'#list';
ob_start();phonehub_admin_pagination(2,4,$pagerLink,'客户列表分页',edges:true);$pagerHtml=ob_get_clean();
foreach (['aria-label="客户列表分页"','aria-current="page"','第 2 / 4 页','rel="prev"','rel="next"','首页','末页','q=a%26b&amp;page=1#list','q=a%26b&amp;page=3#list'] as $expected)
    if (!str_contains($pagerHtml,$expected)) throw new RuntimeException('shared pagination missing: '.$expected);
ob_start();phonehub_admin_pagination(1,1,$pagerLink,'单页','device-pager',false);$singlePager=ob_get_clean();
if ($singlePager!=='') throw new RuntimeException('single page pager should be hidden');
ob_start();phonehub_admin_pagination(1,1,$pagerLink,'客户分页',caption:'每页 30 位');$singlePager=ob_get_clean();
if (!str_contains($singlePager,'每页 30 位') || str_contains($singlePager,'rel="prev"') || str_contains($singlePager,'rel="next"'))
    throw new RuntimeException('single page caption or bounds incorrect');

$xhsRow=static function (int $version,string $minimum): array {
    $manifest=json_encode(['package_id'=>'xiaohongshu','version'=>$version,'min_host'=>$minimum],JSON_THROW_ON_ERROR);
    return ['version'=>$version,'envelope'=>json_encode(['manifest'=>base64_encode($manifest)],JSON_THROW_ON_ERROR)];
};
$xhsVersions=[$xhsRow(6,'invalid'),$xhsRow(5,'0.17.40'),$xhsRow(4,'0.17.34'),$xhsRow(2,'0.17.33')];
foreach ([[null,2],['0.17.33',2],['0.17.34',4],['0.17.35',4],['0.17.40',5],['0.17.32',null]] as [$host,$expected]) {
    if ((api_select_xhs_operation($xhsVersions,$host)['version']??null)!==$expected)
        throw new RuntimeException('Incorrect compatible Xiaohongshu operation version');
}

$pdo=new PDO('mysql:host=127.0.0.1;port=3306;dbname=phonehub_ci;charset=utf8mb4','root','ci_password',[
    PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false
]);
$pdo->exec("SET time_zone = '+00:00'");
// Compare deferred hydration with the original query at deep offsets, including
// filtered and orphaned records. Dedicated CI fixtures leave application tables alone.
$pdo->exec("DROP TABLE IF EXISTS ci_page_events,ci_page_users");
$pdo->exec("CREATE TABLE ci_page_events (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id INT NOT NULL,body VARCHAR(2000) NOT NULL)");
$pdo->exec("CREATE TABLE ci_page_users (id INT PRIMARY KEY,username VARCHAR(64) NOT NULL)");
$pdo->exec("INSERT INTO ci_page_users VALUES (1,'alice'),(2,'bob')");
$pdo->exec("INSERT INTO ci_page_events(user_id,body) VALUES (1,REPEAT('a',1000)),(2,REPEAT('b',1000)),(3,REPEAT('c',1000))");
for ($i=0;$i<12;$i++) $pdo->exec("INSERT INTO ci_page_events(user_id,body) SELECT user_id,body FROM ci_page_events ORDER BY id");
foreach (['JOIN','LEFT JOIN'] as $join) {
    foreach ([''=>[], ' WHERE u.username=?'=>['alice']] as $where=>$bindings) {
        $from=" FROM ci_page_events e ".$join." ci_page_users u ON u.id=e.user_id".$where;
        foreach ([0,50,1500,3500,12000,15000] as $offset) {
            $old=$pdo->prepare("SELECT e.id,e.body,u.username".$from." ORDER BY e.id DESC LIMIT 50 OFFSET ".$offset);
            $old->execute($bindings);
            $new=$pdo->prepare("SELECT e.id,e.body,u.username FROM ".phonehub_admin_page_ids('e.id',$from,50,$offset).
                " JOIN ci_page_events e ON e.id=page_ids.page_id ".$join." ci_page_users u ON u.id=e.user_id ORDER BY e.id DESC");
            $new->execute($bindings);
            if ($old->fetchAll(PDO::FETCH_ASSOC)!==$new->fetchAll(PDO::FETCH_ASSOC))
                throw new RuntimeException('Deferred admin pagination result mismatch: '.$join.' '.$offset);
        }
    }
}
$pdo->exec("DROP TABLE ci_page_events,ci_page_users");
try {phonehub_admin_page_ids('id',' FROM invalid',0,0);throw new RuntimeException('Invalid page size accepted');}
catch (InvalidArgumentException $expected) {}
try {phonehub_admin_page_ids('id',' FROM invalid',50,-1);throw new RuntimeException('Negative page offset accepted');}
catch (InvalidArgumentException $expected) {}
migrate($pdo);
migrate($pdo);
$lockConn=new PDO('mysql:host=127.0.0.1;port=3306;dbname=phonehub_ci;charset=utf8mb4','root','ci_password');
$lockAcquired=(int)$lockConn->query("SELECT GET_LOCK('phonehub_admin_schema_v1',0)")->fetchColumn();
if($lockAcquired!==1) throw new RuntimeException('could not acquire migration lock for fast-path test');
migrate($pdo);
$lockConn->query("SELECT RELEASE_LOCK('phonehub_admin_schema_v1')");
$count=(int)$pdo->query('SELECT COUNT(*) FROM phonehub_admin_migrations WHERE version=1')->fetchColumn();
if ($count!==1) throw new RuntimeException('schema migration not idempotent');
$aiColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_users'")->fetchAll(PDO::FETCH_COLUMN);
foreach(['ai_enabled','allow_client_ai_key','ai_daily_limit'] as $column) if(!in_array($column,$aiColumns,true)) throw new RuntimeException('missing AI account column '.$column);
$aiTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_ai_usage'")->fetchColumn();
if($aiTable!==1) throw new RuntimeException('AI usage table missing');
// Simulate a partially upgraded v0.3 deployment whose migration marker exists but AI objects are missing.
$pdo->exec("DELETE FROM phonehub_admin_migrations WHERE version>4");
$pdo->exec("DROP TABLE phonehub_ai_usage");
$pdo->exec("DROP TABLE phonehub_ai_settings");
foreach(['ai_enabled','allow_client_ai_key','ai_daily_limit'] as $column) $pdo->exec("ALTER TABLE phonehub_users DROP COLUMN ".$column);
migrate($pdo);
$aiTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_ai_usage'")->fetchColumn();
if($aiTable!==1) throw new RuntimeException('AI schema self-repair failed');
$aiColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_users'")->fetchAll(PDO::FETCH_COLUMN);
foreach(['ai_enabled','allow_client_ai_key','ai_daily_limit'] as $column) if(!in_array($column,$aiColumns,true)) throw new RuntimeException('AI schema self-repair missed '.$column);
$metaColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_user_meta'")->fetchAll(PDO::FETCH_COLUMN);
if (!in_array('opening_plan_code',$metaColumns,true))
    throw new RuntimeException('opening plan migration missing');
$planTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_plan_templates'")->fetchColumn();
if($planTable!==1) throw new RuntimeException('plan migration table missing');
if((int)$pdo->query("SELECT MAX(version) FROM phonehub_admin_migrations")->fetchColumn()!==30)
    throw new RuntimeException('latest schema migration version incorrect');
$activityUserColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_users'")->fetchAll(PDO::FETCH_COLUMN);
if(!in_array('last_active_at',$activityUserColumns,true)) throw new RuntimeException('customer last activity column missing');
$sessionColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_sessions'")->fetchAll(PDO::FETCH_COLUMN);
if(!in_array('last_seen',$sessionColumns,true)) throw new RuntimeException('computer session last seen column missing');
$defaultScrcpy=$pdo->query("SELECT download_url FROM phonehub_download_settings WHERE resource='scrcpy'")->fetchColumn();
if($defaultScrcpy!==SCRCPY_DEFAULT_DOWNLOAD_URL)
    throw new RuntimeException('scrcpy download default is missing');
$defaultMain=$pdo->query("SELECT download_url FROM phonehub_download_settings WHERE resource='main_program'")->fetchColumn();
if($defaultMain!==MAIN_PROGRAM_DEFAULT_DOWNLOAD_URL)
    throw new RuntimeException('main program URL placeholder is missing');
$pdo->exec("UPDATE phonehub_download_settings SET download_url='https://example.com/custom-scrcpy.zip' WHERE resource='scrcpy'");
$pdo->exec("DELETE FROM phonehub_admin_migrations WHERE version>=13");
migrate($pdo);
if($pdo->query("SELECT download_url FROM phonehub_download_settings WHERE resource='scrcpy'")->fetchColumn()!=='https://example.com/custom-scrcpy.zip')
    throw new RuntimeException('main program migration overwrote administrator scrcpy URL');
$pdo->exec("UPDATE phonehub_download_settings SET download_url='".SCRCPY_DEFAULT_DOWNLOAD_URL."' WHERE resource='scrcpy'");
migrate($pdo);
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_download_settings WHERE resource='scrcpy'")->fetchColumn()!==1)
    throw new RuntimeException('scrcpy migration seeded duplicate rows');
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_download_settings WHERE resource='main_program'")->fetchColumn()!==1)
    throw new RuntimeException('main program migration seeded duplicate rows');
if((int)$pdo->query("SELECT MAX(version) FROM phonehub_admin_migrations")->fetchColumn()!==30)
    throw new RuntimeException('activity migration version incorrect');
$announcementColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_announcements'")->fetchAll(PDO::FETCH_COLUMN);
foreach(['pinned','starts_at','expires_at'] as $field) if(!in_array($field,$announcementColumns,true)) throw new RuntimeException('announcement column missing: '.$field);
$feedbackColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_feedback'")->fetchAll(PDO::FETCH_COLUMN);
foreach(['handled_note','guest_ip_hash','guest_device_hash','contact','request_key'] as $column)
    if(!in_array($column,$feedbackColumns,true)) throw new RuntimeException('feedback column missing: '.$column);
if($pdo->query("SELECT IS_NULLABLE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_feedback' AND COLUMN_NAME='user_id'")->fetchColumn()!=='YES')
    throw new RuntimeException('anonymous feedback must have a nullable user ID');
$mappingTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_announcement_groups'")->fetchColumn();
if($mappingTable!==1) throw new RuntimeException('announcement multi-group mapping table missing');
// Simulate an announcement written by the old single-group schema before migration 22.
$pdo->exec("INSERT INTO phonehub_groups(name) VALUES('ci_legacy_announcement')");
$legacyGroup=(int)$pdo->lastInsertId();
$legacyInsert=$pdo->prepare("INSERT INTO phonehub_announcements(title,content,scope,group_id,enabled) VALUES('ci_legacy_announcement','legacy','group',?,1)");
$legacyInsert->execute([$legacyGroup]);
$legacyAnnouncement=(int)$pdo->lastInsertId();
$pdo->exec("DELETE FROM phonehub_admin_migrations WHERE version>=22");
migrate($pdo);
$backfilled=(int)$pdo->query("SELECT COUNT(*) FROM phonehub_announcement_groups WHERE announcement_id=".$legacyAnnouncement." AND group_id=".$legacyGroup)->fetchColumn();
if($backfilled!==1) throw new RuntimeException('legacy announcement group backfill failed');
$pdo->exec("DELETE FROM phonehub_announcement_groups WHERE announcement_id=".$legacyAnnouncement);
$pdo->exec("DELETE FROM phonehub_announcements WHERE id=".$legacyAnnouncement);
$pdo->exec("DELETE FROM phonehub_groups WHERE id=".$legacyGroup);
if((int)$pdo->query("SELECT MAX(version) FROM phonehub_admin_migrations")->fetchColumn()!==30)
    throw new RuntimeException('activity migration idempotence failed');
$loginAttemptIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_login_attempts' AND INDEX_NAME='idx_login_attempted_at'
    ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($loginAttemptIndex!==['attempted_at','id']) throw new RuntimeException('login attempt retention index missing');
$adminAttemptIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_admin_attempts' AND INDEX_NAME='idx_admin_attempted_at' ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($adminAttemptIndex!==['attempted_at','id']) throw new RuntimeException('admin attempt retention index missing');
$packageDownloadIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_package_downloads' AND INDEX_NAME='idx_package_date'
    ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($packageDownloadIndex!==['package_id','downloaded_at']) throw new RuntimeException('package download composite index missing');
$sessionActivityIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_sessions' AND INDEX_NAME='idx_expiry_user_device'
    ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($sessionActivityIndex!==['expires_at','user_id','device_id']) throw new RuntimeException('active computer composite index missing');
$clientLogCleanupIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_client_logs' AND INDEX_NAME='idx_client_logs_created_at_id'
    ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($clientLogCleanupIndex!==['created_at','id']) throw new RuntimeException('client log cleanup date index missing');
$downloadCleanupIndex=$pdo->query("SELECT COLUMN_NAME FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_package_downloads' AND INDEX_NAME='idx_downloaded_at_id'
    ORDER BY SEQ_IN_INDEX")->fetchAll(PDO::FETCH_COLUMN);
if($downloadCleanupIndex!==['downloaded_at','id']) throw new RuntimeException('package download cleanup date index missing');
$statsPackage='ci-package-stats';$statsOther='ci-package-stats-other';
$downloadInsert=$pdo->prepare("INSERT INTO phonehub_package_downloads(user_id,package_id,device_id,downloaded_at) VALUES(1,?,?,?)");
$downloadInsert->execute([$statsPackage,str_repeat('a',64),gmdate('Y-m-d H:i:s')]);
$downloadInsert->execute([$statsPackage,str_repeat('b',64),gmdate('Y-m-d H:i:s',time()-40*86400)]);
$downloadInsert->execute([$statsOther,str_repeat('c',64),gmdate('Y-m-d H:i:s')]);
$stats=operation_package_download_stats([$statsPackage],$pdo);
if(array_keys($stats)!==[$statsPackage] || (int)$stats[$statsPackage]['total']!==2 ||
    (int)$stats[$statsPackage]['last30']!==1 || !$stats[$statsPackage]['latest'])
    throw new RuntimeException('filtered package download aggregation failed');
$pdo->prepare("DELETE FROM phonehub_package_downloads WHERE package_id IN (?,?)")->execute([$statsPackage,$statsOther]);
$replacementColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_computer_replacement_events'")->fetchAll(PDO::FETCH_COLUMN);
foreach (['id','user_id','replaced_count','created_at'] as $needed)
    if(!in_array($needed,$replacementColumns,true))
        throw new RuntimeException('missing replacement audit field '.$needed);
if(array_intersect($replacementColumns,['device_id','token_hash','ip_address','source_ip']))
    throw new RuntimeException('replacement event table contains private device or token fields');
migrate($pdo);
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_admin_migrations WHERE version=14")->fetchColumn()!==1)
    throw new RuntimeException('computer replacement audit migration is not idempotent');
$perfColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_api_perf_samples'")->fetchAll(PDO::FETCH_COLUMN);
foreach (['id','action','http_status','total_ms','db_ms','query_count','created_at'] as $field)
    if(!in_array($field,$perfColumns,true))
        throw new RuntimeException('performance telemetry field missing: '.$field);
if(array_intersect($perfColumns,['device_id','user_id','ip','token','request_body']))
    throw new RuntimeException('performance telemetry table contains forbidden personal fields');
migrate($pdo);
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_admin_migrations WHERE version=15")->fetchColumn()!==1)
    throw new RuntimeException('performance telemetry migration is not idempotent');
$changeColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_account_change_events'")->fetchAll(PDO::FETCH_COLUMN);
foreach (['id','user_id','actor_id','actor_name','source','changes_json','created_at'] as $column)
    if(!in_array($column,$changeColumns,true))
        throw new RuntimeException('customer authorization audit schema missing '.$column);
foreach (['password','password_hash','token_hash','api_key','notes'] as $forbidden)
    if (in_array($forbidden,$changeColumns,true))
        throw new RuntimeException('customer authorization audit stores forbidden sensitive field '.$forbidden);
migrate($pdo);
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_admin_migrations WHERE version=16")->fetchColumn()!==1)
    throw new RuntimeException('customer authorization audit migration not idempotent');
foreach ([
 'phonehub_bulk_jobs'=>['id','group_id','active_group_id','actor_id','targets_json','snapshot_hash','status','total_count','processed_count','conflict_count'],
 'phonehub_bulk_job_items'=>['job_id','user_id','expected_json','state','reason_code']
] as $table=>$wanted) {
    $cols=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='".$table."'")->fetchAll(PDO::FETCH_COLUMN);
    foreach($wanted as $field)if(!in_array($field,$cols,true))
        throw new RuntimeException('resumable bulk schema missing '.$table.'.'.$field);
    if(array_intersect($cols,['password','password_hash','token_hash','api_key','notes']))
        throw new RuntimeException('resumable bulk schema stores forbidden secret field');
}
migrate($pdo);
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_admin_migrations WHERE version=17")->fetchColumn()!==1)
    throw new RuntimeException('resumable bulk migration is not idempotent');
if((int)$pdo->query("SELECT COUNT(*) FROM phonehub_registration_settings WHERE id=1 AND enabled=0 AND plan_code IS NULL")->fetchColumn()!==1)
    throw new RuntimeException('registration must default closed');
if(!phonehub_role_can_action('global','registration_save') || phonehub_role_can_action('admin','registration_save') || phonehub_role_can_action('viewer','registration_save'))
    throw new RuntimeException('registration policy permissions incorrect');
foreach(['announcement_save','announcement_toggle','feedback_handle'] as $action) {
    if(!phonehub_role_can_action('global',$action) || phonehub_role_can_action('admin',$action) || phonehub_role_can_action('viewer',$action))
        throw new RuntimeException('communication permissions incorrect: '.$action);
}
foreach(['phonehub_announcements','phonehub_feedback'] as $table) {
    if((int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='".$table."'")->fetchColumn()!==1)
        throw new RuntimeException('communication schema missing: '.$table);
}
foreach (['https://example.com/PhoneHub.exe','https://example.com/PhoneHub.msi',
          MAIN_PROGRAM_DEFAULT_DOWNLOAD_URL] as $validMain) {
    if(main_program_validate_download_url($validMain)!==$validMain)
        throw new RuntimeException('main program executable URL was rejected');
}
foreach (['http://example.com/PhoneHub.exe','https://127.0.0.1/PhoneHub.exe',
          'https://example.com/PhoneHub.bat','https://user:pass@example.com/PhoneHub.msi'] as $badMain) {
    try { main_program_validate_download_url($badMain); }
    catch (RuntimeException $e) { continue; }
    throw new RuntimeException('unsafe main program URL was accepted');
}
foreach ([
    'http://down.tmd.pet/scrcpy/download.zip',
    'https://127.0.0.1/scrcpy.zip',
    'https://localhost/scrcpy.zip',
    'https://user:pass@example.com/scrcpy.zip',
    'https://example.com/scrcpy.exe',
    'https://example.com/scrcpy.zip#unsafe',
    "https://example.com/scrcpy.zip\\r\\nInjected"
] as $bad) {
    try {scrcpy_validate_download_url($bad);}
    catch (RuntimeException $e) {continue;}
    throw new RuntimeException('unsafe download URL was accepted: '.$bad);
}
if(scrcpy_validate_download_url(SCRCPY_DEFAULT_DOWNLOAD_URL)!==SCRCPY_DEFAULT_DOWNLOAD_URL)
    throw new RuntimeException('default scrcpy URL failed validation');
foreach(['phonehub_automation_tokens','phonehub_automation_releases',
         'phonehub_automation_rate','phonehub_automation_audit'] as $table) {
    $q=$pdo->prepare('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
    $q->execute([$table]);
    if ((int)$q->fetchColumn()!==1) throw new RuntimeException('automation schema missing: '.$table);
}
$openingPlans=phonehub_opening_plans(true,$pdo);
if (count($openingPlans)!==3 || $openingPlans['personal']['device_limit']!==1 ||
    $openingPlans['standard']['mobile_limit']!==5 || $openingPlans['team']['device_limit']!==10 ||
    phonehub_plan_label(null)!=='原有授权')
    throw new RuntimeException('opening plan presets invalid');
// Protected root owner and two selectable administrator roles, deny by default.
// Legacy viewer accounts retain readonly permissions until explicitly reassigned.
$allowedViews=[
    'owner'=>['dashboard','accounts','groups','group_bulk','devices','packages',
      'plans','client_logs','releases','update',
      'admins','audit','cloud_features','account_history','communications'],
    'global'=>['dashboard','accounts','groups','group_bulk','devices','packages',
      'plans','client_logs','releases','update',
      'admins','audit','cloud_features','account_history','communications'],
    'admin'=>['accounts','devices','plans','client_logs'],
    'viewer'=>['dashboard','accounts','groups','packages']
];
foreach ($allowedViews as $role=>$allowed)
    foreach ($allowedViews['owner'] as $page)
        if (phonehub_role_can_view($role,$page)!==in_array($page,$allowed,true))
            throw new RuntimeException('role page policy failed: '.$role.' / '.$page);
foreach (['owner','global','admin','viewer','not_a_role'] as $role)
    if (phonehub_role_can_view($role,'unregistered_view') ||
        phonehub_role_can_action($role,'unregistered_action'))
        throw new RuntimeException('unknown backend permission was granted');
foreach (['admin','viewer','not_a_role'] as $role)
    foreach (['account_delete','account_bulk','announcement_delete','feedback_delete','group_rename','group_create','group_bulk_preview','release_publish','release_toggle','package_publish','package_toggle','logs_purge',
        'release_delete','release_cleanup_preview','release_cleanup_apply','backup_key_generate',
        'update_apply','admin_create','admin_role_change','automation_token_create',
        'cloud_features_save','main_program_url_save','group_bulk_job_step',
        'group_bulk_job_status','group_bulk_job_cancel'] as $action)
        if (phonehub_role_can_action($role,$action))
            throw new RuntimeException('staff operator can use '.$action);
foreach (['owner','global'] as $role)
    foreach (['account_delete','account_bulk','announcement_delete','feedback_delete','group_rename'] as $action)
        if (!phonehub_role_can_action($role,$action)) throw new RuntimeException('missing management permission: '.$role.' / '.$action);
foreach (['global','admin','viewer','not_a_role'] as $role)
    foreach (['signing_generate','signing_activate','backup_key_generate','update_apply','logs_purge',
        'admin_create','admin_role_change','automation_token_rotate',
        'automation_release_approve','owner_password','device_reveal'] as $action)
        if (phonehub_role_can_action($role,$action))
            throw new RuntimeException('non-owner may change protected operation: '.$role.' / '.$action);
foreach (['account_save','plan_save','plan_toggle','mobile_revoke',
    'device_blacklist_add','mobile_blacklist','mobile_unblacklist'] as $action)
    if (!phonehub_role_can_action('admin',$action))
        throw new RuntimeException('ordinary admin missing '.$action);
foreach (['release_publish','release_toggle','package_publish','package_toggle',
    'cloud_features_save','update_check','update_diagnostics','group_bulk','ai_settings_save','main_program_url_save'] as $action)
    if (!phonehub_role_can_action('global',$action))
        throw new RuntimeException('global admin missing '.$action);
if (!phonehub_role_can_action('viewer','logout') ||
    phonehub_role_can_action('viewer','account_save') ||
    !phonehub_role_can_action('owner','backup_key_generate') ||
    phonehub_role_label('owner')!=='全局管理员（主账号）' ||
    phonehub_role_label('viewer')!=='历史只读管理员')
    throw new RuntimeException('role action policy mismatch');
if (phonehub_role_can_view('owner','gateway') || phonehub_role_can_action('owner','gateway_install'))
    throw new RuntimeException('retired client API takeover route/action remains enabled');
if (function_exists('gateway_status') || function_exists('gateway_install'))
    throw new RuntimeException('retired client API gateway functions remain available');
// Apache-only fallback: updating this file does not configure Nginx.
$apacheRules=(string)file_get_contents(dirname(__DIR__).'/.htaccess');
if (!str_contains($apacheRules,'RewriteRule ^storage(/|$) - [F,L]') ||
    !str_contains($apacheRules,'Require all denied'))
    throw new RuntimeException('Apache storage route protection missing');
// Parameterized filters: input cannot turn into SQL clauses or LIKE wildcards.
$filter=phonehub_account_filters([
  'q'=>'ci_test_01','group'=>'none','status'=>'enabled',
  'expiry'=>'due7','plan'=>'personal','page'=>'999999999'
]);
if (!$filter['needs_meta'] || $filter['page']!==1 || $filter['group']!=='none' ||
    $filter['params']!==['%ci!_test!_01%','personal'] ||
    !str_contains($filter['where'],"LIKE ? ESCAPE '!'") ||
    !str_contains($filter['where'],'m.group_id IS NULL') ||
    !str_contains($filter['where'],'m.opening_plan_code=?') ||
    !str_contains($filter['where'],'INTERVAL 7 DAY'))
    throw new RuntimeException('safe account filtering invalid');
$filter=phonehub_account_filters([
  'q'=>['bad'],'group'=>'0 OR 1=1','status'=>'bad',
  'expiry'=>'bad','plan'=>'untrusted!','page'=>'-1'
]);
if ($filter['needs_meta'] || $filter['params']!==[] || $filter['where']!=='' || $filter['page']!==1)
    throw new RuntimeException('invalid account filter accepted');
foreach ([['usage'=>'mobile80'],['group'=>'none'],['plan'=>'legacy']] as $metaFilter) {
    if (!phonehub_account_filters($metaFilter)['needs_meta']) throw new RuntimeException('metadata filter missing join');
}
foreach ([[],['q'=>'ci_test'],['usage'=>'pc80'],['activity'=>'active7']] as $plainFilter) {
    if (phonehub_account_filters($plainFilter)['needs_meta']) throw new RuntimeException('unnecessary account metadata join');
}
$activity7=phonehub_account_filters(['activity'=>'active7']);
$activityNever=phonehub_account_filters(['activity'=>'never']);
if($activity7['activity']!=='active7' || !str_contains($activity7['where'],'u.last_active_at>=DATE_SUB') ||
   $activityNever['activity']!=='never' || !str_contains($activityNever['where'],'u.last_active_at IS NULL'))
    throw new RuntimeException('customer activity filters are not wired');
// Shared admin search helpers: scalar GET handling and explicit LIKE escaping.
if (phonehub_admin_search_text(['bad'],80)!=='' ||
    phonehub_admin_search_text("  中文测试  ",2)!=='中文' ||
    phonehub_admin_search_text("\xff",80)!=='' ||
    phonehub_admin_like('a!%_')!=='%a!!!%!_%' ||
    phonehub_admin_page(['1'])!==1 || phonehub_admin_page('999999999')!==1 ||
    phonehub_admin_page('999999')!==100000 || phonehub_admin_page(21)!==21)
    throw new RuntimeException('shared admin search helpers regression');
// Exercise the explicit escape against MySQL instead of checking only strings.
$stmt=$pdo->prepare("SELECT ? LIKE ? ESCAPE '!'");
foreach ([['a!%_','a!%_',1],['a!xx','a!%_',0],['a\\b','a\\b',1]] as [$value,$query,$expected]) {
    $stmt->execute([$value,phonehub_admin_like($query)]);
    if ((int)$stmt->fetchColumn()!==$expected) throw new RuntimeException('literal admin LIKE mismatch');
}
// Client log filtering must stay parameterized, bounded and literal for '%'
// and '_' in usernames / error messages. Only level=error is text-searched.
$logs=phonehub_client_log_filters([
    'q'=>'CI_log%!', 'search_by'=>'all','page'=>'2'
]);
if ($logs['page']!==2 || $logs['search_by']!=='all' ||
    $logs['params']!==array_fill(0,3,'%CI!_log!%!!%') ||
    !str_contains($logs['where'],"l.level='error'") ||
    !str_contains($logs['where'],"LIKE ? ESCAPE '!'"))
    throw new RuntimeException('client log combined search is not literal or safely parameterized');
$logs=phonehub_client_log_filters(['q'=>'my_error','search_by'=>'error','page'=>'999999999']);
if ($logs['page']!==1 || $logs['params']!==['%my!_error%','%my!_error%'] ||
    !str_starts_with($logs['where']," WHERE l.level='error' AND "))
    throw new RuntimeException('client error log scope or page validation invalid');
$logs=phonehub_client_log_filters(['search_by'=>'error']);
if ($logs['where']!==" WHERE l.level='error'" || $logs['params']!==[])
    throw new RuntimeException('error-only log filter must support a blank query');
$logs=phonehub_client_log_filters(['q'=>'abc','search_by'=>'username','page'=>'21']);
if ($logs['where']!==" WHERE COALESCE(u.username,dc.username,CONCAT('历史客户 #',l.user_id)) LIKE ? ESCAPE '!'" ||
    $logs['params']!==['%abc%'] || $logs['page']!==21)
    throw new RuntimeException('username-only client log filter invalid');
$logs=phonehub_client_log_filters(['q'=>['malicious'],'search_by'=>['error'],'page'=>['1']]);
if ($logs['q']!=='' || $logs['search_by']!=='all' || $logs['page']!==1 ||
    $logs['where']!=='' || $logs['params']!==[])
    throw new RuntimeException('malformed client log GET arrays must be ignored');
$logs=phonehub_client_log_filters(['q'=>str_repeat('a',400),'search_by'=>'username']);
if (utf8_length($logs['q'])!==160) throw new RuntimeException('client log search is not bounded');

// Log count/page-ID queries only join customer records for nonempty name searches.
foreach([
    [[],false],
    [['user_id'=>'123'],false],
    [['q'=>'abc','search_by'=>'error'],false],
    [['search_by'=>'username'],false],
    [['q'=>'abc','search_by'=>'username'],true],
    [['q'=>'abc','search_by'=>'all'],true],
] as [$query,$expectedJoin]){
    $filter=phonehub_client_log_filters($query);
    if($filter['needs_customer_join']!==$expectedJoin)
        throw new RuntimeException('unexpected client log customer join requirement');
}
// Regression: editing/stopping an opening template must not mutate an existing
// customer's stored quotas or opening label. Disabled plans must not be offered
// to newly created customers, but historical template lookup must still work.
$pdo->beginTransaction();
try {
    $pdo->exec("INSERT INTO phonehub_plan_templates(plan_code,name,device_limit,mobile_limit,enabled,sort_order)
        VALUES('ci_plan_fixture','测试套餐',2,4,1,15)");
    $active=phonehub_opening_plans(true,$pdo);
    if (count($active)!==4 || !isset($active['ci_plan_fixture']) ||
        array_keys($active)!==['personal','ci_plan_fixture','standard','team'])
        throw new RuntimeException('new plan template not available or plan sorting incorrect');

    $pdo->exec("INSERT INTO phonehub_users(username,password_hash,device_limit,entitlements)
        VALUES('ci_plan_fixture','test-hash',2,'[\"douyin\"]')");
    $userId=(int)$pdo->lastInsertId();
    $pdo->prepare('INSERT INTO phonehub_user_meta(user_id,mobile_limit,opening_plan_code) VALUES(?,?,?)')
        ->execute([$userId,4,'ci_plan_fixture']);

    $pdo->exec("UPDATE phonehub_plan_templates
        SET name='测试套餐（已修改）',device_limit=99,mobile_limit=88,enabled=0
        WHERE plan_code='ci_plan_fixture'");
    $active=phonehub_opening_plans(true,$pdo);
    $all=phonehub_opening_plans(false,$pdo);
    if (isset($active['ci_plan_fixture']) || ($all['ci_plan_fixture']['device_limit']??null)!==99 ||
        ($all['ci_plan_fixture']['mobile_limit']??null)!==88 ||
        ($all['ci_plan_fixture']['label']??null)!=='测试套餐（已修改）')
        throw new RuntimeException('disabled/edited plan template visibility incorrect');
    $snapshot=$pdo->query("SELECT u.device_limit,m.mobile_limit,m.opening_plan_code
        FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id
        WHERE u.username='ci_plan_fixture'")->fetch(PDO::FETCH_ASSOC);
    if ((int)($snapshot['device_limit']??0)!==2 ||
        (int)($snapshot['mobile_limit']??0)!==4 ||
        ($snapshot['opening_plan_code']??null)!=='ci_plan_fixture')
        throw new RuntimeException('editing/stopping a plan unexpectedly mutated prior account entitlements');
    $pdo->exec("UPDATE phonehub_plan_templates SET enabled=1 WHERE plan_code='ci_plan_fixture'");
    if (!isset(phonehub_opening_plans(true,$pdo)['ci_plan_fixture']))
        throw new RuntimeException('re-enabled plan template not visible');
} finally {
    if ($pdo->inTransaction()) $pdo->rollBack();
}
$mobileColumns=$pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_mobile_devices'")->fetchAll(PDO::FETCH_COLUMN);
foreach (['imei_hash','imei_encrypted','phone_number_encrypted','phone_number_hash','phone_model'] as $column)
    if(!in_array($column,$mobileColumns,true)) throw new RuntimeException('mobile identity column missing: '.$column);
$blacklistTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_mobile_blacklist'")->fetchColumn();
if($blacklistTable!==1) throw new RuntimeException('mobile blacklist table missing');
$identityMeta=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_mobile_identity_meta'")->fetchColumn();
if($identityMeta!==1) throw new RuntimeException('mobile identity key metadata table missing');
$featureFlags=$pdo->query("SELECT setting_key,setting_value FROM phonehub_feature_settings")->fetchAll(PDO::FETCH_KEY_PAIR);
foreach (['mcp_enabled','skill_enabled','mcp_codex_enabled','mcp_harness_enabled'] as $key)
    if (($featureFlags[$key]??'1')!=='0') throw new RuntimeException('new cloud feature must default disabled: '.$key);
// Historical DB columns are left intact for rollback compatibility, but
// no new IMEI/SIM-number data is accepted or hashed anywhere in the API.
require_once dirname(__DIR__).'/app/devices.php';
$phoneId=str_repeat('c',64);
$legacyHash=hash('sha256','preexisting-hmac-fixture');
$pdo->prepare("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by) VALUES('imei_hash',?,?,1,0)")
    ->execute([$legacyHash,'historical device ban']);
if (!mobile_blacklist_match($pdo,$phoneId,$legacyHash))
    throw new RuntimeException('historical recorded bans must still protect existing devices');
$legacyNewRejected=false;
try {device_insert_blacklist($pdo,'imei_hash',$legacyHash,'forbidden new sensitive ban',0);}
catch(RuntimeException $e) {$legacyNewRejected=true;}
if (!$legacyNewRejected) throw new RuntimeException('new sensitive blacklist entry was accepted');
$phoneIdBan=str_repeat('e',64);
device_insert_blacklist($pdo,'phone_id',$phoneIdBan,'CI phone fingerprint block',0);
if(!mobile_blacklist_match($pdo,$phoneIdBan,null))
    throw new RuntimeException('phone fingerprint blacklist lookup failed');
if (function_exists('mobile_imei_hash') || function_exists('device_decrypt') ||
    function_exists('device_phone_hash'))
    throw new RuntimeException('retired sensitive identifier helpers remain callable');
$computerId=str_repeat('d',64);
if(device_blacklisted_computer($pdo,$computerId)) throw new RuntimeException('unknown computer incorrectly blacklisted');
device_insert_blacklist($pdo,'computer_id',$computerId,'CI computer blacklist',0);
if(!device_blacklisted_computer($pdo,$computerId)) throw new RuntimeException('computer blacklist lookup failed');
if(release_platform('mcp')!=='mcp' || release_platform('skill')!=='skill' ||
   release_platform('mcp-codex')!=='mcp-codex' || release_platform('mcp-harness')!=='mcp-harness')
    throw new RuntimeException('MCP/Skill subplatform release targets unavailable');
$value='test-encryption-value-123456';
$encrypted=ai_encrypt_secret($value);
if($encrypted===$value || ai_decrypt_secret($encrypted)!==$value) throw new RuntimeException('AI encryption round trip failed');
if (!is_dir(APP_STORE)) mkdir(APP_STORE,0700,true);
file_put_contents(APP_STORE.'/config.php',"<?php return ['db_host'=>'127.0.0.1','db_port'=>3306,'db_name'=>'phonehub_ci','db_user'=>'root','db_pass'=>'ci_password'];");
$pdo->prepare("INSERT INTO phonehub_admins(username,password_hash,role,enabled,auth_version) VALUES(?,?, 'owner',1,1)")
    ->execute(['ci_ai_owner',$hash??password_hash_safe('ci-owner-test-123456')]);
$ownerId=(int)$pdo->lastInsertId();
$_SESSION['admin_id']=$ownerId;$_SESSION['auth_version']=1;$_SESSION['admin_user']='ci_ai_owner';
$saved=ai_save_settings(['enabled'=>'1','model'=>'deepseek-flash','max_tokens'=>'4096','requests_per_minute'=>'10']);
if (!($saved['server_key_configured']===false)) throw new RuntimeException('AI settings save result incorrect');
$testKey='test-ai-key-value-123456789';
$savedWithKey=ai_save_settings(['enabled'=>'1','model'=>'deepseek-flash','max_tokens'=>'4096','requests_per_minute'=>'10','api_key'=>$testKey]);
$cipher=(string)$pdo->query("SELECT setting_value FROM phonehub_ai_settings WHERE setting_key='api_key_ciphertext'")->fetchColumn();
if (!$savedWithKey['server_key_configured'] || $cipher===$testKey || ai_server_secret()!==$testKey)
    throw new RuntimeException('AI provider key was not encrypted at rest');
ai_save_settings(['enabled'=>'1','model'=>'deepseek-flash','max_tokens'=>'4096','requests_per_minute'=>'10','remove_api_key'=>'1']);
$settings=ai_settings();
if (!$settings['enabled'] || $settings['model']!=='deepseek-flash' || $settings['client_key_enabled'] || $settings['server_key_configured'])
    throw new RuntimeException('AI default settings incorrect');
ob_start();ai_admin_view();$aiHtml=ob_get_clean();
if (strpos($aiHtml,'id="ai-management"')===false || strpos($aiHtml,'remove_api_key')===false)
    throw new RuntimeException('AI admin settings page render failed');
require_once dirname(__DIR__).'/app/features.php';
// Preview signatures must bind both the selected members and their intended changes.
$previewRow=[
    'username'=>'ci_preview','device_limit'=>1,'mobile_limit'=>0,
    'entitlements'=>['douyin'],'enabled'=>1
];
$previewA=phonehub_bulk_snapshot([1],[1=>$previewRow],['device_limit'=>2]);
$previewB=phonehub_bulk_snapshot([1],[1=>$previewRow],['device_limit'=>3]);
$previewC=phonehub_bulk_snapshot([2],[2=>$previewRow],['device_limit'=>2]);
if ($previewA===$previewB || $previewA===$previewC || strlen($previewA)!==64)
    throw new RuntimeException('group bulk preview did not bind target values and member identities');
ob_start();feature_view('cloud_features');$cloudHtml=ob_get_clean();
if (strpos($cloudHtml,'MCP 连接能力')===false || strpos($cloudHtml,'Skill 技能能力')===false)
    throw new RuntimeException('cloud feature control page render failed');
if (strpos($cloudHtml,'settings-switch-grid')===false || substr_count($cloudHtml,'class="settings-switch"')<4 || strpos($cloudHtml,'cloud-feature-card')!==false || strpos($cloudHtml,'cloud-savebar')!==false ||
    strpos($cloudHtml,'cloud-summary')!==false || strpos($cloudHtml,'cloud-live-indicator')!==false ||
    strpos($cloudHtml,'cloud-feature-icon')!==false || strpos($cloudHtml,'cloud-state')!==false ||
    strpos($cloudHtml,'data-refresh-key="ai-key-help"')===false)
    throw new RuntimeException('simplified cloud feature controls missing or redundant header remains');
if (strpos($cloudHtml,'name="mcp_codex_enabled"')===false ||
    strpos($cloudHtml,'name="mcp_harness_enabled"')===false)
    throw new RuntimeException('MCP subplatform switches missing');
if (strpos($cloudHtml,'id="ai-management"')===false ||
    strpos($cloudHtml,'data-ajax="ai_settings_save"')===false ||
    strpos($cloudHtml,'服务端 AI 中转')===false)
    throw new RuntimeException('AI settings were not embedded in client capability view');
// Encrypted package input is structurally checked; no content key may ever
// appear in management pages, audit or POST success responses.
$operationEnvelope=[
    'manifest'=>base64_encode('{"format":1,"platform":"ci-ops"}'),
    'signature'=>base64_encode(random_bytes(64)),
    'nonce'=>base64_encode(random_bytes(24)),
    'ciphertext'=>base64_encode(random_bytes(64))
];
$operationSecret=base64_encode(random_bytes(32));
$operationJson=json_encode(['package_id'=>'ci-ops','version'=>1,
    'envelope'=>$operationEnvelope,'content_key'=>$operationSecret],JSON_THROW_ON_ERROR);
$decodedOperation=operation_package_decode($operationJson,'ci-ops',1);
if (json_decode($decodedOperation['envelope'],true)!==$operationEnvelope ||
    $decodedOperation['content_key']!==$operationSecret)
    throw new RuntimeException('encrypted operation envelope did not round trip');
foreach ([
    ['envelope'=>['manifest'=>'bad!','signature'=>'a','nonce'=>'b','ciphertext'=>'c'],'content_key'=>$operationSecret],
    ['envelope'=>$operationEnvelope,'content_key'=>'invalid-key'],
    ['envelope'=>$operationEnvelope],
    ['envelope'=>$operationEnvelope,'content_key'=>$operationSecret,'unknown'=>'leak'],
] as $bad) {
    try {operation_package_decode(json_encode($bad,JSON_THROW_ON_ERROR),'ci-ops',1);
         throw new RuntimeException('invalid package unexpectedly accepted');}
    catch(RuntimeException $e) {
        if ($e->getMessage()==='invalid package unexpectedly accepted') throw $e;
    }
}
try {operation_package_decode($operationJson,'different-package',1);throw new RuntimeException('mismatched package ID accepted');}
catch(RuntimeException $e) {if ($e->getMessage()==='mismatched package ID accepted')throw $e;}
try {operation_package_decode($operationJson,'ci-ops',2);throw new RuntimeException('mismatched package version accepted');}
catch(RuntimeException $e) {if ($e->getMessage()==='mismatched package version accepted')throw $e;}
$publishedOperation=operation_package_publish_record('ci-ops',1,$operationJson);
if ($publishedOperation['version']!==1 || isset($publishedOperation['content_key']) ||
    isset($publishedOperation['envelope']))
    throw new RuntimeException('published operation response exposed secret');
try {operation_package_publish_record('ci-ops',1,$operationJson);throw new RuntimeException('duplicate package accepted');}
catch(RuntimeException $e) {if ($e->getMessage()==='duplicate package accepted')throw $e;}
$disabledOperation=operation_package_toggle($publishedOperation['id']);
if ($disabledOperation['enabled']!==0)throw new RuntimeException('package toggle did not disable');
$enabledOperation=operation_package_toggle($publishedOperation['id']);
if ($enabledOperation['enabled']!==1)throw new RuntimeException('package toggle did not restore');
$storedOperation=$pdo->query("SELECT envelope,content_key FROM phonehub_packages WHERE package_id='ci-ops' AND version=1")->fetch(PDO::FETCH_ASSOC);
if ($storedOperation['content_key']!==$operationSecret ||
    json_decode($storedOperation['envelope'],true)!==$operationEnvelope)
    throw new RuntimeException('encrypted operation package storage failed');
ob_start();release_package_overview();$packageHtml=ob_get_clean();
if (strpos($packageHtml,'操作包管理中心')===false ||
    strpos($packageHtml,'legacy-operation-packages')===false ||
    strpos($packageHtml,'data-ajax="package_publish"')===false)
    throw new RuntimeException('encrypted operation package manager missing from merged release module');
if (str_contains($packageHtml,$operationSecret) ||
    str_contains($packageHtml,$operationEnvelope['ciphertext']))
    throw new RuntimeException('operation package management leaked encrypted payload or key');

// Explicit Douyin package family: distinct IDs/versions, shared entitlement,
// no prefix-based wildcard permission for other unrelated package IDs.
if (phonehub_operation_package_scope('douyin-notification')!=='douyin' ||
    phonehub_operation_package_scope('douyin')!=='douyin' ||
    phonehub_operation_package_category('douyin-notification')!=='抖音' ||
    !phonehub_operation_package_allowed('douyin-notification',['douyin']) ||
    !phonehub_operation_package_allowed('douyin',['douyin']) ||
    phonehub_operation_package_allowed('douyin-unrelated',['douyin']) ||
    phonehub_operation_package_allowed('douyin-notification',['xiaohongshu']))
    throw new RuntimeException('Douyin notification family mapping or scope isolation failed');
// Build client ZIP fixtures in a separate beta channel, without altering
// stable release availability or touching the self-updater trust chain.
$store=release_store();
// Client release ZIP validation: safe Windows paths pass; traversal, path
// aliases, file/directory conflicts, reserved device names and symlinks fail.
$zipFixture=tempnam(sys_get_temp_dir(),'phonehub-release-zip-');
if (!is_string($zipFixture)) throw new RuntimeException('could not create release ZIP fixture');
$buildReleaseZip=static function(array $entries,bool $symlink=false) use ($zipFixture): void {
    $archive=new ZipArchive();
    if ($archive->open($zipFixture,ZipArchive::CREATE|ZipArchive::OVERWRITE)!==true)
        throw new RuntimeException('could not create release ZIP');
    foreach ($entries as $name=>$bytes) {
        $added=str_ends_with($name,'/') && $bytes===''
            ?$archive->addEmptyDir(substr($name,0,-1))
            :$archive->addFromString($name,$bytes);
        if (!$added) throw new RuntimeException('could not add ZIP fixture entry');
    }
    if ($symlink && !$archive->setExternalAttributesName('link',ZipArchive::OPSYS_UNIX,0120777<<16))
        throw new RuntimeException('could not mark ZIP symlink fixture');
    $archive->close();
};
$buildReleaseZip(['bin/PhoneHub.exe'=>'binary','assets/'=>'','assets/logo.png'=>'png']);
inspect_release_zip($zipFixture);
foreach ([
    '../escape.txt','/absolute.txt','folder/../../escape.txt',
    'folder\\\\..\\\\escape.txt','C:/Windows/system.ini',
    'folder//empty.txt','folder/CON.txt','folder/trailing./file.txt'
] as $unsafeName) {
    $buildReleaseZip([$unsafeName=>'unsafe']);
    try {inspect_release_zip($zipFixture);throw new RuntimeException('unsafe ZIP path accepted: '.$unsafeName);}
    catch(RuntimeException $e) {if($e->getMessage()==='unsafe ZIP path accepted: '.$unsafeName)throw $e;}
}
$buildReleaseZip(['Payload.dll'=>'one','payload.dll'=>'two']);
try {inspect_release_zip($zipFixture);throw new RuntimeException('case-insensitive ZIP duplicate accepted');}
catch(RuntimeException $e) {if($e->getMessage()==='case-insensitive ZIP duplicate accepted')throw $e;}
$buildReleaseZip(['assets'=>'file','assets/child.txt'=>'child']);
try {inspect_release_zip($zipFixture);throw new RuntimeException('ZIP file/directory collision accepted');}
catch(RuntimeException $e) {if($e->getMessage()==='ZIP file/directory collision accepted')throw $e;}
$buildReleaseZip(['link'=>'target'],true);
try {inspect_release_zip($zipFixture);throw new RuntimeException('ZIP symlink accepted');}
catch(RuntimeException $e) {if($e->getMessage()==='ZIP symlink accepted')throw $e;}
@unlink($zipFixture);
$testRelease=static function(string $platform,string $channel,string $version,bool $enabled)
    use ($store): array {
    $storage=bin2hex(random_bytes(20)).'.zip';
    $path=$store.'/'.$storage;
    file_put_contents($path,'test-core-release-'.$platform.'-'.$version);
    sql('INSERT INTO phonehub_releases
        (platform,channel,version,min_client,notes,filename,storage_name,size_bytes,sha256,manifest,signature,enabled)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',[
            $platform,$channel,$version,'0.1.0','CI obsolete core cleanup',
            $version.'.zip',$storage,filesize($path),hash_file('sha256',$path),
            '{}',base64_encode(random_bytes(64)),$enabled?1:0
        ]);
    return [(int)db()->lastInsertId(),$path];
};
[$oldCoreId,$oldCorePath]=$testRelease('core','beta','3.1.0',false);
[$currentCoreId,$currentCorePath]=$testRelease('core','beta','4.0.0',true);
[$otherPackageId,$otherPackagePath]=$testRelease('douyin','beta','1.0.0',false);
foreach ([$currentCoreId,$otherPackageId] as $forbiddenId) {
    try {
        release_delete_obsolete_core($forbiddenId);
        throw new RuntimeException('protected core deletion wrongly accepted');
    } catch(RuntimeException $e) {
        if ($e->getMessage()==='protected core deletion wrongly accepted')throw $e;
    }
}
$deletedCore=release_delete_obsolete_core($oldCoreId);
if (!$deletedCore['deleted'] || $deletedCore['file_cleanup_pending'] ||
    is_file($oldCorePath) || !is_file($currentCorePath) ||
    !is_file($otherPackagePath) ||
    (int)sql('SELECT COUNT(*) FROM phonehub_releases WHERE id=?',[$oldCoreId])->fetchColumn()!==0 ||
    (int)sql('SELECT COUNT(*) FROM phonehub_releases WHERE id=?',[$currentCoreId])->fetchColumn()!==1)
    throw new RuntimeException('old core deletion did not preserve current release or its ZIP');
try {
    release_delete_obsolete_core($currentCoreId);
    throw new RuntimeException('newest active core wrongly allowed for deletion');
} catch(RuntimeException $e) {
    if ($e->getMessage()==='newest active core wrongly allowed for deletion')throw $e;
}
if ((int)sql("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action='release_delete'")->fetchColumn()<1)
    throw new RuntimeException('deleted core was not audited');
ob_start();release_package_overview();$groupedHtml=ob_get_clean();
if (!str_contains($groupedHtml,'douyin-notification') ||
    !str_contains($groupedHtml,'抖音') ||
    !str_contains($groupedHtml,'通知操作包'))
    throw new RuntimeException('Douyin notification package grouping UI missing');

// GitHub maintenance stays owner-only and never sends a token back to HTML.
foreach(['github_cleanup_save','github_cleanup_remove','github_cleanup_preview','github_cleanup_status','github_cleanup_apply','github_cleanup_auto'] as $action){
    if(!phonehub_role_can_action('owner',$action)||phonehub_role_can_action('global',$action)||phonehub_role_can_action('admin',$action)||phonehub_role_can_action('viewer',$action))
        throw new RuntimeException('GitHub cleanup permission mismatch');
}
// Read-only update checks release the PHP session before external I/O.
$entryCode=file_get_contents(APP_ROOT.'/index.php');
$updateRoute=substr($entryCode,strpos($entryCode,"if (in_array(\$action,['update_check','update_apply','update_diagnostics'],true))"),1800);
if(!preg_match('/session_write_close\(\).*?check_update\(\)/s',$updateRoute)||
    strpos($updateRoute,'require_global_admin()')>strpos($updateRoute,'session_write_close()')||
    strpos($updateRoute,'apply_update()')<strpos($updateRoute,'session_write_close()'))
    throw new RuntimeException('read-only update check lock ordering changed');
$fakeGitHubToken='github_pat_'.str_repeat('A',64);
$ghCipher=gh_maint_crypt($fakeGitHubToken,true);
if($ghCipher===$fakeGitHubToken||gh_maint_crypt($ghCipher,false)!==$fakeGitHubToken)
    throw new RuntimeException('GitHub credential encryption failed');
gh_maint_setting('github_cleanup_ciphertext',$ghCipher);
ob_start();gh_maint_view();$ghHtml=ob_get_clean();
if(str_contains($ghHtml,$fakeGitHubToken)||str_contains($ghHtml,$ghCipher)||!str_contains($ghHtml,'已授权'))
    throw new RuntimeException('GitHub credential leaked or state absent');
gh_maint_setting('github_cleanup_ciphertext','');
$ghReport=['digest'=>str_repeat('a',64),'versions'=>['0.17.68','0.17.67','0.17.66','0.17.65'],
    'candidates'=>[['tag'=>'phonehub-components','name'=>'runtime-'.str_repeat('b',64).'.zip','size'=>1024]]];
if(gh_maint_report_validate($ghReport)['bytes']!==1024)throw new RuntimeException('GitHub preview total mismatch');
 // New retention policy accepts two verified versions; older four-version receipts remain readable.
 $twoVersionReport=$ghReport;
 $twoVersionReport['versions']=['0.17.68','0.17.67'];
 $twoVersionReport['candidates']=[];
 for($i=1;$i<=50;$i++){
     $tag='phonehub-bootstrap-0.16.'.$i;
     $twoVersionReport['candidates'][]=['tag'=>$tag,'name'=>'PhoneHub.exe','size'=>500];
     $twoVersionReport['candidates'][]=['tag'=>$tag,'name'=>'Git tag','size'=>0];
 }
 for($i=1;$i<=100;$i++)$twoVersionReport['candidates'][]=['tag'=>($i%2?'feat/':'ui/').'merged-'.$i,'name'=>'Git branch','size'=>0];
 $expanded=gh_maint_report_validate($twoVersionReport);
 if($expanded['release_count']!==50||$expanded['tag_count']!==50||$expanded['branch_count']!==100)
     throw new RuntimeException('expanded cleanup preview limits mismatch');
 $diagnosticReport=$twoVersionReport;$diagnosticReport['diagnostics']=['publish_total'=>28,'publish_independent'=>26,'publish_current'=>2,'publish_waiting_age'=>5,'component_protected'=>12];
 $diagnosticValidated=gh_maint_report_validate($diagnosticReport);
 if($diagnosticValidated['diagnostics']!==$diagnosticReport['diagnostics'])throw new RuntimeException('cleanup diagnostics lost');
 ob_start();gh_maint_render(true,['state'=>'ready','mode'=>'preview','report'=>$diagnosticValidated]);$diagnosticHtml=ob_get_clean();
 if(!str_contains($diagnosticHtml,'扫描与保留原因')||!str_contains($diagnosticHtml,'独立历史或无可证实后继')||!str_contains($diagnosticHtml,'旧预览：时间保护')||!str_contains($diagnosticHtml,'依赖或类型受保护'))throw new RuntimeException('cleanup diagnostics UI missing');
 $launcherReport=$twoVersionReport;
 $launcherReport['protected_launchers']=['phonehub-launcher-'.str_repeat('a',16)];
 $oldLauncher='phonehub-launcher-'.str_repeat('b',16);
 $launcherReport['candidates']=[['tag'=>$oldLauncher,'name'=>'PhoneHub.exe','size'=>100],['tag'=>$oldLauncher,'name'=>'Git tag','size'=>0],['tag'=>'phonehub-compatible-xhs-packages-0567','name'=>'Git branch','size'=>0]];
 $launcherValidated=gh_maint_report_validate($launcherReport);
 if($launcherValidated['release_count']!==1||$launcherValidated['branch_count']!==1)throw new RuntimeException('launcher retirement validation failed');
 $launcherReport['protected_launchers']=[$oldLauncher];
 try{gh_maint_report_validate($launcherReport);throw new LogicException('protected launcher accepted');}catch(RuntimeException $expected){}
 $archiveReport=$twoVersionReport;
 $archiveReport['candidates']=[['tag'=>'phonehub-publish-0.17.50','name'=>'Git branch','size'=>0,'archive_required'=>true]];
 $archiveValidated=gh_maint_report_validate($archiveReport);
 if($archiveValidated['archive_count']!==1||empty($archiveValidated['candidates'][0]['archive_required']))throw new RuntimeException('archive metadata lost');
 ob_start();gh_maint_render(true,['state'=>'ready','mode'=>'preview','report'=>$archiveValidated]);$archiveHtml=ob_get_clean();
 if(!str_contains($archiveHtml,'archive/phonehub-publications')||!str_contains($archiveHtml,'data-archive-count="1"')||!str_contains($archiveHtml,'先归档再清理'))throw new RuntimeException('archive warning missing');
 $archiveReport['candidates'][0]['archive_sha']=str_repeat('c',40);
 $archiveValidated=gh_maint_report_validate($archiveReport);
 $archiveReceipt=['digest'=>$archiveValidated['digest'],'deleted'=>[],'complete'=>false,
     'archive_head'=>str_repeat('d',40),'archived'=>[['tag'=>'phonehub-publish-0.17.50','sha'=>str_repeat('c',40)]]];
 $archiveResult=gh_maint_receipt_validate($archiveReceipt,$archiveValidated);
 if($archiveResult['count']!==0||$archiveResult['archived_count']!==1||$archiveResult['archive_head']!==str_repeat('d',40))
     throw new RuntimeException('partial archive receipt mismatch');
 ob_start();gh_maint_render(true,['state'=>'failed','mode'=>'apply','report'=>$archiveValidated,'receipt'=>$archiveResult]);$archiveHtml=ob_get_clean();
 if(!str_contains($archiveHtml,'已核验归档 1 个分支')||!str_contains($archiveHtml,'/commit/'.str_repeat('c',40)))
     throw new RuntimeException('archive recovery link missing');
 $wrongArchive=$archiveReceipt;$wrongArchive['archived'][0]['sha']=str_repeat('e',40);
 try{gh_maint_receipt_validate($wrongArchive,$archiveValidated);throw new LogicException('incorrect archive SHA accepted');}catch(RuntimeException $expected){}
 $missingArchive=['digest'=>$archiveValidated['digest'],'deleted'=>[['tag'=>'phonehub-publish-0.17.50','name'=>'Git branch','size'=>0]],'complete'=>true];
 try{gh_maint_receipt_validate($missingArchive,$archiveValidated);throw new LogicException('missing archive receipt accepted');}catch(RuntimeException $expected){}
 $archiveReceipt['deleted']=$missingArchive['deleted'];$archiveReceipt['complete']=true;
 if(gh_maint_receipt_validate($archiveReceipt,$archiveValidated)['count']!==1)throw new RuntimeException('complete archive receipt mismatch');
 $archiveReport['candidates'][0]['tag']='ui/not-publication';
 try{gh_maint_report_validate($archiveReport);throw new LogicException('invalid archive target accepted');}catch(RuntimeException $expected){}
 $archiveReport['candidates'][0]['tag']='phonehub-publish-0.17.67';
 try{gh_maint_report_validate($archiveReport);throw new LogicException('rollback archive target accepted');}catch(RuntimeException $expected){}
 $diagnosticReport['diagnostics']['publish_total']=-1;
 try{gh_maint_report_validate($diagnosticReport);throw new LogicException('negative cleanup diagnostic accepted');}catch(RuntimeException $expected){}

 $tooMany=$twoVersionReport;
 $tooMany['candidates'][]=['tag'=>'ui/extra','name'=>'Git branch','size'=>0];
 try{gh_maint_report_validate($tooMany);throw new LogicException('oversized branch batch accepted');}catch(RuntimeException $expected){}
 $tooMany=$twoVersionReport;
 $tooMany['candidates'][]=['tag'=>'phonehub-bootstrap-0.16.51','name'=>'PhoneHub.exe','size'=>500];
 $tooMany['candidates'][]=['tag'=>'phonehub-bootstrap-0.16.51','name'=>'Git tag','size'=>0];
 try{gh_maint_report_validate($tooMany);throw new LogicException('oversized installer batch accepted');}catch(RuntimeException $expected){}
 $retained=$twoVersionReport;
 $retained['candidates']=[['tag'=>'phonehub-bootstrap-0.17.67','name'=>'Git tag','size'=>0]];
 try{gh_maint_report_validate($retained);throw new LogicException('rollback tag accepted');}catch(RuntimeException $expected){}
 $retained['candidates']=[['tag'=>'phonehub-publish-0.17.67','name'=>'Git branch','size'=>0]];
 try{gh_maint_report_validate($retained);throw new LogicException('rollback branch accepted');}catch(RuntimeException $expected){}
 $retained['candidates']=[];$retained['versions']=['0.17.67','0.17.68'];
 try{gh_maint_report_validate($retained);throw new LogicException('unordered versions accepted');}catch(RuntimeException $expected){}

$mirrorReport=$ghReport;$mirrorReport['signed_versions']=['0.17.68'];$mirrorReport['covered_families']=['runtime','workbench','libraries','assets','agent'];
if(gh_maint_report_validate($mirrorReport)['signed_versions']!==['0.17.68'])throw new RuntimeException('GitHub inventory source lost');
$mirrorReport['candidates'][0]['name']='tools-'.str_repeat('b',64).'.zip';
try{gh_maint_report_validate($mirrorReport);throw new LogicException('uncovered component accepted');}catch(RuntimeException $expected){}
$receipt=['digest'=>$ghReport['digest'],'deleted'=>$ghReport['candidates'],'complete'=>true];
if(gh_maint_receipt_validate($receipt,$ghReport)!==['count'=>1,'bytes'=>1024,'complete'=>true,'tag_count'=>0,'release_count'=>0,'branch_count'=>0])throw new RuntimeException('cleanup receipt totals incorrect');
$receipt['deleted']=[];$receipt['complete']=false;
if(gh_maint_receipt_validate($receipt,$ghReport)['count']!==0)throw new RuntimeException('partial cleanup receipt incorrect');
$receipt['complete']=true;
try{gh_maint_receipt_validate($receipt,$ghReport);throw new LogicException('incomplete receipt accepted as complete');}catch(RuntimeException $expected){}
$receipt['complete']=false;$receipt['deleted']=[array_replace($ghReport['candidates'][0],['size'=>2048])];
try{gh_maint_receipt_validate($receipt,$ghReport);throw new LogicException('unexpected deleted asset accepted');}catch(RuntimeException $expected){}
$tagReport=$ghReport;
$tagReport['candidates'][]=['tag'=>'phonehub-bootstrap-0.16.4','name'=>'Git tag','size'=>0];
$tagValidated=gh_maint_report_validate($tagReport);
if($tagValidated['tag_count']!==1||$tagValidated['bytes']!==1024)throw new RuntimeException('tag preview count invalid');
$tagReceipt=['digest'=>$tagReport['digest'],'deleted'=>$tagReport['candidates'],'complete'=>true];
if(gh_maint_receipt_validate($tagReceipt,$tagValidated)['tag_count']!==1)throw new RuntimeException('tag receipt count invalid');
$tagReport['candidates'][1]['tag']='phonehub-bootstrap-0.17.68';
try{gh_maint_report_validate($tagReport);throw new LogicException('retained tag accepted');}catch(RuntimeException $expected){}
$legacyReport=$ghReport;
$legacyReport['candidates'][]=['tag'=>'phonehub-bootstrap-0.16.4','name'=>'PhoneHub.exe','size'=>500];
$legacyReport['candidates'][]=['tag'=>'phonehub-bootstrap-0.16.4','name'=>'Git tag','size'=>0];
$legacyValidated=gh_maint_report_validate($legacyReport);
if($legacyValidated['release_count']!==1||$legacyValidated['tag_count']!==1||$legacyValidated['bytes']!==1524)throw new RuntimeException('legacy release totals invalid');
$legacyReport['candidates']=array_slice($legacyReport['candidates'],0,2);
try{gh_maint_report_validate($legacyReport);throw new LogicException('legacy release without tag accepted');}catch(RuntimeException $expected){}
$branchReport=$ghReport;
$branchReport['candidates'][]=['tag'=>'feature/old','name'=>'Git branch','size'=>0];
$branchValidated=gh_maint_report_validate($branchReport);
if($branchValidated['branch_count']!==1||$branchValidated['bytes']!==1024)throw new RuntimeException('branch preview count invalid');
$branchReceipt=['digest'=>$branchReport['digest'],'deleted'=>$branchReport['candidates'],'complete'=>true];
if(gh_maint_receipt_validate($branchReceipt,$branchValidated)['branch_count']!==1)throw new RuntimeException('branch receipt count invalid');
$branchReport['candidates'][1]['tag']='phonehub-publish-0.17.32';
if(gh_maint_report_validate($branchReport)['branch_count']!==1)throw new RuntimeException('retired publication branch rejected');
foreach(['main','stable','phonehub-publish-0.17.68','phonehub-publish-0.17.65','feature/../main'] as $protectedBranch){
    $branchReport['candidates'][1]['tag']=$protectedBranch;
    try{gh_maint_report_validate($branchReport);throw new LogicException('protected branch accepted');}catch(RuntimeException $expected){}
}
$outageReport=$ghReport;
$outageReport['installer_warning']='Public installer URL: curl exit 22, HTTP 525';
$outageReport['candidates']=[['tag'=>'feature/old','name'=>'Git branch','size'=>0]];
$outageValidated=gh_maint_report_validate($outageReport);
if($outageValidated['branch_count']!==1||$outageValidated['bytes']!==0||$outageValidated['installer_warning']!==$outageReport['installer_warning'])
    throw new RuntimeException('installer outage scope mismatch');
ob_start();gh_maint_render(true,['state'=>'ready','mode'=>'preview','report'=>$outageValidated]);$outageHtml=ob_get_clean();
if(!str_contains($outageHtml,'仅开放分支清理')||!str_contains($outageHtml,'data-action="github-cleanup-apply"'))
    throw new RuntimeException('installer outage branch-only UI mismatch');
$outageReport['candidates'][]=$ghReport['candidates'][0];
try{gh_maint_report_validate($outageReport);throw new LogicException('installer outage allowed attachment deletion');}catch(RuntimeException $expected){}
// State-based maintenance layout: only the current operation and one metric strip.
foreach(['pending','ready','success','failed','blocked','unverified'] as $uiState){
    $uiJob=['state'=>$uiState,'mode'=>'preview','report'=>$legacyValidated,'run'=>123];
    if(in_array($uiState,['success','failed'],true))$uiJob['receipt']=['count'=>2,'tag_count'=>1,'release_count'=>1,'bytes'=>500,'complete'=>$uiState==='success'];
    if($uiState==='blocked'){$uiJob['report']['candidates']=[];$uiJob['report']['blockers']=['Missing dependency'];}
    ob_start();gh_maint_render(true,$uiJob);$uiHtml=ob_get_clean();
    if(!str_contains($uiHtml,'data-github-task-state="'.$uiState.'" data-github-task-run="123"')||
       str_contains($uiHtml,'data-github-poll-feedback')!==($uiState==='pending')||
       substr_count($uiHtml,'class="maintenance-metrics"')!==1||
       str_contains($uiHtml,'data-action="github-cleanup-apply"')!==($uiState==='ready')||
       str_contains($uiHtml,'data-action="github-cleanup-status"')!==($uiState==='pending')||
       str_contains($uiHtml,'data-action="github-cleanup-preview"')===($uiState==='pending')||
        str_contains($uiHtml,'data-action="github-cleanup-auto"')===($uiState==='pending')||
       !str_contains($uiHtml,'data-refresh-key="github-auth-saved" >')||
       ($uiState==='success'&&str_contains($uiHtml,'原预览（非删除结果）')))
        throw new RuntimeException('maintenance state layout mismatch: '.$uiState);
}
ob_start();gh_maint_render(false,[]);$uiHtml=ob_get_clean();
if(!str_contains($uiHtml,'data-refresh-key="github-auth-new" open')||str_contains($uiHtml,'data-action="github-cleanup-apply"')||str_contains($uiHtml,'data-action="github-cleanup-auto"'))
    throw new RuntimeException('maintenance authorization layout mismatch');
$blockedReport=$ghReport;$blockedReport['candidates']=[];$blockedReport['verified_versions']=['0.17.68'];
$blockedReport['blockers']=['Historical catalog 0.17.67: curl exit 22, HTTP 404'];
if(count(gh_maint_report_validate($blockedReport)['blockers'])!==1)throw new RuntimeException('GitHub blocked preview lost diagnostics');
$blockedReport['candidates']=$ghReport['candidates'];
try{gh_maint_report_validate($blockedReport);throw new LogicException('blocked preview offered deletions');}catch(RuntimeException $expected){}
$ghReport['candidates'][0]['tag']='phonehub-latest';
try{gh_maint_report_validate($ghReport);throw new LogicException('unsafe preview accepted');}catch(RuntimeException $expected){}
// Bulk cleanup: independent exact package IDs, semantic core version ordering,
 // retain newer disabled version, current enabled and older compatibility fallback.
foreach(['release_cleanup_preview','release_cleanup_apply'] as $action) {
    if(!phonehub_role_can_action('owner',$action) || phonehub_role_can_action('global',$action) || phonehub_role_can_action('admin',$action))
        throw new RuntimeException('cleanup permission policy failed');
}
$insertCleanupPackage=static function(string $id,int $version,int $enabled):int {
    sql("INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?, ?,?)",
        [$id,$version,'{}','fixture',$enabled]);
    return (int)db()->lastInsertId();
};
$oldPkg=$insertCleanupPackage('ci-clean-main',1,1);
$activePkg=$insertCleanupPackage('ci-clean-main',2,1);
$disabledPkg=$insertCleanupPackage('ci-clean-main',3,0);
$noticePkg=$insertCleanupPackage('ci-clean-notification',1,1);
[$bulkOld,$bulkOldPath]=$testRelease('core','beta','4.1.0',true);
[$bulkLatest,$bulkLatestPath]=$testRelease('core','beta','4.10.0',true);
[$bulkDisabled,$bulkDisabledPath]=$testRelease('core','beta','5.0.0',false);
[$fallback,$fallbackPath]=$testRelease('core','beta','4.2.0',true);
sql('UPDATE phonehub_releases SET min_client=? WHERE id=?',['0.0.1',$fallback]);
$preview=release_cleanup_plan('all');
$packageIds=[];$coreIds=[];
foreach($preview['candidates'] as $entry) {
    if($entry['kind']==='package')$packageIds[]=$entry['id'];else $coreIds[]=$entry['id'];
}
if(!in_array($oldPkg,$packageIds,true) || array_intersect([$activePkg,$disabledPkg,$noticePkg],$packageIds) ||
    !in_array($bulkOld,$coreIds,true) || array_intersect([$bulkLatest,$bulkDisabled,$fallback,$otherPackageId],$coreIds))
    throw new RuntimeException('bulk cleanup family, active, disabled or compatibility protection failed');
sql('UPDATE phonehub_packages SET enabled=0 WHERE id=?',[$activePkg]);
try {
    release_cleanup_apply('all',$preview['snapshot']);
    throw new RuntimeException('stale cleanup preview accepted');
} catch(RuntimeException $e) {if($e->getMessage()==='stale cleanup preview accepted')throw $e;}
sql('UPDATE phonehub_packages SET enabled=1 WHERE id=?',[$activePkg]);
$preview=release_cleanup_plan('all');
$result=release_cleanup_apply('all',$preview['snapshot']);
if($result['packages_deleted']<1 || $result['core_deleted']<1 || $result['file_cleanup_pending'] ||
    is_file($bulkOldPath) || !is_file($bulkLatestPath) || !is_file($bulkDisabledPath) || !is_file($fallbackPath) ||
    (int)sql('SELECT COUNT(*) FROM phonehub_packages WHERE id=?',[$oldPkg])->fetchColumn()!==0 ||
    (int)sql('SELECT COUNT(*) FROM phonehub_packages WHERE id IN (?,?,?)',[$activePkg,$disabledPkg,$noticePkg])->fetchColumn()!==3)
    throw new RuntimeException('bulk cleanup application did not preserve safe versions');
foreach([$bulkLatest,$bulkDisabled,$fallback] as $fixture)sql('DELETE FROM phonehub_releases WHERE id=?',[$fixture]);
foreach([$bulkLatestPath,$bulkDisabledPath,$fallbackPath] as $fixture)@unlink($fixture);
sql('DELETE FROM phonehub_packages WHERE package_id IN (?,?)',['ci-clean-main','ci-clean-notification']);

// Identity metadata can fill missing form values; conflicting or invalid
// metadata must never silently override the actual target.
$metadata=json_encode(['package_id'=>'ci-floor','version'=>5],JSON_THROW_ON_ERROR);
if(operation_package_identity($metadata,[])!==['package_id'=>'ci-floor','version'=>5] ||
   operation_package_identity('{"envelope":{}}',['package_id'=>'ci-legacy','version'=>'1'])!==['package_id'=>'ci-legacy','version'=>1])
    throw new RuntimeException('operation package metadata inference failed');
try {
    operation_package_identity($metadata,['package_id'=>'ci-wrong','version'=>'5']);
    throw new RuntimeException('mismatched metadata accepted');
} catch(RuntimeException $e) {if($e->getMessage()==='mismatched metadata accepted')throw $e;}
$floorJson=json_decode($operationJson,true,32,JSON_THROW_ON_ERROR);
$floorJson['package_id']='ci-floor';$floorJson['version']=5;
$floorPub=operation_package_publish_record('ci-floor',5,json_encode($floorJson,JSON_THROW_ON_ERROR));
sql('DELETE FROM phonehub_packages WHERE id=?',[$floorPub['id']]);
$floorJson['version']=4;
try {
    operation_package_publish_record('ci-floor',4,json_encode($floorJson,JSON_THROW_ON_ERROR));
    throw new RuntimeException('deleted version family allowed rollback');
} catch(RuntimeException $e) {if($e->getMessage()==='deleted version family allowed rollback')throw $e;}
$floorJson['version']=6;
$newFloor=operation_package_publish_record('ci-floor',6,json_encode($floorJson,JSON_THROW_ON_ERROR));
if(release_version_floor('package','ci-floor')!=='6') throw new RuntimeException('version floor was not advanced');
sql('DELETE FROM phonehub_packages WHERE id=?',[$newFloor['id']]);
sql('DELETE FROM phonehub_release_floors WHERE family=?',['package:ci-floor']);
// ZIP and operation-package publications share one tested monotonic policy;
// the high-water mark survives deletion and rolled-back publications.
db()->beginTransaction();
$initialZipFloor=release_version_assert_newer('zip','skill','beta','1.2.3');
if ($initialZipFloor!=='') throw new RuntimeException('unexpected pre-existing ZIP version floor');
release_version_advance('zip','skill','beta','1.2.3');
db()->commit();
if (release_version_floor('zip','skill','beta')!=='1.2.3')
    throw new RuntimeException('ZIP version floor was not advanced');
foreach (['1.2.3','1.2.2'] as $rejectedZipVersion) {
    db()->beginTransaction();
    try {
        release_version_assert_newer('zip','skill','beta',$rejectedZipVersion);
        throw new RuntimeException('duplicate or downgraded ZIP version accepted');
    } catch(RuntimeException $e) {
        if ($e->getMessage()==='duplicate or downgraded ZIP version accepted') throw $e;
        if (db()->inTransaction()) db()->rollBack();
    }
}
db()->beginTransaction();
if (release_version_assert_newer('zip','skill','beta','1.2.4')!=='1.2.3')
    throw new RuntimeException('ZIP version assertion returned incorrect floor');
release_version_advance('zip','skill','beta','1.2.4');
db()->rollBack();
if (release_version_floor('zip','skill','beta')!=='1.2.3')
    throw new RuntimeException('rolled-back ZIP publication advanced version floor');
sql('DELETE FROM phonehub_release_floors WHERE family=?',['zip:skill:beta']);
[$badOld,$badOldPath]=$testRelease('core','beta','6.1.0',false);
[$badLatest,$badLatestPath]=$testRelease('core','beta','6.2.0',true);
file_put_contents($badLatestPath,'corrupted');
try {
    release_delete_obsolete_core($badOld);
    throw new RuntimeException('single delete bypassed replacement file check');
} catch(RuntimeException $e) {if($e->getMessage()==='single delete bypassed replacement file check')throw $e;}
if(!is_file($badOldPath)) throw new RuntimeException('single cleanup removed protected ZIP');
sql('DELETE FROM phonehub_releases WHERE id IN (?,?)',[$badOld,$badLatest]);
@unlink($badOldPath);@unlink($badLatestPath);

$diagnostics=update_diagnostics();
if (($diagnostics['summary']['errors']??-1)!==0)
    throw new RuntimeException('runtime diagnostics returned errors in CI environment: '.json_encode($diagnostics,JSON_UNESCAPED_UNICODE));
if (!array_filter($diagnostics['checks'],static fn($check)=>($check['name']??'')==='MySQL 数据库' && ($check['status']??'')==='ok'))
    throw new RuntimeException('runtime diagnostics did not validate database connection');
if (phonehub_role_can_view('owner','diagnostics') || phonehub_role_can_action('owner','diagnostic_report'))
    throw new RuntimeException('removed diagnostic page/action is still accessible');

ob_start();feature_view('group_bulk');$mergedBulkHtml=ob_get_clean();
if (!str_contains($mergedBulkHtml,'id="group-bulk"') ||
    !str_contains($mergedBulkHtml,'id="group-bulk-form"') ||
    str_contains($mergedBulkHtml,'<h1>分组批量配置</h1>'))
    throw new RuntimeException('embedded group batch management panel missing or duplicates page title');
ob_start();backup_admin_view();$embeddedBackupHtml=ob_get_clean();
if (!str_contains($embeddedBackupHtml,'id="maintenance-backup"') ||
    !str_contains($embeddedBackupHtml,'Curve25519') ||
    str_contains($embeddedBackupHtml,'<h1>备份密钥管理</h1>'))
    throw new RuntimeException('embedded backup key panel missing or duplicates page title');
$bulkHtml=$mergedBulkHtml;
if (strpos($bulkHtml,'bulk-option-toggle')===false || strpos($bulkHtml,'bulk-member-count')===false ||
    strpos($bulkHtml,'成员或原授权值变化时')===false ||
    strpos($bulkHtml,'预览批量修改')===false ||
    strpos($bulkHtml,'bulk-option-icon')!==false ||
    strpos($bulkHtml,'bulk-intro')!==false ||
    strpos($bulkHtml,'分批任务')===false)
    throw new RuntimeException('redesigned group bulk form render failed');
// Verify all three entitlement rendering modes keep the original form contract.
foreach ([[['douyin'],['mcp','skill','mcp-codex','mcp-harness'],false,4],
          [['mcp'],[],false,0],[['douyin'],[],true,6]] as [$selected,$disabled,$bulk,$count]) {
    ob_start();phonehub_admin_entitlement_options($selected,$disabled,$bulk);$optionsHtml=ob_get_clean();
    if(substr_count($optionsHtml,'name="entitlements[]"')!==6 ||
       substr_count($optionsHtml,'disabled')!==$count ||
       substr_count($optionsHtml,'checked')!==1 ||
       substr_count($optionsHtml,'data-bulk-field')!==($bulk?6:0))
        throw new RuntimeException('shared entitlement input contract changed');
}
// Keep retired browser-only device panels out of the live CSS/JS and preserve
// form-level destructive confirmation (the JS handler reads both locations).
$adminJs=file_get_contents(APP_ROOT.'/assets/app.js');
$adminCss=file_get_contents(APP_ROOT.'/assets/app.css');
if (str_contains($adminJs,'data-device-tab') || str_contains($adminCss,'[data-device-panel]') || str_contains($adminCss,'.bulk-entitlements') || str_contains($adminCss,'.plan-stats') || str_contains($adminCss,'#opening-plan-field select'))
    throw new RuntimeException('retired browser device tabs still present');
foreach (['form.dataset.confirmSubmit','submittingForms.has(form)','submittingForms.delete(form)'] as $guard)
    if (!str_contains($adminJs,$guard)) throw new RuntimeException('admin form guard missing: '.$guard);
// Device lists now load only the selected category; check each page separately.
$_GET['device_tab']='computers';
ob_start();feature_view('devices');$computerHtml=ob_get_clean();
$_GET['device_tab']='mobiles';
ob_start();feature_view('devices');$mobileHtml=ob_get_clean();
$_GET['device_tab']='blacklist';
ob_start();feature_view('devices');$blacklistHtml=ob_get_clean();
unset($_GET['device_tab']);
if (strpos($computerHtml,'设备管理')===false || strpos($computerHtml,'电脑设备')===false ||
    strpos($computerHtml,'安卓手机')===false || strpos($computerHtml,'禁止访问')===false ||
    strpos($computerHtml,'device-search-form')===false ||
    strpos($computerHtml,'电脑设备与会话')===false ||
    strpos($mobileHtml,'<th>状态</th>')===false ||
    strpos($mobileHtml,'手机指纹')===false ||
    strpos($blacklistHtml,'有效禁止访问记录')===false)
    throw new RuntimeException('paginated device management category render failed');
if (strpos($mobileHtml,'<th>IMEI</th>')!==false || strpos($mobileHtml,'<th>手机号</th>')!==false ||
    strpos($mobileHtml,'name="imei"')!==false || strpos($mobileHtml,'name="phone_number"')!==false ||
    strpos($mobileHtml,'device-reveal')!==false || strpos($mobileHtml,'value="imei_hash"')!==false)
    throw new RuntimeException('removed sensitive device management controls still rendered');

// Regression: resetting a customer password must commit the new hash, revoke sessions,
// audit the operation, and return the one-time secret even if the later UI refresh fails.
$resetPasswordHash=password_hash_safe('old-reset-password-123');
$pdo->prepare('INSERT INTO phonehub_users(username,password_hash,entitlements) VALUES(?,?,?)')
    ->execute(['phonehub_reset_ci_user',$resetPasswordHash,'["douyin"]']);
$resetUserId=(int)$pdo->lastInsertId();
$pdo->prepare('INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))')
    ->execute([$resetUserId,str_repeat('d',64),hash('sha256','ci-reset-session-token')]);
$resetResult=account_reset_password($resetUserId);
$storedResetHash=(string)$pdo->query("SELECT password_hash FROM phonehub_users WHERE id=".(int)$resetUserId)->fetchColumn();
$remainingSessions=(int)$pdo->query("SELECT COUNT(*) FROM phonehub_sessions WHERE user_id=".(int)$resetUserId)->fetchColumn();
$auditCount=(int)$pdo->query("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action='account_password' AND target='phonehub_reset_ci_user'")->fetchColumn();
if ($resetResult['username']!=='phonehub_reset_ci_user' || !password_verify($resetResult['password'],$storedResetHash) || $remainingSessions!==0 || $auditCount<1)
    throw new RuntimeException('customer password reset regression: hash/session/audit mismatch');
$resetHistory=sql('SELECT actor_name,source,changes_json FROM phonehub_account_change_events WHERE user_id=?',[$resetUserId])->fetchAll();
if(count($resetHistory)!==1 || $resetHistory[0]['source']!=='password_reset' ||
    $resetHistory[0]['actor_name']!=='ci_ai_owner' ||
    $resetHistory[0]['changes_json']!=='{}' ||
    str_contains(json_encode($resetHistory),'old-reset-password') ||
    str_contains(json_encode($resetHistory),$resetResult['password']))
    throw new RuntimeException('password reset history must store only the event with no secret');
$changeConnection=db();
$changeConnection->beginTransaction();
try {
    $before=phonehub_account_history_snapshots([$resetUserId])[$resetUserId]??[];
    if(phonehub_account_history_record($resetUserId,'update',$before,$before))
        throw new RuntimeException('unchanged authorization created a fake change event');
    $after=$before;$after['device_limit']=5;$after['notes']='private-note-13911112222';
    if(!phonehub_account_history_record($resetUserId,'update',$before,$after))
        throw new RuntimeException('changed authorization was not audited');
    $changes=sql('SELECT changes_json FROM phonehub_account_change_events
      WHERE user_id=? AND source=? ORDER BY id DESC LIMIT 1',[$resetUserId,'update'])->fetchColumn();
    $decoded=json_decode((string)$changes,true);
    if(($decoded['device_limit']['after']??null)!==5 ||
        empty($decoded['notes']['redacted']) ||
        str_contains((string)$changes,'private-note-13911112222') ||
        str_contains((string)$changes,'password'))
        throw new RuntimeException('authorization history diff validation failed');
    $changeConnection->rollBack();
} catch(Throwable $e) {
    if($changeConnection->inTransaction())$changeConnection->rollBack();
    throw $e;
}
if((int)sql('SELECT COUNT(*) FROM phonehub_account_change_events WHERE user_id=?',[$resetUserId])->fetchColumn()!==1)
    throw new RuntimeException('rolled-back authorization change incorrectly persisted');
// Bulk delete requires a matching explicit selection and leaves an auditable tombstone.
$bulkDeleteIds=[];$bulkDeleteNames=[];
foreach (['ci_bulk_delete_a','ci_bulk_delete_b'] as $name) {
    sql('INSERT INTO phonehub_users(username,password_hash,entitlements) VALUES(?,?,?)',[$name,$resetPasswordHash,'["douyin"]']);
    $id=(int)db()->lastInsertId();$bulkDeleteIds[]=$id;$bulkDeleteNames[$id]=$name;
    sql('INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR))',
        [$id,str_repeat('e',64),hash('sha256',$name)]);
}
$bulkDeleteInput=['ids'=>array_reverse($bulkDeleteIds),'operation'=>'delete','confirmed'=>'1','confirm_delete'=>'删除','confirm_names'=>$bulkDeleteNames];
$wrongNames=$bulkDeleteNames;$wrongNames[$bulkDeleteIds[1]]='wrong-name';
foreach ([
    array_replace($bulkDeleteInput,['confirm_delete'=>'']),
    array_replace($bulkDeleteInput,['confirm_names'=>$wrongNames]),
    array_replace($bulkDeleteInput,['ids'=>[$bulkDeleteIds[0],$bulkDeleteIds[0]]]),
    array_replace($bulkDeleteInput,['ids'=>[$bulkDeleteIds[0],PHP_INT_MAX],'confirm_names'=>[$bulkDeleteIds[0]=>$bulkDeleteNames[$bulkDeleteIds[0]],PHP_INT_MAX=>'missing']])
] as $invalid) {
    try {account_bulk($invalid);throw new LogicException('invalid bulk deletion accepted');}
    catch(RuntimeException $expected) {}
    foreach($bulkDeleteIds as $id) {
        if ((int)sql('SELECT COUNT(*) FROM phonehub_users WHERE id=?',[$id])->fetchColumn()!==1 ||
            (int)sql('SELECT COUNT(*) FROM phonehub_sessions WHERE user_id=?',[$id])->fetchColumn()!==1 ||
            (int)sql('SELECT COUNT(*) FROM phonehub_deleted_customers WHERE user_id=?',[$id])->fetchColumn()!==0)
            throw new RuntimeException('invalid bulk deletion changed customer state');
    }
}
$bulkDeleted=account_bulk($bulkDeleteInput);
if ($bulkDeleted['changed']!==2 || $bulkDeleted['revoked_sessions']!==2)
    throw new RuntimeException('bulk deletion count mismatch');
foreach($bulkDeleteIds as $id) {
    if ((int)sql('SELECT COUNT(*) FROM phonehub_users WHERE id=?',[$id])->fetchColumn()!==0 ||
        (int)sql('SELECT COUNT(*) FROM phonehub_sessions WHERE user_id=?',[$id])->fetchColumn()!==0 ||
        sql('SELECT username FROM phonehub_deleted_customers WHERE user_id=?',[$id])->fetchColumn()!==$bulkDeleteNames[$id] ||
        (int)sql("SELECT COUNT(*) FROM phonehub_account_change_events WHERE user_id=? AND source='delete'",[$id])->fetchColumn()!==1 ||
        (int)sql("SELECT COUNT(*) FROM phonehub_admin_audit WHERE action='account_delete' AND target=?",['id='.$id.' username='.$bulkDeleteNames[$id]])->fetchColumn()!==1)
        throw new RuntimeException('bulk deletion history/session regression');
}
unset($_SESSION['admin_id'],$_SESSION['auth_version'],$_SESSION['admin_user']);
@unlink(APP_STORE.'/config.php');

if (phonehub_plan_label(null,[])!=='原有授权' ||
    phonehub_plan_label('custom',[])!=='自定义' ||
    phonehub_plan_label('ci-plan',['ci-plan'=>['label'=>'CI 测试套餐']])!=='CI 测试套餐' ||
    phonehub_plan_label('missing',[])!=='已停用或未知套餐')
    throw new RuntimeException('customer plan label lookup compatibility failed');
foreach (['123456789','abcdefghi','ABCDEFGHI','Ab12!xyZ9','!@#$%^&*?'] as $allowedPassword) {
    if (!password_verify($allowedPassword,password_hash_safe($allowedPassword)))
        throw new RuntimeException('nine-byte password rejected or truncated');
}
foreach (['12345678',"12345678".chr(0)] as $invalidPassword) {
    $rejected=false;
    try {password_hash_safe($invalidPassword);} catch (RuntimeException $e) {$rejected=true;}
    if (!$rejected) throw new RuntimeException('short or NUL password accepted');
}
$hash=password_hash_safe('test-secret-123456');
if (!password_verify('test-secret-123456',$hash)) throw new RuntimeException('password hash failed');
$pdo->prepare('INSERT INTO phonehub_users(username,password_hash,entitlements) VALUES(?,?,?)')->execute(['phonehub_ci_user',$hash,'["douyin"]']);
$id=(int)$pdo->lastInsertId();
$pdo->prepare('INSERT INTO phonehub_user_meta(user_id,mobile_limit,notes) VALUES(?,?,?)')->execute([$id,8,'CI测试']);
$result=$pdo->prepare('SELECT u.username,m.mobile_limit,u.entitlements FROM phonehub_users u JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=?');
$result->execute([$id]);
$record=$result->fetch(PDO::FETCH_ASSOC);
if (!$record || $record['username']!=='phonehub_ci_user' || (int)$record['mobile_limit']!==8 || json_decode($record['entitlements'],true)!==['douyin']) throw new RuntimeException('account readback failed');
$pdo->prepare('INSERT INTO phonehub_packages(package_id,version,envelope,content_key) VALUES(?,?,?,?)')->execute(['douyin',1,'{"manifest":"test","signature":"test","nonce":"test","ciphertext":"test"}','test']);
$utc=input_to_utc('2026-12-31T23:59');
if ($utc!=='2026-12-31 15:59:00') throw new RuntimeException('timezone conversion failed');
echo "PASS: MySQL 5.7 compatible schema, migrations, password hashes, account readback, UTC conversion\n";
