<?php
declare(strict_types=1);
const APP_ROOT = __DIR__ . '/..';
const APP_STORE = APP_ROOT . '/storage';
// Current PhoneHub client API endpoint: /license/api/phonehub.php (api=1).
// Only the current client API is served here.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
date_default_timezone_set('UTC');
/**
 * Optional sanitized login and authorization performance sampling.
 * Sampling is disabled unless PHONEHUB_PERF_SAMPLE_PERCENT is set to 1..100.
 * The counters measure PHP-only phases, NOT client DNS/TLS or network delivery.
 */
$GLOBALS['phonehub_perf']=[
    'sample'=>false,'started_ns'=>hrtime(true),'connect_ms'=>0.0,
    'auth_ms'=>0.0,'db_ms'=>0.0,'package_ms'=>0.0,
    'response_ms'=>0.0,'password_ms'=>0.0,'transaction_ms'=>0.0,'login_core_ms'=>0.0,'login_bootstrap_ms'=>0.0,'queries'=>0,'action'=>''
];
function api_perf_phase(string $phase,int $startedNs): void {
    if (empty($GLOBALS['phonehub_perf']['sample'])) return;
    $key=$phase.'_ms';
    if (array_key_exists($key,$GLOBALS['phonehub_perf']))
        $GLOBALS['phonehub_perf'][$key]=(hrtime(true)-$startedNs)/1000000;
}
function api_perf_report(int $status): void {
    $p=$GLOBALS['phonehub_perf']??[];
    if (empty($p['sample'])) return;
    $total=(hrtime(true)-$p['started_ns'])/1000000;
    // The response body is complete. When FPM is available, deliver it before
    // nonessential sample persistence. Never flush or write samples while a
    // business transaction is still open. Measure before flushing.
    global $pdo;
    $canPersist=true;
    try {
        $canPersist=!($pdo instanceof PDO && $pdo->inTransaction());
        if ($canPersist && PHP_SAPI==='fpm-fcgi' && function_exists('fastcgi_finish_request'))
            fastcgi_finish_request();
    } catch (Throwable $e) {
        $canPersist=false;
        error_log('PhoneHub performance response finish: '.get_class($e));
    }
    // No account names, phone IDs, IPs, URLs, payload, tokens or secrets.
    error_log(sprintf(
        'PhoneHub heartbeat_perf status=%d action=%s total_ms=%.2f connect_ms=%.2f auth_ms=%.2f db_ms=%.2f package_ms=%.2f response_ms=%.2f queries=%d password_ms=%.2f transaction_ms=%.2f login_core_ms=%.2f login_bootstrap_ms=%.2f',
        $status,(string)($p['action']??''),$total,$p['connect_ms'],$p['auth_ms'],$p['db_ms'],
        $p['package_ms'],$p['response_ms'],$p['queries'],$p['password_ms'],$p['transaction_ms'],$p['login_core_ms'],$p['login_bootstrap_ms']
    ));
    // Only when explicitly sampled. Never affect license/heartbeat response
    // on telemetry storage failure, and do not insert identity or tokens.
    if ($canPersist && $pdo instanceof PDO) {
        try {
            $stmt=$pdo->prepare('INSERT INTO phonehub_api_perf_samples
                (action,http_status,total_ms,db_ms,query_count,created_at)
                VALUES(?,?,?,?,?,UTC_TIMESTAMP())');
            $stmt->execute([
                (string)$p['action'],$status,
                min(4294967295,(int)round($total)),
                min(4294967295,(int)round((float)$p['db_ms'])),
                min(65535,(int)$p['queries'])
            ]);
        } catch (Throwable $e) {
            // Log only the error class; do not add request contents or IDs.
            error_log('PhoneHub performance sample persistence: '.get_class($e));
        }
    }
}
function api_out(array $data,int $status=200): never {
    $started=hrtime(true);
    http_response_code($status);
    echo json_encode($data,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);
    api_perf_phase('response',$started);
    api_perf_report($status);
    exit;
}
function api_error(string $message,int $code=400): never {api_out(['ok'=>false,'error'=>$message],$code);}
function api_password_hash(string $password): string {
    // Keep client password changes compatible with PHP builds without Argon2id.
    $argon2id=in_array('argon2id',password_algos(),true);
    if (!$argon2id && strlen($password)>72)
        api_error('当前服务器不支持超过 72 字节的密码',400);
    $algorithm=$argon2id?PASSWORD_ARGON2ID:PASSWORD_DEFAULT;
    $hash=password_hash($password,$algorithm);
    if (!is_string($hash) || $hash==='') api_error('服务器密码哈希功能暂不可用',503);
    return $hash;
}
function api_feedback_content(array $input): string {
    $raw=$input['content']??null;
    if (!is_string($raw) || strlen($raw)>8000 || !preg_match('//u',$raw))
        api_error('反馈仅支持 1–2000 字的纯文字');
    $content=trim(str_replace(["\r\n","\r"],"\n",$raw));
    $length=preg_match_all('/./us',$content);
    if ($length<1 || $length>2000 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/',$content))
        api_error('反馈仅支持 1–2000 字的纯文字');
    return $content;
}
function api_feedback_request_key(array $input,string $owner): ?string {
    if (!array_key_exists('request_id',$input)) return null;
    $id=$input['request_id'];
    if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/D',$id))
        api_problem('INVALID_FEEDBACK_REQUEST','反馈提交编号无效');
    return hash('sha256',$owner.'|'.$id);
}
function api_feedback_receipt(array $existing,string $content,?string $name=null,string $contact=''): never {
    if (!hash_equals($existing['content'],$content) ||
        ($name!==null && ($existing['username']!==$name || ($existing['contact']??'')!==$contact)))
        api_problem('FEEDBACK_REQUEST_MISMATCH','这个提交编号已用于另一条反馈',409);
    api_out(['ok'=>true,'id'=>(int)$existing['id'],'message'=>'反馈已提交'],200);
}
function api_guest_feedback(array $input,array $cfg): never {
    global $pdo;
    $content=api_feedback_content($input);
    $device=$input['device_id']??null;
    $name=$input['username']??'';
    $contact=$input['contact']??'';
    if (!is_string($device) || !preg_match('/^[a-f0-9]{64}$/D',$device) ||
        !is_string($name) || ($name!=='' && !preg_match('/^[A-Za-z0-9_-]{3,64}$/D',$name)) ||
        !is_string($contact) || strlen($contact)>480 || !preg_match('//u',$contact) ||
        preg_match('/[\x00-\x1F\x7F]/',$contact) || preg_match_all('/./us',$contact)>120)
        api_problem('INVALID_FEEDBACK','反馈身份或联系方式格式不正确');
    $ip=$_SERVER['REMOTE_ADDR']??'';
    if (!filter_var($ip,FILTER_VALIDATE_IP)) api_problem('FEEDBACK_UNAVAILABLE','暂时无法提交反馈',503);
    if (device_blacklisted_computer($pdo,$device)) api_problem('DEVICE_BLACKLISTED','此电脑已被管理员禁止访问',403);
    $ipHash=hash('sha256','feedback-ip|'.$ip);
    $deviceHash=hash('sha256','feedback-device|'.$device);
    $key=api_feedback_request_key($input,'guest:'.$deviceHash);
    $contact=trim($contact);
    // The existing user/time index bounds this rolling guest-only window.
    // One database-scoped lock makes IP, device and global limits atomic.
    $lock=hash('sha256','phonehub-guest-feedback|'.$cfg['db_name']);
    if ((int)client_sql('SELECT GET_LOCK(?,2)',[$lock])->fetchColumn()!==1)
        api_problem('FEEDBACK_UNAVAILABLE','反馈服务繁忙，请稍后再试',503);
    $id=null;
    $existing=false;
    try {
        if ($key!==null)
            $existing=client_sql('SELECT id,content,username,contact FROM phonehub_feedback WHERE request_key=?',[$key])->fetch();
        if (!$existing) {
            $counts=client_sql('SELECT COUNT(*) AS total,COALESCE(SUM(guest_ip_hash=?),0) AS ip_count,
                COALESCE(SUM(guest_device_hash=?),0) AS device_count FROM phonehub_feedback
                WHERE user_id IS NULL AND created_at>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR)',[$ipHash,$deviceHash])->fetch();
            if ((int)$counts['total']<100 && (int)$counts['ip_count']<3 && (int)$counts['device_count']<3) {
                client_sql('INSERT INTO phonehub_feedback(user_id,username,content,guest_ip_hash,guest_device_hash,contact,request_key)
                    VALUES(NULL,?,?,?,?,?,?)',[$name,$content,$ipHash,$deviceHash,$contact===''?null:$contact,$key]);
                $id=(int)$pdo->lastInsertId();
            }
        }
    } finally {
        client_sql('SELECT RELEASE_LOCK(?)',[$lock]);
    }
    if ($existing) api_feedback_receipt($existing,$content,$name,$contact);
    if ($id===null) api_problem('FEEDBACK_RATE_LIMIT','反馈提交过于频繁，请稍后再试',429);
    api_out(['ok'=>true,'id'=>$id,'message'=>'反馈已提交'],201);
}
function api_announcements(array $input,?int $userId=null): never {
    $sort=$input['sort']??'id';
    if (!in_array($sort,['id','pinned'],true)) api_error('公告排序参数无效');
    $sortPinned=$sort==='pinned';
    $cursor=$input['cursor']??null;$legacyCursor=$input['before_id']??null;
    if ($cursor!==null && $legacyCursor!==null) api_error('分页参数不能混用');
    if ($sortPinned && $legacyCursor!==null) api_error('置顶排序请使用 cursor 分页');
    $query="SELECT a.id,a.title,a.content,a.revision,a.pinned,a.starts_at,a.expires_at,a.created_at,a.updated_at
        FROM phonehub_announcements a";
    $params=[];
    $scope="a.scope='public'";
    if ($userId!==null) {
        // Membership is resolved from the authenticated account.
        $params[]=$userId;
        $query.=" LEFT JOIN phonehub_user_meta m ON m.user_id=? LEFT JOIN phonehub_groups g ON g.id=m.group_id";
        $scope="(a.scope IN ('public','global') OR (a.scope='group' AND (
            EXISTS(SELECT 1 FROM phonehub_announcement_groups ag WHERE ag.announcement_id=a.id AND ag.group_id=m.group_id)
            OR (NOT EXISTS(SELECT 1 FROM phonehub_announcement_groups ag0 WHERE ag0.announcement_id=a.id) AND a.group_id=g.id)
        )))";
    }
    $query.=" WHERE a.enabled=1 AND (a.starts_at IS NULL OR a.starts_at<=UTC_TIMESTAMP())
        AND (a.expires_at IS NULL OR a.expires_at>UTC_TIMESTAMP()) AND ".$scope;
    if ($sortPinned) {
        if ($cursor!==null) {
            if (!is_string($cursor) || strlen($cursor)>80) api_error('分页参数无效');
            $decoded=base64_decode(strtr($cursor,'-_','+/').str_repeat('=',(4-strlen($cursor)%4)%4),true);
            if (!is_string($decoded) || !preg_match('/^([01]):([1-9][0-9]{0,18})$/D',$decoded,$mCursor))
                api_error('分页参数无效');
            $cursorId=filter_var($mCursor[2],FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
            if ($cursorId===false) api_error('分页参数无效');
            $pin=(int)$mCursor[1];$query.=' AND (a.pinned<? OR (a.pinned=? AND a.id<?))';
            array_push($params,$pin,$pin,$cursorId);
        }
    } elseif ($legacyCursor!==null) {
        if (!is_int($legacyCursor) || $legacyCursor<1) api_error('分页参数无效');
        $query.=' AND a.id<?';$params[]=$legacyCursor;
    } elseif ($cursor!==null) api_error('请使用置顶排序分页模式');
    $order=$sortPinned?'a.pinned DESC,a.id DESC':'a.id DESC';
    $rows=client_sql($query.' ORDER BY '.$order.' LIMIT 51',$params)->fetchAll();
    $more=count($rows)>50;
    if ($more) array_pop($rows);
    foreach ($rows as &$row) {
        $row['id']=(int)$row['id'];$row['revision']=(int)$row['revision'];$row['pinned']=(bool)$row['pinned'];
        $row['starts_at']=$row['starts_at']?strtotime($row['starts_at'].' UTC'):null;
        $row['expires_at']=$row['expires_at']?strtotime($row['expires_at'].' UTC'):null;
        $row['created_at']=strtotime($row['created_at'].' UTC');$row['updated_at']=strtotime($row['updated_at'].' UTC');
    }
    unset($row);
    $last=$more?$rows[count($rows)-1]:null;
    $nextCursor=$sortPinned && $last?rtrim(strtr(base64_encode(((int)$last['pinned']).':'.(int)$last['id']),'+/','-_'),'='):null;
    api_out(['ok'=>true,'announcements'=>$rows,'next_before_id'=>$more?$last['id']:null,'next_cursor'=>$nextCursor]);
}
try {
    $action=(string)($_GET['action']??'health');
    if (in_array($action,['scrcpy_download','main_program_download'],true)) {
        if (($_SERVER['REQUEST_METHOD']??'GET')!=='GET') api_error('此接口仅允许 GET',405);
        $resource=$action==='scrcpy_download'?'scrcpy':'main_program';
        try {
            require_once dirname(__DIR__).'/app/releases.php';
            $cfg=require dirname(__DIR__).'/storage/config.php';
            if (!is_array($cfg)) throw new RuntimeException('download config missing');
            $readDb=new PDO('mysql:host='.$cfg['db_host'].';port='.(int)$cfg['db_port'].
                ';dbname='.$cfg['db_name'].';charset=utf8mb4',
                $cfg['db_user'],$cfg['db_pass'],
                [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
                 PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,
                 PDO::ATTR_EMULATE_PREPARES=>false]);
            $q=$readDb->prepare('SELECT download_url FROM phonehub_download_settings WHERE resource=?');
            $q->execute([$resource]);
            $url=$q->fetchColumn();
            $defaultUrl=$resource==='scrcpy'?SCRCPY_DEFAULT_DOWNLOAD_URL:MAIN_PROGRAM_DEFAULT_DOWNLOAD_URL;
            $url=phonehub_validate_download_url(is_string($url) && $url!=='' ? $url : $defaultUrl,$resource);
        } catch (Throwable $e) {
            error_log('PhoneHub public download URL lookup (' . $resource . '): '.get_class($e));
            api_error('暂时无法获取下载地址',503);
        }
        $etag='"'.$resource.'-'.hash('sha256',$url).'"';
        header('Cache-Control: public, max-age='.DOWNLOAD_URL_CACHE_SECONDS.', must-revalidate');
        header('ETag: '.$etag);
        // Re-read current database value before issuing 304: stale client ETags
        // are not considered valid once an administrator changes the URL.
        $ifNoneMatch=trim((string)($_SERVER['HTTP_IF_NONE_MATCH']??''));
        // If-None-Match uses weak comparison. An edge proxy may add W/ to the response tag.
        $validators=array_map(static fn(string $tag): string => preg_replace('~^W/~','',trim($tag)),explode(',',$ifNoneMatch));
        if ($ifNoneMatch==='*' || in_array($etag,$validators,true)) {
            http_response_code(304);
            exit;
        }
        api_out(['ok'=>true,'download_url'=>$url,'cache_ttl_seconds'=>DOWNLOAD_URL_CACHE_SECONDS]);
    }
    if ($action==='health') api_out(['ok'=>true,'service'=>'phonehub','api'=>1,'mobile_binding'=>true]);
    $sampleRate=max(0,min(100,(int)(getenv('PHONEHUB_PERF_SAMPLE_PERCENT')?:0)));
    // Sanitized performance telemetry for authorization checks. When an
    // operator opts in, one optional low-cost sample insert is performed
    // after the response has been constructed; disabled by default.
    if (in_array($action,['login','client_heartbeat','license_status','capabilities','client_config'],true)
        && $sampleRate>0 && random_int(1,100)<=$sampleRate) {
        $GLOBALS['phonehub_perf']['sample']=true;
        $GLOBALS['phonehub_perf']['action']=$action;
    }
    if (($_SERVER['REQUEST_METHOD']??'GET')!=='POST') api_error('仅支持 POST',405);
    if (isset($_SERVER['HTTP_ORIGIN'])) api_error('请通过 PhoneHub 客户端操作',403);
    $maxBody=$action==='ai_chat'?262144:65536;
    if ((int)($_SERVER['CONTENT_LENGTH']??0)>$maxBody) api_error('请求过大',413);
    $raw=file_get_contents('php://input',false,null,0,$maxBody+1);
    if (!is_string($raw) || strlen($raw)>$maxBody) api_error('请求过大',413);
    $input=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if (!is_array($input)) api_error('请求格式不正确');
    $cfg=require dirname(__DIR__).'/storage/config.php';
    if (!is_array($cfg)) throw new RuntimeException('database configuration unavailable');
    $connectStarted=hrtime(true);
    $pdo=new PDO('mysql:host='.$cfg['db_host'].';port='.(int)$cfg['db_port'].';dbname='.$cfg['db_name'].';charset=utf8mb4',
        $cfg['db_user'],$cfg['db_pass'],
        [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
    $pdo->exec("SET time_zone = '+00:00'");
    api_perf_phase('connect',$connectStarted);
    function client_sql(string $sql,array $params=[]): PDOStatement {
        global $pdo;
        $started=hrtime(true);
        try {
            $st=$pdo->prepare($sql);
            $st->execute($params);
            return $st;
        } finally {
            if (!empty($GLOBALS['phonehub_perf']['sample'])) {
                $GLOBALS['phonehub_perf']['db_ms']+=(hrtime(true)-$started)/1000000;
                $GLOBALS['phonehub_perf']['queries']++;
            }
        }
    }
    require_once __DIR__.'/extensions.php';
    // Fail closed with a clear recovery error if an old updater missed a
    // newly introduced security module. Never skip blacklist enforcement.
    if (!is_file(dirname(__DIR__).'/app/devices.php'))
        api_out(['ok'=>false,'error'=>'服务器升级不完整：缺少设备安全模块，请联系管理员补齐更新文件','error_code'=>'SERVER_MODULE_MISSING'],503);
    require_once dirname(__DIR__).'/app/devices.php';
    if ($action==='public_announcements') api_announcements($input);
    // Only an explicitly unauthenticated request uses the anonymous path.
    // A supplied invalid/expired token must still fail normal authentication.
    if ($action==='feedback_submit' && !isset($_SERVER['HTTP_AUTHORIZATION']))
        api_guest_feedback($input,$cfg);
    if ($action==='registration_status') {
        $policy=client_sql('SELECT r.enabled,p.plan_code FROM phonehub_registration_settings r
            LEFT JOIN phonehub_plan_templates p ON p.plan_code=r.plan_code AND p.enabled=1
            LEFT JOIN phonehub_groups g ON g.id=r.group_id
            WHERE r.id=1 AND (r.group_id IS NULL OR g.id IS NOT NULL)')->fetch();
        api_out(['ok'=>true,'registration_enabled'=>!empty($policy['enabled']) && !empty($policy['plan_code'])]);
    }
    if ($action==='register') {
        $name=$input['username']??null;
        $password=$input['password']??null;
        $device=$input['device_id']??null;
        if (!is_string($name) || !preg_match('/^[A-Za-z0-9_-]{3,64}$/D',$name) ||
            !is_string($password) || strlen($password)<9 || strlen($password)>72 || str_contains($password,chr(0)) ||
            !is_string($device) || !preg_match('/^[a-f0-9]{64}$/D',$device))
            api_out(['ok'=>false,'error'=>'注册信息格式不正确','error_code'=>'INVALID_REGISTRATION'],400);
        if (preg_match('/\p{Han}/u',$password))
            api_out(['ok'=>false,'error'=>'密码不能包含中文','error_code'=>'INVALID_REGISTRATION'],400);
        // Serialize registration with policy updates and template disabling.
        // No client-provided plan, quotas, expiry or entitlements are trusted.
        $pdo->beginTransaction();
        $policy=client_sql('SELECT * FROM phonehub_registration_settings WHERE id=1 FOR UPDATE')->fetch();
        $plan=!empty($policy['enabled']) && !empty($policy['plan_code'])
            ?client_sql('SELECT plan_code,device_limit,mobile_limit FROM phonehub_plan_templates
                WHERE plan_code=? AND enabled=1 FOR UPDATE',[$policy['plan_code']])->fetch():false;
        if (!$plan) {
            $pdo->rollBack();
            api_out(['ok'=>false,'error'=>'暂未开放客户端注册','error_code'=>'REGISTRATION_CLOSED'],403);
        }
        $group=$policy['group_id']===null?null:(int)$policy['group_id'];
        if ($group!==null && !client_sql('SELECT id FROM phonehub_groups WHERE id=? FOR UPDATE',[$group])->fetch()) {
            $pdo->rollBack();
            api_out(['ok'=>false,'error'=>'暂未开放客户端注册','error_code'=>'REGISTRATION_CLOSED'],403);
        }
        $days=(int)$policy['license_days'];
        $ai=(int)$policy['ai_enabled'];$byok=(int)$policy['allow_client_ai_key'];$daily=(int)$policy['ai_daily_limit'];
        $scopes=json_decode((string)($policy['entitlements']??'[]'),true);
        $allowed=['douyin','xiaohongshu','mcp','skill','mcp-codex','mcp-harness'];
        $valid=is_array($scopes) && array_is_list($scopes);
        if ($valid) foreach($scopes as $scope) if (!is_string($scope) || !in_array($scope,$allowed,true)) {$valid=false;break;}
        if (!$valid || $days<0 || $days>3650 || !in_array($ai,[0,1],true) || !in_array($byok,[0,1],true) ||
            $daily<0 || $daily>5000 || (!$ai && ($byok || $daily)) ||
            (array_intersect($scopes,['mcp-codex','mcp-harness']) && !in_array('mcp',$scopes,true))) {
            $pdo->rollBack();
            api_out(['ok'=>false,'error'=>'注册授权配置异常','error_code'=>'REGISTRATION_UNAVAILABLE'],503);
        }
        $scopes=array_values(array_unique($scopes));sort($scopes,SORT_STRING);
        $until=$days?gmdate('Y-m-d H:i:s',time()+$days*86400):null;
        $ip=hash('sha256','registration-ip|'.($_SERVER['REMOTE_ADDR']??''));
        $deviceHash=hash('sha256','registration-device|'.$device);
        client_sql('DELETE FROM phonehub_registration_attempts WHERE attempted_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR) ORDER BY attempted_at,id LIMIT 200');
        $counts=client_sql('SELECT COUNT(*) AS total,COALESCE(SUM(ip_hash=?),0) AS ip_count,
            COALESCE(SUM(device_hash=?),0) AS device_count FROM phonehub_registration_attempts
            WHERE attempted_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR)',[$ip,$deviceHash])->fetch();
        if ((int)$counts['total']>=100 || (int)$counts['ip_count']>=5 || (int)$counts['device_count']>=5) {
            $pdo->commit();
            api_out(['ok'=>false,'error'=>'注册尝试过多，请稍后再试','error_code'=>'REGISTRATION_RATE_LIMIT'],429);
        }
        client_sql('INSERT INTO phonehub_registration_attempts(ip_hash,device_hash) VALUES(?,?)',[$ip,$deviceHash]);
        if (device_blacklisted_computer($pdo,$device)) {
            $pdo->commit();
            api_out(['ok'=>false,'error'=>'此电脑无法注册','error_code'=>'REGISTRATION_REJECTED'],403);
        }
        $pc=(int)$plan['device_limit'];$mobile=(int)$plan['mobile_limit'];
        if ($pc<1 || $pc>100 || $mobile<0 || $mobile>1000) {
            $pdo->commit();
            api_out(['ok'=>false,'error'=>'注册套餐配置异常','error_code'=>'REGISTRATION_UNAVAILABLE'],503);
        }
        if (client_sql('SELECT id FROM phonehub_users WHERE username=?',[$name])->fetch()) {
            $pdo->commit();
            api_out(['ok'=>false,'error'=>'账号无法注册，请更换账号名','error_code'=>'REGISTRATION_REJECTED'],409);
        }
        $hash=api_password_hash($password);
        $pdo->exec('SAVEPOINT register_account');
        try {
            client_sql("INSERT INTO phonehub_users(username,password_hash,enabled,device_limit,license_until,entitlements,ai_enabled,allow_client_ai_key,ai_daily_limit)
                VALUES(?,?,1,?,?,?,?,?,?)",[$name,$hash,$pc,$until,json_encode($scopes,JSON_THROW_ON_ERROR),$ai,$byok,$daily]);
            $id=(int)$pdo->lastInsertId();
            client_sql("INSERT INTO phonehub_user_meta(user_id,group_id,mobile_limit,notes,opening_plan_code)
                VALUES(?,?,?,'',?)",[$id,$group,$mobile,$plan['plan_code']]);
            $changes=[];
            foreach(['username'=>$name,'opening_plan_code'=>$plan['plan_code'],'device_limit'=>$pc,
                'mobile_limit'=>$mobile,'group_id'=>$group,'license_until'=>$until,'entitlements'=>$scopes,'enabled'=>1,'ai_enabled'=>$ai,
                'allow_client_ai_key'=>$byok,'ai_daily_limit'=>$daily] as $field=>$value)
                $changes[$field]=['before'=>null,'after'=>$value];
            client_sql("INSERT INTO phonehub_account_change_events(user_id,actor_id,actor_name,source,changes_json,created_at)
                VALUES(?,0,'客户端','client_register',?,UTC_TIMESTAMP())",[$id,json_encode($changes,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR)]);
        } catch(PDOException $e) {
            if ((int)($e->errorInfo[1]??0)!==1062) throw $e;
            $pdo->exec('ROLLBACK TO SAVEPOINT register_account');
            $pdo->commit();
            api_out(['ok'=>false,'error'=>'账号无法注册，请更换账号名','error_code'=>'REGISTRATION_REJECTED'],409);
        }
        $pdo->commit();
        api_out(['ok'=>true,'username'=>$name,'opening_plan_code'=>$plan['plan_code'],
            'device_limit'=>$pc,'mobile_limit'=>$mobile,'license_until'=>$until],201);
    }
    if ($action==='login') {
        $name=$input['username']??null;
        $password=$input['password']??null;
        $device=$input['device_id']??null;
        if (!is_string($name) || !is_string($password) || !is_string($device) ||
            !preg_match('/^[a-zA-Z0-9_-]{3,64}$/D',$name) || !preg_match('/^[a-f0-9]{64}$/D',$device) || strlen($password)>256)
            api_error('登录信息格式不正确');
        if (preg_match('/\p{Han}/u',$password)) api_error('密码不能包含中文。如需重置旧密码，请联系管理员。');
        $bucket=hash('sha256',strtolower($name).'|'.($_SERVER['REMOTE_ADDR']??''));
        $loginAuthStarted=hrtime(true);
        // Only prune this bucket on the latency-sensitive login path. The
        // existing (bucket,attempted_at) index bounds the range and avoids
        // a global table scan/lock. Other expired buckets are maintained
        // independently via the existing history-cleanup screen.
        // Serialize only the short reservation of an attempt, never password
        // hashing or the account transaction. MySQL 5.7 named locks are
        // connection scoped and released when the connection closes.
        $throttleLock=hash('sha256',"phonehub-client-login|".$cfg['db_name']."|".$bucket);
        if ((int)client_sql('SELECT GET_LOCK(?,2)',[$throttleLock])->fetchColumn()!==1)
            api_error('登录请求繁忙，请稍后重试',503);
        $attemptId=null;
        try {
            client_sql('DELETE FROM phonehub_login_attempts WHERE bucket=? AND attempted_at < DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR) LIMIT 200',[$bucket]);
            $attempts=(int)client_sql('SELECT COUNT(*) FROM phonehub_login_attempts WHERE bucket=? AND attempted_at>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 15 MINUTE)',[$bucket])->fetchColumn();
            if ($attempts<10) {
                client_sql('INSERT INTO phonehub_login_attempts(bucket,attempted_at) VALUES(?,UTC_TIMESTAMP())',[$bucket]);
                $attemptId=(string)$pdo->lastInsertId();
            }
        } finally {
            client_sql('SELECT RELEASE_LOCK(?)',[$throttleLock])->fetchColumn();
        }
        if ($attemptId===null) api_error('登录尝试过多，请十五分钟后再试',429);
        $account=client_sql('SELECT id,password_hash,enabled,license_until FROM phonehub_users WHERE username=?',[$name])->fetch();
        $dummy='$2y$12$Opl.I2mSCM0yvkJqMD4I1eTUpr3Z1dPRqaY51Jcz9OqJRDCqTWX7i';
        $passwordStarted=hrtime(true);
        $verified=password_verify($password,$account['password_hash']??$dummy);
        api_perf_phase('password',$passwordStarted);
        if (!$verified || !$account || !(int)$account['enabled'])
            api_error('账号或密码错误，或账号已停用',401);
        if ($account['license_until'] && strtotime($account['license_until'].' UTC')<=time()) api_error('账号授权已到期',403);
        // Only authenticated customers may learn that this computer ID is blocked.
        // Keep login throttling and password verification ahead of the blacklist check.
        if (device_blacklisted_computer($pdo,$device))
            api_error('此电脑已被管理员禁止访问',403);
        api_perf_phase('auth',$loginAuthStarted);
        $transactionStarted=hrtime(true);
        $pdo->beginTransaction();
        // Lock the account before counting devices. All login requests for
        // this customer serialize here, so concurrent replacements cannot
        // create more authorized computers than the current quota.
        $locked=client_sql('SELECT password_hash,enabled,license_until,device_limit,username,entitlements FROM phonehub_users WHERE id=? FOR UPDATE',
            [$account['id']])->fetch();
        if (!$locked || !(int)$locked['enabled'] ||
            !hash_equals((string)$locked['password_hash'],(string)$account['password_hash'])) {
            $pdo->rollBack();
            api_error('账号状态或密码已改变，请重新登录',401);
        }
        if ($locked['license_until'] && strtotime((string)$locked['license_until'].' UTC')<=time()) {
            $pdo->rollBack();
            api_error('账号授权已到期',403);
        }
        $limit=(int)$locked['device_limit'];
        if ($limit<1) {
            $pdo->rollBack();
            api_error('当前授权没有可用的电脑名额',403);
        }
        // Clean only this account's expired sessions (not other customers').
        client_sql('DELETE FROM phonehub_sessions WHERE user_id=? AND expires_at<=UTC_TIMESTAMP()',[$account['id']]);
        // id is monotonically assigned at session login time. MIN(id) gives
        // a deterministic oldest-login-first order per distinct computer.
        $occupied=client_sql('SELECT device_id,MIN(id) AS first_session_id FROM phonehub_sessions
            WHERE user_id=? GROUP BY device_id ORDER BY first_session_id ASC,device_id ASC',
            [$account['id']])->fetchAll();
        $alreadyLoggedIn=false;
        $candidates=[];
        foreach ($occupied as $entry) {
            if (hash_equals((string)$entry['device_id'],$device)) $alreadyLoggedIn=true;
            else $candidates[]=(string)$entry['device_id'];
        }
        // Re-login of the same computer consumes its existing slot. If quota
        // was reduced meanwhile, evict other computers until it fits again.
        $toEvict=max(0,count($occupied)+($alreadyLoggedIn?0:1)-$limit);
        $explicit=$input['replace_device_id']??'';
        if (!is_string($explicit)) $explicit='';
        if ($toEvict>0 && preg_match('/^[a-f0-9]{64}$/D',$explicit) && $explicit!==$device) {
            $position=array_search($explicit,$candidates,true);
            if ($position!==false) {
                unset($candidates[$position]);
                array_unshift($candidates,$explicit);
            }
        }
        $evicted=array_slice($candidates,0,$toEvict);
        $replacedDevices=count($evicted);
        if ($replacedDevices<$toEvict) {
            $pdo->rollBack();
            api_error('无法释放足够的授权电脑名额',409);
        }
        // Revoke every token on selected computers plus the current device
        // in bounded batches, not one round trip per computer.
        foreach (array_chunk(array_merge($evicted,[$device]),100) as $batch) {
            $slots=implode(',',array_fill(0,count($batch),'?'));
            client_sql('DELETE FROM phonehub_sessions WHERE user_id=? AND device_id IN ('.$slots.')',
                array_merge([$account['id']],$batch));
        }
        $token=bin2hex(random_bytes(32));$expires=time()+28800;
        client_sql('INSERT INTO phonehub_sessions(user_id,device_id,token_hash,expires_at,last_seen) VALUES(?,?,?,?,UTC_TIMESTAMP())',
            [$account['id'],$device,hash('sha256',$token),gmdate('Y-m-d H:i:s',$expires)]);
        client_sql('UPDATE phonehub_users SET last_active_at=UTC_TIMESTAMP() WHERE id=?',[$account['id']]);
        $frequentReplacement=false;
        if ($replacedDevices>0) {
            // One audit entry for this successful replacement transaction;
            // do not persist old device identifiers or bearer tokens.
            client_sql('INSERT INTO phonehub_computer_replacement_events(user_id,replaced_count,created_at)
                VALUES(?,?,UTC_TIMESTAMP())',[$account['id'],$replacedDevices]);
            $recentReplacements=(int)client_sql('SELECT COUNT(*) FROM phonehub_computer_replacement_events
                WHERE user_id=? AND created_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 15 MINUTE)',
                [$account['id']])->fetchColumn();
            $frequentReplacement=$recentReplacements>=5;
        }
        $pdo->commit();
        api_perf_phase('transaction',$transactionStarted);
        // A valid login resets prior attempts, but must not erase attempts
        // reserved later by concurrent requests. Cleanup is not part of the
        // already committed authorization transaction.
        try {
            client_sql('DELETE FROM phonehub_login_attempts WHERE bucket=? AND id<=?',[$bucket,$attemptId]);
        } catch (Throwable $e) {
            error_log('PhoneHub login attempt cleanup: '.get_class($e));
        }
        // Optional signed offer only. The download endpoint still checks this
        // session, computer and release. Keep I/O outside the account lock.
        $loginExtra=[];
        $channel=$input['login_core_channel']??null;
        if (in_array($channel,['stable','beta'],true)) {
            $coreStarted=hrtime(true);
            try {
                $release=api_latest_release('core',$channel);
                if ($release===null) {
                    $loginExtra['login_core']=['ok'=>false,'error_code'=>'CORE_UNAVAILABLE'];
                } else {
                    $public=public_release($release);
                    $offer=['ok'=>true,'latest_version'=>$release['version'],
                        'release'=>array_intersect_key($public,array_flip([
                            'id','platform','channel','version','min_client','manifest',
                            'signature','sha256','size_bytes','filename'
                        ]))];
                    // Leave room for identity fields on the bounded launcher pipe.
                    if (strlen(json_encode($offer,JSON_THROW_ON_ERROR))<=8192)
                        $loginExtra['login_core']=$offer;
                }
            } catch (Throwable $e) {
                // Older deployments and large offers use the normal update_check.
                error_log('PhoneHub login release lookup: '.get_class($e));
            } finally {api_perf_phase('login_core',$coreStarted);}
        }
        if (array_key_exists('login_bootstrap',$input)) {
            $bootstrapStarted=hrtime(true);
            try {
                $snapshot=api_login_bootstrap($input,[
                    'username'=>$locked['username'],'license_until'=>$locked['license_until'],
                    'entitlements'=>$locked['entitlements'],'expires_at'=>gmdate('Y-m-d H:i:s',$expires)
                ],(int)$account['id']);
                if ($snapshot!==null) {
                    $extra=$loginExtra+['login_bootstrap'=>$snapshot];
                    // Prioritize the signed core offer when both extensions
                    // compete for the bounded launcher response.
                    if(strlen(json_encode($extra,JSON_THROW_ON_ERROR))<=8192)
                        $loginExtra=$extra;
                }
            } catch(Throwable $e) {
                error_log('PhoneHub login bootstrap lookup: '.get_class($e));
            } finally {api_perf_phase('login_bootstrap',$bootstrapStarted);}
        }
        api_out($loginExtra+['ok'=>true,'token'=>$token,'expires_at'=>$expires,'username'=>$locked['username'],
            'license_until'=>$locked['license_until'],'entitlements'=>json_decode($locked['entitlements'],true),
            'replaced_devices'=>$replacedDevices,
            'frequent_replacement'=>$frequentReplacement]);
    }
    $authStarted=hrtime(true);
    $header=$_SERVER['HTTP_AUTHORIZATION']??'';
    if (!preg_match('/^Bearer ([a-f0-9]{64})$/D',$header,$match)) api_error('请先登录',401);
    $tokenHash=hash('sha256',$match[1]);
    $session=client_sql('SELECT s.*,u.username,u.enabled,u.license_until,u.entitlements FROM phonehub_sessions s JOIN phonehub_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>UTC_TIMESTAMP()',[$tokenHash])->fetch();
    if (!$session || !(int)$session['enabled'] || ($session['license_until'] && strtotime($session['license_until'].' UTC')<=time()))
        api_error('登录或授权已失效，请重新登录',401);
    if (!hash_equals($session['device_id'],(string)($input['device_id']??''))) api_error('登录设备不匹配',403);
    if (device_blacklisted_computer($pdo,(string)$session['device_id'])) {
        client_sql('DELETE FROM phonehub_sessions WHERE device_id=?',[$session['device_id']]);
        api_error('此电脑已被管理员禁止访问',403);
    }
    api_perf_phase('auth',$authStarted);
    $userId=(int)$session['user_id'];
    if ($action==='announcements') api_announcements($input,$userId);
    if ($action==='feedback_submit') {
        $content=api_feedback_content($input);
        $key=api_feedback_request_key($input,'account:'.$userId);
        // Serialize per customer so multiple devices cannot exceed the rate limit.
        $pdo->beginTransaction();
        $account=client_sql('SELECT username,enabled,license_until FROM phonehub_users WHERE id=? FOR UPDATE',[$userId])->fetch();
        if (!$account || !(int)$account['enabled'] || ($account['license_until'] && strtotime($account['license_until'].' UTC')<=time()) ||
            !client_sql('SELECT id FROM phonehub_sessions WHERE user_id=? AND token_hash=? AND expires_at>UTC_TIMESTAMP() FOR UPDATE',[$userId,$tokenHash])->fetch()) {
            $pdo->rollBack();
            api_error('登录或授权已失效，请重新登录',401);
        }
        if ($key!==null && ($existing=client_sql('SELECT id,content FROM phonehub_feedback WHERE request_key=?',[$key])->fetch())) {
            $pdo->commit();
            api_feedback_receipt($existing,$content);
        }
        $count=(int)client_sql('SELECT COUNT(*) FROM phonehub_feedback WHERE user_id=? AND created_at>DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 HOUR)',[$userId])->fetchColumn();
        if ($count>=5) {$pdo->rollBack();api_out(['ok'=>false,'error'=>'反馈提交过于频繁，请稍后再试','error_code'=>'FEEDBACK_RATE_LIMIT'],429);}
        client_sql('INSERT INTO phonehub_feedback(user_id,username,content,request_key) VALUES(?,?,?,?)',[$userId,$account['username'],$content,$key]);
        $id=(int)$pdo->lastInsertId();
        $pdo->commit();
        api_out(['ok'=>true,'id'=>$id,'message'=>'反馈已提交'],201);
    }
    if ($action==='logout') { client_sql('DELETE FROM phonehub_sessions WHERE token_hash=?',[$tokenHash]);api_out(['ok'=>true]); }
    if ($action==='session') api_out(['ok'=>true,'username'=>$session['username'],
        'expires_at'=>strtotime($session['expires_at'].' UTC'),
        'license_until'=>$session['license_until'],'entitlements'=>json_decode($session['entitlements'],true)]);
    if ($action==='password') {
        $old=$input['old_password']??null;$new=$input['new_password']??null;
        if (!is_string($old) || strlen($old)>256 || str_contains($old,chr(0)) ||
            !is_string($new) || strlen($new)<9 || strlen($new)>128 || str_contains($new,chr(0)))
            api_error('密码格式不正确，新密码应为 9–128 字节');
        if (preg_match('/\p{Han}/u',$new)) api_error('新密码不能包含中文');
        // Verify the credential before hashing the replacement, then lock and
        // revalidate both account and session to reject concurrent resets.
        $stored=client_sql('SELECT password_hash FROM phonehub_users WHERE id=?',[$userId])->fetchColumn();
        if (!is_string($stored) || !password_verify($old,$stored)) api_error('原密码错误',403);
        $newHash=api_password_hash($new);
        $pdo->beginTransaction();
        $account=client_sql('SELECT password_hash,enabled,license_until FROM phonehub_users WHERE id=? FOR UPDATE',[$userId])->fetch();
        if (!$account || !(int)$account['enabled'] ||
            ($account['license_until'] && strtotime($account['license_until'].' UTC')<=time()) ||
            !hash_equals((string)$account['password_hash'],$stored) ||
            !client_sql('SELECT id FROM phonehub_sessions WHERE user_id=? AND token_hash=? AND expires_at>UTC_TIMESTAMP() FOR UPDATE',[$userId,$tokenHash])->fetch()) {
            $pdo->rollBack();
            api_error('登录、密码或授权已失效，请重新登录',401);
        }
        client_sql('UPDATE phonehub_users SET password_hash=? WHERE id=?',[$newHash,$userId]);
        client_sql('DELETE FROM phonehub_sessions WHERE user_id=? AND token_hash<>?',[$userId,$tokenHash]);
        $pdo->commit();
        api_out(['ok'=>true]);
    }
    if ($action==='mobile_bind') {
        $phone=strtolower((string)($input['phone_id']??''));
        $name=trim((string)($input['display_name']??''));
        $model=trim((string)($input['phone_model']??''));
        if (!preg_match('/^[a-f0-9]{64}$/D',$phone) || strlen($name)>120 ||
            preg_match('/[\x00-\x1F]/',$name) || strlen($model)>120 ||
            preg_match('/[\x00-\x1F]/',$model))
            api_error('手机指纹、备注或型号格式不正确');
        // Legacy clients may still send IMEI/SIM-number keys; ignore them
        // without storing, validating, hashing or echoing any raw values.
        $pdo->beginTransaction();
        $meta=client_sql('SELECT u.id,COALESCE(m.mobile_limit,0) AS mobile_limit FROM phonehub_users u LEFT JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=? FOR UPDATE',[$userId])->fetch();
        $limit=(int)($meta['mobile_limit']??0);
        if ($limit<1) { $pdo->rollBack();api_error('当前授权未启用安卓手机名额',403); }
        $existing=client_sql('SELECT enabled,imei_hash,phone_number_hash FROM phonehub_mobile_devices WHERE user_id=? AND phone_id=? FOR UPDATE',[$userId,$phone])->fetch();
        // Historical bans remain in force for already registered fingerprints,
        // without accepting any new sensitive identifier information.
        if (mobile_blacklist_match($pdo,$phone,$existing['imei_hash']??null,$existing['phone_number_hash']??null)) {
            $pdo->rollBack();api_problem('DEVICE_BLACKLISTED','该手机已被管理员拉黑',403);
        }
        $count=(int)client_sql('SELECT COUNT(*) FROM phonehub_mobile_devices WHERE user_id=? AND enabled=1',[$userId])->fetchColumn();
        if ((!$existing || !(int)$existing['enabled']) && $count >= $limit) {
            $pdo->rollBack();api_error('安卓手机绑定数量已达上限，请联系管理员解绑',403);
        }
        client_sql("INSERT INTO phonehub_mobile_devices(user_id,phone_id,display_name,phone_model,enabled,last_seen)
            VALUES(?,?,?,?,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
            display_name=VALUES(display_name),
            phone_model=COALESCE(NULLIF(VALUES(phone_model),''),phone_model),
            enabled=1,last_seen=UTC_TIMESTAMP()",[$userId,$phone,$name,$model]);
        $pdo->commit();
        $active=(int)client_sql('SELECT COUNT(*) FROM phonehub_mobile_devices WHERE user_id=? AND enabled=1',[$userId])->fetchColumn();
        api_out(['ok'=>true,'phone_id'=>$phone,'bound'=>true,'mobile_limit'=>$limit,'active_count'=>$active]);
    }
    if ($action==='mobile_list') {
        $devices=client_sql("SELECT d.phone_id,d.display_name,d.created_at,d.last_seen
            FROM phonehub_mobile_devices d WHERE d.user_id=? AND d.enabled=1
            AND NOT EXISTS (SELECT 1 FROM phonehub_mobile_blacklist b WHERE b.enabled=1 AND
              ((b.identifier_type='phone_id' AND b.identifier_hash=d.phone_id) OR
               (b.identifier_type='imei_hash' AND d.imei_hash IS NOT NULL AND b.identifier_hash=d.imei_hash) OR
               (b.identifier_type='phone_hash' AND d.phone_number_hash IS NOT NULL AND b.identifier_hash=d.phone_number_hash)))
            ORDER BY d.id",[$userId])->fetchAll();
        $limit=(int)client_sql('SELECT COALESCE(m.mobile_limit,0) FROM phonehub_user_meta m WHERE m.user_id=?',[$userId])->fetchColumn();
        api_out(['ok'=>true,'mobile_limit'=>$limit,'active_count'=>count($devices),'devices'=>$devices]);
    }
    api_extra($action,$input,$session,$userId);
    if ($action==='package') {
        $id=(string)($input['package_id']??'douyin');
        if (!preg_match('/^[a-z0-9-]{1,32}$/D',$id) ||
            !phonehub_operation_package_allowed($id,(array)json_decode((string)$session['entitlements'],true)))
            api_error('没有此操作包的授权',403);
        if (in_array($id,['mcp','skill','mcp-codex','mcp-harness'],true)) {
            require_once __DIR__.'/extensions.php';
            api_require_cloud_feature($id,$session);
        }
        $xhsHost=$id==='xiaohongshu'?api_reported_client_version($input):null;
        $pdo->beginTransaction();
        try {
            client_sql('SELECT id FROM phonehub_users WHERE id=? FOR UPDATE',[$userId])->fetch();
            $meta=client_sql('SELECT COALESCE(m.mobile_limit,0) AS mobile_limit FROM phonehub_user_meta m WHERE m.user_id=?',[$userId])->fetch();
            $bound=api_mobile_quota($userId)['active_count'];
            if ((int)($meta['mobile_limit']??0)<1 || $bound<1) {
                $pdo->rollBack();
                api_error('请先绑定已授权的安卓手机，再下载操作包',403);
            }
            $package=$id==='xiaohongshu'?api_xhs_operation($xhsHost):
                client_sql('SELECT envelope,content_key FROM phonehub_packages WHERE package_id=? AND enabled=1 ORDER BY version DESC LIMIT 1',[$id])->fetch();
            if (!$package) {
                $pdo->rollBack();
                api_error('此平台操作包尚未上架',404);
            }
            client_sql('INSERT INTO phonehub_package_downloads(user_id,package_id,device_id,downloaded_at) VALUES(?,?,?,UTC_TIMESTAMP())',
                [$userId,$id,$session['device_id']]);
            $pdo->commit();
        } catch(Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            throw $e;
        }
        api_out(['ok'=>true,'envelope'=>json_decode((string)$package['envelope'],true),'content_key'=>$package['content_key']]);
    }
    api_error('未知接口',404);
} catch (JsonException $e) {api_error('请求格式不正确');}
catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) $pdo->rollBack();
    error_log('PhoneHub API failure: '.get_class($e));
    api_error('服务暂时不可用，请稍后重试',503);
}

