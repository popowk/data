<?php
declare(strict_types=1);
require_once __DIR__.'/mobile.php';
// When upgrading from an older updater, newly introduced modules may not yet
// be copied. Keep unrelated admin pages usable for module repair.
if (is_file(__DIR__.'/devices.php') && is_file(__DIR__.'/device_admin.php'))
    require_once __DIR__.'/device_admin.php';

/**
 * Bounded client-log search. All text is bound to PDO parameters, including
 * escaped LIKE wildcards; LIMIT/OFFSET are derived only from validated ints.
 * "all" means username OR error-level event/message, not arbitrary info logs.
 */
function phonehub_client_log_filters(array $query): array {
    $q=phonehub_admin_search_text($query['q']??null,160);
    $mode=is_string($query['search_by']??null)?$query['search_by']:'all';
    if (!in_array($mode,['all','username','error'],true)) $mode='all';
    $page=phonehub_admin_page($query['page']??null);

    $conditions=[];$params=[];
    $userId=filter_var($query['user_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
    if ($userId) {$conditions[]='l.user_id=?';$params[]=$userId;}
    if ($mode==='error') $conditions[]="l.level='error'";
    if ($q!=='') {
        $like=phonehub_admin_like($q);
        if ($mode==='username') {
            $conditions[]="COALESCE(u.username,dc.username,CONCAT('历史客户 #',l.user_id)) LIKE ? ESCAPE '!'";
            $params[]=$like;
        } elseif ($mode==='error') {
            $conditions[]="(l.message LIKE ? ESCAPE '!' OR l.event LIKE ? ESCAPE '!')";
            array_push($params,$like,$like);
        } else {
            $conditions[]="(COALESCE(u.username,dc.username,CONCAT('历史客户 #',l.user_id)) LIKE ? ESCAPE '!' OR (l.level='error' AND (l.message LIKE ? ESCAPE '!' OR l.event LIKE ? ESCAPE '!')))";
            array_push($params,$like,$like,$like);
        }
    }
    return ['q'=>$q,'search_by'=>$mode,'page'=>$page,'user_id'=>$userId?:null,
        'where'=>$conditions?' WHERE '.implode(' AND ',$conditions):'',
        'params'=>$params,'needs_customer_join'=>$q!==''&&$mode!=='error'];
}

/** A preview is bound to member IDs, their normalized authorization state
 * and the requested changes. No notes, passwords or sessions in the digest. */
function phonehub_bulk_snapshot(array $ids,array $snapshots,array $targets): string {
    ksort($targets);
    $fields=array_keys(phonehub_account_history_fields());
    $rows=[];
    foreach ($ids as $id) {
        $id=(int)$id;
        $state=[];
        foreach ($fields as $field) $state[$field]=$snapshots[$id][$field]??null;
        $rows[]=['id'=>$id,'state'=>$state];
    }
    return hash('sha256',json_encode(['members'=>$rows,'targets'=>$targets],
        JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR));
}
function phonehub_bulk_impact(array $ids,array $before,array $targets): array {
    // Only customers whose access may actually be restricted need session counts.
    $sessionCounts=[];$risk=[];$utcNow=gmdate('Y-m-d H:i:s');
    foreach($ids as $id){
        $id=(int)$id;$state=$before[$id]??[];
        if(!$state)throw new RuntimeException('预览期间客户授权数据不完整，请刷新重试');
        $force=(array_key_exists('enabled',$targets)&&(int)$targets['enabled']===0&&$state['enabled']!==$targets['enabled'])||
            (array_key_exists('license_until',$targets)&&$targets['license_until']!==null&&
             (string)$targets['license_until']<=$utcNow&&
             ($state['license_until']===null||(string)$state['license_until']>$utcNow))||
            (array_key_exists('entitlements',$targets)&&array_diff((array)$state['entitlements'],(array)$targets['entitlements']));
        $quota=array_key_exists('device_limit',$targets)&&(int)$targets['device_limit']<(int)$state['device_limit'];
        if($force||$quota)$risk[$id]=$force?'force':'quota';
    }
    foreach(array_chunk(array_keys($risk),200) as $chunk) {
        if(!$chunk) continue;
        $slots=implode(',',array_fill(0,count($chunk),'?'));
        $rows=sql('SELECT user_id,COUNT(*) AS sessions,COUNT(DISTINCT device_id) AS computers
            FROM phonehub_sessions WHERE expires_at>UTC_TIMESTAMP() AND user_id IN ('.$slots.')
            GROUP BY user_id',$chunk)->fetchAll();
        foreach($rows as $row) $sessionCounts[(int)$row['user_id']]=[
            'sessions'=>(int)$row['sessions'],'computers'=>(int)$row['computers']];
    }
    $counts=[];$changed=0;$revokeIds=[];$revokeSessions=0;$examples=[];
    foreach($ids as $id) {
        $id=(int)$id;$state=$before[$id]??[];
        if(!$state) throw new RuntimeException('预览期间客户授权数据不完整，请刷新重试');
        $diff=[];
        foreach($targets as $field=>$target) {
            $old=$state[$field]??null;
            $same=$old===$target;
            if(!$same) {
                $diff[]=$field;$counts[$field]=($counts[$field]??0)+1;
            }
        }
        if(!$diff) continue;
        $changed++;
        $usage=$sessionCounts[$id]??['sessions'=>0,'computers'=>0];
        $revoke=($risk[$id]??'')==='force'||
            (($risk[$id]??'')==='quota'&&$usage['computers']>(int)$targets['device_limit']);
        if($revoke && $usage['sessions']>0) {
            $revokeIds[]=$id;$revokeSessions+=$usage['sessions'];
        }
        if(count($examples)<8) {
            $changes=[];
            foreach($diff as $field) $changes[]=[
                'field'=>$field,
                'before'=>phonehub_account_history_value($field,$state[$field]??null),
                'after'=>phonehub_account_history_value($field,$targets[$field])
            ];
            $examples[]=['username'=>$state['username'],'changes'=>$changes,
                'revoke_sessions'=>$revoke && $usage['sessions']>0];
        }
    }
    return ['changed'=>$changed,'field_changes'=>$counts,'revoke_ids'=>$revokeIds,
        'revoke_users'=>count($revokeIds),'revoke_sessions'=>$revokeSessions,'examples'=>$examples];
}

/**
 * v0.5.35 durable bulk runner: no background daemon is assumed. Every HTTP
 * step commits at most 40 customers and their audit+session changes in one
 * transaction; a closed browser can resume the remaining rows later.
 */
function phonehub_bulk_job_expected(array $row): array {
    $out=[];
    foreach(array_keys(phonehub_account_history_fields()) as $field)
        $out[$field]=$row[$field]??null;
    return $out;
}
function phonehub_bulk_job_authorize(array $job): void {
    require_global_admin();
    if (admin_role()!=='owner' && (int)$job['actor_id']!==admin_id())
        throw new PhoneHubPermissionException('只能继续自己创建的批量任务；主账号可以接管');
}
function phonehub_bulk_job_status_data(array $job): array {
    $completed=(int)$job['processed_count']+(int)$job['conflict_count'];
    return [
        'job_id'=>(int)$job['id'],'group_id'=>(int)$job['group_id'],
        'actor_name'=>(string)$job['actor_name'],
        'status'=>(string)$job['status'],'total'=>(int)$job['total_count'],
        'processed'=>(int)$job['processed_count'],'changed'=>(int)$job['changed_count'],
        'conflicts'=>(int)$job['conflict_count'],'revoked_users'=>(int)$job['revoked_users'],
        'revoked_sessions'=>(int)$job['revoked_sessions'],
        'remaining'=>max(0,(int)$job['total_count']-$completed),
        'last_error'=>(string)$job['last_error'],
        'terminal'=>in_array((string)$job['status'],['completed','partial','cancelled'],true)
    ];
}
function phonehub_bulk_job_start(int $group,array $targets,string $preview): array {
    require_global_admin();
    $ids=sql('SELECT u.id FROM phonehub_users u
        JOIN phonehub_user_meta m ON m.user_id=u.id
        WHERE m.group_id=? ORDER BY u.id',[$group])->fetchAll(PDO::FETCH_COLUMN);
    if(count($ids)<=100)throw new RuntimeException('少于或等于 100 位客户，请使用常规批量保存');
    if(count($ids)>5000)throw new RuntimeException('当前分组超过 5000 位客户，为防止建单超时，请先拆分分组');
    $before=phonehub_account_history_snapshots($ids);
    if(count($before)!==count($ids) ||
       !hash_equals($preview,phonehub_bulk_snapshot($ids,$before,$targets)))
        throw new RuntimeException('预览后分组成员或授权配置发生变化，未创建批量任务；请重新预览');
    ksort($targets);
    $targetJson=json_encode($targets,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
    $actorName=(string)sql('SELECT username FROM phonehub_admins WHERE id=?',[admin_id()])->fetchColumn();
    if($actorName==='')throw new RuntimeException('当前管理员身份无效');
    $pdo=db();$pdo->beginTransaction();
    try {
        // UNIQUE(active_group_id) rejects concurrent open jobs for one group.
        try {
            sql('INSERT INTO phonehub_bulk_jobs
                (group_id,active_group_id,actor_id,actor_name,targets_json,snapshot_hash,status,total_count)
                VALUES(?,?,?,?,?,?,"pending",?)',
                [$group,$group,admin_id(),$actorName,$targetJson,$preview,count($ids)]);
        } catch(PDOException $e) {
            if($e->getCode()==='23000')
                throw new RuntimeException('该分组已有未完成的批量任务，请先继续或取消原任务');
            throw $e;
        }
        $jobId=(int)$pdo->lastInsertId();
        foreach(array_chunk($ids,100) as $part) {
            $values=[];$params=[];
            foreach($part as $userId) {
                $userId=(int)$userId;
                $expected=phonehub_bulk_job_expected($before[$userId]);
                $values[]='(?,?,?,"pending")';
                array_push($params,$jobId,$userId,
                    json_encode($expected,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR));
            }
            sql('INSERT INTO phonehub_bulk_job_items(job_id,user_id,expected_json,state)
                VALUES '.implode(',',$values),$params);
        }
        audit('group_bulk_job_start','job='.$jobId.' group='.$group.' count='.count($ids));
        $pdo->commit();
        return ['job_created'=>true,'job_id'=>$jobId,'status'=>'pending',
            'total'=>count($ids),'message'=>'已创建分批任务 #'.$jobId.'，每次至多处理 40 位客户'];
    } catch(Throwable $e) {
        if($pdo->inTransaction())$pdo->rollBack();
        throw $e;
    }
}
/** Apply validated changes to an explicitly locked group membership snapshot. */
function phonehub_apply_group_authorization(int $group,array $ids,array $before,array $targets,array $impact): void {
    if(!db()->inTransaction())throw new RuntimeException('批量授权必须在事务内执行');
    if(!$ids)return;
    $set=[];$values=[];
    foreach($targets as $key=>$value){
        $column=match($key){
            'device_limit'=>'u.device_limit','mobile_limit'=>'m.mobile_limit',
            'enabled'=>'u.enabled','license_until'=>'u.license_until',
            'entitlements'=>'u.entitlements',
            default=>throw new RuntimeException('批量任务包含未授权字段')
        };
        $set[]=$column.'=?';
        $values[]=$key==='entitlements'?json_encode($value,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR):$value;
    }
    $slots=implode(',',array_fill(0,count($ids),'?'));
    sql('UPDATE phonehub_users u INNER JOIN phonehub_user_meta m ON m.user_id=u.id
        SET '.implode(',',$set).' WHERE m.group_id=? AND u.id IN ('.$slots.')',
        array_merge($values,[$group],$ids));
    if($impact['revoke_ids']){
        $revokeSlots=implode(',',array_fill(0,count($impact['revoke_ids']),'?'));
        sql('DELETE FROM phonehub_sessions WHERE user_id IN ('.$revokeSlots.')',$impact['revoke_ids']);
    }
    $after=phonehub_account_history_snapshots($ids);
    if(count($after)!==count($ids))throw new RuntimeException('批量授权更新后客户状态不完整');
    foreach($ids as $userId){
        $userId=(int)$userId;
        phonehub_account_history_record($userId,'group_bulk',$before[$userId],$after[$userId]);
    }
}
function phonehub_bulk_job_step(int $id): array {
    require_global_admin();
    if($id<1)throw new RuntimeException('批量任务 ID 无效');
    $pdo=db();$pdo->beginTransaction();$authorized=false;
    try {
        $job=sql('SELECT * FROM phonehub_bulk_jobs WHERE id=? FOR UPDATE',[$id])->fetch();
        if(!$job)throw new RuntimeException('批量任务不存在');
        phonehub_bulk_job_authorize($job);
        $authorized=true;
        if(in_array($job['status'],['completed','partial','cancelled'],true)) {
            $pdo->commit();
            return phonehub_bulk_job_status_data($job);
        }
        $items=sql("SELECT user_id,expected_json FROM phonehub_bulk_job_items
            WHERE job_id=? AND state='pending' ORDER BY user_id LIMIT 40 FOR UPDATE",[$id])->fetchAll();
        if(!$items) {
            $status=(int)$job['conflict_count']>0?'partial':'completed';
            sql('UPDATE phonehub_bulk_jobs SET status=?,active_group_id=NULL,
                completed_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP(),last_error="" WHERE id=?',[$status,$id]);
            audit('group_bulk_job_finish','job='.$id.' status='.$status);
            $pdo->commit();
            $job['status']=$status;$job['last_error']='';
            return phonehub_bulk_job_status_data($job);
        }
        $memberIds=array_map(static fn($row)=>(int)$row['user_id'],$items);
        $slots=implode(',',array_fill(0,count($memberIds),'?'));
        $locked=sql('SELECT u.id FROM phonehub_users u
            JOIN phonehub_user_meta m ON m.user_id=u.id
            WHERE m.group_id=? AND u.id IN ('.$slots.') ORDER BY u.id FOR UPDATE',
            array_merge([(int)$job['group_id']],$memberIds))->fetchAll(PDO::FETCH_COLUMN);
        $states=phonehub_account_history_snapshots($locked);
        $okIds=[];$goodStates=[];$conflicts=0;
        foreach($items as $item) {
            $userId=(int)$item['user_id'];
            $expected=json_decode((string)$item['expected_json'],true);
            if(!is_array($expected))throw new RuntimeException('持久化任务快照无法解码');
            $current=$states[$userId]??null;
            $reason=$current===null?'left_group_or_missing':
                (phonehub_bulk_job_expected($current)===$expected?'':'authorization_changed');
            if($reason!=='') {
                sql("UPDATE phonehub_bulk_job_items SET state='conflict',reason_code=?
                     WHERE job_id=? AND user_id=?",[$reason,$id,$userId]);
                $conflicts++;continue;
            }
            $okIds[]=$userId;$goodStates[$userId]=$current;
        }
        $targets=json_decode((string)$job['targets_json'],true);
        if(!is_array($targets) || !$targets || array_diff(array_keys($targets),
            ['device_limit','mobile_limit','enabled','license_until','entitlements']))
            throw new RuntimeException('批量任务目标配置异常');
        $impact=phonehub_bulk_impact($okIds,$goodStates,$targets);
        phonehub_apply_group_authorization((int)$job['group_id'],$okIds,$goodStates,$targets,$impact);
        if($okIds){
            $okSlots=implode(',',array_fill(0,count($okIds),'?'));
            $done=sql("UPDATE phonehub_bulk_job_items SET state='done' WHERE job_id=? AND state='pending' AND user_id IN ($okSlots)",
                array_merge([$id],$okIds))->rowCount();
            if($done!==count($okIds))throw new RuntimeException('批量任务状态已变化');
        }
        $processed=count($okIds);
        $doneTotal=(int)$job['processed_count']+$processed+(int)$job['conflict_count']+$conflicts;
        $final=$doneTotal>=(int)$job['total_count'];
        $status=$final?((int)$job['conflict_count']+$conflicts>0?'partial':'completed'):'running';
        sql('UPDATE phonehub_bulk_jobs SET
            processed_count=processed_count+?, changed_count=changed_count+?,
            conflict_count=conflict_count+?,revoked_users=revoked_users+?,
            revoked_sessions=revoked_sessions+?,status=?,last_error="",
            active_group_id='.($final?'NULL':'active_group_id').',
            completed_at='.($final?'UTC_TIMESTAMP()':'completed_at').',
            updated_at=UTC_TIMESTAMP() WHERE id=?',
            [$processed,$impact['changed'],$conflicts,$impact['revoke_users'],$impact['revoke_sessions'],$status,$id]);
        if($final) audit('group_bulk_job_finish','job='.$id.' status='.$status);
        $pdo->commit();
        $job['processed_count']=(int)$job['processed_count']+$processed;
        $job['changed_count']=(int)$job['changed_count']+$impact['changed'];
        $job['conflict_count']=(int)$job['conflict_count']+$conflicts;
        $job['revoked_users']=(int)$job['revoked_users']+$impact['revoke_users'];
        $job['revoked_sessions']=(int)$job['revoked_sessions']+$impact['revoke_sessions'];
        $job['status']=$status;$job['last_error']='';
        return phonehub_bulk_job_status_data($job);
    } catch(Throwable $e) {
        if($pdo->inTransaction())$pdo->rollBack();
        // A failed HTTP request never marks a batch done. The next click
        // retries the same 40 pending items without duplicating updates.
        if($authorized) {
            try {
                sql("UPDATE phonehub_bulk_jobs SET last_error='最近一批执行失败，可重试',
                    updated_at=UTC_TIMESTAMP() WHERE id=? AND status IN ('pending','running')",[$id]);
            } catch(Throwable $ignored) {}
        }
        throw $e;
    }
}
function phonehub_bulk_job_action(string $action): never {
    require_global_admin();
    $id=filter_var($_POST['job_id']??null,FILTER_VALIDATE_INT);
    if(!is_int($id) || $id<1) throw new RuntimeException('请选择有效的批量任务');
    if($action==='group_bulk_job_step')
        json_response(['ok'=>true]+phonehub_bulk_job_step($id));
    $pdo=db();
    if($action==='group_bulk_job_status') {
        $job=sql('SELECT * FROM phonehub_bulk_jobs WHERE id=?',[$id])->fetch();
        if(!$job)throw new RuntimeException('批量任务不存在');
        phonehub_bulk_job_authorize($job);
        json_response(['ok'=>true]+phonehub_bulk_job_status_data($job));
    }
    if($action==='group_bulk_job_cancel') {
        $pdo->beginTransaction();
        try {
            $job=sql('SELECT * FROM phonehub_bulk_jobs WHERE id=? FOR UPDATE',[$id])->fetch();
            if(!$job)throw new RuntimeException('批量任务不存在');
            phonehub_bulk_job_authorize($job);
            if(!in_array($job['status'],['completed','partial','cancelled'],true)) {
                sql("UPDATE phonehub_bulk_jobs SET status='cancelled',active_group_id=NULL,
                    completed_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
                    WHERE id=?",[$id]);
                audit('group_bulk_job_cancel','job='.$id.' processed='.$job['processed_count']);
                $job['status']='cancelled';
            }
            $pdo->commit();
            json_response(['ok'=>true]+phonehub_bulk_job_status_data($job));
        } catch(Throwable $e) {
            if($pdo->inTransaction())$pdo->rollBack();
            throw $e;
        }
    }
    throw new RuntimeException('未知分批任务操作');
}
/**
 * Bounded, explicit history cleanup. Core license/device/keys are never
 * eligible for deletion. MySQL table and date-column names are static code,
 * while durations are range checked and passed as bound values.
 */
function phonehub_history_cleanup_targets(): array {
    return [
      'client_logs'=>['label'=>'客户端运行日志','table'=>'phonehub_client_logs','date'=>'created_at','min'=>7,'default'=>30],
      'ai_usage'=>['label'=>'AI 请求统计','table'=>'phonehub_ai_usage','date'=>'created_at','min'=>30,'default'=>180],
      'replacement_events'=>['label'=>'自动换机统计','table'=>'phonehub_computer_replacement_events','date'=>'created_at','min'=>30,'default'=>180],
      'package_downloads'=>['label'=>'操作包下载历史','table'=>'phonehub_package_downloads','date'=>'downloaded_at','min'=>90,'default'=>365],
      'admin_audit'=>['label'=>'管理员操作审计（仅主账号）','table'=>'phonehub_admin_audit','date'=>'created_at','min'=>365,'default'=>730],
      'api_perf'=>['label'=>'接口性能采样','table'=>'phonehub_api_perf_samples','date'=>'created_at','min'=>7,'default'=>30],
      'login_attempts'=>['label'=>'过期客户端登录尝试','table'=>'phonehub_login_attempts','date'=>'attempted_at','min'=>1,'default'=>7],
      'admin_attempts'=>['label'=>'过期后台登录尝试','table'=>'phonehub_admin_attempts','date'=>'attempted_at','min'=>1,'default'=>7],
      'registration_attempts'=>['label'=>'过期注册尝试','table'=>'phonehub_registration_attempts','date'=>'attempted_at','min'=>1,'default'=>7],
      'expired_sessions'=>['label'=>'已过期电脑会话','table'=>'phonehub_sessions','date'=>'expires_at','min'=>1,'default'=>7],
      'handled_feedback'=>['label'=>'已处理反馈','table'=>'phonehub_feedback','date'=>'handled_at','min'=>30,'default'=>90]
    ];
}
/** Read or write a maintenance receipt without changing its storage key. */
function phonehub_cleanup_receipt(string $key,?array $record=null): array {
    if($record!==null){
        sql('INSERT INTO phonehub_ai_settings(setting_key,setting_value) VALUES(?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)',[$key,json_encode($record,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE)]);
        return $record;
    }
    $row=json_decode((string)sql('SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?',[$key])->fetchColumn(),true);
    return is_array($row)?$row:[];
}
/** Persist manual results for the current operator only. */
function phonehub_local_cleanup_record(?array $record=null): array {
    return phonehub_cleanup_receipt('local_cleanup_'.admin_id(),$record);
}
/** One explicit policy-based sweep; bounded per table, no user-supplied SQL or retention. */
function phonehub_history_cleanup_all(): never {
    require_global_admin();
    if(($_POST['confirmed']??'')!=='1')throw new RuntimeException('须先确认一键清理');
    json_response(phonehub_history_cleanup_batch(true));
}
function phonehub_history_cleanup_batch(bool $includeVersions): array {
    require_global_admin();
    $owner=admin_role()==='owner';
    $lock=hash('sha256','phonehub-local-cleanup|'.db()->query('SELECT DATABASE()')->fetchColumn());
    if((int)sql('SELECT GET_LOCK(?,0)',[$lock])->fetchColumn()!==1)throw new RuntimeException('已有本地清理任务执行中');
    try {
    if($includeVersions)phonehub_local_cleanup_record(['state'=>'running','time'=>time()]);
    $results=[];$removed=0;$remaining=0;$errors=0;$now=time();
    foreach(phonehub_history_cleanup_targets() as $kind=>$policy){
        if($kind==='admin_audit'&&!$owner)continue;
        $days=$policy['default'];$table=$policy['table'];$date=$policy['date'];
        $cutoff=gmdate('Y-m-d H:i:s',$now-$days*86400);
        $row=['kind'=>$kind,'label'=>$policy['label'],'days'=>$days,'removed'=>0,'remaining'=>0];
        try{
            // Predicate is evaluated by DELETE under row locks. Reopened
            // feedback and sessions that are no longer expired are excluded.
            $row['removed']=sql("DELETE FROM $table WHERE $date < ? ORDER BY $date ASC,id ASC LIMIT 500",[$cutoff])->rowCount();
            if($row['removed']===500)
                $row['remaining']=(int)sql("SELECT COUNT(*) FROM $table WHERE $date < ?",[$cutoff])->fetchColumn();
            if($row['removed'])audit('history_cleanup',"$kind days=$days removed=".$row['removed'].' batch=all');
        }catch(Throwable $e){
            $row['error']='清理或核对失败，请检查运行日志';
            $errors++;error_log('PhoneHub history sweep '.$kind.': '.get_class($e));
        }
        $removed+=$row['removed'];$remaining+=$row['remaining'];$results[]=$row;
    }
    $versions=null;
    if($owner&&$includeVersions){
        try{
            require_once APP_ROOT.'/app/release_admin.php';
            $plan=release_cleanup_plan('all');
            $versions=$plan['candidates']?release_cleanup_apply('all',$plan['snapshot']):
                ['packages_deleted'=>0,'core_deleted'=>0,'remaining'=>0,'file_cleanup_pending'=>0];
            $versions['protected']=$plan['protected'];
            if(!empty($versions['file_cleanup_pending']))$errors++;
        }catch(Throwable $e){
            $versions=['error'=>'旧版本清理或核对失败，请检查版本管理'];
            $errors++;error_log('PhoneHub version sweep: '.get_class($e));
        }
    }
    $result=['ok'=>true,'removed'=>$removed,'remaining'=>$remaining,'errors'=>$errors,'results'=>$results,
        'versions'=>$versions,'message'=>'已清理历史记录 '.$removed.' 条'];
    if($includeVersions)phonehub_local_cleanup_record(['state'=>$errors?'partial':(($remaining||!empty($versions['remaining']))?'remaining':'complete'),'time'=>time(),'result'=>$result]);
    } finally {sql('SELECT RELEASE_LOCK(?)',[$lock]);}
    return $result;
}
/** Owner-configured local cron policy, disabled by default. No remote or version deletion. */
function phonehub_cleanup_schedule(?bool $enabled=null): bool {
    $key='local_cleanup_schedule';
    if($enabled!==null){
        require_owner();
        sql('INSERT INTO phonehub_ai_settings(setting_key,setting_value) VALUES(?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)',[$key,$enabled?'1':'0']);
        audit('history_cleanup_schedule',$enabled?'enabled':'disabled');
        return $enabled;
    }
    return (string)sql('SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?',[$key])->fetchColumn()==='1';
}
/** Separate scheduled-run receipt: manual cleanup must not overwrite it. */
function phonehub_cleanup_cron_record(?array $record=null): array {
    return phonehub_cleanup_receipt('local_cleanup_cron_result',$record);
}
function phonehub_cleanup_cron(): int {
    if(PHP_SAPI!=='cli')throw new LogicException('CLI only');
    if(!installed()||!phonehub_cleanup_schedule())return 0;
    $owners=sql("SELECT id,auth_version FROM phonehub_admins WHERE role='owner' AND enabled=1 LIMIT 2")->fetchAll();
    if(count($owners)!==1)throw new RuntimeException('Cannot establish maintenance owner');
    // This context exists only in the local CLI process; never create a web login.
    if(session_status()===PHP_SESSION_ACTIVE)session_abort();
    $_SESSION=['admin_id'=>(int)$owners[0]['id'],'auth_version'=>(int)$owners[0]['auth_version']];
    require_owner();
    $lock=hash('sha256','phonehub-cleanup-cron|'.db()->query('SELECT DATABASE()')->fetchColumn());
    if((int)sql('SELECT GET_LOCK(?,0)',[$lock])->fetchColumn()!==1)return 0;
    try{
        if(!phonehub_cleanup_schedule())return 0;
        $key='local_cleanup_cron_day';
        $day=gmdate('Y-m-d');
        if((string)sql('SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?',[$key])->fetchColumn()===$day)return 0;
        // Record the attempted day before destructive work; never blindly retry
        // an interrupted or ambiguous batch on the same day.
        sql('INSERT INTO phonehub_ai_settings(setting_key,setting_value) VALUES(?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)',[$key,$day]);
        $receipt=['state'=>'running','time'=>time(),'removed'=>0,'batches'=>0,'remaining'=>0];
        phonehub_cleanup_cron_record($receipt);
        try {
            for($i=0;$i<20;$i++){
                if(!phonehub_cleanup_schedule()){$receipt['state']='paused';break;}
                $result=phonehub_history_cleanup_batch(false);
                $receipt['batches']++;
                $receipt['removed']+=(int)$result['removed'];
                $receipt['remaining']=(int)$result['remaining'];
                if($result['errors']){$receipt['state']='partial';break;}
                if(!$receipt['remaining']){$receipt['state']='complete';break;}
                if(!$result['removed']){$receipt['state']='remaining';break;}
                phonehub_cleanup_cron_record($receipt);
            }
            if($receipt['state']==='running')$receipt['state']='remaining';
            phonehub_cleanup_cron_record($receipt);
            return in_array($receipt['state'],['partial','remaining'],true)?1:0;
        } catch(Throwable $e){
            $receipt['state']='failed';
            phonehub_cleanup_cron_record($receipt);
            throw $e;
        }
    } finally {sql('SELECT RELEASE_LOCK(?)',[$lock]);$_SESSION=[];}
}
function phonehub_history_cleanup_action(string $action): never {
    require_global_admin();
    $targets=phonehub_history_cleanup_targets();
    $kind=(string)($_POST['kind']??'');
    if (!isset($targets[$kind])) throw new RuntimeException('历史记录类型无效');
    if ($kind==='admin_audit') require_owner();
    $days=filter_var($_POST['days']??null,FILTER_VALIDATE_INT);
    $policy=$targets[$kind];
    if ($days===false || $days===null || $days<$policy['min'] || $days>3650)
        throw new RuntimeException('保留天数不符合该类型的安全下限（'.$policy['min'].'–3650 天）');
    $created=time();
    $cutoff=gmdate('Y-m-d H:i:s',$created-$days*86400);
    $table=$policy['table'];$date=$policy['date'];
    if ($kind==='handled_feedback') phonehub_handled_feedback_cleanup($action,$days,$created,$cutoff);
    if ($action==='history_cleanup_preview') {
        $count=(int)sql("SELECT COUNT(*) FROM $table WHERE $date < ?",[$cutoff])->fetchColumn();
        $secret=hash_hmac('sha256',"$kind|$days|$cutoff|$count|$created",csrf());
        json_response(['ok'=>true,'kind'=>$kind,'label'=>$policy['label'],'days'=>$days,
            'eligible'=>$count,'batch_limit'=>500,'preview_at'=>$created,'preview_count'=>$count,
            'preview_token'=>$secret,
            'message'=>'仅预览，不会删除任何记录']);
    }
    if ($action==='history_cleanup_apply') {
        $issued=filter_var($_POST['preview_at']??null,FILTER_VALIDATE_INT);
        $count=filter_var($_POST['preview_count']??null,FILTER_VALIDATE_INT);
        $token=(string)($_POST['preview_token']??'');
        if (!is_int($issued) || $issued>time()+30 || $issued<time()-300 ||
            !is_int($count) || $count<0 || !preg_match('/^[a-f0-9]{64}$/D',$token))
            throw new RuntimeException('历史清理预览已失效，请重新预览');
        // Reconstruct the same UTC cutoff from the verified snapshot time.
        $confirmedCutoff=gmdate('Y-m-d H:i:s',$issued-$days*86400);
        $expected=hash_hmac('sha256',"$kind|$days|$confirmedCutoff|$count|$issued",csrf());
        if (!hash_equals($expected,$token)) throw new RuntimeException('历史清理预览校验失败');
        $current=(int)sql("SELECT COUNT(*) FROM $table WHERE $date < ?",[$confirmedCutoff])->fetchColumn();
        if ($current!==$count) throw new RuntimeException('待清理数量已变化，请重新预览');
        // This deliberately processes 500 rows per confirmed action rather
        // than a table-wide DELETE that can lock production for a long time.
        $removed=$current>0 ? sql("DELETE FROM $table WHERE $date < ? ORDER BY $date ASC,id ASC LIMIT 500",
            [$confirmedCutoff])->rowCount() : 0;
        audit('history_cleanup',"$kind days=$days removed=$removed");
        json_response(['ok'=>true,'removed'=>$removed,'remaining'=>max(0,$current-$removed),
            'message'=>'本次清理 '.$removed.' 条；剩余约 '.max(0,$current-$removed).' 条，请重新预览后再清理']);
    }
    throw new RuntimeException('未知历史清理操作');
}
/** The preview token binds the exact batch and handled timestamps. */
function phonehub_handled_feedback_cleanup(string $action,int $days,int $created,string $cutoff): never {
    if ($action==='history_cleanup_preview') {
        $count=(int)sql('SELECT COUNT(*) FROM phonehub_feedback WHERE handled_at<?',[$cutoff])->fetchColumn();
        $rows=sql('SELECT id,handled_at FROM phonehub_feedback WHERE handled_at<? ORDER BY handled_at,id LIMIT 500',[$cutoff])->fetchAll();
        $token=hash_hmac('sha256',json_encode([$days,$cutoff,$created,$count,$rows],JSON_THROW_ON_ERROR),csrf());
        json_response(['ok'=>true,'kind'=>'handled_feedback','label'=>'已处理反馈','days'=>$days,'eligible'=>$count,'batch_limit'=>500,
            'preview_at'=>$created,'preview_count'=>$count,'preview_token'=>$token,'message'=>'仅预览已处理反馈，不会删除记录']);
    }
    if ($action!=='history_cleanup_apply') throw new RuntimeException('未知清理操作');
    $issued=filter_var($_POST['preview_at']??null,FILTER_VALIDATE_INT);
    $count=filter_var($_POST['preview_count']??null,FILTER_VALIDATE_INT);
    $token=$_POST['preview_token']??null;
    if (!is_int($issued) || $issued>time()+30 || $issued<time()-300 || !is_int($count) || $count<0 ||
        !is_string($token) || !preg_match('/^[a-f0-9]{64}$/D',$token))
        throw new RuntimeException('反馈清理预览已失效，请重新预览');
    $cutoff=gmdate('Y-m-d H:i:s',$issued-$days*86400);
    $pdo=db();$pdo->beginTransaction();
    try {
        $rows=sql('SELECT id,handled_at FROM phonehub_feedback WHERE handled_at<? ORDER BY handled_at,id LIMIT 500 FOR UPDATE',[$cutoff])->fetchAll();
        $current=(int)sql('SELECT COUNT(*) FROM phonehub_feedback WHERE handled_at<?',[$cutoff])->fetchColumn();
        $expected=hash_hmac('sha256',json_encode([$days,$cutoff,$issued,$current,$rows],JSON_THROW_ON_ERROR),csrf());
        if ($current!==$count || !hash_equals($expected,$token))
            throw new RuntimeException('待清理反馈已变化，请重新预览');
        $ids=array_column($rows,'id');$removed=0;
        if($ids) {
            $slots=implode(',',array_fill(0,count($ids),'?'));
            $removed=sql('DELETE FROM phonehub_feedback WHERE id IN ('.$slots.') AND handled_at<?',array_merge($ids,[$cutoff]))->rowCount();
            if($removed!==count($ids)) throw new RuntimeException('反馈状态已变化，请重新预览');
        }
        audit('history_cleanup','handled_feedback days='.$days.' removed='.$removed);
        $pdo->commit();
    } catch(Throwable $e) {if($pdo->inTransaction())$pdo->rollBack();throw $e;}
    json_response(['ok'=>true,'removed'=>$removed,'remaining'=>max(0,$count-$removed),'message'=>'已清理 '.$removed.' 条已处理反馈']);
}
/** Shared task history and controls on group management and system maintenance. */
function phonehub_bulk_job_history_view(): void {
    require_global_admin();
        $jobSql="SELECT j.id,j.group_id,j.actor_name,j.status,j.total_count,
            j.processed_count,j.changed_count,j.conflict_count,j.revoked_sessions,
            j.last_error,j.created_at,g.name AS group_name
            FROM phonehub_bulk_jobs j LEFT JOIN phonehub_groups g ON g.id=j.group_id";
        $owner=admin_role()==='owner';
        $scope=$owner?'':' AND j.actor_id=?';
        $params=$owner?[]:[admin_id()];
        // The unique active_group_id index already separates live jobs from history.
        // Avoid sorting the complete history by a computed active-first expression.
        $jobs=sql($jobSql." WHERE j.active_group_id IS NOT NULL AND j.status IN ('pending','running')".$scope." ORDER BY j.id DESC LIMIT 12",$params)->fetchAll();
        $remaining=12-count($jobs);
        if($remaining>0){
            $recent=sql($jobSql." WHERE j.status NOT IN ('pending','running')".$scope." ORDER BY j.id DESC LIMIT ".$remaining,$params)->fetchAll();
            $jobs=array_merge($jobs,$recent);
        }
        $jobStates=['pending'=>'等待执行','running'=>'进行中（可恢复）',
            'completed'=>'全部完成','partial'=>'完成（存在冲突）','cancelled'=>'已取消'];
        ?>
        <section class="card" id="bulk-job-history">
          <div class="card-head"><h2>分批任务</h2><span class="count">待处理优先 · 最多 12 条</span></div>
          <p class="footnote">每批处理最多 40 位客户；暂停保留已完成进度，取消不回滚。</p>
          <details class="help-details" data-refresh-key="bulk-recovery-help"><summary>恢复与冲突规则</summary><p>同一分组只能运行一个任务；冲突客户会跳过，需重新预览。已完成批次不会重复执行，也不会因取消而自动回滚。</p></details>
          <div class="inline-form"><p id="bulk-job-live" class="muted" role="status" aria-live="polite"></p><button type="button" class="btn" data-action="bulk-job-pause" hidden>暂停执行</button></div>
          <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>任务 / 分组</th><th>创建人</th><th>处理进度</th><th>状态</th><th>操作</th></tr></thead><tbody>
          <?php foreach($jobs as $job):
            $finished=(int)$job['processed_count']+(int)$job['conflict_count'];
            $active=in_array($job['status'],['pending','running'],true); ?>
            <tr><td>#<?=(int)$job['id']?> · <?=h($job['group_name']??('已删除分组 #'.$job['group_id']))?>
              <small class="muted"><?=h(utc_to_cn($job['created_at']))?></small></td>
              <td><?=h($job['actor_name'])?></td>
              <td><?=$finished?> / <?=(int)$job['total_count']?>（实际变化 <?=(int)$job['changed_count']?>，冲突 <?=(int)$job['conflict_count']?>，撤销会话 <?=(int)$job['revoked_sessions']?>）</td>
              <td><?=h($jobStates[$job['status']]??$job['status'])?>
              <?php if($job['last_error']!==''): ?><div class="muted"><?=h($job['last_error'])?></div><?php endif ?></td>
              <td><?php if($active): ?>
                <button type="button" class="small-link" data-action="bulk-job-resume" data-job-id="<?=(int)$job['id']?>">继续执行</button>
                <button type="button" class="small-link" data-action="bulk-job-cancel" data-job-id="<?=(int)$job['id']?>">取消任务</button>
              <?php elseif($job['status']==='partial'): ?><span class="muted">冲突客户需重新预览</span>
              <?php else: ?><span class="muted">—</span><?php endif ?></td></tr>
          <?php endforeach ?>
          <?php if(!$jobs): ?><tr><td colspan="5">暂无分批任务</td></tr><?php endif ?>
          </tbody></table></div>
        </section>
    <?php
}
function phonehub_cleanup_cron_text(array $receipt): string {
    $text=match($receipt['state']??''){
        'running'=>'结果未核实','complete'=>'已完成','remaining'=>'尚有剩余',
        'partial'=>'部分失败','paused'=>'已暂停','failed'=>'执行失败',default=>'尚无执行回执'
    };
    if(!empty($receipt['time'])){
        $text.=' · '.utc_to_cn(gmdate('Y-m-d H:i:s',(int)$receipt['time']));
        $text.=' · 清理 '.(int)($receipt['removed']??0).' 条 / '.(int)($receipt['batches']??0).' 批';
        if(!empty($receipt['remaining']))$text.=' · 剩余 '.(int)$receipt['remaining'].' 条';
    }
    return $text;
}
/** Read once for the current maintenance page; never reuse across requests or operators. */
function phonehub_maintenance_cleanup_snapshot(): array {
    require_global_admin();
    $owner=admin_role()==='owner';
    $manualKey='local_cleanup_'.admin_id();
    $keys=$owner?[$manualKey,'local_cleanup_schedule','local_cleanup_cron_result']:[$manualKey];
    $slots=implode(',',array_fill(0,count($keys),'?'));
    $values=sql('SELECT setting_key,setting_value FROM phonehub_ai_settings WHERE setting_key IN ('.$slots.')',$keys)->fetchAll(PDO::FETCH_KEY_PAIR);
    $decode=static function($value): array {
        $row=json_decode((string)$value,true);
        return is_array($row)?$row:[];
    };
    return ['manual'=>$decode($values[$manualKey]??''),'scheduled'=>$owner&&($values['local_cleanup_schedule']??'')==='1',
        'cron'=>$owner?$decode($values['local_cleanup_cron_result']??''):[]];
}
/** Read-only summary; no background dispatch or network calls. */
function phonehub_maintenance_task_view(?array $cleanup=null): void {
    require_global_admin();
    $owner=admin_role()==='owner';
    $scope=$owner?'':' AND actor_id=?';
    $params=$owner?[]:[admin_id()];
    $bulk=(int)sql("SELECT COUNT(*) FROM phonehub_bulk_jobs WHERE active_group_id IS NOT NULL AND status IN ('pending','running')".$scope,$params)->fetchColumn();
    $releases=(int)sql("SELECT COUNT(*) FROM phonehub_automation_releases WHERE status='prepared'")->fetchColumn();
    $cleanup=$cleanup??phonehub_maintenance_cleanup_snapshot();
    $last=$cleanup['manual'];
    $localState=match($last['state']??''){
        'running'=>'结果未核实','remaining'=>'尚有剩余','partial'=>'部分失败','complete'=>'已完成',default=>'暂无记录'
    };
    $rows=[
        ['批量授权任务',$bulk.' 个待处理','#bulk-job-history'],
        ['发布任务',$releases.' 个待发布','?view=releases#automation-release-tasks'],
        ['本地清理',$localState,'#maintenance-history']
    ];
    if($owner){
        $cronText=($cleanup['scheduled']?'已启用':'已关闭').' · '.phonehub_cleanup_cron_text($cleanup['cron']);
        $rows[]=['定时清理',$cronText,'#maintenance-history'];
        $job=gh_maint_read_job();
        $remoteState=match($job['state']??''){
            'pending'=>'执行中','ready'=>'预览就绪','blocked'=>'依赖保护','success'=>'已完成','unverified'=>'结果未核实','failed'=>'任务失败',default=>'暂无任务'
        };
        $rows[]=['GitHub 清理',$remoteState,'#github-maintenance'];
    }
    ?>
    <section class="card" id="maintenance-tasks">
      <div class="card-head"><h2>任务中心</h2><a class="small-link" href="?view=update#maintenance-tasks">刷新状态</a></div>
      <div class="table-scroll" tabindex="0" role="region" aria-label="任务状态"><table><thead><tr><th>任务</th><th>状态</th><th>操作</th></tr></thead><tbody>
      <?php foreach($rows as [$label,$status,$href]): ?>
      <tr><td><?=h($label)?></td><td<?=($href==='#github-maintenance'?' data-github-summary-status aria-live="polite"':'' )?>><?=h($status)?></td><td><a class="small-link" href="<?=h($href)?>">查看</a></td></tr>
      <?php endforeach ?>
      </tbody></table></div>
    </section>
    <?php
    phonehub_bulk_job_history_view();
}
function history_cleanup_admin_view(?array $cleanup=null): void {
    require_global_admin();
    $targets=phonehub_history_cleanup_targets();
    $owner=admin_role()==='owner';
    $githubReady=$owner&&function_exists('gh_maint_setting')&&gh_maint_setting('github_cleanup_ciphertext')!=='';
    $githubPending=$githubReady&&(gh_maint_read_job()['state']??'')==='pending';
    $cleanup=$cleanup??phonehub_maintenance_cleanup_snapshot();
    $lastCleanup=$cleanup['manual'];
    $lastResult=$lastCleanup['result']??[];
    $lastState=$lastCleanup['state']??'';
    $lastText='';
    if($lastState==='running')$lastText='上一批清理结果未核实；可再次扫描并清理剩余资源。';
    elseif($lastResult){
        $lastText='上次确认批次（'.utc_to_cn(gmdate('Y-m-d H:i:s',(int)$lastCleanup['time'])).'）';
        $lastText.='：历史记录 '.(int)$lastResult['removed'].' 条';
        if(is_array($lastResult['versions']??null)&&$owner)$lastText.='，旧版本 '.((int)($lastResult['versions']['packages_deleted']??0)+(int)($lastResult['versions']['core_deleted']??0)).' 个';
        if($lastState==='remaining')$lastText.='；尚有剩余，可一键继续';
        elseif($lastState==='partial')$lastText.='；存在未核实或失败项目';
    }
    ?>
    <div class="card" id="maintenance-history">
      <div class="card-head"><h2>历史记录清理</h2><button type="button" class="btn primary" data-action="history-cleanup-all" data-include-versions="<?=$owner?'1':'0'?>" data-include-github="<?=$githubReady?'1':'0'?>" <?=$githubPending?'disabled':''?>><?=$githubReady?'一键清理全部':'一键清理'?></button></div>
      <p class="muted">按各类记录默认保留期限批量清理<?=$owner?'，同时清理符合规则的旧操作包及核心版本':''?><?=$githubReady?'，并提交 GitHub 资源清理':''?>。</p>
      <div id="history-cleanup-result" class="history-cleanup-result" role="status" aria-live="polite"><?=h($lastText)?></div>
      <?php if($owner): ?>
      <details class="help-details" data-refresh-key="history-cleanup-schedule"><summary>定时清理</summary>
        <p class="muted"><?=h(phonehub_cleanup_cron_text($cleanup['cron']))?></p>
        <form class="inline-form" data-ajax="history_cleanup_schedule">
          <input type="hidden" name="action" value="history_cleanup_schedule">
          <label class="check-row"><input type="checkbox" name="enabled" <?=$cleanup['scheduled']?'checked':''?>>允许每天自动清理历史记录</label>
          <button class="btn" type="submit">保存</button>
        </form>
        <p class="muted">需在服务器计划任务中每日执行 <code>php <?=h(APP_ROOT.'/index.php')?> --maintenance-cron</code>。仅清理历史记录，不自动删除 GitHub 或版本文件。</p>
      </details>
      <?php endif ?>
      <details class="help-details" data-refresh-key="history-cleanup-policy"><summary>默认保留期限</summary>
        <dl class="maintenance-diagnostic-list"><?php foreach($targets as $key=>$config): if($key==='admin_audit'&&!$owner)continue; ?><div><dt><?=h($config['label'])?></dt><dd><?=(int)$config['default']?> 天</dd></div><?php endforeach ?></dl>
      </details>
      <details class="help-details" data-refresh-key="history-cleanup-custom"><summary>按类型自定义清理</summary>
      <details class="help-details" data-refresh-key="history-cleanup-help"><summary>清理范围</summary><p>仅清理所选历史记录，不删除授权、设备或密钥。</p></details>
      <form data-ajax="history_cleanup_apply">
        <input type="hidden" name="action" value="history_cleanup_apply">
        <div class="maintenance-cleanup-grid">
          <div class="field"><label for="history-cleanup-kind">记录类型</label><select name="kind" id="history-cleanup-kind">
            <?php foreach($targets as $key=>$config): if ($key==='admin_audit' && !$owner) continue; ?>
            <option value="<?=h($key)?>" data-default="<?=(int)$config['default']?>" data-min="<?=(int)$config['min']?>"><?=h($config['label'])?>（至少保留 <?=(int)$config['min']?> 天）</option>
            <?php endforeach ?>
          </select></div>
          <div class="field"><label for="history-cleanup-days">保留天数</label><input name="days" id="history-cleanup-days" type="number" min="7" max="3650" value="30" required></div>
          <button type="submit" class="btn">预览并确认清理</button>
        </div>
        <?php if($owner): ?><p class="footnote">管理员审计至少保留一年。</p><?php endif ?>
      </form>
      <?php if($owner): ?>
      <form class="inline-form" data-ajax="release_cleanup_apply">
        <input type="hidden" name="action" value="release_cleanup_apply">
        <select name="scope" aria-label="清理范围"><option value="all">操作包 + 核心</option><option value="packages">仅操作包</option><option value="core">仅核心 ZIP</option></select>
        <button class="btn" type="submit">预览旧版本</button>
      </form>
      <?php endif ?>
      </details>
    </div>
    <?php
}
function feature_action(string $action): never {
    phonehub_require_action($action);
    if($action==='history_cleanup_all')phonehub_history_cleanup_all();
    if($action==='history_cleanup_schedule'){
        require_owner();
        $enabled=phonehub_cleanup_schedule(isset($_POST['enabled']));
        json_response(['ok'=>true,'message'=>$enabled?'已允许定时清理；需要服务器配置计划任务':'已关闭定时清理']);
    }
    if (in_array($action,['history_cleanup_preview','history_cleanup_apply'],true))
        phonehub_history_cleanup_action($action);
    if(in_array($action,['group_bulk_job_status','group_bulk_job_step','group_bulk_job_cancel'],true))
        phonehub_bulk_job_action($action);
    $id=(int)($_POST['id'] ?? 0);
    if (in_array($action,['announcement_save','announcement_toggle','announcement_delete','feedback_handle','feedback_reopen','feedback_delete'],true))
        phonehub_communications_action($action,$id);
    if ($action==='admin_create') {
        require_owner();
        $name=trim((string)($_POST['username'] ?? ''));validate_user($name);
        $role=(string)($_POST['role']??'admin');
        if (!in_array($role,['global','admin'],true)) throw new RuntimeException('管理员角色无效');
        $password=random_password();
        sql('INSERT INTO phonehub_admins(username,password_hash,role,enabled) VALUES(?,?,?,1)',
            [$name,password_hash_safe($password),$role]);
        audit('admin_create',$name);
        json_response(['ok'=>true,'message'=>'管理员已创建','password'=>$password,'username'=>$name]);
    }
    if ($action==='admin_role_change') {
        require_owner();
        $role=(string)($_POST['role']??'');
        if (!in_array($role,['global','admin'],true)) throw new RuntimeException('目标管理员角色无效');
        $target=sql('SELECT id,username,role FROM phonehub_admins WHERE id=?',[$id])->fetch();
        if (!$target || $target['role']==='owner' || $id===admin_id())
            throw new PhoneHubPermissionException('受保护的主账号不允许更改角色');
        if (!in_array($target['role'],['global','admin','viewer'],true))
            throw new RuntimeException('此管理员角色不支持转换');
        sql("UPDATE phonehub_admins SET role=?,auth_version=auth_version+1 WHERE id=? AND role IN ('global','admin','viewer')",[$role,$id]);
        audit('admin_role_change',(string)$target['username'].' '.$target['role'].' -> '.$role);
        json_response(['ok'=>true,'message'=>'管理员角色已更新，相关登录会话将失效']);
    }
    if (in_array($action,['admin_toggle','admin_reset','admin_delete'],true)) {
        require_owner();
        $target=sql('SELECT id,username,role,enabled FROM phonehub_admins WHERE id=?',[$id])->fetch();
        if (!$target || !in_array($target['role'],['global','admin','viewer'],true) || (int)$target['id']===admin_id())
            throw new RuntimeException('主管理员受到保护，禁止修改、重置或删除');
        if ($action==='admin_toggle') {
            $next=(int)$target['enabled'] ? 0 : 1;
            sql("UPDATE phonehub_admins SET enabled=?,auth_version=auth_version+1 WHERE id=? AND role IN ('global','admin','viewer')",[$next,$id]);
            audit('admin_toggle',(string)$target['username']);
            json_response(['ok'=>true,'message'=>$next?'管理员已启用':'管理员已停用']);
        }
        if ($action==='admin_reset') {
            $password=random_password();
            sql("UPDATE phonehub_admins SET password_hash=?,auth_version=auth_version+1 WHERE id=? AND role IN ('global','admin','viewer')",
                [password_hash_safe($password),$id]);
            audit('admin_reset',(string)$target['username']);
            json_response(['ok'=>true,'message'=>'管理员密码已重置','username'=>$target['username'],'password'=>$password]);
        }
        sql("DELETE FROM phonehub_admins WHERE id=? AND role IN ('global','admin','viewer')",[$id]);
        audit('admin_delete',(string)$target['username']);
        json_response(['ok'=>true,'message'=>'管理员已删除']);
    }
    if ($action==='owner_password') {
        require_owner();
        $old=(string)($_POST['old_password']??'');
        $new=(string)($_POST['new_password']??'');
        $hash=sql('SELECT password_hash FROM phonehub_admins WHERE id=?',[admin_id()])->fetchColumn();
        if (!$hash || !password_verify($old,(string)$hash)) throw new RuntimeException('当前密码错误');
        $newHash=password_hash_safe($new);
        sql('UPDATE phonehub_admins SET password_hash=?,auth_version=auth_version+1 WHERE id=? AND role=?',[$newHash,admin_id(),'owner']);
        $_SESSION['auth_version']=(int)sql('SELECT auth_version FROM phonehub_admins WHERE id=?',[admin_id()])->fetchColumn();
        audit('owner_password','self');
        json_response(['ok'=>true,'message'=>'主管理员密码已修改']);
    }
    if (in_array($action,['group_bulk','group_bulk_preview'],true)) {
        $group=(int)($_POST['group_id']??0);
        if ($group<1 || !(int)sql('SELECT COUNT(*) FROM phonehub_groups WHERE id=?',[$group])->fetchColumn())
            throw new RuntimeException('请选择有效分组');
        $fields=[];
        $allowed=['device_limit','mobile_limit','enabled','license_until','entitlements'];
        foreach($allowed as $f) if(isset($_POST['apply_'.$f])) $fields[]=$f;
        if (!$fields) throw new RuntimeException('请至少勾选一项需要批量修改的配置');
        $targets=[];
        foreach($fields as $f) {
            if ($f==='device_limit' || $f==='mobile_limit') {
                $v=filter_var($_POST[$f]??null,FILTER_VALIDATE_INT);
                if ($v===false || $v<($f==='device_limit'?1:0) || $v>($f==='device_limit'?100:1000))
                    throw new RuntimeException('设备名额无效');
                $targets[$f]=$v;
            } elseif ($f==='enabled') {
                $v=(string)($_POST['enabled']??'');
                if (!in_array($v,['0','1'],true)) throw new RuntimeException('账号状态无效');
                $targets[$f]=(int)$v;
            } elseif ($f==='license_until') {
                $until=input_to_utc(trim((string)($_POST['license_until']??'')));
                $targets[$f]=$until;
            } elseif ($f==='entitlements') {
                $v=(array)($_POST['entitlements']??[]);
                if (array_diff($v,['douyin','xiaohongshu','mcp','skill','mcp-codex','mcp-harness'])) throw new RuntimeException('未知平台或扩展授权');
                if (array_intersect($v,['mcp','skill','mcp-codex','mcp-harness'])) require_global_admin();
                if (array_intersect($v,['mcp-codex','mcp-harness']) && !in_array('mcp',$v,true))
                    throw new RuntimeException('Codex 与 DeepSeek Harness MCP 必须同时授权上级 MCP 权限');
                $v=array_values(array_unique($v));sort($v,SORT_STRING);
                $targets[$f]=$v;
            }
        }
        $labels=['device_limit'=>'电脑名额','mobile_limit'=>'安卓手机名额',
            'enabled'=>'账号状态','license_until'=>'授权期限','entitlements'=>'平台与扩展权限'];
        if ($action==='group_bulk_preview') {
            $ids=sql('SELECT u.id FROM phonehub_users u
              JOIN phonehub_user_meta m ON m.user_id=u.id
              WHERE m.group_id=? ORDER BY u.id',[$group])->fetchAll(PDO::FETCH_COLUMN);
            if (!$ids) throw new RuntimeException('该分组没有客户');
            $before=phonehub_account_history_snapshots($ids);
            $impact=phonehub_bulk_impact($ids,$before,$targets);
            $fieldChanges=[];
            foreach($impact['field_changes'] as $field=>$count)
                $fieldChanges[]=['field'=>$labels[$field],'count'=>$count];
            $samples=[];
            foreach($impact['examples'] as $ex) {
                $displayChanges=[];
                foreach($ex['changes'] as $change) $displayChanges[]=[
                    'field'=>$labels[$change['field']],'before'=>$change['before'],
                    'after'=>$change['after']];
                $samples[]=['username'=>$ex['username'],'changes'=>$displayChanges,
                    'revoke_sessions'=>$ex['revoke_sessions']];
            }
            json_response(['ok'=>true,'members'=>count($ids),
              'fields'=>array_map(static fn($field)=>$labels[$field],$fields),
              'changed'=>$impact['changed'],'field_changes'=>$fieldChanges,'examples'=>$samples,
              'revoke_users'=>$impact['revoke_users'],'revoke_session_count'=>$impact['revoke_sessions'],
              'revoke_sessions'=>$impact['revoke_sessions']>0,
              'snapshot'=>phonehub_bulk_snapshot($ids,$before,$targets)]);
        }
        $preview=(string)($_POST['preview_snapshot']??'');
        if (!preg_match('/^[a-f0-9]{64}$/D',$preview))
            throw new RuntimeException('批量修改需要先在当前页面完成服务端预览');
        // Large groups never take a whole-group write transaction.
        // Persist a per-customer preview baseline, then apply 40 per step.
        $memberCount=(int)sql('SELECT COUNT(*) FROM phonehub_user_meta WHERE group_id=?',[$group])->fetchColumn();
        if($memberCount>100)
            json_response(['ok'=>true]+phonehub_bulk_job_start($group,$targets,$preview));
        if((int)sql('SELECT COUNT(*) FROM phonehub_bulk_jobs WHERE active_group_id=?',[$group])->fetchColumn()>0)
            throw new RuntimeException('该分组有正在执行的分批任务，请先完成或取消，避免操作交叉');
        db()->beginTransaction();
        try {
            $memberIds=sql('SELECT u.id FROM phonehub_users u
              JOIN phonehub_user_meta m ON m.user_id=u.id
              WHERE m.group_id=? ORDER BY u.id FOR UPDATE',[$group])->fetchAll(PDO::FETCH_COLUMN);
            if (!$memberIds) throw new RuntimeException('该分组没有客户');
            $beforeSnapshots=phonehub_account_history_snapshots($memberIds);
            if (!hash_equals($preview,phonehub_bulk_snapshot($memberIds,$beforeSnapshots,$targets)))
                throw new RuntimeException('预览后分组成员或授权配置发生变化，未执行修改；请重新预览确认');
            $impact=phonehub_bulk_impact($memberIds,$beforeSnapshots,$targets);
            phonehub_apply_group_authorization($group,$memberIds,$beforeSnapshots,$targets,$impact);
            audit('group_bulk','group='.$group.' members='.count($memberIds).
                ' changed='.$impact['changed'].' revoked='.$impact['revoke_users'].
                ' fields='.implode(',',$fields));
            db()->commit();
        } catch (Throwable $e) {
            if (db()->inTransaction()) db()->rollBack();
            throw $e;
        }
        json_response(['ok'=>true,'members'=>count($memberIds),'changed'=>$impact['changed'],
            'revoke_users'=>$impact['revoke_users'],'revoke_session_count'=>$impact['revoke_sessions'],
            'message'=>'已检查 '.count($memberIds).' 个客户，实际变更 '.$impact['changed'].
            ' 位；撤销 '.$impact['revoke_users'].' 位客户的受影响电脑会话']);
    }
    if (in_array($action,['device_blacklist_add','device_bulk_revoke'],true)) {
        if (!function_exists('device_admin_action'))
            throw new RuntimeException('设备管理模块缺失；请通过系统更新补齐必要文件');
        device_admin_action($action);
    }
    if ($action==='mobile_add') {
        $user=(int)($_POST['user_id']??0);
        $fingerprint=strtolower(trim((string)($_POST['phone_id']??'')));
        $name=trim((string)($_POST['display_name']??''));
        $model=trim((string)($_POST['phone_model']??''));
        if ($user<1 || !preg_match('/^[a-f0-9]{64}$/D',$fingerprint))
            throw new RuntimeException('请选择客户并输入 64 位手机设备指纹');
        if (utf8_length($name)>120 || preg_match('/[\x00-\x1F]/',$name) ||
            strlen($model)>120 || preg_match('/[\x00-\x1F]/',$model))
            throw new RuntimeException('手机备注或型号格式错误');
        // Obsolete IMEI/SIM-number form fields are ignored. Never call the
        // retired encryption or HMAC helpers or write sensitive identifiers.
        db()->beginTransaction();
        try {
            $u=sql('SELECT u.id,u.enabled,COALESCE(m.mobile_limit,0) AS mobile_limit FROM phonehub_users u LEFT JOIN phonehub_user_meta m ON m.user_id=u.id WHERE u.id=? FOR UPDATE',[$user])->fetch();
            if (!$u || !(int)$u['enabled']) throw new RuntimeException('客户不存在或已停用');
            $existing=sql('SELECT id,enabled,imei_hash,phone_number_hash FROM phonehub_mobile_devices WHERE user_id=? AND phone_id=? FOR UPDATE',[$user,$fingerprint])->fetch();
            if (mobile_blacklist_match(db(),$fingerprint,$existing['imei_hash']??null,$existing['phone_number_hash']??null))
                throw new RuntimeException('该手机指纹已在设备黑名单中');
            $active=(int)sql('SELECT COUNT(*) FROM phonehub_mobile_devices WHERE user_id=? AND enabled=1',[$user])->fetchColumn();
            if ((!$existing || !(int)$existing['enabled']) && $active>=(int)$u['mobile_limit'])
                throw new RuntimeException('已达到客户安卓手机授权上限');
            sql("INSERT INTO phonehub_mobile_devices(user_id,phone_id,display_name,phone_model,enabled,last_seen)
                VALUES(?,?,?,?,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
                display_name=VALUES(display_name),phone_model=COALESCE(NULLIF(VALUES(phone_model),''),phone_model),
                enabled=1,last_seen=UTC_TIMESTAMP()",[$user,$fingerprint,$name,$model]);
            audit('mobile_add','user='.$user.' id='.substr($fingerprint,0,10));
            db()->commit();
        } catch (Throwable $e) {
            if (db()->inTransaction()) db()->rollBack();
            throw $e;
        }
        json_response(['ok'=>true,'message'=>'安卓手机已绑定']);
    }
    if ($action==='mobile_blacklist') {
        if ($id<1) throw new RuntimeException('手机记录无效');
        $reason=trim((string)($_POST['reason']??'管理员手动拉黑'));
        if (utf8_length($reason)>255) throw new RuntimeException('拉黑原因不能超过 255 字');
        db()->beginTransaction();
        try {
            $record=sql('SELECT id,phone_id FROM phonehub_mobile_devices WHERE id=? FOR UPDATE',[$id])->fetch();
            if (!$record) throw new RuntimeException('绑定记录不存在');
            device_insert_blacklist(db(),'phone_id',(string)$record['phone_id'],$reason,admin_id());
            sql('UPDATE phonehub_mobile_devices SET enabled=0 WHERE phone_id=?',[(string)$record['phone_id']]);
            audit('mobile_blacklist','record='.$id.' phone_id');
            db()->commit();
        } catch(Throwable $e) {
            if(db()->inTransaction()) db()->rollBack();
            throw $e;
        }
        json_response(['ok'=>true,'message'=>'手机指纹已拉黑，匹配绑定已停用']);
    }
    if ($action==='mobile_unblacklist') {
        if ($id<1) throw new RuntimeException('黑名单记录无效');
        $record=sql("SELECT id,identifier_type,identifier_hash FROM phonehub_mobile_blacklist WHERE id=? AND enabled=1 AND identifier_type IN ('computer_id','phone_id')",[$id])->fetch();
        if (!$record) throw new RuntimeException('黑名单记录不存在或已解除');
        sql('UPDATE phonehub_mobile_blacklist SET enabled=0 WHERE id=?',[$id]);
        audit('mobile_unblacklist',$record['identifier_type'].'='.substr($record['identifier_hash'],0,12));
        json_response(['ok'=>true,'message'=>'已解除该条黑名单；设备绑定不会自动恢复']);
    }
    if ($action==='cloud_features_save') {
        require_global_admin();
        $values=[
            'mcp_enabled'=>isset($_POST['mcp_enabled'])?'1':'0',
            'mcp_codex_enabled'=>isset($_POST['mcp_codex_enabled'])?'1':'0',
            'mcp_harness_enabled'=>isset($_POST['mcp_harness_enabled'])?'1':'0',
            'skill_enabled'=>isset($_POST['skill_enabled'])?'1':'0'
        ];
        $params=[];
        foreach($values as $key=>$value)array_push($params,$key,$value);
        sql('INSERT INTO phonehub_feature_settings(setting_key,setting_value) VALUES '.implode(',',array_fill(0,count($values),'(?,?)')).' ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)',$params);
        audit('cloud_features_save','mcp='.$values['mcp_enabled'].', codex='.$values['mcp_codex_enabled'].', harness='.$values['mcp_harness_enabled'].', skill='.$values['skill_enabled']);
        json_response(['ok'=>true,'message'=>'客户端扩展总开关已保存']);
    }
    if ($action==='mobile_revoke') {
        if ($id<1) throw new RuntimeException('手机记录无效');
        db()->beginTransaction();
        $record=sql('SELECT user_id FROM phonehub_mobile_devices WHERE id=?',[$id])->fetch();
        if(!$record)throw new RuntimeException('绑定记录不存在');
        sql('SELECT id FROM phonehub_users WHERE id=? FOR UPDATE',[(int)$record['user_id']])->fetch();
        sql('UPDATE phonehub_mobile_devices SET enabled=0 WHERE id=?',[$id]);
        audit('mobile_revoke',(string)$id);
        db()->commit();
        json_response(['ok'=>true,'message'=>'该手机绑定已撤销']);
    }
    throw new RuntimeException('未知管理操作');
}

/**
 * In-admin read-only performance telemetry. Approximate percentiles over the
 * latest at most 3000 sampled requests from the past 7 days, no identities.
 */
function phonehub_performance_view(): void {
    require_global_admin();
    $rows=sql("SELECT action,http_status,total_ms,db_ms,query_count,created_at
        FROM phonehub_api_perf_samples
        WHERE created_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 7 DAY)
        ORDER BY id DESC LIMIT 3000")->fetchAll();
    $stats=[];$days=[];
    foreach ($rows as $sample) {
        $action=(string)$sample['action'];
        if (!isset($stats[$action])) $stats[$action]=['count'=>0,'failed'=>0,'latency'=>[],'db'=>[],'queries'=>0];
        $stats[$action]['count']++;
        if ((int)$sample['http_status']>=400) $stats[$action]['failed']++;
        $stats[$action]['latency'][]=(int)$sample['total_ms'];
        $stats[$action]['db'][]=(int)$sample['db_ms'];
        $stats[$action]['queries']+=(int)$sample['query_count'];
        $day=substr((string)$sample['created_at'],0,10);
        if (!isset($days[$day]))$days[$day]=['count'=>0,'errors'=>0];
        $days[$day]['count']++;
        if ((int)$sample['http_status']>=400)$days[$day]['errors']++;
    }
    ksort($stats);ksort($days);
    $percentile=static function(array $values,float $p): int {
        if (!$values)return 0;
        sort($values,SORT_NUMERIC);
        return $values[max(0,min(count($values)-1,(int)ceil(count($values)*$p)-1))];
    };
    $sampleCount=count($rows);
    // Two observations are not a stable tail estimate. This is a display
    // threshold, not a statistical guarantee even above 40 samples.
    $minTailSamples=40;
    $formatTail=static fn(array $values): string=>count($values)>=$minTailSamples?$percentile($values,0.95).' ms':'样本不足';
    $failed=count(array_filter($rows,static fn(array $row)=>(int)$row['http_status']>=400));
    ?>
    <div class="page-title"><div><h1>接口性能监控</h1></div></div>
    <div class="device-summary">
      <div class="device-summary-card"><span>近 7 天已加载采样</span><strong><?=$sampleCount?></strong><small>只展示最近最多 3000 条</small></div>
      <div class="device-summary-card"><span>采样中 4xx/5xx 比例</span><strong><?=$sampleCount?number_format($failed/$sampleCount*100,1).'%' : '—'?></strong><small>非全量请求成功率</small></div>
      <div class="device-summary-card"><span>PHP 总耗时 P95</span><strong><?=$sampleCount?$formatTail(array_column($rows,'total_ms')):'—'?></strong><small>混合接口；不含 DNS、TLS、代理与客户端初始化</small></div>
    </div>
    <div class="card"><div class="card-head"><h2>登录与授权接口性能</h2><span class="count">最近 7 天，最多 3000 条</span></div>
      <details class="help-details" data-refresh-key="perf-help"><summary>采样说明</summary><p class="muted">PHP-FPM 环境变量 <code>PHONEHUB_PERF_SAMPLE_PERCENT=10</code> 启用采样；默认关闭。后台不修改配置。SQL 次数和数据库耗时仅统计受计时的查询，不含所有数据库调用。</p></details>
      <?php if(!$sampleCount): ?><p class="footnote">暂无采样数据</p><?php endif ?>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>接口</th><th>采样数</th><th>4xx/5xx</th><th>PHP P50</th><th>PHP P95</th><th>数据库 P95</th><th>平均 SQL 次数</th></tr></thead><tbody>
        <?php foreach($stats as $action=>$entry): ?>
        <tr><td><?=h($action)?></td><td><?=(int)$entry['count']?></td><td><?=(int)$entry['failed']?></td>
          <td><?=$percentile($entry['latency'],0.50)?> ms</td><td><?=$formatTail($entry['latency'])?></td>
          <td><?=$formatTail($entry['db'])?></td>
          <td><?=number_format($entry['queries']/max(1,$entry['count']),1)?></td></tr>
        <?php endforeach ?>
      </tbody></table></div>
      <details class="help-details" data-refresh-key="perf-privacy"><summary>指标与隐私说明</summary><p>仅采集 action、状态码、PHP 总耗时、数据库耗时、SQL 数及 UTC 时间，不记录账号、电脑 ID、Token、IP、请求正文。P95 至少 40 条样本，非客户端总等待；PHP 分段时间不能直接相加。</p></details>
    </div>
    <div class="card"><div class="card-head"><h2>每日采样趋势（UTC）</h2></div>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>日期</th><th>采样数</th><th>4xx/5xx</th><th>错误占比</th></tr></thead><tbody>
        <?php foreach($days as $day=>$entry): ?>
        <tr><td><?=h($day)?></td><td><?=(int)$entry['count']?></td><td><?=(int)$entry['errors']?></td>
        <td><?=number_format($entry['errors']/max(1,$entry['count'])*100,1)?>%</td></tr>
        <?php endforeach ?>
      </tbody></table></div>
    </div>
    <?php
}
function feature_view(string $view,?array $groupRows=null): void {
    phonehub_require_view($view);
    if ($view==='performance') { phonehub_performance_view(); return; }
    if ($view==='communications') { phonehub_communications_view(); return; }
    if ($view==='admins') {
        require_global_admin();
        $canManageAdmins=admin_role()==='owner';
        $admins=sql('SELECT id,username,role,enabled,created_at FROM phonehub_admins ORDER BY CASE WHEN role=\'owner\' THEN 0 ELSE 1 END,id')->fetchAll();
        ?><div class="page-title"><div><h1>管理员管理</h1></div></div>
        <?php if($canManageAdmins): ?>
        <div class="card"><div class="card-head"><h2>创建管理员</h2></div>
        <form data-ajax="admin_create" class="inline-form admin-create-form"><input name="action" type="hidden" value="admin_create"><input name="username" aria-label="管理员登录名" placeholder="管理员登录名" required minlength="3" maxlength="64" autocomplete="off"><select name="role" aria-label="管理员角色" required><option value="admin">普通管理员</option><option value="global">全局管理员</option></select><button class="btn primary" aria-label="创建并生成密码">创建</button></form>
        <details class="help-details" data-refresh-key="roles-help"><summary>角色权限说明</summary><p>普通管理员管理客户、设备、套餐和日志；全局管理员还可管理发布与审计。系统安装、签名密钥和管理员权限仅主账号可操作。</p></details></div>
        <?php endif ?>
        <div class="card"><div class="card-head"><h2>管理员列表</h2><span class="table-timezone">北京时间</span><span class="count">共 <?=count($admins)?> 位</span></div><div data-scroll-key="admins" class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>管理员</th><th>权限</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead><tbody>
        <?php foreach($admins as $a): ?><tr><td><b><?=h($a['username'])?></b></td><td><?=h(phonehub_role_label((string)$a['role']))?></td><td><span class="pill <?=(int)$a['enabled']?'ok':'off'?>"><?=(int)$a['enabled']?'正常':'已停用'?></span></td><td><?=h(utc_to_cn($a['created_at']))?></td><td>
        <?php if($a['role']==='owner'): ?><span class="muted">受保护</span><?php elseif($canManageAdmins): ?>
        <div class="admin-row-controls"><form data-ajax="admin_role_change" class="inline-form row-action-form">
          <input type="hidden" name="action" value="admin_role_change"><input type="hidden" name="id" value="<?=(int)$a['id']?>">
          <select name="role" aria-label="调整 <?=h($a['username'])?> 的角色"><option value="admin" <?=$a['role']==='admin'?'selected':''?>>普通管理员</option><option value="global" <?=$a['role']==='global'?'selected':''?>>全局管理员</option></select><button type="submit" class="small-link" data-confirm-submit="确认更改管理员权限？该管理员需要重新登录。">保存角色</button>
        </form>
        <div class="row-actions"><button class="small-link" data-action="admin-reset" data-id="<?=(int)$a['id']?>">重置密码</button>
        <button class="small-link" data-action="admin-toggle" data-id="<?=(int)$a['id']?>"><?=(int)$a['enabled']?'停用':'启用'?></button>
        <button class="small-link danger-action" data-action="admin-delete" data-id="<?=(int)$a['id']?>">删除</button></div></div>
        <?php else: ?><span class="muted">仅主账号可管理</span>
        <?php endif ?></td></tr><?php endforeach ?></tbody></table></div></div>
        <?php if($canManageAdmins): ?><div class="card"><div class="card-head"><h2>修改密码</h2></div>
        <form data-ajax="owner_password" class="inline-form"><input name="action" type="hidden" value="owner_password"><input type="password" name="old_password" required aria-label="当前密码" autocomplete="current-password" placeholder="当前密码"><input type="password" name="new_password" required minlength="9" aria-label="新密码（至少9位）" autocomplete="new-password" placeholder="新密码（至少9位）"><button class="btn primary">修改密码</button></form></div><?php endif; ?>
        <?php
    } elseif ($view==='group_bulk') {
        // Reuse the group list already loaded by the page.
        $groups=$groupRows===null?sql('SELECT id,name,(SELECT COUNT(*) FROM phonehub_user_meta WHERE group_id=g.id) AS users FROM phonehub_groups g ORDER BY name')->fetchAll():$groupRows;
        usort($groups,static fn($a,$b)=>strcmp($a['name'],$b['name']));
        $selectedGroup=filter_var($_GET['bulk_group']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
        $selectedMembers=null;
        foreach($groups as $g)if((int)$g['id']===$selectedGroup)$selectedMembers=(int)$g['users'];
        ?>
        <div class="page-title" id="group-bulk"><div><h2>批量授权</h2></div><a class="btn" href="#group-list">返回分组列表</a></div>
        <form id="group-bulk-form" data-ajax="group_bulk">
        <input name="action" type="hidden" value="group_bulk">
        <section class="card bulk-target-card">
          <div class="field"><label for="bulk-group">目标客户分组</label><select id="bulk-group" name="group_id" required><option value="">请选择客户分组</option><?php foreach($groups as $g): ?><option value="<?=(int)$g['id']?>" data-members="<?=(int)$g['users']?>" <?=((int)$g['id']===$selectedGroup)?'selected':''?>><?=h($g['name'])?>（<?=(int)$g['users']?> 位客户）</option><?php endforeach ?></select><div class="bulk-group-meta"><span id="bulk-member-count"><?=$selectedMembers===null?'尚未选择分组':$selectedMembers.' 位客户将受到影响'?></span></div></div>
        </section>
        <div class="bulk-section-title"><h2>修改字段</h2><span class="bulk-tip">未勾选 = 保持原值</span></div>
        <div class="bulk-grid">
          <section class="bulk-option">
            <label class="bulk-option-head"><input class="bulk-option-toggle" type="checkbox" name="apply_device_limit"><span><strong>电脑数量上限</strong></span></label>
            <div class="bulk-option-body"><label for="bulk-device">电脑名额（1–100 台）</label><input id="bulk-device" data-bulk-field type="number" name="device_limit" min="1" max="100" value="3" disabled></div>
          </section>
          <section class="bulk-option">
            <label class="bulk-option-head"><input class="bulk-option-toggle" type="checkbox" name="apply_mobile_limit"><span><strong>安卓手机数量上限</strong></span></label>
            <div class="bulk-option-body"><label for="bulk-mobile">新的手机名额</label><input id="bulk-mobile" data-bulk-field type="number" name="mobile_limit" min="0" max="1000" value="1" disabled><small>设置为 0 将禁止绑定手机</small></div>
          </section>
          <section class="bulk-option">
            <label class="bulk-option-head"><input class="bulk-option-toggle" type="checkbox" name="apply_enabled"><span><strong>客户账号状态</strong></span></label>
            <div class="bulk-option-body"><label for="bulk-enabled">设置为</label><select id="bulk-enabled" data-bulk-field name="enabled" disabled><option value="1">启用账号</option><option value="0">停用账号</option></select><small>停用后客户无法继续登录</small></div>
          </section>
          <section class="bulk-option">
            <label class="bulk-option-head"><input class="bulk-option-toggle" type="checkbox" name="apply_license_until"><span><strong>授权有效期</strong></span></label>
            <div class="bulk-option-body"><label for="bulk-expiry">新的授权截止时间（北京时间）</label><input id="bulk-expiry" data-bulk-field type="datetime-local" name="license_until" step="1" disabled><small>勾选后留空代表永久授权</small></div>
          </section>
          <section class="bulk-option bulk-option-wide">
            <label class="bulk-option-head"><input class="bulk-option-toggle" type="checkbox" name="apply_entitlements"><span><strong>平台与扩展权限</strong><small>勾选的权限将成为该分组客户的完整权限集合</small></span></label>
            <div class="bulk-option-body">
              <?php phonehub_admin_entitlement_options(['douyin'],bulk:true); ?><small>未勾选的平台将从客户授权中移除；MCP/Skill 还需要主管理员开启云端总开关。</small>
            </div>
          </section>
        </div>
        <details class="help-details" data-refresh-key="bulk-session-help"><summary>会话影响说明</summary><p>只修改勾选字段；增加额度和权限不会让客户下线。停用账号、收回权限、授权提前到期或降额超出占用时，才撤销相关电脑会话。手机额度变更不会主动解绑。</p></details>
        <div class="bulk-submit"><div><strong id="bulk-summary">尚未选择修改项</strong><small>确认前预览差异；成员或原授权值变化时须重新预览</small></div><button class="btn primary" type="submit" data-confirm-submit="此操作将批量修改所选分组的指定授权字段，确认继续？">预览批量修改</button></div>
        </form>
        <?php
        phonehub_bulk_job_history_view();
    } elseif ($view==='devices') {
        if (!function_exists('device_admin_view')) {
            ?><div class="card"><h2>设备管理模块尚未补齐</h2>
            <p class="muted">设备模块缺失，请在「系统维护」补齐文件，不要清空客户数据。</p>
            <a class="btn primary" href="?view=update">前往系统更新</a></div><?php
        } else {
            device_admin_view();
        }
    } elseif ($view==='cloud_features') {
        require_global_admin();
        $rows=sql("SELECT setting_key,setting_value FROM phonehub_feature_settings WHERE setting_key IN ('mcp_enabled','skill_enabled','mcp_codex_enabled','mcp_harness_enabled')")->fetchAll();
        $flags=[];foreach($rows as $row)$flags[$row['setting_key']]=$row['setting_value']==='1';
        $mcp=!empty($flags['mcp_enabled']);$skill=!empty($flags['skill_enabled']);
        $codex=!empty($flags['mcp_codex_enabled']);$harness=!empty($flags['mcp_harness_enabled']);
        ?><div class="page-title"><div><h1>客户端能力与 AI</h1></div></div>
        <section class="card">
          <div class="card-head"><h2>客户端能力</h2></div>
          <form data-ajax="cloud_features_save"><input type="hidden" name="action" value="cloud_features_save">
            <div class="settings-switch-grid">
              <?php foreach(['mcp_enabled'=>['MCP 连接能力',$mcp],'skill_enabled'=>['Skill 技能能力',$skill],'mcp_codex_enabled'=>['Codex MCP',$codex],'mcp_harness_enabled'=>['DeepSeek Harness MCP',$harness]] as $name=>[$label,$enabled]): ?>
              <label class="settings-switch"><span><?=h($label)?></span><input type="checkbox" name="<?=h($name)?>" <?=$enabled?'checked':''?>><span class="settings-switch-ui" aria-hidden="true"></span></label>
              <?php endforeach ?>
            </div>
            <div class="editor-actions"><button class="btn primary" type="submit">保存能力设置</button></div>
          </form>
          <details class="help-details" data-refresh-key="cloud-help"><summary>权限生效规则</summary><p>全局开关、客户授权及已启用版本须同时满足；Codex 和 DeepSeek Harness 还需开启 MCP。关闭后阻止后续查询与下载，不会远程删除已下载文件。</p></details>
        </section>
        <?php
        if (is_file(__DIR__.'/ai.php')) {
            require_once __DIR__.'/ai.php';
            try { ai_admin_view(); }
            catch (Throwable $e) {
                $errorRef=bin2hex(random_bytes(4));
                error_log('PhoneHub embedded AI settings ['.$errorRef.']: '.get_class($e));
                ?><div class="card"><h2>AI 接口配置暂不可用</h2><p>客户端能力开关仍可使用；请检查 PHP 错误日志。错误编号：<code><?=h($errorRef)?></code></p></div><?php
            }
        } else {
            ?><div class="card"><p>AI 接口模块缺失，请到「系统更新」补齐文件后再管理 AI。</p></div><?php
        }

    } elseif($view==='client_logs') {
        $filters=phonehub_client_log_filters($_GET);
        // Only username searches need customer joins while counting/selecting IDs.
        // Hydrate current and deleted customer names for the visible page only.
        $from=' FROM phonehub_client_logs l';
        if($filters['needs_customer_join'])$from.=' LEFT JOIN phonehub_users u ON u.id=l.user_id LEFT JOIN phonehub_deleted_customers dc ON dc.user_id=l.user_id';
        $where=$filters['where'];
        $params=$filters['params'];
        $total=(int)sql('SELECT COUNT(*)'.$from.$where,$params)->fetchColumn();
        $pages=max(1,(int)ceil($total/50));
        $page=min($filters['page'],$pages);
        $offset=($page-1)*50;
        $ids=phonehub_admin_page_ids('l.id',$from.$where,50,$offset);
        $logs=$total>0?sql('SELECT l.level,l.event,l.message,l.created_at,COALESCE(u.username,dc.username,CONCAT("历史客户 #",l.user_id)) AS username FROM '.$ids.
            ' JOIN phonehub_client_logs l ON l.id=page_ids.page_id
              LEFT JOIN phonehub_users u ON u.id=l.user_id LEFT JOIN phonehub_deleted_customers dc ON dc.user_id=l.user_id ORDER BY l.id DESC',$params)->fetchAll():[];
        $pageLink=static function(int $number) use ($filters): string {
            return 'index.php?'.http_build_query([
                'view'=>'client_logs','q'=>$filters['q'],'search_by'=>$filters['search_by'],
                'page'=>$number,'user_id'=>$filters['user_id']
            ],'','&',PHP_QUERY_RFC3986);
        };
        ?><div class="page-title"><div><h1>客户端运行日志</h1></div></div>
        <div class="card">
          <form method="get" action="index.php" class="client-log-filter-form compact-search" aria-label="搜索客户端运行日志">
            <input type="hidden" name="view" value="client_logs"><?php if($filters['user_id']): ?><input type="hidden" name="user_id" value="<?=(int)$filters['user_id']?>"><div class="log-customer-scope"><span>客户 #<?=(int)$filters['user_id']?></span><a href="?view=client_logs">查看全部</a></div><?php endif ?>
            <div class="field">
              <label for="client-log-search-by">搜索范围</label>
              <select id="client-log-search-by" name="search_by">
                <option value="all" <?=$filters['search_by']==='all'?'selected':''?>>用户名或错误日志</option>
                <option value="username" <?=$filters['search_by']==='username'?'selected':''?>>仅用户名</option>
                <option value="error" <?=$filters['search_by']==='error'?'selected':''?>>仅错误日志</option>
              </select>
            </div>
            <div class="field">
              <label for="client-log-keyword">搜索关键词</label>
              <input id="client-log-keyword" name="q" maxlength="160" value="<?=h($filters['q'])?>" placeholder="输入用户名、错误事件或错误内容">
            </div>
            <div class="client-log-filter-actions">
              <button class="btn primary" type="submit">搜索</button>
              <a class="btn" href="<?=h('index.php?'.http_build_query(['view'=>'client_logs','user_id'=>$filters['user_id']]))?>">重置</a>
            </div>
          </form>
        </div>
        <div class="card">
          <div class="card-head"><h2>日志列表</h2><span class="table-timezone">北京时间</span><span class="count">匹配 <?=number_format($total)?> 条 · 每页 50 条</span></div>
          <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="client-logs"><table><thead><tr>
          <th aria-label="时间（北京时间）" title="时间（北京时间）">时间</th><th>客户</th><th>级别</th><th>事件</th><th title="内容（最多 2000 字）">内容</th>
          </tr></thead><tbody>
          <?php foreach($logs as $l): ?><tr>
            <td><?=h(utc_to_cn($l['created_at']))?></td>
            <td><?=h($l['username'])?></td>
            <td><span class="log-level" data-level="<?=h($l['level'])?>"><?=h($l['level'])?></span></td>
            <td><?=h($l['event'])?></td>
            <td class="log-message"><?=h($l['message'])?></td>
          </tr><?php endforeach ?>
          <?php if (!$logs): ?><tr><td colspan="5" class="empty-result">没有符合条件的日志，请调整关键词或搜索范围。</td></tr><?php endif ?>
          </tbody></table></div>
          <?php phonehub_admin_pagination($page,$pages,$pageLink,'客户端日志分页',edges:true); ?>
        </div><?php
    }
}

// Embedded in this established signed module for updates from v0.5.4.
// Opening quota templates for ordinary and global administrators. No billing or privileges.
function plan_admin_action(string $action): never {
    phonehub_require_action($action);
    if ($action==='registration_save') {
        require_global_admin();
        $enabled=isset($_POST['enabled'])?1:0;
        $code=$_POST['plan_code']??'';
        if (!is_string($code) || ($code!=='' && !preg_match('/^[A-Za-z0-9_-]{1,24}$/D',$code)))
            throw new RuntimeException('请选择有效套餐');
        if ($enabled && $code==='') throw new RuntimeException('开启注册前请选择默认套餐');
        $group=filter_var($_POST['group_id']??'0',FILTER_VALIDATE_INT,['options'=>['min_range'=>0]]);
        $days=filter_var($_POST['license_days']??'0',FILTER_VALIDATE_INT,['options'=>['min_range'=>0,'max_range'=>3650]]);
        $daily=filter_var($_POST['ai_daily_limit']??'0',FILTER_VALIDATE_INT,['options'=>['min_range'=>0,'max_range'=>5000]]);
        if ($group===false || $days===false || $daily===false) throw new RuntimeException('默认分组、授权天数或 AI 额度无效');
        $raw=$_POST['entitlements']??[];
        $allowed=['douyin','xiaohongshu','mcp','skill','mcp-codex','mcp-harness'];
        if (!is_array($raw) || count($raw)>6) throw new RuntimeException('注册权限参数无效');
        foreach($raw as $value) if (!is_string($value) || !in_array($value,$allowed,true)) throw new RuntimeException('注册权限参数无效');
        $entitlements=array_values(array_intersect($allowed,$raw));sort($entitlements,SORT_STRING);
        if (array_intersect($entitlements,['mcp-codex','mcp-harness']) && !in_array('mcp',$entitlements,true))
            throw new RuntimeException('Codex、DeepSeek Harness MCP 必须同时授予 MCP 上级权限');
        $ai=isset($_POST['ai_enabled'])?1:0;
        $byok=isset($_POST['allow_client_ai_key'])?1:0;
        if (!$ai && $byok) throw new RuntimeException('关闭 AI 功能时不能开放自带 Key');
        if (!$ai) $daily=0;
        db()->beginTransaction();
        try {
            sql('SELECT id FROM phonehub_registration_settings WHERE id=1 FOR UPDATE')->fetch();
            if ($code!=='' && !sql('SELECT id FROM phonehub_plan_templates WHERE plan_code=? AND enabled=1 FOR UPDATE',[$code])->fetch())
                throw new RuntimeException('默认套餐不存在或已停用');
            if ($group && !sql('SELECT id FROM phonehub_groups WHERE id=? FOR UPDATE',[$group])->fetch())
                throw new RuntimeException('默认分组不存在');
            sql('UPDATE phonehub_registration_settings SET enabled=?,plan_code=?,group_id=?,license_days=?,entitlements=?,ai_enabled=?,allow_client_ai_key=?,ai_daily_limit=? WHERE id=1',
                [$enabled,$code!==''?$code:null,$group?:null,$days,json_encode($entitlements,JSON_THROW_ON_ERROR),$ai,$byok,$daily]);
            audit('registration_save','enabled='.$enabled.',plan='.$code.',group='.$group.',days='.$days.',scopes='.implode('|',$entitlements).',ai='.$ai.',byok='.$byok.',quota='.$daily);
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'注册设置已保存']);
    }
    if ($action==='plan_save') {
        $id=(int)($_POST['id']??0);
        $name=trim((string)($_POST['name']??''));
        $pc=(int)($_POST['device_limit']??0);
        $mobile=(int)($_POST['mobile_limit']??-1);
        $sort=(int)($_POST['sort_order']??100);
        if ($name==='' || utf8_length($name)>64 || preg_match('/[\\x00-\\x1F\\x7F]/u',$name))
            throw new RuntimeException('套餐名称须为 1–64 个字符');
        if ($pc<1 || $pc>100 || $mobile<0 || $mobile>1000 || $sort<0 || $sort>9999)
            throw new RuntimeException('套餐额度或排序范围不正确');
        db()->beginTransaction();
        try {
            if ($id && !sql('SELECT id FROM phonehub_plan_templates WHERE id=? FOR UPDATE',[$id])->fetch())
                throw new RuntimeException('套餐不存在');
            if ((int)sql('SELECT COUNT(*) FROM phonehub_plan_templates WHERE name=? AND id<>?',[$name,$id])->fetchColumn())
                throw new RuntimeException('套餐名称已存在');
            if ($id) sql('UPDATE phonehub_plan_templates SET name=?,device_limit=?,mobile_limit=?,sort_order=? WHERE id=?',
                [$name,$pc,$mobile,$sort,$id]);
            else {
                $code='plan_'.bin2hex(random_bytes(6));
                sql('INSERT INTO phonehub_plan_templates(plan_code,name,device_limit,mobile_limit,enabled,sort_order) VALUES(?,?,?,?,1,?)',
                    [$code,$name,$pc,$mobile,$sort]);
                $id=(int)db()->lastInsertId();
            }
            audit('plan_save','plan_id='.$id);
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'套餐保存成功，现有客户额度保持不变','id'=>$id]);
    }
    if ($action==='plan_toggle') {
        $id=(int)($_POST['id']??0);
        if ($id<1) throw new RuntimeException('套餐不存在');
        db()->beginTransaction();
        try {
            // Same lock order as self-registration: policy then template.
            sql('SELECT id FROM phonehub_registration_settings WHERE id=1 FOR UPDATE')->fetch();
            $row=sql('SELECT enabled,plan_code FROM phonehub_plan_templates WHERE id=? FOR UPDATE',[$id])->fetch();
            if (!$row) throw new RuntimeException('套餐不存在');
            $enabled=(int)$row['enabled']?0:1;
            sql('UPDATE phonehub_plan_templates SET enabled=? WHERE id=?',[$enabled,$id]);
            if (!$enabled) {
                $closed=sql('UPDATE phonehub_registration_settings SET enabled=0,plan_code=NULL WHERE id=1 AND plan_code=?',[$row['plan_code']])->rowCount();
                if ($closed) audit('registration_auto_close','plan='.$row['plan_code']);
            }
            audit('plan_toggle','plan_id='.$id.',enabled='.$enabled);
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>$enabled?'已启用套餐':'已停用套餐，已有客户保持不变']);
    }
    throw new RuntimeException('无效套餐操作');
}
function plan_admin_view(): void {
    phonehub_require_view('plans');
    $plans=sql('SELECT p.*,COALESCE(a.users,0) AS users,
        COALESCE(a.actual_computers,0) AS actual_computers,
        COALESCE(a.actual_mobiles,0) AS actual_mobiles
        FROM phonehub_plan_templates p LEFT JOIN (
          SELECT m.opening_plan_code,COUNT(*) AS users,
                 SUM(u.device_limit) AS actual_computers,SUM(m.mobile_limit) AS actual_mobiles
          FROM phonehub_user_meta m JOIN phonehub_users u ON u.id=m.user_id
          WHERE m.opening_plan_code IS NOT NULL
          GROUP BY m.opening_plan_code
        ) a ON a.opening_plan_code=p.plan_code
        ORDER BY p.sort_order,p.id')->fetchAll();
    $historical=sql("SELECT
      SUM(CASE WHEN opening_plan_code IS NULL THEN 1 ELSE 0 END) AS legacy,
      SUM(CASE WHEN opening_plan_code='custom' THEN 1 ELSE 0 END) AS custom
      FROM phonehub_user_meta")->fetch();
    $activePlans=count(array_filter($plans,static fn($p)=>(int)$p['enabled']===1));
    $assignedAccounts=array_sum(array_map(static fn($p)=>(int)$p['users'],$plans));
    ?>
    <div class="page-title"><div><h1>套餐管理</h1></div><button class="btn primary" type="button" data-action="new-plan">+ 新增套餐</button></div>
    <?php if(phonehub_role_can_action(admin_role(),'registration_save')):
        $registration=sql('SELECT * FROM phonehub_registration_settings WHERE id=1')->fetch();
        $registrationGroups=sql('SELECT id,name FROM phonehub_groups ORDER BY name,id')->fetchAll();
        $registrationScopes=json_decode((string)($registration['entitlements']??'[]'),true)?:[];
    ?>
    <details class="card admin-disclosure" id="client-registration" data-refresh-key="client-registration"><summary>客户端注册 <span class="pill <?=!empty($registration['enabled'])?'ok':'off'?>"><?=!empty($registration['enabled'])?'已开启':'已关闭'?></span></summary>
      <form data-ajax="registration_save"><input type="hidden" name="action" value="registration_save">
        <div class="form-grid registration-editor-grid">
          <h3 class="form-section-heading">注册与默认授权</h3>
          <div class="field span2"><label class="check-row"><input type="checkbox" name="enabled" value="1" <?=!empty($registration['enabled'])?'checked':''?>> 允许客户端注册</label></div>
          <div class="field"><label>默认注册套餐</label><select name="plan_code"><option value="">请选择套餐</option>
          <?php foreach($plans as $p): if(!(int)$p['enabled']) continue; ?>
          <option value="<?=h($p['plan_code'])?>" <?=($registration['plan_code']??null)===$p['plan_code']?'selected':''?>><?=h($p['name'])?> · <?=$p['device_limit']?> 台电脑 / <?=$p['mobile_limit']?> 部手机</option>
          <?php endforeach ?></select></div>
          <div class="field"><label>默认客户分组</label><select name="group_id"><option value="0">未分组</option>
          <?php foreach($registrationGroups as $g): ?><option value="<?=(int)$g['id']?>" <?=(int)($registration['group_id']??0)===(int)$g['id']?'selected':''?>><?=h($g['name'])?></option><?php endforeach ?></select></div>
          <div class="field"><label>授权天数（0 为永久）</label><input type="number" name="license_days" min="0" max="3650" required value="<?=(int)($registration['license_days']??0)?>"></div>
          <h3 class="form-section-heading">默认使用权限</h3>
          <fieldset class="field span2 entitlement-field"><legend>默认平台与扩展权限</legend>
          <?php phonehub_admin_entitlement_options($registrationScopes); ?></fieldset>
          <div class="field"><label class="check-row"><input type="checkbox" name="ai_enabled" value="1" <?=!empty($registration['ai_enabled'])?'checked':''?>> 开放 AI</label></div>
          <div class="field"><label>AI 每日额度（0–5000）</label><input type="number" name="ai_daily_limit" min="0" max="5000" required value="<?=(int)($registration['ai_daily_limit']??0)?>"></div>
          <div class="field span2"><label class="check-row"><input type="checkbox" name="allow_client_ai_key" value="1" <?=!empty($registration['allow_client_ai_key'])?'checked':''?>> 允许自带 API Key</label></div>
        </div>
        <details class="help-details" data-refresh-key="registration-help"><summary>注册规则</summary><p>仅影响新客户；高级权限仍需全局开关。默认套餐停用或分组删除时自动关闭注册。</p></details>
        <div class="editor-actions"><button class="btn primary" type="submit">保存设置</button></div>
      </form>
    </details>
    <?php endif ?>
    <div class="stats">
      <div class="stat"><span>已启用模板</span><strong><?=$activePlans?></strong><small>共 <?=count($plans)?> 个模板</small></div>
      <div class="stat"><span>模板开户客户</span><strong><?=$assignedAccounts?></strong><small>仅统计目前仍可识别的模板代码</small></div>
      <div class="stat"><span>自定义开户</span><strong><?=(int)($historical['custom']??0)?></strong><small>客户当前额度独立管理</small></div>
      <div class="stat"><span>原有授权</span><strong><?=(int)($historical['legacy']??0)?></strong><small>历史创建且没有套餐标签</small></div>
    </div>
    <div class="card editor" id="plan-editor" hidden>
      <div class="card-head"><h2 id="plan-editor-title">新增套餐</h2><button class="text-button" type="button" data-action="close-plan-editor">关闭</button></div>
      <form data-ajax="plan_save"><input type="hidden" name="action" value="plan_save"><input type="hidden" name="id" value="0">
        <div class="form-grid">
          <div class="field"><label for="plan-name">套餐名称</label><input id="plan-name" name="name" maxlength="64" required placeholder="例如：企业版"></div>
          <div class="field"><label for="plan-order">排序</label><input id="plan-order" name="sort_order" type="number" min="0" max="9999" required value="100"></div>
          <div class="field"><label for="plan-computers">电脑名额</label><input id="plan-computers" name="device_limit" type="number" min="1" max="100" required value="3"></div>
          <div class="field"><label for="plan-mobiles">安卓手机名额</label><input id="plan-mobiles" name="mobile_limit" type="number" min="0" max="1000" required value="5"></div>
        </div>
        <details class="help-details" data-refresh-key="plan-edit-help"><summary>套餐规则</summary><p>修改或停用套餐不影响已有客户，不额外开放权限。</p></details>
        <div class="editor-actions"><button class="btn primary" type="submit">保存套餐</button></div>
      </form>
    </div>
    <div class="card" id="plan-list"><div class="card-head"><h2>开户套餐</h2><span class="count"><?=count($plans)?> 个</span></div>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="plans"><table><thead><tr><th>套餐</th><th>模板额度<br><span class="table-column-note">电脑 / 手机</span></th><th>开户客户</th><th>实际总额度<br><span class="table-column-note">电脑 / 手机</span></th><th>排序</th><th>状态</th><th>操作</th></tr></thead><tbody>
      <?php foreach($plans as $p):
        $edit=['id'=>(int)$p['id'],'name'=>$p['name'],'device_limit'=>(int)$p['device_limit'],
           'mobile_limit'=>(int)$p['mobile_limit'],'sort_order'=>(int)$p['sort_order']];
      ?>
        <tr><td><b><?=h($p['name'])?></b><small class="device-subline"><?=h($p['plan_code'])?></small></td>
          <td class="table-number"><?=(int)$p['device_limit']?> / <?=(int)$p['mobile_limit']?></td>
          <td><a class="small-link" href="?view=accounts&amp;plan=<?=rawurlencode($p['plan_code'])?>"><?=(int)$p['users']?> 位</a></td>
          <td class="table-number"><?=(int)$p['actual_computers']?> / <?=(int)$p['actual_mobiles']?></td><td><?=(int)$p['sort_order']?></td>
          <td><span class="pill <?=(int)$p['enabled']?'ok':'off'?>"><?=(int)$p['enabled']?'启用':'停用'?></span></td>
          <td><div class="row-actions"><button class="small-link" type="button" data-plan-edit="<?=h(json_encode($edit,JSON_UNESCAPED_UNICODE|JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_QUOT|JSON_HEX_APOS))?>">编辑</button>
          <button class="small-link <?=(int)$p['enabled']?'danger-action':''?>" type="button" data-action="plan-toggle" data-id="<?=(int)$p['id']?>"><?=(int)$p['enabled']?'停用':'启用'?></button></div></td>
        </tr>
      <?php endforeach ?></tbody></table></div>
    </div>
    <details class="help-details" data-refresh-key="plan-summary-help"><summary>统计口径</summary><p>模板额度适用于新开户；历史客户额度为实际名额合计。点击开户客户数查看客户。</p></details>
    <?php
}

/**
 * Backup recipient key setup is separate from the pinned Ed25519 update key.
 * Generate exactly once; persist only Curve25519 public key, return the 32-byte
 * secret key in a one-time authenticated HTTPS download. NEVER log its contents.
 */
function backup_recipient_status(string $storage=APP_STORE): array {
    if (!extension_loaded('sodium')) throw new RuntimeException('备份密钥管理需要 PHP sodium 扩展');
    $path=rtrim($storage,'/').'/backup-recipient.pub';
    if (is_link($path)) throw new RuntimeException('备份接收公钥不能是符号链接');
    if (!file_exists($path)) return ['configured'=>false];
    if (!is_file($path)) throw new RuntimeException('备份公钥文件类型异常');
    $pub=file_get_contents($path);
    if (!is_string($pub) || strlen($pub)!==SODIUM_CRYPTO_BOX_PUBLICKEYBYTES)
        throw new RuntimeException('备份接收公钥无效，请检查原文件；不要随意覆盖');
    return ['configured'=>true,'fingerprint'=>hash('sha256',$pub)];
}
function backup_recipient_generate(string $storage): array {
    if (!extension_loaded('sodium')) throw new RuntimeException('需要 PHP sodium 扩展');
    $storage=rtrim($storage,'/');
    if (!is_dir($storage) || !is_writable($storage) || is_link($storage))
        throw new RuntimeException('备份公钥存储目录不存在或不可写');
    if (backup_recipient_status($storage)['configured'])
        throw new RuntimeException('备份密钥已经建立，禁止自动覆盖；如遗失私钥，请先处理既有加密备份');
    $pair=sodium_crypto_box_keypair();
    $secret=sodium_crypto_box_secretkey($pair);
    $public=sodium_crypto_box_publickey($pair);
    $path=$storage.'/backup-recipient.pub';
    $fp=@fopen($path,'x+b');
    if ($fp===false) {
        sodium_memzero($secret);sodium_memzero($pair);
        throw new RuntimeException('备份公钥已存在或无法安全创建，不会覆盖现有密钥');
    }
    $complete=false;
    try {
        @chmod($path,0600);
        $written=fwrite($fp,$public);
        $complete=$written===strlen($public) && fflush($fp);
    } finally {
        fclose($fp);
        if (!$complete) @unlink($path);
        sodium_memzero($pair);
    }
    if (!$complete) {
        sodium_memzero($secret);
        throw new RuntimeException('备份公钥写入失败');
    }
    return ['secret'=>$secret,'fingerprint'=>hash('sha256',$public)];
}
function backup_admin_download_once(): never {
    require_owner();
    if (!extension_loaded('sodium')) throw new RuntimeException('PHP sodium 不可用');
    audit('backup_recipient_generate_requested','initialization');
    $generated=backup_recipient_generate(APP_STORE);
    $secret=$generated['secret'];
    try {
        try {audit('backup_recipient_generate',substr($generated['fingerprint'],0,16));}
        catch(Throwable $e) {error_log('PhoneHub recipient key audit failed: '.get_class($e));}
        // Raw recipient private key is compatible with the existing offline
        // tools/backup-server.php verify/restore CLI operations.
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="phonehub-backup-recovery.key"');
        header('Content-Length: '.strlen($secret));
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('X-Content-Type-Options: nosniff');
        echo $secret;
    } finally {sodium_memzero($secret);}
    exit;
}
function backup_admin_view(): void {
    require_owner();
    $status=backup_recipient_status();
    ?>
    <div class="card" id="maintenance-backup"><div class="card-head"><h2>Curve25519 备份密钥</h2>
        <span class="pill <?=$status['configured']?'ok':'off'?>"><?=$status['configured']?'已配置公钥':'尚未配置'?></span></div>
        <?php if ($status['configured']): ?>
          
          <p class="muted">公钥 SHA-256 指纹：<code><?=h($status['fingerprint'])?></code></p>
          <p class="footnote">解密私钥在创建时只提供一次，不会保存在服务器，也不能再次下载。如已经遗失，请先确认是否存在需要恢复的旧备份，不能直接重置密钥。</p>
        <?php else: ?>
          <p>点击下方按钮，后台自动创建独立的备份加密密钥对，将公钥保存至受保护的 storage，立即下载私钥文件。这个私钥可以解密之后生成的数据库和关键存储文件备份。</p>
          <form method="post" action="index.php" data-backup-key-download>
            <input type="hidden" name="action" value="backup_key_generate">
            <input type="hidden" name="csrf" value="<?=h(csrf())?>">
            <button class="btn primary" type="submit">生成备份密钥并下载私钥（仅此一次）</button>
          </form>
          <p class="footnote">请将下载的 32 字节 .key 文件放入独立的加密离线存储，并确认保存成功后再创建备份。不要上传 GitHub 或发送到聊天窗口。该私钥与 Ed25519 签名密钥完全不同。</p>
        <?php endif ?>
    </div>
    <details class="help-details help-card" data-refresh-key="backup-help"><summary>备份与恢复说明</summary><p>生成密钥不会自动执行备份。请使用 PHP CLI 工具导出加密备份，并在隔离环境使用离线私钥恢复。</p></details>
    <?php
}

/** Plain text only; reject invalid encoding and control characters other than tab/newline. */
function phonehub_announcement_text(mixed $raw,int $max): string {
    if (!is_string($raw) || strlen($raw)>$max*4 || !preg_match('//u',$raw))
        throw new RuntimeException('文字内容格式不正确');
    $value=trim(str_replace(["\r\n","\r"],"\n",$raw));
    if ($value==='' || utf8_length($value)>$max || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/',$value))
        throw new RuntimeException('文字内容长度须为 1–'.$max.' 字，且不能包含控制字符');
    return $value;
}
function phonehub_communications_action(string $action,int $id): never {
    require_global_admin();
    if ($action==='announcement_save') {
        $title=phonehub_announcement_text($_POST['title']??null,100);
        $content=phonehub_announcement_text($_POST['content']??null,4000);
        if (str_contains($title,"\n")) throw new RuntimeException('标题只能填写一行');
        $scope=$_POST['scope']??'';
        if (!in_array($scope,['public','global','group'],true)) throw new RuntimeException('请选择发布范围');
        $groupIds=[];
        if ($scope==='group') {
            $raw=$_POST['group_ids']??[];
            if (!$raw && isset($_POST['group_id'])) $raw=[$_POST['group_id']];
            if (!is_array($raw) || count($raw)>100) throw new RuntimeException('客户分组参数无效');
            foreach($raw as $value) {
                $group=filter_var($value,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
                if (!$group) throw new RuntimeException('请选择有效客户分组');
                $groupIds[]=(int)$group;
            }
            $groupIds=array_values(array_unique($groupIds));sort($groupIds,SORT_NUMERIC);
            if (!$groupIds) throw new RuntimeException('至少选择一个客户分组');
        }
        $pinned=isset($_POST['pinned'])?1:0;
        $startRaw=$_POST['starts_at']??'';$endRaw=$_POST['expires_at']??'';
        if (!is_string($startRaw) || !is_string($endRaw)) throw new RuntimeException('公告有效期格式无效');
        $startsAt=input_to_utc($startRaw);$expiresAt=input_to_utc($endRaw);
        if ($startsAt!==null && $expiresAt!==null && strtotime($expiresAt.' UTC')<=strtotime($startsAt.' UTC'))
            throw new RuntimeException('公告结束时间必须晚于开始时间');
        $enabled=isset($_POST['enabled'])?1:0;
        db()->beginTransaction();
        try {
            if ($groupIds) {
                $slots=implode(',',array_fill(0,count($groupIds),'?'));
                $found=sql('SELECT id FROM phonehub_groups WHERE id IN ('.$slots.') ORDER BY id FOR UPDATE',$groupIds)->fetchAll(PDO::FETCH_COLUMN);
                $found=array_map('intval',$found);
                if ($found!==$groupIds) throw new RuntimeException('部分客户分组不存在，请重新选择');
            }
            $primaryGroup=$groupIds[0]??null;
            if ($id>0) {
                if (!sql('SELECT id FROM phonehub_announcements WHERE id=? FOR UPDATE',[$id])->fetch())
                    throw new RuntimeException('公告不存在');
                sql('UPDATE phonehub_announcements SET title=?,content=?,scope=?,group_id=?,enabled=?,pinned=?,starts_at=?,expires_at=?,updated_at=UTC_TIMESTAMP(),revision=revision+1 WHERE id=?',
                    [$title,$content,$scope,$primaryGroup,$enabled,$pinned,$startsAt,$expiresAt,$id]);
            } else {
                if ($id!==0) throw new RuntimeException('公告无效');
                sql('INSERT INTO phonehub_announcements(title,content,scope,group_id,enabled,pinned,starts_at,expires_at) VALUES(?,?,?,?,?,?,?,?)',
                    [$title,$content,$scope,$primaryGroup,$enabled,$pinned,$startsAt,$expiresAt]);
                $id=(int)db()->lastInsertId();
            }
            sql('DELETE FROM phonehub_announcement_groups WHERE announcement_id=?',[$id]);
            foreach($groupIds as $groupId)
                sql('INSERT INTO phonehub_announcement_groups(announcement_id,group_id) VALUES(?,?)',[$id,$groupId]);
            audit('announcement_save','id='.$id.',scope='.$scope.',groups='.implode('|',$groupIds).',enabled='.$enabled.',pinned='.$pinned);
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'公告已保存','id'=>$id]);
    }
    if ($action==='announcement_toggle') {
        $enabled=$_POST['enabled']??null;
        if ($id<1 || !in_array($enabled,['0','1'],true)) throw new RuntimeException('公告状态无效');
        db()->beginTransaction();
        try {
            $row=sql('SELECT id,scope,enabled FROM phonehub_announcements WHERE id=? FOR UPDATE',[$id])->fetch();
            if (!$row) throw new RuntimeException('公告不存在');
            if ($enabled==='1' && $row['scope']==='group' &&
                !(int)sql('SELECT COUNT(*) FROM phonehub_announcement_groups ag JOIN phonehub_groups g ON g.id=ag.group_id WHERE ag.announcement_id=?',[$id])->fetchColumn())
                throw new RuntimeException('公告没有有效的目标分组，请先修改发布范围');
            if ((int)$row['enabled']!==(int)$enabled)
                sql('UPDATE phonehub_announcements SET enabled=?,updated_at=UTC_TIMESTAMP(),revision=revision+1 WHERE id=?',[(int)$enabled,$id]);
            audit('announcement_toggle','id='.$id.',enabled='.$enabled);
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>$enabled==='1'?'公告已发布':'公告已停用']);
    }
    if (in_array($action,['announcement_delete','feedback_delete'],true)) {
        $target=filter_var($_POST['id']??null,FILTER_VALIDATE_INT);
        if (!is_int($target) || $target<1 || ($_POST['confirmed']??'')!=='1')
            throw new RuntimeException('请确认删除记录');
        $pdo=db();$pdo->beginTransaction();
        try {
            if ($action==='announcement_delete') {
                $row=sql('SELECT enabled FROM phonehub_announcements WHERE id=? FOR UPDATE',[$target])->fetch();
                if (!$row || (int)$row['enabled']!==0) throw new RuntimeException('仅可删除已停用公告');
                sql('DELETE FROM phonehub_announcement_groups WHERE announcement_id=?',[$target]);
                sql('DELETE FROM phonehub_announcements WHERE id=?',[$target]);
            } else {
                if (!sql('SELECT id FROM phonehub_feedback WHERE id=? FOR UPDATE',[$target])->fetch())
                    throw new RuntimeException('反馈不存在');
                sql('DELETE FROM phonehub_feedback WHERE id=?',[$target]);
            }
            audit($action,'id='.$target);$pdo->commit();
        } catch(Throwable $e) {if($pdo->inTransaction())$pdo->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'记录已删除']);
    }
    if ($action==='feedback_handle') {
        if ($id<1) throw new RuntimeException('反馈无效');
        $noteRaw=$_POST['handled_note']??'';
        if (!is_string($noteRaw)) throw new RuntimeException('处理备注格式无效');
        $note=trim($noteRaw);
        if ($note!=='') $note=phonehub_announcement_text($note,1000);
        db()->beginTransaction();
        try {
            if (!sql('SELECT id FROM phonehub_feedback WHERE id=? FOR UPDATE',[$id])->fetch())
                throw new RuntimeException('反馈不存在');
            sql('UPDATE phonehub_feedback SET handled_at=COALESCE(handled_at,UTC_TIMESTAMP()),handled_by=?,handled_note=? WHERE id=?',
                [admin_id(),$note!==''?$note:null,$id]);
            audit('feedback_handle','id='.$id.',note_length='.utf8_length($note));
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'处理状态与备注已保存']);
    }
    if ($action==='feedback_reopen') {
        if ($id<1) throw new RuntimeException('反馈无效');
        db()->beginTransaction();
        try {
            $row=sql('SELECT handled_at FROM phonehub_feedback WHERE id=? FOR UPDATE',[$id])->fetch();
            if (!$row) throw new RuntimeException('反馈不存在');
            if ($row['handled_at']!==null) {
                sql('UPDATE phonehub_feedback SET handled_at=NULL,handled_by=NULL WHERE id=?',[$id]);
                audit('feedback_reopen','id='.$id);
            }
            db()->commit();
        } catch(Throwable $e) {if(db()->inTransaction())db()->rollBack();throw $e;}
        json_response(['ok'=>true,'message'=>'反馈已重新打开，原处理备注已保留']);
    }
    throw new RuntimeException('未知操作');
}
function phonehub_announcement_form(array $groups,array $a=[]): void {
    $id=(int)($a['id']??0);$scope=$a['scope']??'global';$prefix='announcement-'.$id.'-';
    $groupIds=$a['group_ids']??[];
    if (!$groupIds && !empty($a['group_id'])) $groupIds=[(int)$a['group_id']];
    $groupIds=array_map('intval',is_array($groupIds)?$groupIds:[]);
    ?>
    <form data-ajax="announcement_save"><input type="hidden" name="action" value="announcement_save"><input type="hidden" name="id" value="<?=$id?>">
      <div class="form-grid">
        <div class="field span2"><label for="<?=h($prefix.'title')?>">标题</label><input id="<?=h($prefix.'title')?>" name="title" maxlength="100" required value="<?=h($a['title']??'')?>"></div>
        <div class="field"><label for="<?=h($prefix.'scope')?>">发布范围</label><select id="<?=h($prefix.'scope')?>" name="scope"><option value="global" <?=$scope==='global'?'selected':''?>>全局（登录后可见）</option><option value="public" <?=$scope==='public'?'selected':''?>>公开（未登录可见）</option><option value="group" <?=$scope==='group'?'selected':''?>>指定分组</option></select></div>
        <div class="field span2"><label for="<?=h($prefix.'groups')?>">目标客户分组（可多选）</label><select id="<?=h($prefix.'groups')?>" name="group_ids[]" multiple size="3" aria-label="目标客户分组">
        <?php foreach($groups as $g): ?><option value="<?=(int)$g['id']?>" <?=in_array((int)$g['id'],$groupIds,true)?'selected':''?>><?=h($g['name'])?></option><?php endforeach ?>
        </select><span class="footnote">按住 Ctrl / Command 可多选。</span></div>
        <div class="field span2"><label for="<?=h($prefix.'content')?>">公告内容</label><textarea id="<?=h($prefix.'content')?>" name="content" rows="4" maxlength="4000" required><?=h($a['content']??'')?></textarea></div>
        <div class="field"><label for="<?=h($prefix.'starts_at')?>">开始显示（北京时间，可留空）</label><input id="<?=h($prefix.'starts_at')?>" type="datetime-local" name="starts_at" step="1" value="<?=h(utc_to_input($a['starts_at']??null))?>"></div>
        <div class="field"><label for="<?=h($prefix.'expires_at')?>">结束显示（北京时间，可留空）</label><input id="<?=h($prefix.'expires_at')?>" type="datetime-local" name="expires_at" step="1" value="<?=h(utc_to_input($a['expires_at']??null))?>"></div>
      </div>
      <div class="check-row"><label><input type="checkbox" name="pinned" value="1" <?=!empty($a['pinned'])?'checked':''?>> 置顶公告</label>
      <label><input type="checkbox" name="enabled" value="1" <?=!empty($a['enabled'])?'checked':''?>> 立即发布</label></div>
      <button class="btn primary" type="submit">保存公告</button>
    </form>
    <?php
}
function phonehub_communications_view(): void {
    require_global_admin();
    $tab=($_GET['tab']??'')==='feedback'?'feedback':'announcements';
    $pending=(int)sql('SELECT COUNT(*) FROM phonehub_feedback WHERE handled_at IS NULL')->fetchColumn();
    $filter=($_GET['status']??'')==='all'?'all':'pending';
    $announcementFilter=($_GET['announcement_status']??'')==='all'?'all':'active';
    $announcementWhere=$announcementFilter==='active'?" WHERE a.enabled=1 AND (a.starts_at IS NULL OR a.starts_at<=UTC_TIMESTAMP()) AND (a.expires_at IS NULL OR a.expires_at>UTC_TIMESTAMP())":'';
    $announcementParams=[];
    $announcementQ=phonehub_admin_search_text($_GET['announcement_q']??null,100);
    if ($announcementQ!=='') {
        $announcementWhere.=($announcementWhere?' AND ':' WHERE ')."(a.title LIKE ? ESCAPE '!' OR a.content LIKE ? ESCAPE '!')";
        $announcementParams=array_fill(0,2,phonehub_admin_like($announcementQ));
    }
    $q=phonehub_admin_search_text($_GET['q']??null,100);
    $page=phonehub_admin_page($_GET['page']??1);
    $source=($_GET['source']??'')==='guest'?'guest':(($_GET['source']??'')==='account'?'account':'all');
    $where=[];$params=[];
    if ($tab==='feedback' && $filter==='pending') $where[]='f.handled_at IS NULL';
    if ($tab==='feedback' && $source!=='all') $where[]=$source==='guest'?'f.user_id IS NULL':'f.user_id IS NOT NULL';
    if ($tab==='feedback' && $q!=='') {
        $where[]='(LOCATE(?,f.username)>0 OR LOCATE(?,f.content)>0 OR LOCATE(?,COALESCE(g.name,\'\'))>0)';
        array_push($params,$q,$q,$q);
    }
    $whereSql=$where?' WHERE '.implode(' AND ',$where):'';
    if ($tab==='feedback') {
        if ($q==='' && $source==='all' && $filter==='pending') {
            // Reuse the badge count; the unfiltered pending total needs no joins.
            $total=$pending;
        } elseif ($q==='' && $source==='all' && $filter==='all') {
            $total=(int)sql('SELECT COUNT(*) FROM phonehub_feedback')->fetchColumn();
        } else {
            // Source/status filters only inspect the feedback table. Group names
            // are needed during the count only when searching a keyword.
            $feedbackFrom=' FROM phonehub_feedback f';
            if($q!=='')$feedbackFrom.=' LEFT JOIN phonehub_user_meta m ON m.user_id=f.user_id LEFT JOIN phonehub_groups g ON g.id=m.group_id';
            $total=(int)sql('SELECT COUNT(*)'.$feedbackFrom.$whereSql,$params)->fetchColumn();
        }
    } else {
        $total=(int)sql('SELECT COUNT(*) FROM phonehub_announcements a'.$announcementWhere,$announcementParams)->fetchColumn();
    }
    $pages=max(1,(int)ceil($total/20));$page=min($page,$pages);$offset=($page-1)*20;
    ?>
    <div class="page-title"><div><h1>公告与反馈</h1></div></div>
    <?php phonehub_admin_tabs('公告与反馈分类',$tab,[
        'announcements'=>['公告管理','?view=communications'],
        'feedback'=>['客户反馈（'.$pending.' 待处理）','?view=communications&tab=feedback'],
    ]); ?>
    <?php if($tab==='announcements'):
      $groups=sql('SELECT id,name FROM phonehub_groups ORDER BY name,id')->fetchAll();
      $rows=sql('SELECT a.*,g.name AS legacy_group_name FROM phonehub_announcements a LEFT JOIN phonehub_groups g ON g.id=a.group_id'.$announcementWhere.' ORDER BY a.pinned DESC,a.id DESC LIMIT 20 OFFSET '.$offset,$announcementParams)->fetchAll();
      if ($rows) {
          $ids=array_map(static fn($r)=>(int)$r['id'],$rows);$slots=implode(',',array_fill(0,count($ids),'?'));
          $members=sql('SELECT ag.announcement_id,ag.group_id,g.name FROM phonehub_announcement_groups ag JOIN phonehub_groups g ON g.id=ag.group_id WHERE ag.announcement_id IN ('.$slots.') ORDER BY ag.group_id',$ids)->fetchAll();
          $byAnnouncement=[];
          foreach($members as $member) {
              $byAnnouncement[(int)$member['announcement_id']]['ids'][]=(int)$member['group_id'];
              $byAnnouncement[(int)$member['announcement_id']]['names'][]=(string)$member['name'];
          }
          foreach($rows as &$row) {
              $entry=$byAnnouncement[(int)$row['id']]??[];
              $row['group_ids']=$entry['ids']??(!empty($row['group_id'])?[(int)$row['group_id']]:[]);
              $row['group_names']=$entry['names']??(!empty($row['legacy_group_name'])?[$row['legacy_group_name']]:[]);
          }
          unset($row);
      }
    ?>
    <details class="card admin-disclosure" data-refresh-key="new-announcement"><summary>新建公告</summary><?php phonehub_announcement_form($groups); ?></details>
    <div class="card"><div class="card-head"><h2>公告列表</h2><span class="count"><?=$total?> 条</span></div>
      <form method="get" class="inline-form admin-search-form compact-search" aria-label="搜索公告"><input type="hidden" name="view" value="communications"><select name="announcement_status" aria-label="公告状态"><option value="active" <?=$announcementFilter==='active'?'selected':''?>>有效公告</option><option value="all" <?=$announcementFilter==='all'?'selected':''?>>全部公告</option></select><input aria-label="公告关键词" name="announcement_q" value="<?=h($announcementQ)?>" placeholder="搜索公告"><button class="btn">查询</button></form>
      <?php foreach($rows as $a):
        $now=time();$startTs=$a['starts_at']?strtotime($a['starts_at'].' UTC'):null;$endTs=$a['expires_at']?strtotime($a['expires_at'].' UTC'):null;
        $state=!(int)$a['enabled']?'已停用':($endTs!==null && $endTs<=$now?'已过期':($startTs!==null && $startTs>$now?'待开始':'已发布'));
        $groupLabel=match($a['scope']) {
            'public'=>'公开（未登录可见）',
            'global'=>'全局（登录后可见）',
            default=>implode('、',$a['group_names']),
        };
      ?>
        <details class="help-details record-disclosure" data-refresh-key="announcement-<?=(int)$a['id']?>"><summary><span class="record-title"><?=!empty($a['pinned'])?'[置顶] ':''?><?=h($a['title'])?></span> <span class="record-meta"><?=h($groupLabel?:'未配置分组')?></span> <span class="pill <?=$state==='已发布'?'ok':'off'?>"><?=h($state)?></span></summary>
          <p class="muted"><?=h(utc_to_cn($a['updated_at']))?><?php if($a['expires_at']): ?> · 截止 <?=h(utc_to_cn($a['expires_at']))?><?php endif ?></p>
          <?php phonehub_announcement_form($groups,$a); ?>
          <?php if((int)$a['enabled']): ?><form data-ajax="announcement_toggle"><input type="hidden" name="action" value="announcement_toggle"><input type="hidden" name="id" value="<?=(int)$a['id']?>"><input type="hidden" name="enabled" value="0"><button class="btn" type="submit">停用公告</button></form><?php else: ?><button class="small-link danger-action" data-action="delete-announcement" data-id="<?=(int)$a['id']?>">删除公告</button><?php endif ?>
        </details>
      <?php endforeach ?>
      <?php if(!$rows): ?><p class="muted">暂无公告</p><?php endif ?>
    </div>
    <?php else:
      $rows=$total>0?sql('SELECT f.id,f.user_id,f.username,f.content,f.contact,f.handled_at,f.handled_by,f.handled_note,f.created_at,g.name AS group_name FROM phonehub_feedback f LEFT JOIN phonehub_user_meta m ON m.user_id=f.user_id LEFT JOIN phonehub_groups g ON g.id=m.group_id'.$whereSql.' ORDER BY f.id DESC LIMIT 20 OFFSET '.$offset,$params)->fetchAll():[];
    ?>
    <div class="card"><div class="card-head"><h2>客户反馈</h2><span class="count"><?=$total?> 条</span></div>
      <?php phonehub_admin_tabs('反馈状态',$filter,[
        'pending'=>['待处理','?view=communications&tab=feedback'],
        'all'=>['全部','?view=communications&tab=feedback&status=all'],
      ]); ?>
      <form method="get" action="index.php" class="inline-form admin-search-form compact-search" aria-label="搜索客户反馈">
        <input type="hidden" name="view" value="communications"><input type="hidden" name="tab" value="feedback"><input type="hidden" name="status" value="<?=h($filter)?>">
        <select name="source" aria-label="反馈来源"><option value="all" <?=$source==='all'?'selected':''?>>全部来源</option><option value="account" <?=$source==='account'?'selected':''?>>已登录</option><option value="guest" <?=$source==='guest'?'selected':''?>>未登录</option></select>
        <input type="search" aria-label="反馈关键词" name="q" maxlength="100" placeholder="搜索账号、分组或反馈内容" value="<?=h($q)?>">
        <button class="btn" type="submit">搜索</button>
        <?php if($q!==''): ?><a class="btn" href="<?=h('?'.http_build_query(['view'=>'communications','tab'=>'feedback','status'=>$filter,'source'=>$source]))?>">清除</a><?php endif ?>
      </form>
      <?php foreach($rows as $f): ?>
      <details class="help-details record-disclosure" data-refresh-key="feedback-<?=(int)$f['id']?>-<?=$f['handled_at']?'handled':'pending'?>" <?=$f['handled_at']?'':'open'?>><summary><span class="record-title"><?=h($f['username']!==''?$f['username']:'未填写账号')?></span> <span class="record-meta"><?=$f['user_id']===null?'未登录（账号未验证）':'已登录 · '.h($f['group_name']??'未分组')?></span> <span class="pill <?=$f['handled_at']?'off':'ok'?>"><?=$f['handled_at']?'已处理':'待处理'?></span></summary>
        <p class="muted"><?=h(utc_to_cn($f['created_at']))?><?php if($f['user_id']===null && $f['contact']!==null): ?> · 联系方式（未验证）：<?=h($f['contact'])?><?php endif ?></p><div class="feedback-content"><?=nl2br(h($f['content']),false)?></div>
        <form data-ajax="feedback_handle"><input type="hidden" name="action" value="feedback_handle"><input type="hidden" name="id" value="<?=(int)$f['id']?>">
          <div class="field"><label for="feedback-note-<?=(int)$f['id']?>">处理备注（内部可见）</label><textarea id="feedback-note-<?=(int)$f['id']?>" name="handled_note" rows="2" maxlength="1000" placeholder="记录处理结果或跟进情况"><?=h($f['handled_note']??'')?></textarea></div>
          <button class="btn <?=$f['handled_at']?'':'primary'?>" type="submit"><?=$f['handled_at']?'保存处理备注':'标记已处理'?></button>
        </form>
        <?php if($f['handled_at']): ?><p class="muted">处理人 ID：<?=(int)$f['handled_by']?> · 处理时间：<?=h(utc_to_cn($f['handled_at']))?></p>
          <form data-ajax="feedback_reopen"><input type="hidden" name="action" value="feedback_reopen"><input type="hidden" name="id" value="<?=(int)$f['id']?>"><button class="btn" type="submit">重新打开</button></form>
        <?php endif ?>
        <button class="small-link danger-action" data-action="delete-feedback" data-id="<?=(int)$f['id']?>">删除反馈</button>
      </details>
      <?php endforeach ?>
      <?php if(!$rows): ?><p class="muted">没有符合条件的反馈</p><?php endif ?>
    </div>
    <?php endif;
    $link=static fn(int $p):string=>'index.php?'.http_build_query(['view'=>'communications','tab'=>$tab,'status'=>$filter,'source'=>$source,'q'=>$q,'announcement_status'=>$announcementFilter,'announcement_q'=>$announcementQ,'page'=>$p]);
    ?>
    <?php phonehub_admin_pagination($page,$pages,$link,'公告与反馈分页'); ?>
    <?php
}
