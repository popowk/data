<?php
declare(strict_types=1);

/**
 * Customer credential operations. Passwords are generated once and returned
 * only in the immediate authenticated admin response.
 */
function account_reset_password(int $userId): array {
    if ($userId<1) throw new RuntimeException('客户账号无效');
    $connection=db();
    if ($connection->inTransaction()) throw new RuntimeException('当前数据库事务正在执行，请稍后重试');
    $connection->beginTransaction();
    try {
        $target=sql('SELECT id,username FROM phonehub_users WHERE id=? FOR UPDATE',[$userId])->fetch();
        if (!$target) throw new RuntimeException('客户账号不存在');
        $password=random_password(24);
        $hash=password_hash_safe($password);
        sql('UPDATE phonehub_users SET password_hash=? WHERE id=?',[$hash,$userId]);
        sql('DELETE FROM phonehub_sessions WHERE user_id=?',[$userId]);
        // Only the reset event is stored, never the new password or hash.
        phonehub_account_history_record($userId,'password_reset',[],[]);
        audit('account_password',(string)$target['username']);
        $connection->commit();
        return ['username'=>(string)$target['username'],'password'=>$password];
    } catch (Throwable $e) {
        if ($connection->inTransaction()) $connection->rollBack();
        throw $e;
    }
}


/**
 * Delete only live customer authorization and bindings. Historical downloads,
 * feedback, usage, bulk job snapshots and audit remain keyed to the old ID.
 * Customer-row lock serializes with login, bind, password reset and bulk jobs.
 */
function account_delete(int $userId,string $confirmedName): array {
    require_global_admin();
    if ($userId<1 || $confirmedName==='' || strlen($confirmedName)>256)
        throw new RuntimeException('请确认要删除的客户账号');
    return account_delete_selected([$userId=>$confirmedName]);
}

/** Internal shared deletion path: validate all locked identities before any write. */
function account_delete_selected(array $confirmedNames): array {
    require_global_admin();
    if (!$confirmedNames || count($confirmedNames)>100)
        throw new RuntimeException('请选择 1–100 位客户');
    foreach($confirmedNames as $id=>$name)
        if (!is_int($id) || $id<1 || !is_string($name) || $name==='' || strlen($name)>256)
            throw new RuntimeException('客户确认信息无效');
    ksort($confirmedNames,SORT_NUMERIC);
    $ids=array_keys($confirmedNames);
    $pdo=db();$pdo->beginTransaction();
    try {
        $slots=implode(',',array_fill(0,count($ids),'?'));
        $targets=sql('SELECT id,username FROM phonehub_users WHERE id IN ('.$slots.') ORDER BY id FOR UPDATE',$ids)->fetchAll();
        if (count($targets)!==count($ids))
            throw new RuntimeException('部分客户已不存在，请刷新后重新选择');
        foreach($targets as $target)
            if (!hash_equals((string)$target['username'],$confirmedNames[(int)$target['id']]))
                throw new RuntimeException('客户账号已变更，请刷新后重新确认');
        $sessions=0;$mobiles=0;
        foreach($targets as $target) {
            $userId=(int)$target['id'];
            // Promote only still-active legacy bans before removing device bindings.
            $blocked=sql("SELECT DISTINCT d.phone_id FROM phonehub_mobile_devices d
              JOIN phonehub_mobile_blacklist b ON b.enabled=1 AND
              ((b.identifier_type='imei_hash' AND b.identifier_hash=d.imei_hash) OR
               (b.identifier_type='phone_hash' AND b.identifier_hash=d.phone_number_hash))
              WHERE d.user_id=? ORDER BY d.phone_id",[$userId])->fetchAll(PDO::FETCH_COLUMN);
            foreach ($blocked as $phone) {
                sql("INSERT INTO phonehub_mobile_blacklist(identifier_type,identifier_hash,reason,enabled,created_by)
                    VALUES('phone_id',?,'删除客户时保留历史设备禁令',1,?)
                    ON DUPLICATE KEY UPDATE enabled=1",[$phone,admin_id()]);
                audit('preserve_legacy_device_ban','phone='.substr($phone,0,12));
            }
            sql('INSERT INTO phonehub_deleted_customers(user_id,username,deleted_at) VALUES(?,?,UTC_TIMESTAMP())',
                [$userId,$target['username']]);
            phonehub_account_history_record($userId,'delete',[],[]);
            $sessions+=sql('DELETE FROM phonehub_sessions WHERE user_id=?',[$userId])->rowCount();
            $mobiles+=sql('DELETE FROM phonehub_mobile_devices WHERE user_id=?',[$userId])->rowCount();
            sql('DELETE FROM phonehub_user_meta WHERE user_id=?',[$userId]);
            if (sql('DELETE FROM phonehub_users WHERE id=?',[$userId])->rowCount()!==1)
                throw new RuntimeException('客户删除失败');
            audit('account_delete','id='.$userId.' username='.$target['username']);
        }
        $pdo->commit();
        return ['changed'=>count($targets),'revoked_sessions'=>$sessions,'removed_mobiles'=>$mobiles];
    } catch(Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** Bounded explicit selection; deletion requires exact customer identities. */
function account_bulk(array $input): array {
    require_global_admin();
    $raw=$input['ids']??null;$operation=$input['operation']??null;
    if (!is_array($raw) || count($raw)<1 || count($raw)>100 || !in_array($operation,['enable','disable','move','delete'],true))
        throw new RuntimeException('请选择 1–100 位客户及有效操作');
    $ids=[];
    foreach($raw as $value) {
        $id=filter_var($value,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
        if ($id===false) throw new RuntimeException('客户 ID 无效');
        $ids[]=$id;
    }
    $ids=array_values(array_unique($ids));sort($ids,SORT_NUMERIC);
    if (count($ids)!==count($raw) || ($input['confirmed']??'')!=='1')
        throw new RuntimeException('请重新确认所选客户');
    if ($operation==='delete') {
        $names=$input['confirm_names']??null;
        if (($input['confirm_delete']??null)!=='删除' || !is_array($names) || count($names)!==count($ids))
            throw new RuntimeException('请确认批量删除的客户账号');
        $selected=[];
        foreach($ids as $id) {
            $name=$names[$id]??null;
            if (!is_string($name) || $name==='' || strlen($name)>256)
                throw new RuntimeException('客户确认信息无效');
            $selected[$id]=$name;
        }
        return account_delete_selected($selected);
    }
    $group=0;
    if ($operation==='move') {
        $group=filter_var($input['group_id']??null,FILTER_VALIDATE_INT);
        if (!is_int($group) || $group<0) throw new RuntimeException('目标分组无效');
    }
    $pdo=db();$pdo->beginTransaction();
    try {
        if ($operation==='move' && $group && !sql('SELECT id FROM phonehub_groups WHERE id=? FOR UPDATE',[$group])->fetch())
            throw new RuntimeException('目标分组不存在');
        $slots=implode(',',array_fill(0,count($ids),'?'));
        $locked=array_map('intval',sql('SELECT id FROM phonehub_users WHERE id IN ('.$slots.') ORDER BY id FOR UPDATE',$ids)->fetchAll(PDO::FETCH_COLUMN));
        if ($locked!==$ids) throw new RuntimeException('部分客户已不存在，请重新选择');
        // New clients bind all cross-page selections to exact account names.
        // Older non-delete clients may omit the snapshot; their ID-only API is unchanged.
        if(array_key_exists('confirm_names',$input)){
            $names=$input['confirm_names'];
            if(!is_array($names)||count($names)!==count($ids))throw new RuntimeException('客户确认信息无效');
            $targets=sql('SELECT id,username FROM phonehub_users WHERE id IN ('.$slots.') ORDER BY id',$ids)->fetchAll();
            foreach($targets as $target){
                $name=$names[(int)$target['id']]??null;
                if(!is_string($name)||!hash_equals((string)$target['username'],$name))
                    throw new RuntimeException('客户账号已变更，请刷新后重新确认');
            }
        }
        $before=phonehub_account_history_snapshots($ids);
        $revoked=0;
        if ($operation==='move') {
            foreach($ids as $id) sql('INSERT INTO phonehub_user_meta(user_id,group_id) VALUES(?,?) ON DUPLICATE KEY UPDATE group_id=VALUES(group_id)',[$id,$group?:null]);
        } else {
            sql('UPDATE phonehub_users SET enabled=? WHERE id IN ('.$slots.')',array_merge([$operation==='enable'?1:0],$ids));
            if ($operation==='disable') $revoked=sql('DELETE FROM phonehub_sessions WHERE user_id IN ('.$slots.')',$ids)->rowCount();
        }
        $after=phonehub_account_history_snapshots($ids);$changed=0;
        foreach($ids as $id) if(phonehub_account_history_record($id,'account_bulk',$before[$id]??[],$after[$id]??[]))$changed++;
        audit('account_bulk',$operation.' selected='.count($ids).' changed='.$changed.' revoked='.$revoked);
        $pdo->commit();
        return ['changed'=>$changed,'revoked_sessions'=>$revoked];
    } catch(Throwable $e) {if($pdo->inTransaction())$pdo->rollBack();throw $e;}
}
