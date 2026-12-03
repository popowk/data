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
    $pdo=db();
    $pdo->beginTransaction();
    try {
        $target=sql('SELECT id,username FROM phonehub_users WHERE id=? FOR UPDATE',[$userId])->fetch();
        if (!$target || !hash_equals((string)$target['username'],$confirmedName))
            throw new RuntimeException('客户不存在或账号已变更，请刷新后重新确认');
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
        $sessions=sql('DELETE FROM phonehub_sessions WHERE user_id=?',[$userId])->rowCount();
        $mobiles=sql('DELETE FROM phonehub_mobile_devices WHERE user_id=?',[$userId])->rowCount();
        sql('DELETE FROM phonehub_user_meta WHERE user_id=?',[$userId]);
        if (sql('DELETE FROM phonehub_users WHERE id=?',[$userId])->rowCount()!==1)
            throw new RuntimeException('客户删除失败');
        audit('account_delete','id='.$userId.' username='.$target['username']);
        $pdo->commit();
        return ['revoked_sessions'=>$sessions,'removed_mobiles'=>$mobiles];
    } catch(Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}
