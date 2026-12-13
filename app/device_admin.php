<?php
declare(strict_types=1);
require_once __DIR__.'/devices.php';

function phonehub_device_selection_proof(string $kind,array $row): string {
    $key=$kind==='computers'?'device_id':'phone_id';
    return hash_hmac('sha256',json_encode([$kind,(int)$row['id'],(int)$row['user_id'],(string)$row[$key]],JSON_THROW_ON_ERROR),csrf());
}
/** Apply explicit current-page device selections in one bounded transaction. */
function phonehub_device_bulk_revoke(array $input): array {
    $kind=$input['kind']??null;
    if(!in_array($kind,['computers','mobiles'],true))
        throw new RuntimeException('设备类型无效');
    phonehub_require_action($kind==='computers'?'revoke_session':'mobile_revoke');
    $raw=$input['ids']??null;
    if(($input['confirmed']??null)!=='1'||!is_array($raw)||!count($raw)||count($raw)>30)
        throw new RuntimeException('请选择并确认 1–30 台设备');
    $ids=[];
    foreach($raw as $value){
        $id=filter_var($value,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
        if(!is_int($id))throw new RuntimeException('设备记录无效');
        $ids[]=$id;
    }
    if(count(array_unique($ids))!==count($ids))throw new RuntimeException('设备选择重复');
    sort($ids,SORT_NUMERIC);
    $table=$kind==='computers'?'phonehub_sessions':'phonehub_mobile_devices';
    $key=$kind==='computers'?'device_id':'phone_id';
    $slots=implode(',',array_fill(0,count($ids),'?'));
    $pdo=db();$pdo->beginTransaction();
    try{
        $candidates=sql("SELECT id,user_id,$key FROM $table WHERE id IN ($slots) ORDER BY id",$ids)->fetchAll();
        if(count($candidates)!==count($ids))throw new RuntimeException('设备记录已变化，请刷新后重选');
        $users=array_values(array_unique(array_map('intval',array_column($candidates,'user_id'))));
        sort($users,SORT_NUMERIC);
        // Same customer-before-device lock order as the single-device operations.
        $userSlots=implode(',',array_fill(0,count($users),'?'));
        $locked=sql("SELECT id FROM phonehub_users WHERE id IN ($userSlots) ORDER BY id FOR UPDATE",$users)->fetchAll(PDO::FETCH_COLUMN);
        if(count($locked)!==count($users))throw new RuntimeException('客户记录已变化，请刷新');
        $condition=$kind==='computers'?'expires_at>UTC_TIMESTAMP()':'enabled=1';
        $targets=sql("SELECT id,user_id,$key FROM $table WHERE id IN ($slots) AND $condition ORDER BY id FOR UPDATE",$ids)->fetchAll();
        if($targets!==$candidates)throw new RuntimeException('设备状态已变化，请刷新后重选');
        $proofs=$input['proofs']??null;
        if(!is_array($proofs)||count($proofs)!==count($ids))throw new RuntimeException('设备确认信息无效');
        $pairs=[];
        foreach($targets as $target){
            $proof=$proofs[(int)$target['id']]??null;
            if(!is_string($proof)||!hash_equals(phonehub_device_selection_proof($kind,$target),$proof))
                throw new RuntimeException('设备归属或指纹已变化，请刷新后重选');
            $pairs[$target['user_id'].':'.$target[$key]]=$target;
        }
        $changed=0;
        foreach($pairs as $target){
            if($kind==='computers')
                $changed+=sql('DELETE FROM phonehub_sessions WHERE user_id=? AND device_id=?',[$target['user_id'],$target['device_id']])->rowCount();
            else
                $changed+=sql('UPDATE phonehub_mobile_devices SET enabled=0 WHERE id=? AND enabled=1',[$target['id']])->rowCount();
        }
        audit('device_bulk_revoke',$kind.' selected='.count($pairs).' changed='.$changed);
        $pdo->commit();
        return ['selected'=>count($pairs),'changed'=>$changed];
    }catch(Throwable $e){if($pdo->inTransaction())$pdo->rollBack();throw $e;}
}
function device_admin_action(string $action): never {
    if($action==='device_bulk_revoke'){
        phonehub_require_action($action);
        $result=phonehub_device_bulk_revoke($_POST);
        json_response(['ok'=>true,'message'=>'已处理 '.$result['selected'].' 台设备']+$result);
    }
    require_admin();
    if ($action==='device_blacklist_add') {
        phonehub_require_action($action);
        $kind=(string)($_POST['kind']??'');
        $id=(int)($_POST['id']??0);
        $input=strtolower(trim((string)($_POST['identifier']??'')));
        $reason=trim((string)($_POST['reason']??'管理员禁止访问'));
        if (utf8_length($reason)>255 || $reason==='') throw new RuntimeException('拉黑原因不能为空且最多 255 字');
        if (!in_array($kind,['computer_id','phone_id'],true))
            throw new RuntimeException('不支持此类型的黑名单');
        $hash=null;
        if ($id>0) {
            if ($kind==='computer_id') {
                $row=sql('SELECT device_id FROM phonehub_sessions WHERE id=?',[$id])->fetch();
                $hash=$row['device_id']??null;
            } else {
                $col='phone_id';
                $row=sql("SELECT {$col} AS hash_value FROM phonehub_mobile_devices WHERE id=?",[$id])->fetch();
                $hash=$row['hash_value']??null;
            }
            if (!$hash) throw new RuntimeException('设备未记录对应标识，无法拉黑');
        } else {
            $hash=$input;
        }
        if (!is_string($hash) || !preg_match('/^[a-f0-9]{64}$/D',$hash))
            throw new RuntimeException('黑名单标识格式错误');
        db()->beginTransaction();
        try {
            device_insert_blacklist(db(),$kind,$hash,$reason,admin_id());
            if ($kind==='computer_id') sql('DELETE FROM phonehub_sessions WHERE device_id=?',[$hash]);
            if ($kind==='phone_id') sql('UPDATE phonehub_mobile_devices SET enabled=0 WHERE phone_id=?',[$hash]);
            audit('device_blacklist',$kind.'='.substr($hash,0,12));
            db()->commit();
        } catch(Throwable $e) { if(db()->inTransaction()) db()->rollBack();throw $e; }
        json_response(['ok'=>true,'message'=>'独立黑名单已生效，匹配设备的有效会话或绑定已撤销']);
    }
    throw new RuntimeException('未知设备管理操作');
}

function phonehub_device_bulk_toolbar(string $kind): void {
    $label=$kind==='computers'?'批量下线':'批量解绑';
    ?>
    <form id="device-bulk-form" class="inline-form customer-bulk-form" data-ajax="device_bulk_revoke">
      <input type="hidden" name="action" value="device_bulk_revoke">
      <input type="hidden" name="kind" value="<?=h($kind)?>">
      <output class="bulk-selection-count" data-device-selection-count aria-live="polite">已选 0 台</output>
      <button class="btn" type="submit" disabled><?=h($label)?></button>
      <button class="small-link" type="button" data-device-clear hidden>取消选择</button>
    </form>
    <?php
}
function device_admin_view(): void {
    require_admin();
    $canBlock=phonehub_role_can_action(admin_role(),'device_blacklist_add');
    $canBulk=phonehub_role_can_action(admin_role(),'device_bulk_revoke');
    $tab=(string)($_GET['device_tab']??'computers');
    if (!in_array($tab,['computers','mobiles','blacklist'],true)) $tab='computers';
    $search=phonehub_admin_search_text($_GET['device_q']??null,80);
    // Escape SQL LIKE wildcards as literal text. All untrusted values remain
    // parameterized; LIMIT/OFFSET are clamped integers, never user SQL.
    $like=phonehub_admin_like($search);
    $page=max(1,min(10000,(int)($_GET['device_page']??1)));
    $size=30;
    $params=[]; $where='';
    if ($search!=='') {
        if ($tab==='computers') {
            $where=" AND (u.username LIKE ? ESCAPE '!' OR s.device_id LIKE ? ESCAPE '!')";
            $params=[$like,$like];
        } elseif ($tab==='mobiles') {
            $where=" AND (u.username LIKE ? ESCAPE '!' OR d.phone_id LIKE ? ESCAPE '!' OR d.phone_model LIKE ? ESCAPE '!' OR d.display_name LIKE ? ESCAPE '!')";
            $params=[$like,$like,$like,$like];
        } else {
            $where=" AND (b.identifier_hash LIKE ? ESCAPE '!' OR b.reason LIKE ? ESCAPE '!')";
            $params=[$like,$like];
        }
    }
    $customerId=$tab!=='blacklist'?filter_var($_GET['user_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]):false;
    $customerId=$customerId?:null;
    if($customerId){$where.=' AND u.id=?';$params[]=$customerId;}
    $computers=[];$phones=[];$blacklist=[];$users=[];$replacementWarnings=[];
    // Always search customers server-side. A fixed 1000-user dropdown silently
    // hid valid customers on large deployments.
    $mobileCustomerQ=phonehub_admin_search_text($_GET['mobile_customer_q']??null,64);
    // One round trip for the three independent counters. Preserve the old
    // predicates (including historical records without a matching customer).
    $summary=sql("SELECT
        (SELECT COUNT(DISTINCT s.user_id,s.device_id) FROM phonehub_sessions s
          WHERE s.expires_at>UTC_TIMESTAMP()) AS computers,
        (SELECT COUNT(*) FROM phonehub_mobile_devices) AS mobiles,
        (SELECT COUNT(*) FROM phonehub_mobile_blacklist
          WHERE enabled=1 AND identifier_type IN ('computer_id','phone_id')) AS blacklist")->fetch();
    $computerCount=(int)$summary['computers'];
    $mobileCount=(int)$summary['mobiles'];
    $blacklistCount=(int)$summary['blacklist'];
    if ($tab==='computers') {
        $from=" FROM phonehub_sessions s JOIN phonehub_users u ON u.id=s.user_id
            WHERE s.expires_at>UTC_TIMESTAMP()".$where;
        $total=(int)sql("SELECT COUNT(DISTINCT s.user_id,s.device_id)".$from,$params)->fetchColumn();
        $page=min($page,max(1,(int)ceil($total/$size)));
        $offset=($page-1)*$size;
        $computers=$total>0?sql("SELECT p.id,p.user_id,u.username,p.device_id,p.expires_at,p.sessions
            FROM (SELECT MIN(s.id) AS id,s.user_id,s.device_id,
              MAX(s.expires_at) AS expires_at,COUNT(*) AS sessions".$from.
            " GROUP BY s.user_id,s.device_id ORDER BY id DESC LIMIT ".$size." OFFSET ".$offset.
            ") p JOIN phonehub_users u ON u.id=p.user_id ORDER BY p.id DESC",$params)->fetchAll():[];
        $replacementWarnings=sql("SELECT u.username,COUNT(*) AS event_count,
              SUM(e.replaced_count) AS displaced_total,MAX(e.created_at) AS latest_at
            FROM phonehub_computer_replacement_events e
            JOIN phonehub_users u ON u.id=e.user_id
            WHERE e.created_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 15 MINUTE)".($customerId?" AND e.user_id=?":"")."
            GROUP BY e.user_id,u.username HAVING COUNT(*)>=5
            ORDER BY event_count DESC LIMIT 10",$customerId?[$customerId]:[])->fetchAll();
    } elseif ($tab==='mobiles') {
        $from=" FROM phonehub_mobile_devices d JOIN phonehub_users u ON u.id=d.user_id
            WHERE 1=1".$where;
        $total=(int)sql("SELECT COUNT(*)".$from,$params)->fetchColumn();
        $page=min($page,max(1,(int)ceil($total/$size)));
        $offset=($page-1)*$size;
        $ids=phonehub_admin_page_ids('d.id',$from,$size,$offset);
        $phones=$total>0?sql("SELECT d.id,d.user_id,u.username,d.phone_id,d.display_name,
            d.phone_model,d.enabled,d.last_seen,d.created_at,
            EXISTS(SELECT 1 FROM phonehub_mobile_blacklist b WHERE b.enabled=1 AND
                ((b.identifier_type='phone_id' AND b.identifier_hash=d.phone_id) OR
                 (b.identifier_type='imei_hash' AND d.imei_hash IS NOT NULL AND b.identifier_hash=d.imei_hash) OR
                 (b.identifier_type='phone_hash' AND d.phone_number_hash IS NOT NULL AND b.identifier_hash=d.phone_number_hash))) AS blacklisted
            FROM ".$ids." JOIN phonehub_mobile_devices d ON d.id=page_ids.page_id
            JOIN phonehub_users u ON u.id=d.user_id ORDER BY d.id DESC",$params)->fetchAll():[];
        if (utf8_length($mobileCustomerQ)>=2) {
            $customerLike=phonehub_admin_like($mobileCustomerQ);
            $users=sql("SELECT u.id,u.username,COALESCE(m.mobile_limit,0) AS mobile_limit
              FROM phonehub_users u LEFT JOIN phonehub_user_meta m ON m.user_id=u.id
              WHERE u.username LIKE ? ESCAPE '!' ORDER BY (u.username=?) DESC,u.username ASC LIMIT 25",
              [$customerLike,$mobileCustomerQ])->fetchAll();
        }
    } else {
        $from=" FROM phonehub_mobile_blacklist b WHERE b.enabled=1
            AND b.identifier_type IN ('computer_id','phone_id')".$where;
        // The unfiltered blacklist summary and list count use identical predicates.
        $total=$search===''?$blacklistCount:(int)sql("SELECT COUNT(*)".$from,$params)->fetchColumn();
        $page=min($page,max(1,(int)ceil($total/$size)));
        $offset=($page-1)*$size;
        $ids=phonehub_admin_page_ids('b.id',$from,$size,$offset);
        $blacklist=$total>0?sql("SELECT b.id,b.identifier_type,b.identifier_hash,b.reason,b.created_at FROM ".$ids.
            " JOIN phonehub_mobile_blacklist b ON b.id=page_ids.page_id ORDER BY b.id DESC",$params)->fetchAll():[];
    }
    $pages=max(1,(int)ceil($total/$size));
    $pageLink=static function(int $target) use ($tab,$search,$mobileCustomerQ,$customerId): string {
        $query=['view'=>'devices','device_tab'=>$tab,'device_q'=>$search,'device_page'=>$target];
        if ($tab==='mobiles' && $mobileCustomerQ!=='') $query['mobile_customer_q']=$mobileCustomerQ;
        if($customerId)$query['user_id']=$customerId;
        return 'index.php?'.http_build_query($query);
    };
    ?>
    <div class="page-title"><div><h1>设备管理</h1></div></div>
    <div class="device-summary" aria-label="全站设备统计">
      <div class="device-summary-card"><span>有效电脑会话</span><strong><?=$computerCount?></strong><small>不是实时在线数</small></div>
      <div class="device-summary-card"><span>手机记录</span><strong><?=$mobileCount?></strong><small>包含已解绑</small></div>
      <div class="device-summary-card"><span>黑名单</span><strong><?=$blacklistCount?></strong></div>
    </div>
    <?php
    $deviceTabItems=[];
    foreach(['computers'=>'电脑设备','mobiles'=>'安卓手机','blacklist'=>'禁止访问'] as $key=>$label)
        $deviceTabItems[$key]=[$label,'index.php?'.http_build_query(['view'=>'devices','device_tab'=>$key,'device_q'=>$search,'user_id'=>$key!=='blacklist'?$customerId:null])];
    phonehub_admin_tabs('设备管理分类',$tab,$deviceTabItems);
    ?>
    <form method="get" action="index.php" class="device-search-form admin-search-form">
      <input type="hidden" name="view" value="devices"><input type="hidden" name="device_tab" value="<?=h($tab)?>"><?php if($customerId): ?><input type="hidden" name="user_id" value="<?=(int)$customerId?>"><span class="muted">客户 #<?=(int)$customerId?></span><a class="small-link" href="?view=devices&amp;device_tab=<?=h($tab)?>">查看全部客户</a><?php endif ?><?php if($tab==='mobiles' && $mobileCustomerQ!==''): ?><input type="hidden" name="mobile_customer_q" value="<?=h($mobileCustomerQ)?>"><?php endif ?>
      <label for="device-search">搜索设备</label>
      <input id="device-search" name="device_q" value="<?=h($search)?>" maxlength="80" placeholder="客户账号 / 设备指纹 / 手机型号 / 拉黑原因">
      <button type="submit" class="btn">搜索</button>
      <?php if($search!==''): ?><a class="btn" href="<?=h('index.php?'.http_build_query(array_merge(['view'=>'devices','device_tab'=>$tab,'user_id'=>$customerId],$tab==='mobiles' && $mobileCustomerQ!==''?['mobile_customer_q'=>$mobileCustomerQ]:[])))?>">清除</a><?php endif ?>
      <span class="muted">匹配 <?=$total?> 条</span>
    </form>
    <?php if($tab==='computers'): ?>
    <section>
      <div class="card"><div class="card-head"><h2>电脑设备与会话</h2></div>
        <?php if($canBulk)phonehub_device_bulk_toolbar('computers'); ?>
        <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="computers"><table><thead><tr><?php if($canBulk): ?><th><input type="checkbox" data-device-select-all aria-label="选择本页全部可操作设备"></th><?php endif ?><th>客户账号</th><th>电脑 ID</th><th>会话数</th><th>会话到期</th><th>操作</th></tr></thead><tbody>
        <?php foreach($computers as $d): ?>
        <tr><?php if($canBulk): ?><td><input type="checkbox" form="device-bulk-form" name="ids[]" value="<?=(int)$d['id']?>" data-device-proof="<?=h(phonehub_device_selection_proof('computers',$d))?>" aria-label="选择 <?=h($d['username'])?> 的电脑 <?=h(substr($d['device_id'],0,8))?>"></td><?php endif ?><td><b><?=h($d['username'])?></b></td>
          <td><div class="row-actions"><code><?=h(substr($d['device_id'],0,20))?>…</code>
            <button class="small-link" type="button" data-device-copy="<?=h($d['device_id'])?>" title="复制完整电脑 ID">复制 ID</button></div></td>
          <td><?=(int)$d['sessions']?></td><td><?=h(utc_to_cn($d['expires_at']))?></td>
          <td><div class="row-actions"><button class="small-link" data-action="revoke-session" data-id="<?=(int)$d['id']?>" title="撤销该电脑全部会话" aria-label="撤销该电脑全部会话">踢下线</button>
          <?php if($canBlock): ?><button class="small-link danger-action" data-action="device-block" data-kind="computer_id" data-id="<?=(int)$d['id']?>" title="拉黑电脑 ID" aria-label="拉黑电脑 ID">拉黑</button><?php endif ?></div></td></tr>
        <?php endforeach ?>
        <?php if(!$computers): ?><tr><td colspan="<?=$canBulk?6:5?>" class="empty-result">没有符合条件的电脑设备</td></tr><?php endif ?>
        </tbody></table></div></div>
    </section>
    <?php if($replacementWarnings): ?>
    <div class="card"><div class="card-head"><h2>频繁换机提示</h2><span class="count">15 分钟内至少 5 次自动换机</span></div>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动"><table><thead><tr><th>客户账号</th><th>换机事件</th><th>撤销电脑数</th><th>最近发生时间</th></tr></thead><tbody>
        <?php foreach($replacementWarnings as $warn): ?>
        <tr><td><?=h($warn['username'])?></td><td><?=(int)$warn['event_count']?></td><td><?=(int)$warn['displaced_total']?></td><td><?=h(utc_to_cn($warn['latest_at']))?></td></tr>
        <?php endforeach ?>
      </tbody></table></div>
      <p class="footnote">仅提醒，不自动封禁；不保存被替换设备 ID、Token 或网络地址。</p></div>
    <?php endif ?>
    <?php endif ?>
    <?php if($tab==='mobiles'): ?>
    <section>
      <div class="card"><div class="card-head"><h2>安卓手机绑定</h2></div>
        <?php if($canBulk)phonehub_device_bulk_toolbar('mobiles'); ?>
        <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="mobiles"><table><thead><tr><?php if($canBulk): ?><th><input type="checkbox" data-device-select-all aria-label="选择本页全部可操作设备"></th><?php endif ?><th>客户</th><th>型号 / 名称</th><th>设备指纹</th><th>状态</th><th>最近活动</th><th>操作</th></tr></thead><tbody>
        <?php foreach($phones as $d): ?>
          <tr><?php if($canBulk): ?><td><?php if((int)$d['enabled']): ?><input type="checkbox" form="device-bulk-form" name="ids[]" value="<?=(int)$d['id']?>" data-device-proof="<?=h(phonehub_device_selection_proof('mobiles',$d))?>" aria-label="选择 <?=h($d['username'])?> 的手机 <?=h(substr($d['phone_id'],0,8))?>"><?php endif ?></td><?php endif ?><td><b><?=h($d['username'])?></b></td><td><?=h($d['phone_model']?:'型号未上报')?><small class="device-subline"><?=h($d['display_name'])?></small></td>
          <td><code><?=h(substr($d['phone_id'],0,14))?>…</code></td>
          <td><span class="pill <?=((int)$d['blacklisted']||(int)$d['enabled']===0)?'off':'ok'?>"><?=((int)$d['blacklisted'])?'已拉黑':((int)$d['enabled']===1?'已绑定':'已解绑')?></span></td>
          <td><?=h(utc_to_cn($d['last_seen']?:$d['created_at']))?></td>
          <td class="device-commands"><div class="row-actions">
            <?php if((int)$d['enabled']): ?><button class="small-link" data-action="mobile-revoke" data-id="<?=(int)$d['id']?>">解绑</button><?php endif ?>
            <?php if($canBlock): ?>
              <button class="small-link danger-action" data-action="device-block" data-kind="phone_id" data-id="<?=(int)$d['id']?>">拉黑指纹</button>
            <?php endif ?>
          </div></td></tr>
        <?php endforeach ?>
        <?php if(!$phones): ?><tr><td colspan="<?=$canBulk?7:6?>" class="empty-result">没有符合条件的手机记录</td></tr><?php endif ?>
        </tbody></table></div>
        <details class="help-details" data-refresh-key="mobile-privacy"><summary>设备指纹与隐私</summary><p>仅使用手机指纹进行设备授权及操作包下载限制；不采集 IMEI 或手机号，历史敏感资料不再显示。</p></details>
      </div>
      <details class="card admin-disclosure" data-refresh-key="mobile-bind" <?=$mobileCustomerQ!==''?'open':''?>><summary>管理员手动绑定手机</summary>
        <form class="device-search-form admin-search-form" method="get" action="index.php">
          <input type="hidden" name="view" value="devices"><input type="hidden" name="device_tab" value="mobiles"><?php if($search!==''): ?><input type="hidden" name="device_q" value="<?=h($search)?>"><?php endif ?>
          <label for="mobile-customer-q">先查找客户</label>
          <input id="mobile-customer-q" name="mobile_customer_q" minlength="2" maxlength="64"
            value="<?=h($mobileCustomerQ)?>" placeholder="输入至少两个字符，支持所有客户账号" required>
          <button class="btn" type="submit">查找客户</button>
          <?php if(count($users)>=25): ?><span class="muted">最多显示 25 个匹配项，可继续缩小关键词</span><?php endif ?>
        </form>
        <form data-ajax="mobile_add"><input type="hidden" name="action" value="mobile_add">
          <div class="form-grid">
            <div class="field"><label for="device-user_id">客户账号</label><select required id="device-user_id" name="user_id"><option value=""><?=utf8_length($mobileCustomerQ)>=2?'选择匹配的客户':'请先查询客户'?></option><?php foreach($users as $u): ?><option value="<?=(int)$u['id']?>"><?=h($u['username'])?>（<?=(int)$u['mobile_limit']?> 台）</option><?php endforeach ?></select><?php if(utf8_length($mobileCustomerQ)>=2 && !$users): ?><small class="footnote">未找到匹配客户，请更换关键词</small><?php endif ?></div>
            <div class="field"><label for="device-display_name">手机名称</label><input id="device-display_name" name="display_name" maxlength="120" placeholder="客户手机"></div>
            <div class="field"><label for="device-phone_model">手机型号</label><input id="device-phone_model" name="phone_model" maxlength="120" placeholder="例如 Samsung Galaxy S24"></div>
            <div class="field"><label for="device-phone_id">手机指纹（SHA-256）</label><input id="device-phone_id" name="phone_id" pattern="[a-fA-F0-9]{64}" maxlength="64" required placeholder="64 位设备指纹"></div>
          </div>
          <button class="btn primary" type="submit">绑定手机</button>
        </form>
        <details class="help-details" data-refresh-key="mobile-legacy-help"><summary>旧版客户端兼容</summary><p>旧版客户端仍可以连接，上传的 IMEI/手机号字段将被服务器忽略。</p></details>
      </details>
    </section>
    <?php endif ?>
    <?php if($tab==='blacklist'): ?>
    <section>
      <?php if($canBlock): ?><details class="card admin-disclosure" data-refresh-key="blacklist-add"><summary>单独禁止指定标识</summary>
        <form data-ajax="device_blacklist_add" data-confirm-submit="确认独立拉黑此标识？匹配电脑会话或手机绑定将立即撤销。">
          <input type="hidden" name="action" value="device_blacklist_add">
          <div class="form-grid">
            <div class="field"><label for="device-kind">禁止类型</label><select id="device-kind" name="kind" required><option value="computer_id">电脑 ID</option><option value="phone_id">手机指纹</option></select></div>
            <div class="field"><label for="device-identifier">标识原值</label><input id="device-identifier" name="identifier" required placeholder="电脑或手机指纹（64 位十六进制）"></div>
            <div class="field"><label for="device-reason">原因</label><input id="device-reason" name="reason" maxlength="255" required value="管理员禁止访问"></div>
          </div>
          <button class="btn primary" type="submit">加入黑名单</button>
        </form>
      </details><?php endif ?>
      <div class="card"><div class="card-head"><h2>有效禁止访问记录</h2><span class="count">筛选后共 <?=$total?> 条</span></div>
        <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="blacklist"><table><thead><tr><th>禁止类型</th><th>标识摘要</th><th>原因</th><th>创建时间</th><th>操作</th></tr></thead><tbody>
        <?php foreach($blacklist as $b): $typeName=['computer_id'=>'电脑 ID','phone_id'=>'手机指纹'][$b['identifier_type']]??'其他'; ?>
          <tr><td><?=h($typeName)?></td><td><code><?=h(substr($b['identifier_hash'],0,16))?>…</code></td>
            <td class="table-wrap-cell"><?=h($b['reason'])?></td><td><?=h(utc_to_cn($b['created_at']))?></td>
            <td><?php if($canBlock): ?><button class="small-link" data-action="mobile-unblacklist" data-id="<?=(int)$b['id']?>">解除拉黑</button><?php else: ?><span class="muted">设备管理员操作</span><?php endif ?></td>
          </tr>
        <?php endforeach ?>
        <?php if(!$blacklist): ?><tr><td colspan="5" class="empty-result">没有符合条件的黑名单记录</td></tr><?php endif ?>
        </tbody></table></div>
      </div>
    </section>
    <?php endif ?>
    <?php phonehub_admin_pagination($page,$pages,$pageLink,'设备分页','device-pager',false); ?>
    <?php
}
