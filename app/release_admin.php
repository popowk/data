<?php
declare(strict_types=1);
require_once __DIR__.'/releases.php';

/**
 * Legacy encrypted operation packages are opaque, client-generated JSON.
 * Server verifies transport structure and sizes, NOT the embedded ciphertext
 * or vendor signature (there is no trusted client envelope signing key here).
 * Never log or return the 32-byte content key.
 */
const OPERATION_PACKAGE_MAX_BYTES = 12582912; // 12 MiB; DB MEDIUMTEXT < 16 MiB
function operation_package_decode(string $json,?string $expectedId=null,?int $expectedVersion=null): array {
    if ($json==='' || strlen($json)>OPERATION_PACKAGE_MAX_BYTES)
        throw new RuntimeException('操作包 JSON 大小须在 1 字节至 12 MiB 之间');
    try {$data=json_decode($json,true,32,JSON_THROW_ON_ERROR);}
    catch(JsonException $e) {throw new RuntimeException('操作包不是有效 JSON 文件');}
    if (!is_array($data) || array_is_list($data) ||
        !isset($data['envelope'],$data['content_key']) ||
        !is_array($data['envelope']) || array_is_list($data['envelope']) ||
        !is_string($data['content_key']))
        throw new RuntimeException('操作包须包含 envelope 对象及 content_key 字符串');
    if (array_diff(array_keys($data),['envelope','content_key','package_id','version']))
        throw new RuntimeException('操作包包含不支持的顶层字段');
    if ($expectedId!==null && array_key_exists('package_id',$data) &&
        $data['package_id']!==$expectedId)
        throw new RuntimeException('文件中的 package_id 与发布目标不一致');
    if ($expectedVersion!==null && array_key_exists('version',$data) &&
        $data['version']!==$expectedVersion)
        throw new RuntimeException('文件中的 version 与发布版本不一致');
    $env=$data['envelope'];
    foreach (['manifest','signature','nonce','ciphertext'] as $key) {
        if (!isset($env[$key]) || !is_string($env[$key]) || $env[$key]==='')
            throw new RuntimeException('加密操作包缺少 '.$key.' 字符串');
        if (base64_decode($env[$key],true)===false)
            throw new RuntimeException('加密操作包的 '.$key.' 不是有效 Base64');
    }
    $sig=base64_decode($env['signature'],true);
    $nonce=base64_decode($env['nonce'],true);
    $cipher=base64_decode($env['ciphertext'],true);
    $manifest=base64_decode($env['manifest'],true);
    $key=base64_decode($data['content_key'],true);
    if (!is_string($sig) || strlen($sig)!==64)
        throw new RuntimeException('操作包签名字节长度应为 64');
    if (!is_string($nonce) || !in_array(strlen($nonce),[12,24],true))
        throw new RuntimeException('操作包 nonce 长度必须是 12 或 24 字节');
    if (!is_string($manifest) || $manifest==='' || !is_string($cipher) || $cipher==='')
        throw new RuntimeException('操作包清单或密文不能为空');
    if (!is_string($key) || strlen($key)!==32 || strlen($data['content_key'])>64)
        throw new RuntimeException('操作包 content_key 必须是 32 字节的 Base64');
    $encoded=json_encode($env,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
    if (strlen($encoded)>16777215)
        throw new RuntimeException('操作包密文超过数据库字段上限');
    return ['envelope'=>$encoded,'content_key'=>$data['content_key']];
}
function operation_package_publish_record(string $packageId,int $version,string $payload): array {
    require_global_admin();
    if (!preg_match('/^[a-z0-9-]{1,32}$/D',$packageId))
        throw new RuntimeException('操作包 ID 应为 1–32 位小写字母、数字或连字符');
    if ($version<1 || $version>2147483647)
        throw new RuntimeException('操作包版本须为 1–2147483647 的整数');
    $record=operation_package_decode($payload,$packageId,$version);
    db()->beginTransaction();
    try {
        release_version_assert_newer('package',$packageId,'',(string)$version);
        sql('INSERT INTO phonehub_packages(package_id,version,envelope,content_key,enabled) VALUES(?,?,?,?,1)',
            [$packageId,$version,$record['envelope'],$record['content_key']]);
        $id=(int)db()->lastInsertId();
        release_version_advance('package',$packageId,'',(string)$version);
        audit('package_publish',$packageId.' v'.$version.' #'.$id);
        db()->commit();
    } catch(Throwable $e) {
        if(db()->inTransaction())db()->rollBack();
        if ($e instanceof PDOException && $e->getCode()==='23000') throw new RuntimeException('此操作包版本已存在，不允许重复发布',0,$e);
        throw $e;
    }
    return ['id'=>$id,'package_id'=>$packageId,'version'=>$version,
        'message'=>'已发布加密操作包 '.$packageId.' v'.$version];
}
function operation_package_publish_upload(array $file,array $post): array {
    require_global_admin();
    if (!isset($file['error']) || (int)$file['error']!==UPLOAD_ERR_OK ||
        !is_uploaded_file((string)($file['tmp_name']??'')))
        throw new RuntimeException('上传失败；请检查 JSON 文件及 PHP 上传大小限制');
    $size=(int)($file['size']??0);
    $path=(string)($file['tmp_name']??'');
    if ($size<1 || $size>OPERATION_PACKAGE_MAX_BYTES || !is_file($path) ||
        filesize($path)!==$size)
        throw new RuntimeException('加密操作包 JSON 不可为空或超过 12 MiB');
    $name=(string)($file['name']??'');
    if (!preg_match('/^[a-zA-Z0-9_.-]{1,160}\.json$/iD',$name))
        throw new RuntimeException('请上传名称安全、扩展名为 .json 的加密操作包');
    $bytes=file_get_contents($path);
    if (!is_string($bytes) || strlen($bytes)!==$size)
        throw new RuntimeException('加密操作包文件读取失败');
    $identity=operation_package_identity($bytes,$post);
    return operation_package_publish_record($identity['package_id'],$identity['version'],$bytes);
}
/** Only explicit file metadata is used; never guess from filenames or expose keys. */
function operation_package_identity(string $bytes,array $post): array {
    try {$data=json_decode($bytes,true,32,JSON_THROW_ON_ERROR);}
    catch(JsonException $e) {throw new RuntimeException('操作包不是有效 JSON 文件');}
    if(!is_array($data) || array_is_list($data)) throw new RuntimeException('操作包格式无效');
    $id=$post['package_id']??'';$version=$post['version']??'';
    if (!is_string($id) || (!is_string($version) && !is_int($version))) throw new RuntimeException('操作包发布参数无效');
    $version=(string)$version;
    if(array_key_exists('package_id',$data)) {
        if(!is_string($data['package_id']) || !preg_match('/^[a-z0-9-]{1,32}$/D',$data['package_id']))
            throw new RuntimeException('文件内操作包 ID 无效');
        if($id!=='' && $id!==$data['package_id']) throw new RuntimeException('文件中的 package_id 与发布目标不一致');
        $id=$data['package_id'];
    }
    if(array_key_exists('version',$data)) {
        if(!is_int($data['version']) || $data['version']<1 || $data['version']>2147483647)
            throw new RuntimeException('文件内版本号无效');
        if($version!=='' && $version!==(string)$data['version']) throw new RuntimeException('文件中的 version 与发布版本不一致');
        $version=(string)$data['version'];
    }
    if(!preg_match('/^[a-z0-9-]{1,32}$/D',$id)) throw new RuntimeException('请选择或填写操作包 ID');
    if(!preg_match('/^[1-9][0-9]{0,9}$/D',$version) || (int)$version>2147483647)
        throw new RuntimeException('操作包版本须为 1–2147483647 的整数');
    return ['package_id'=>$id,'version'=>(int)$version];
}
function operation_package_toggle(int $id): array {
    require_global_admin();
    if ($id<1) throw new RuntimeException('操作包版本 ID 不正确');
    $row=sql('SELECT id,package_id,version,enabled FROM phonehub_packages WHERE id=?',[$id])->fetch();
    if (!$row) throw new RuntimeException('此操作包历史版本不存在');
    $next=(int)$row['enabled']?0:1;
    sql('UPDATE phonehub_packages SET enabled=? WHERE id=?',[$next,$id]);
    audit('package_toggle',$row['package_id'].' v'.$row['version'].' enabled='.$next);
    return ['message'=>$next?'操作包版本已恢复':'操作包版本已停用',
        'enabled'=>$next,'id'=>$id];
}

function release_admin_action(string $action): never {
    require_global_admin();
    if ($action==='main_program_url_save') {
        $url=main_program_validate_download_url((string)($_POST['download_url']??''));
        sql('INSERT INTO phonehub_download_settings(resource,download_url)
            VALUES(?,?) ON DUPLICATE KEY UPDATE download_url=VALUES(download_url)',
            ['main_program',$url]);
        audit('main_program_url_save','main_program');
        json_response(['ok'=>true,'message'=>'官网主程序下载地址已保存；客户端缓存最长约 5 分钟更新']);
    }
    if ($action==='scrcpy_url_save') {
        $url=scrcpy_validate_download_url((string)($_POST['download_url']??''));
        sql('INSERT INTO phonehub_download_settings(resource,download_url)
            VALUES(?,?) ON DUPLICATE KEY UPDATE download_url=VALUES(download_url)',
            ['scrcpy',$url]);
        // Avoid recording the full public URL or signed query tokens in audit.
        audit('scrcpy_url_save','scrcpy');
        json_response(['ok'=>true,'message'=>'scrcpy 下载地址已保存；客户端缓存最长约 5 分钟更新']);
    }
    if ($action==='release_publish') {
        $r=release_publish($_FILES['file']??[],$_POST);
        json_response(['ok'=>true,'message'=>'已发布签名更新包 '.$r['platform'].' v'.$r['version']]+$r);
    }
    if ($action==='release_toggle') {
        $result=release_toggle((int)($_POST['id']??0));
        json_response(['ok'=>true]+$result);
    }
    if (in_array($action,['release_cleanup_preview','release_cleanup_apply'],true)) {
        release_cleanup_action($action);
    }
    if ($action==='release_delete') {
        $result=release_delete_obsolete_core((int)($_POST['id']??0));
        json_response(['ok'=>true]+$result);
    }
    if ($action==='package_publish') {
        json_response(['ok'=>true]+operation_package_publish_upload($_FILES['file']??[],$_POST));
    }
    if ($action==='package_toggle') {
        json_response(['ok'=>true]+operation_package_toggle((int)($_POST['id']??0)));
    }
    throw new RuntimeException('未知发布管理操作');
}
/**
 * Aggregate only package IDs present in the current overview filter. The
 * package_id/downloaded_at index keeps historical statistics off a full-table
 * scan when the download log grows.
 */
function operation_package_download_stats(array $packageIds,?PDO $connection=null): array {
    $ids=array_values(array_unique(array_filter($packageIds,static fn($id)=>
        is_string($id) && preg_match('/^[a-z0-9-]{1,32}$/D',$id))));
    $stats=[];
    $query=static function(string $statement,array $params) use ($connection): PDOStatement {
        if ($connection instanceof PDO) {
            $prepared=$connection->prepare($statement);$prepared->execute($params);return $prepared;
        }
        return sql($statement,$params);
    };
    foreach(array_chunk($ids,500) as $chunk) {
        $slots=implode(',',array_fill(0,count($chunk),'?'));
        $rows=$query('SELECT package_id,COUNT(*) AS total,
            SUM(downloaded_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY)) AS last30,
            MAX(downloaded_at) AS latest
            FROM phonehub_package_downloads WHERE package_id IN ('.$slots.')
            GROUP BY package_id',$chunk)->fetchAll();
        foreach($rows as $row) $stats[(string)$row['package_id']]=$row;
    }
    return $stats;
}
/**
 * Display latest usable version per type, all-time and 30-day download counts
 * PER PACKAGE ID (historical download records did not store package version).
 * Read-only roles can view metadata without receiving any envelope/key bytes.
 */
function release_package_overview(): void {
    $pkgQ=phonehub_admin_search_text($_GET['pkg_q']??null,32);
    if (!preg_match('/^[a-z0-9-]{0,32}$/D',$pkgQ)) $pkgQ='';
    $pattern='%'.$pkgQ.'%';
    // Reuse grouped counts for pagination instead of scanning the same set twice.
    $summaryRows=sql('SELECT package_id,COUNT(*) AS versions,MAX(version) AS latest_version,
        MAX(CASE WHEN enabled=1 THEN version ELSE NULL END) AS latest_enabled
        FROM phonehub_packages WHERE package_id LIKE ? GROUP BY package_id ORDER BY package_id',
        [$pattern])->fetchAll();
    $pkgTotal=array_sum(array_map(static fn($row)=>(int)$row['versions'],$summaryRows));
    $pkgSize=10;
    $pkgPages=max(1,(int)ceil($pkgTotal/$pkgSize));
    $pkgPage=min($pkgPages,phonehub_admin_page($_GET['pkg_page']??1));
    $pkgOffset=($pkgPage-1)*$pkgSize;
    $rows=$pkgTotal>0?sql('SELECT id,package_id,version,enabled,created_at FROM phonehub_packages
        WHERE package_id LIKE ? ORDER BY package_id ASC,version DESC,id DESC LIMIT '.$pkgSize.' OFFSET '.$pkgOffset,
        [$pattern])->fetchAll():[];
    $stats=operation_package_download_stats(array_map(
        static fn($row)=>(string)$row['package_id'],$summaryRows));
    $groups=[];$categories=[];
    foreach ($summaryRows as $entry) {
        $id=(string)$entry['package_id'];
        $groups[$id]=$entry;
        $category=phonehub_operation_package_category($id);
        $categories[$category][$id]=$entry;
    }
    $role=admin_role();
    $packageView=phonehub_role_can_view($role,'releases')?'releases':'packages';
    $packagePageLink=static fn(int $page): string =>
        'index.php?'.http_build_query(['view'=>$packageView,'pkg_q'=>$pkgQ,'pkg_page'=>$page]).'#legacy-operation-packages';
    $canEdit=phonehub_role_can_action($role,'package_publish');
    ?>
    <section class="card" id="legacy-operation-packages">
      <div class="card-head"><h2>操作包管理中心</h2><span class="count"><?=count($categories)?> 个分类 · <?=count($groups)?> 个独立包 · 共 <?=$pkgTotal?> 个版本</span></div>
      <?php if($canEdit): ?>
      <details class="admin-disclosure" data-refresh-key="package-publish"><summary>上传并发布加密操作包</summary>
      <form data-ajax="package_publish" enctype="multipart/form-data" class="package-publish-form">
        <input type="hidden" name="action" value="package_publish">
        <div class="form-grid">
          <div class="field"><label for="pkg-upload-id">操作包 ID</label><input id="pkg-upload-id" name="package_id" list="operation-package-targets" pattern="[a-z0-9-]{1,32}" maxlength="32" placeholder="douyin（旧格式手填）">
            <datalist id="operation-package-targets">
              <option value="douyin" label="抖音 · 主操作包"></option>
              <option value="douyin-notification" label="抖音 · 通知操作包"></option>
              <option value="xiaohongshu" label="小红书"></option>
              <option value="mcp" label="MCP"></option>
              <option value="skill" label="Skill"></option>
              <option value="mcp-codex" label="Codex MCP"></option>
              <option value="mcp-harness" label="DeepSeek Harness MCP"></option>
            </datalist></div>
          <div class="field"><label for="pkg-upload-version">新版本号（整数）</label><input id="pkg-upload-version" name="version" type="number" min="1" max="2147483647" step="1" placeholder="2（旧格式手填）"></div>
          <div class="field span2"><label for="pkg-upload-file">加密封装 JSON（最多 12 MiB）</label><input id="pkg-upload-file" name="file" type="file" accept=".json,application/json" required><small class="muted" data-package-identity>选择文件后自动识别包 ID 和版本。</small></div>
        </div>
        <div class="editor-actions"><button class="btn primary" data-confirm-submit="确认上传并立即启用此加密操作包版本？现有客户可能开始下载新版本。">上传并发布加密操作包</button></div>
      </form>
      <details class="help-details" data-refresh-key="package-help"><summary>操作包格式与授权说明</summary>
        <p>抖音主包与通知包共用“抖音”授权，但各自独立发布；客户端仍按原包 ID 下载。</p>
        <p>仅接受加密工具生成的 JSON：<code>{"envelope":{"manifest":"Base64","signature":"Base64","nonce":"Base64","ciphertext":"Base64"},"content_key":"Base64"}</code>。版本不可覆盖，发布后默认使用已启用的最高版本。</p>
      </details>
      </details>
      <?php endif ?>
      <div class="card-head package-subsection-head"><h2>操作包概览</h2></div>
      <form class="device-search-form admin-search-form" method="get" action="index.php">
        <input type="hidden" name="view" value="<?=h($packageView)?>">
        <input aria-label="操作包 ID" id="pkg-history-filter" name="pkg_q" maxlength="32" pattern="[a-z0-9-]*"
          value="<?=h($pkgQ)?>" placeholder="筛选操作包 ID">
        <button type="submit" class="btn">搜索</button>
        <?php if($pkgQ!==''): ?><a class="btn" href="<?=h('index.php?'.http_build_query(['view'=>$packageView]).'#legacy-operation-packages')?>">清除</a><?php endif ?>
      </form>
      <div class="table-scroll package-summary-table" tabindex="0" role="region" aria-label="操作包概览表格" data-scroll-key="package-summary"><table><thead><tr><th>包 ID</th><th>最新版本</th><th title="当前可下载版本">可下载</th><th title="版本总数">版本数</th><th>累计下载</th><th>近 30 天</th><th title="最后下载（UTC）">最后下载<br><span class="table-column-note">UTC</span></th></tr></thead><tbody>
        <?php foreach ($categories as $category=>$packages): ?>
        <tr class="package-category-row"><td colspan="7"><strong><?=h($category)?></strong> <small class="muted">· <?=count($packages)?> 个独立操作包</small></td></tr>
        <?php foreach ($packages as $id=>$g): $c=$stats[$id]??[]; ?>
        <tr><td><b><?=h($id)?></b><?php if($id==='douyin'): ?> <small class="muted">主操作包</small><?php elseif($id==='douyin-notification'): ?> <small class="muted">通知操作包</small><?php endif ?></td><td>v<?=(int)$g['latest_version']?></td><td><?= $g['latest_enabled']===null?'<span class="pill off">全部停用</span>':'v'.(int)$g['latest_enabled']?></td><td><?=(int)$g['versions']?></td><td><?=(int)($c['total']??0)?></td><td><?=(int)($c['last30']??0)?></td><td><?=h($c['latest']??'—')?></td></tr>
        <?php endforeach ?>
        <?php endforeach ?>
        <?php if (!$groups): ?><tr><td colspan="7" class="empty-result"><?=$pkgQ!==''?'没有符合条件的操作包':($canEdit?'尚无操作包，可以上传第一份加密封装 JSON':'尚无操作包')?></td></tr><?php endif ?>
      </tbody></table></div>
      <div class="card-head package-subsection-head package-history-head"><h2>历史版本与上下架</h2><span class="table-timezone">UTC</span><span class="count">每页 10 条</span></div>
      <div class="table-scroll package-history-table" tabindex="0" role="region" aria-label="操作包历史版本表格" data-scroll-key="package-history"><table><thead><tr><th>操作包</th><th>版本</th><th>状态</th><th title="发布时间（UTC）">发布时间</th><th>操作</th></tr></thead><tbody>
        <?php foreach ($rows as $p): ?>
        <tr><td><small class="muted"><?=h(phonehub_operation_package_category((string)$p['package_id']))?></small> · <?=h($p['package_id'])?></td><td>v<?=(int)$p['version']?></td><td><span class="pill <?=(int)$p['enabled']?'ok':'off'?>"><?=(int)$p['enabled']?'已启用':'已停用'?></span></td><td><?=h($p['created_at'])?></td><td>
          <?php if ($canEdit): ?><button class="small-link" data-action="package-toggle" data-id="<?=(int)$p['id']?>"><?=(int)$p['enabled']?'停用':'恢复'?></button>
          <?php else: ?><span class="muted">只读</span><?php endif ?>
        </td></tr>
        <?php endforeach ?>
        <?php if (!$rows): ?><tr><td colspan="5" class="empty-result">暂无已发布的操作包版本</td></tr><?php endif ?>
      </tbody></table></div>
      <?php phonehub_admin_pagination($pkgPage,$pkgPages,$packagePageLink,'操作包历史分页','device-pager',false); ?>
      <details class="help-details package-bottom-note" data-refresh-key="package-download-rules"><summary>版本与下载规则</summary><p>加密操作包与签名更新 ZIP 分开管理；下载数据按操作包 ID 统计。客户端获取已启用的最高版本；所有版本停用后不可下载。</p></details>
    </section>
    <?php
}
/** Global-admin-only legacy encrypted operation-package download history. */
function release_download_history_view(): void {
    require_global_admin();
    $keyword=phonehub_admin_search_text($_GET['download_q']??null,64);
    $pattern=phonehub_admin_like($keyword);
    $from=' FROM phonehub_package_downloads d
      LEFT JOIN phonehub_users u ON u.id=d.user_id';
    $params=[];
    if ($keyword==='') {
        // Count directly from the event table; avoid joining every historical
        // download just to render the unfiltered page total.
        $total=(int)sql('SELECT COUNT(*) FROM phonehub_package_downloads')->fetchColumn();
    } else {
        $from.=" WHERE d.package_id LIKE ? ESCAPE '!' OR u.username LIKE ? ESCAPE '!'";
        $params=[$pattern,$pattern];
        $total=(int)sql('SELECT COUNT(*)'.$from,$params)->fetchColumn();
    }
    $pageSize=10;
    $pages=max(1,(int)ceil($total/$pageSize));
    $page=min($pages,phonehub_admin_page($_GET['download_page']??1));
    $offset=($page-1)*$pageSize;
    $idFrom=$keyword===''?' FROM phonehub_package_downloads d':$from;
    $ids=phonehub_admin_page_ids('d.id',$idFrom,$pageSize,$offset);
    $rows=$total>0?sql('SELECT d.id,d.package_id,d.downloaded_at,u.username FROM '.$ids.
        ' JOIN phonehub_package_downloads d ON d.id=page_ids.page_id
          LEFT JOIN phonehub_users u ON u.id=d.user_id ORDER BY d.id DESC',$params)->fetchAll():[];
    $pageLink=static fn(int $n): string=>'index.php?'.http_build_query([
        'view'=>'releases','download_q'=>$keyword,'download_page'=>$n]).'#operation-download-history';
    ?>
    <section class="card" id="operation-download-history">
      <div class="card-head"><h2>操作包下载记录</h2><span class="table-timezone">UTC</span><span class="count">共 <?=$total?> 条</span></div>
      <form class="device-search-form admin-search-form" method="get" action="index.php">
        <input type="hidden" name="view" value="releases">
        <input id="operation-download-q" aria-label="客户账号 / 操作包 ID" name="download_q" maxlength="64"
          value="<?=h($keyword)?>" placeholder="搜索客户或包 ID">
        <button class="btn primary" type="submit">查询</button>
        <?php if($keyword!==''): ?><a class="btn" href="index.php?view=releases#operation-download-history">重置</a><?php endif ?>
      </form>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="download-history"><table><thead><tr><th title="下载时间（UTC）">下载时间</th><th>客户账号</th><th>操作包 ID</th></tr></thead><tbody>
        <?php foreach($rows as $row): ?>
        <tr><td><?=h($row['downloaded_at'])?></td><td><?=h($row['username']??'账号已删除')?></td><td><?=h($row['package_id'])?></td></tr>
        <?php endforeach ?>
        <?php if(!$rows): ?><tr><td colspan="3">没有符合条件的下载记录</td></tr><?php endif ?>
      </tbody></table></div>
      <?php phonehub_admin_pagination($page,$pages,$pageLink,'操作包下载记录分页','device-pager',false); ?>
    </section>
    <?php
}
function release_admin_view(): void {
    require_global_admin();
    $urls=sql("SELECT resource,download_url FROM phonehub_download_settings
        WHERE resource IN ('scrcpy','main_program')")->fetchAll(PDO::FETCH_KEY_PAIR);
    $scrcpyUrl=(string)($urls['scrcpy']??SCRCPY_DEFAULT_DOWNLOAD_URL);
    $mainProgramUrl=(string)($urls['main_program']??MAIN_PROGRAM_DEFAULT_DOWNLOAD_URL);
    $releaseQ=phonehub_admin_search_text($_GET['release_q']??null,48);
    $releaseLike=phonehub_admin_like($releaseQ);
    $releaseCount=(int)sql('SELECT COUNT(*) FROM phonehub_releases
        WHERE platform LIKE ? ESCAPE \'!\' OR channel LIKE ? ESCAPE \'!\' OR version LIKE ? ESCAPE \'!\'',
        [$releaseLike,$releaseLike,$releaseLike])->fetchColumn();
    $releaseSize=10;
    $releasePages=max(1,(int)ceil($releaseCount/$releaseSize));
    $releasePage=min($releasePages,phonehub_admin_page($_GET['release_page']??1));
    $releaseOffset=($releasePage-1)*$releaseSize;
    $list=$releaseCount>0?sql('SELECT id,platform,channel,version,min_client,size_bytes,enabled
        FROM phonehub_releases WHERE platform LIKE ? ESCAPE \'!\' OR channel LIKE ? ESCAPE \'!\' OR version LIKE ? ESCAPE \'!\'
        ORDER BY id DESC LIMIT '.$releaseSize.' OFFSET '.$releaseOffset,
        [$releaseLike,$releaseLike,$releaseLike])->fetchAll():[];
    $releasePageLink=static fn(int $page): string =>
        'index.php?'.http_build_query(['view'=>'releases','release_q'=>$releaseQ,'release_page'=>$page]).'#release-history';
    // The owner may delete a disabled older core only when the channel has
    // a *newer* enabled core. PHP uses semantic version ordering, never ID.
    $isOwner=admin_role()==='owner';
    $candidateChannels=[];
    if ($isOwner) foreach ($list as $row) {
        if ($row['platform']==='core' && (int)$row['enabled']===0)
            $candidateChannels[(string)$row['channel']]=true;
    }
    $newestEnabledCore=[];
    if ($candidateChannels) {
        $channels=array_keys($candidateChannels);
        $slots=implode(',',array_fill(0,count($channels),'?'));
        foreach (sql("SELECT channel,version FROM phonehub_releases
            WHERE platform='core' AND enabled=1 AND channel IN (".$slots.")",$channels)->fetchAll() as $enabled) {
            $channel=(string)$enabled['channel'];$version=(string)$enabled['version'];
            if (!isset($newestEnabledCore[$channel]) || version_compare($version,$newestEnabledCore[$channel],'>'))
                $newestEnabledCore[$channel]=$version;
        }
    }
    $canDeleteCore=static function(array $row) use ($isOwner,$newestEnabledCore): bool {
        $newest=$newestEnabledCore[(string)$row['channel']]??null;
        return $isOwner && $row['platform']==='core' && (int)$row['enabled']===0 &&
            $newest!==null && version_compare($newest,(string)$row['version'],'>');
    };
    ?>
    <div class="page-title"><div><h1>版本与操作包</h1></div><nav class="section-links" aria-label="版本页面导航"><a href="#release-history">已发布版本</a><a href="#legacy-operation-packages">操作包</a><a href="#automation-release-tasks">发布任务</a></nav></div>
    <?php if(admin_role()==='owner'): ?>
    <details class="card admin-disclosure" id="release-cleanup" data-refresh-key="release-cleanup-panel">
      <summary>服务器旧版本清理</summary>
      <form class="inline-form" data-ajax="release_cleanup_apply">
        <input type="hidden" name="action" value="release_cleanup_apply">
        <select name="scope" aria-label="清理范围"><option value="all">操作包 + 核心</option><option value="packages">仅操作包</option><option value="core">仅核心 ZIP</option></select>
        <button class="btn" type="submit">预览清理</button>
      </form>
      <details class="help-details" data-refresh-key="release-cleanup-help"><summary>保留规则</summary><p>按包 ID / 核心渠道保留最新、当前可用和必要兼容版本；单次最多清理 300 个，先预览再确认。</p></details>
    </details>
    <?php gh_maint_view(); endif ?>
    <details class="card admin-disclosure" id="download-settings" data-refresh-key="download-settings-panel">
      <summary>下载地址</summary>
      <section id="scrcpy-download-settings">
      <form data-ajax="scrcpy_url_save" class="settings-row">
        <input type="hidden" name="action" value="scrcpy_url_save">
        <div class="field">
          <label for="scrcpy-download-url">scrcpy Windows ZIP（HTTPS）</label>
          <input id="scrcpy-download-url" name="download_url" type="url" maxlength="512" value="<?=h($scrcpyUrl)?>" placeholder="https://example.com/scrcpy-win64.zip" required>
        </div>
        <div class="editor-actions"><button type="submit" class="btn" data-confirm-submit="确认更新 scrcpy 下载地址？客户端会在缓存到期后获取新地址。">保存</button></div>
      </form>
      </section>
      <section class="download-settings-secondary" id="main-program-download-settings">
      <form data-ajax="main_program_url_save" class="settings-row">
        <input type="hidden" name="action" value="main_program_url_save">
        <div class="field">
          <label for="main-program-download-url">官网主程序（HTTPS）</label>
          <input id="main-program-download-url" name="download_url" type="url" maxlength="512" value="<?=h($mainProgramUrl)?>" placeholder="https://example.com/PhoneHub-setup.exe" required>
        </div>
        <div class="editor-actions"><button type="submit" class="btn" data-confirm-submit="确认修改官网主程序下载地址？该项不会影响 scrcpy 下载配置。">保存</button></div>
      </form>
      </section>
      <details class="help-details" data-refresh-key="download-api-help"><summary>客户端查询接口</summary><p><a href="api/phonehub.php?action=scrcpy_download" target="_blank" rel="noopener">scrcpy_download</a> · <a href="api/phonehub.php?action=main_program_download" target="_blank" rel="noopener">main_program_download</a></p><p>公开查询，返回下载地址，缓存最长 5 分钟。</p></details>
    </details>
    <details class="card admin-disclosure" data-refresh-key="release-publish"><summary>上传新版本（50 MB 以内）</summary>
      <form data-ajax="release_publish" enctype="multipart/form-data">
       <input type="hidden" name="action" value="release_publish">
       <div class="form-grid">
        <div class="field"><label for="release-upload-platform">更新目标</label><select id="release-upload-platform" name="platform"><option value="core">core（客户端核心）</option><option value="douyin">douyin（抖音模块）</option><option value="xiaohongshu">xiaohongshu（小红书模块）</option><option value="mcp">mcp（MCP 连接包）</option><option value="mcp-codex">mcp-codex（Codex MCP）</option><option value="mcp-harness">mcp-harness（DeepSeek Harness MCP）</option><option value="skill">skill（Skill 技能包）</option></select></div>
        <div class="field"><label for="release-upload-channel">发布渠道</label><select id="release-upload-channel" name="channel"><option value="stable">正式版 stable</option><option value="beta">测试版 beta</option></select></div>
        <div class="field"><label for="release-upload-version">版本号</label><input id="release-upload-version" name="version" required placeholder="1.0.1" pattern="[0-9]+\.[0-9]+\.[0-9]+([\-][0-9a-zA-Z.-]+)?"></div>
        <div class="field"><label for="release-upload-min">最低客户端版本</label><input id="release-upload-min" name="min_client" required value="0.7.1"></div>
        <div class="field span2"><label for="release-upload-file">更新 ZIP</label><input id="release-upload-file" name="file" type="file" accept=".zip,application/zip" required></div>
        <div class="field span2"><label for="release-upload-notes">版本说明</label><textarea id="release-upload-notes" name="notes" maxlength="1000" rows="3" placeholder="更新内容与兼容提醒"></textarea></div>
       </div><div class="editor-actions"><button class="btn primary" data-confirm-submit="确认发布此版本并签署更新包？版本号发布后不可重复。">上传并签名发布</button></div>
      </form>
      <details class="help-details"><summary>签名与部署要求</summary>
        <p>服务器需启用 sodium 和 ZipArchive；PHP 上传上限至少 50 MB。签名私钥仅保存在服务器，不上传 GitHub。</p>
        <p>客户端必须使用预置公钥验证 Ed25519 签名、文件 SHA-256，并安全解压 ZIP；不能直接信任接口返回的公钥。</p>
      </details>
    </details>
    <details class="card admin-disclosure" data-refresh-key="release-public-key"><summary>签名公钥</summary>
      <?php $pub=release_public_key(); ?>
      <?php if ($pub): ?>
        <code class="public-key"><?=h($pub)?></code>
        <p class="muted">客户端须预置并固定信任该公钥。</p>
      <?php else: ?><p class="muted">首次发布后显示签名公钥。</p><?php endif ?>
    </details>
    <div class="card" id="release-history"><div class="card-head"><h2>已发布版本</h2><span class="count"><?=$releaseCount?> 个版本；每页 10 条</span></div>
      <form class="device-search-form admin-search-form" method="get" action="index.php">
        <input type="hidden" name="view" value="releases">
        <input aria-label="目标、渠道或版本号" id="release-history-filter" name="release_q" maxlength="48" value="<?=h($releaseQ)?>" placeholder="core / stable / 1.0.0">
        <button type="submit" class="btn primary" aria-label="筛选版本">查询</button>
        <?php if($releaseQ!==''): ?><a class="btn" href="index.php?view=releases#release-history">重置</a><?php endif ?>
      </form>
      <div class="table-scroll" tabindex="0" role="region" aria-label="表格，可横向滚动" data-scroll-key="releases"><table><thead><tr><th>目标</th><th>渠道</th><th>版本</th><th title="最低客户端版本">最低版本</th><th>大小</th><th>状态</th><th>操作</th></tr></thead><tbody>
        <?php foreach($list as $x): ?><tr><td><?=h($x['platform'])?></td><td><?=h($x['channel'])?></td><td><b><?=h($x['version'])?></b></td><td><?=h($x['min_client'])?></td><td><?=number_format((int)$x['size_bytes']/1024/1024,2)?> MB</td><td><span class="pill <?=(int)$x['enabled']?'ok':'off'?>"><?=(int)$x['enabled']?'已发布':'已停用'?></span></td><td><div class="row-actions"><button class="small-link" data-action="release-toggle" data-id="<?=(int)$x['id']?>"><?=(int)$x['enabled']?'暂停下载':'恢复下载'?></button>
        <?php if($canDeleteCore($x)): ?>
        <button class="small-link danger-action" data-action="release-delete"
          data-id="<?=(int)$x['id']?>" data-label="<?=h($x['channel'].' core v'.$x['version'])?>" aria-label="永久删除旧版">删除</button>
        <?php endif ?>
        </div></td></tr><?php endforeach ?>
        <?php if(!$list): ?><tr><td colspan="7" class="empty-result">没有符合条件的发布版本</td></tr><?php endif ?>
      </tbody></table></div>
      <?php phonehub_admin_pagination($releasePage,$releasePages,$releasePageLink,'签名版本分页','device-pager',false); ?>
    </div>
    <?php release_package_overview();release_download_history_view(); ?>
    <?php
    if (is_file(__DIR__.'/automation.php')) {
        require_once __DIR__.'/automation.php';
        automation_admin_view();
    } else {
        // An old pinned updater can only install its historical allowlist on
        // pass one. Keep the release page usable until the second repair pass
        // installs the new automation module.
        echo '<div class="card"><p>旧版更新器已更新基础程序，但自动化发布模块尚未补齐。请前往「系统维护」再次检查，执行「补齐缺失模块」。</p><a href="index.php?view=update">系统维护</a></div>';
    }
}

/**
 * Plan from metadata only, never load operation package encryption keys/payloads.
 * Applying holds row/range locks and recomputes the exact preview. Core ZIPs
 * are quarantined before commit and restored on rollback.
 */
function release_cleanup_plan(string $scope,bool $lock=false,?int $singleId=null): array {
    require_owner();
    if (!in_array($scope,['all','packages','core'],true)) throw new RuntimeException('清理范围无效');
    if ($lock && !db()->inTransaction()) throw new RuntimeException('清理需要数据库事务');
    $suffix=$lock?' FOR UPDATE':'';
    $candidates=[];$kept=[];$protected=0;
    if ($scope!=='core') {
        $families=[];
        foreach(sql('SELECT id,package_id,version,enabled FROM phonehub_packages ORDER BY package_id,version DESC,id'.$suffix)->fetchAll() as $row)
            $families[$row['package_id']][]=$row;
        foreach($families as $id=>$rows) {
            $highest=$rows[0];
            $active=null;
            foreach($rows as $row) if((int)$row['enabled']===1) {$active=$row;break;}
            $kept[]=['family'=>'操作包 '.$id,'latest'=>(string)$highest['version'],'active'=>$active?(string)$active['version']:null];
            foreach($rows as $row) {
                // All-disabled families have no safe active replacement.
                if (!$active || (int)$row['version']>=(int)$active['version']) continue;
                $candidates[]=['kind'=>'package','id'=>(int)$row['id'],'family'=>$id,'version'=>(string)$row['version'],
                    'enabled'=>(int)$row['enabled'],'replacement'=>(string)$active['version']];
            }
        }
    }
    if ($scope!=='packages') {
        // Automation takes its stage lock before touching a published release.
        // Keep the same ordering and preserve all stage/audit records.
        $stages=sql('SELECT id,platform,channel,version,status,storage_name,published_release_id FROM phonehub_automation_releases ORDER BY id'.$suffix)->fetchAll();
        $rows=sql('SELECT id,platform,channel,version,min_client,enabled,storage_name,size_bytes,sha256 FROM phonehub_releases ORDER BY id'.$suffix)->fetchAll();
        $files=[];$stageFiles=[];$stageIds=[];$families=[];
        foreach($rows as $row) {
            $files[$row['storage_name']]=($files[$row['storage_name']]??0)+1;
            if($row['platform']==='core') $families[$row['channel']][]=$row;
        }
        foreach($stages as $stage) {
            $stageFiles[$stage['storage_name']][]=$stage;
            if($stage['published_release_id']!==null) $stageIds[(int)$stage['published_release_id']][]=$stage;
        }
        ksort($families);
        foreach($families as $channel=>$family) {
            usort($family,static fn($a,$b)=>version_compare((string)$b['version'],(string)$a['version'])?:((int)$b['id']<=>(int)$a['id']));
            $highest=$family[0];$active=null;
            foreach($family as $row) if((int)$row['enabled']===1) {$active=$row;break;}
            $kept[]=['family'=>'core/'.$channel,'latest'=>(string)$highest['version'],'active'=>$active?(string)$active['version']:null];
            if (!$active) continue;
            $activeName=(string)$active['storage_name'];
            $activePath=release_store().'/'.$activeName;
            // Never delete an alternative if the current enabled ZIP is missing,
            // symlinked, truncated or fails its recorded SHA-256.
            $verified=preg_match('/^[0-9a-f]{40}\\.zip$/D',$activeName) &&
                !is_link($activePath) && is_file($activePath) &&
                (int)filesize($activePath)===(int)$active['size_bytes'] &&
                hash_equals((string)$active['sha256'],(string)hash_file('sha256',$activePath));
            foreach($family as $row) {
                if (!version_compare((string)$active['version'],(string)$row['version'],'>')) continue;
                $file=(string)$row['storage_name'];$path=release_store().'/'.$file;
                if (!$verified || !valid_version((string)$row['version']) || !valid_version((string)$active['version']) ||
                    !valid_version((string)$active['min_client']) || !valid_version((string)$row['min_client']) ||
                    ((int)$row['enabled']===1 && version_compare((string)$row['min_client'],(string)$active['min_client'],'<')) ||
                    !preg_match('/^[0-9a-f]{40}\\.zip$/D',$file) || ($files[$file]??0)!==1 ||
                    is_link($path) || (file_exists($path) && !is_file($path))) {$protected++;continue;}
                $refs=[];$unsafe=false;
                foreach(array_merge($stageFiles[$file]??[],$stageIds[(int)$row['id']]??[]) as $stage) {
                    // Only a matching already-published/disabled task can be retired.
                    // Prepared or conflicting shared file references must survive.
                    if ((int)$stage['published_release_id']!==(int)$row['id'] ||
                        $stage['storage_name']!==$file || $stage['platform']!=='core' ||
                        $stage['channel']!==$channel || $stage['version']!==$row['version'] ||
                        !in_array($stage['status'],['published','disabled'],true)) {$unsafe=true;break;}
                    $refs[(int)$stage['id']]=(int)$stage['id'];
                }
                if ($unsafe) {$protected++;continue;}
                $candidates[]=['kind'=>'core','id'=>(int)$row['id'],'family'=>'core/'.$channel,'version'=>(string)$row['version'],
                    'enabled'=>(int)$row['enabled'],'replacement'=>(string)$active['version'],
                    'file'=>$file,'bytes'=>is_file($path)?(int)filesize($path):0,'stage_ids'=>array_values($refs),
                    'replacement_id'=>(int)$active['id'],'replacement_hash'=>$active['sha256']];
            }
        }
    }
    if($singleId!==null) {
        if($scope!=='core' || $singleId<1) throw new RuntimeException('单版本清理范围无效');
        $candidates=array_values(array_filter($candidates,static fn($r)=>$r['kind']==='core' && $r['id']===$singleId && $r['enabled']===0));
    }
    $total=count($candidates);
    // Bound transaction and confirmation size. Remaining eligible rows require
    // a new preview, never a silent unbounded deletion.
    $batch=array_slice($candidates,0,300);
    $snapshot=hash_hmac('sha256',json_encode([$scope,$singleId,$batch,$total,$kept,$protected],JSON_THROW_ON_ERROR),csrf());
    return ['candidates'=>$batch,'total'=>$total,'protected'=>$protected,'kept'=>$kept,'snapshot'=>$snapshot];
}
function release_cleanup_apply(string $scope,string $snapshot,?int $singleId=null): array {
    require_owner();
    if (!preg_match('/^[a-f0-9]{64}$/D',$snapshot)) throw new RuntimeException('请先预览清理范围');
    $pdo=db();$pdo->beginTransaction();$moved=[];$packages=0;$cores=0;
    try {
        $plan=release_cleanup_plan($scope,true,$singleId);
        if (!hash_equals($plan['snapshot'],$snapshot)) throw new RuntimeException('版本状态已变化，请重新预览清理');
        foreach($plan['candidates'] as $row) {
            if ($row['kind']==='package') {
                if(sql('DELETE FROM phonehub_packages WHERE id=?',[$row['id']])->rowCount()!==1)
                    throw new RuntimeException('操作包状态已变化');
                $packages++;
                audit('package_cleanup',$row['family'].' v'.$row['version'].' #'.$row['id']);
                continue;
            }
            $path=release_store().'/'.$row['file'];
            if(is_file($path)) {
                $retired=$path.'.retired-'.bin2hex(random_bytes(12));
                if(!@rename($path,$retired)) throw new RuntimeException('旧核心 ZIP 无法移入回收位置');
                $moved[]=[$path,$retired];
            }
            foreach($row['stage_ids'] as $stageId)
                sql("UPDATE phonehub_automation_releases SET status='disabled' WHERE id=?",[$stageId]);
            if(sql('DELETE FROM phonehub_releases WHERE id=?',[$row['id']])->rowCount()!==1)
                throw new RuntimeException('核心版本状态已变化');
            audit('release_delete',$row['family'].' v'.$row['version'].' #'.$row['id'].' batch');
            $cores++;
        }
        if($packages+$cores>0) audit('release_cleanup','packages='.$packages.',core='.$cores);
        $pdo->commit();
    } catch(Throwable $e) {
        if($pdo->inTransaction())$pdo->rollBack();
        foreach(array_reverse($moved) as [$path,$retired]) {
            if(!@rename($retired,$path)) error_log('PhoneHub cleanup rollback restore failed: '.basename($retired));
        }
        throw $e;
    }
    $pending=0;
    foreach($moved as [$path,$retired]) {
        if(!@unlink($retired)) {$pending++;error_log('PhoneHub retired ZIP cleanup pending: '.basename($retired));}
    }
    $remaining=max(0,$plan['total']-$packages-$cores);
    return ['packages_deleted'=>$packages,'core_deleted'=>$cores,'remaining'=>$remaining,'file_cleanup_pending'=>$pending,
        'message'=>'已清理操作包 '.$packages.' 个、核心 '.$cores.' 个'.($remaining?'；剩余 '.$remaining.' 个，请再次清理':'').($pending?'；'.$pending.' 个回收文件需检查权限':'')];
}
function release_cleanup_action(string $action): never {
    require_owner();
    $scope=$_POST['scope']??'';
    if (!is_string($scope)) throw new RuntimeException('清理范围无效');
    if ($action==='release_cleanup_preview') {
        $plan=release_cleanup_plan($scope);
        $items=array_map(static fn($r)=>['family'=>$r['family'],'version'=>$r['version'],'replacement'=>$r['replacement']],$plan['candidates']);
        json_response(['ok'=>true,'items'=>$items,'total'=>$plan['total'],'protected'=>$plan['protected'],
            'kept'=>$plan['kept'],'snapshot'=>$plan['snapshot']]);
    }
    $snapshot=$_POST['snapshot']??'';
    if(!is_string($snapshot)) throw new RuntimeException('清理预览无效');
    json_response(['ok'=>true]+release_cleanup_apply($scope,$snapshot));
}


/** Fixed-repository GitHub Actions client. Never return upstream response bodies or credentials. */
const GH_MAINT_WORKFLOW='actions/workflows/phonehub-release-cleanup.yml';
function gh_maint_setting(string $key,?string $value=null): string {
    if (!in_array($key,['github_cleanup_ciphertext','github_cleanup_job'],true)) throw new LogicException('Invalid maintenance setting');
    if($value!==null) {
        sql('INSERT INTO phonehub_ai_settings(setting_key,setting_value) VALUES(?,?) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)',[$key,$value]);
        return $value;
    }
    return (string)sql('SELECT setting_value FROM phonehub_ai_settings WHERE setting_key=?',[$key])->fetchColumn();
}
function gh_maint_validate_token(mixed $raw): string {
    if(!is_string($raw) || !preg_match('/\Agithub_pat_[A-Za-z0-9_]{30,240}\z/D',$raw))
        throw new RuntimeException('请输入 Fine-grained personal access token');
    return $raw;
}
function gh_maint_crypt(string $value,bool $encrypt): string {
    require_once __DIR__.'/ai.php';
    if(!extension_loaded('sodium'))throw new RuntimeException('需要 PHP sodium 扩展');
    $key=sodium_crypto_generichash('PhoneHub GitHub maintenance v1',ai_master_key($encrypt),SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    try {
        if($encrypt){
            $nonce=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            return base64_encode($nonce.sodium_crypto_secretbox($value,$nonce,$key));
        }
        $raw=base64_decode($value,true);
        if(!is_string($raw)||strlen($raw)<=SODIUM_CRYPTO_SECRETBOX_NONCEBYTES)throw new RuntimeException('GitHub 授权密文无效');
        $nonce=substr($raw,0,SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plain=sodium_crypto_secretbox_open(substr($raw,SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),$nonce,$key);
        if(!is_string($plain))throw new RuntimeException('GitHub 授权解密失败');
        return gh_maint_validate_token($plain);
    } finally {sodium_memzero($key);}
}
function gh_maint_http(string $url,?string $token=null,?array $body=null): array {
    if(!extension_loaded('curl'))throw new RuntimeException('需要 PHP cURL 扩展');
    $parts=parse_url($url);$host=strtolower((string)($parts['host']??''));
    if(($parts['scheme']??'')!=='https'||isset($parts['user'])||isset($parts['pass'])||isset($parts['port']))
        throw new RuntimeException('GitHub 请求地址不安全');
    if($token!==null && $host!=='api.github.com')throw new RuntimeException('GitHub 授权目标无效');
    if($token===null && !preg_match('/\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:blob\.core\.windows\.net|actions\.githubusercontent\.com)\z/D',$host))
        throw new RuntimeException('GitHub 附件下载域名不受信任');
    $data='';$location='';$headers=['Accept: application/vnd.github+json','User-Agent: PhoneHub-Maintenance','X-GitHub-Api-Version: 2026-03-10'];
    if($token!==null)$headers[]='Authorization: Bearer '.$token;
    if($body!==null)$headers[]='Content-Type: application/json';
    $ch=curl_init($url);
    try {
        curl_setopt_array($ch,[CURLOPT_HTTPHEADER=>$headers,CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_FOLLOWLOCATION=>false,
            CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>15,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
            CURLOPT_WRITEFUNCTION=>static function($ch,string $chunk)use(&$data):int{
                if(strlen($data)+strlen($chunk)>1048576)return 0;$data.=$chunk;return strlen($chunk);
            },CURLOPT_HEADERFUNCTION=>static function($ch,string $line)use(&$location):int{
                if(stripos($line,'Location:')===0)$location=trim(substr($line,9));return strlen($line);
            }]);
        if($body!==null){curl_setopt($ch,CURLOPT_POST,true);curl_setopt($ch,CURLOPT_POSTFIELDS,json_encode($body,JSON_THROW_ON_ERROR));}
        if(curl_exec($ch)===false)throw new RuntimeException('GitHub 请求未确认，请刷新任务状态，勿重复提交');
        return [(int)curl_getinfo($ch,CURLINFO_RESPONSE_CODE),$data,$location];
    } finally {curl_close($ch);}
}
function gh_maint_api(string $path,string $token,?array $body=null): array {
    [$status,$data]=gh_maint_http('https://api.github.com/repos/popowk/data/'.$path,$token,$body);
    if($status===204)return [];
    if($status!==200 && $status!==201)throw new RuntimeException('GitHub 请求失败（HTTP '.$status.'），请核对授权及工作流状态');
    $result=json_decode($data,true,32);
    if(!is_array($result))throw new RuntimeException('GitHub 响应格式无效');
    return $result;
}
function gh_maint_read_job(): array {
    $job=json_decode(gh_maint_setting('github_cleanup_job'),true);
    return is_array($job)?$job:[];
}
function gh_maint_write_job(array $job): void {
    gh_maint_setting('github_cleanup_job',json_encode($job,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE));
}
function gh_maint_report_validate(array $report): array {
    $digest=$report['digest']??null;$rows=$report['candidates']??null;$versions=$report['versions']??null;
    if(!is_string($digest)||!preg_match('/\A[a-f0-9]{64}\z/D',$digest)||!is_array($rows)||!array_is_list($rows)||count($rows)>1000||
        !is_array($versions)||!array_is_list($versions)||!in_array(count($versions),[2,4],true))throw new RuntimeException('清理预览数据无效');
    foreach($versions as $v)if(!is_string($v)||!preg_match('/\A\d+\.\d+\.\d+\z/D',$v))throw new RuntimeException('预览版本无效');
    for($i=1;$i<count($versions);$i++)if(!version_compare($versions[$i-1],$versions[$i],'>'))throw new RuntimeException('预览保留版本顺序无效');
    $oldest=$versions[count($versions)-1];
    $protectedLaunchers=$report['protected_launchers']??[];
    if(!is_array($protectedLaunchers)||!array_is_list($protectedLaunchers)||count($protectedLaunchers)>100)throw new RuntimeException('启动器保护清单无效');
    foreach($protectedLaunchers as $tag)if(!is_string($tag)||!preg_match('/\Aphonehub-launcher-[a-f0-9]{16}\z/D',$tag))throw new RuntimeException('启动器保护标识无效');
    $bytes=0;$seen=[];$tagCount=0;$releaseCount=0;$branchCount=0;$archiveCount=0;
    foreach($rows as $row){
        $tag=$row['tag']??null;$name=$row['name']??null;$size=$row['size']??null;
        if(!is_string($tag)||!is_string($name)||!is_int($size)||$size<0||$size>2147483648||
            !(($tag==='phonehub-components'&&preg_match('/\A(runtime|workbench|libraries|assets|agent|updater-engine|tools)-[a-f0-9]{64}\.zip\z/D',$name))||
              (preg_match('/\A(?:phonehub-bootstrap-\d+\.\d+\.\d+|phonehub-launcher-[a-f0-9]{16})\z/D',$tag)&&($name==='PhoneHub.exe'||($name==='Git tag'&&$size===0)))||
              ($name==='Git branch'&&$size===0&&((preg_match('~\A(?:(?:feature|feat|fix|docs|maintenance|perf|refactor|ui)[/-][A-Za-z0-9][A-Za-z0-9._/-]{0,150}|phonehub-(?:compatible-|feedback-|retire-|v\d)[A-Za-z0-9._-]{1,120})\z~D',$tag)
                &&!str_contains($tag,'..')&&!str_contains($tag,'//')&&!str_ends_with($tag,'/')&&!str_ends_with($tag,'.')&&!str_ends_with($tag,'.lock'))
                ||(preg_match('/\Aphonehub-publish-(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z/D',$tag)
                &&version_compare(substr($tag,strlen('phonehub-publish-')),$oldest,'<')))))||
            isset($seen[$tag.'/'.$name]))throw new RuntimeException('清理预览附件无效');
        if($name==='Git tag'||$name==='PhoneHub.exe'){
            if(str_starts_with($tag,'phonehub-launcher-')){
                if(!$protectedLaunchers||in_array($tag,$protectedLaunchers,true))throw new RuntimeException('当前或受引用启动器不可删除');
            }elseif(version_compare(substr($tag,strlen('phonehub-bootstrap-')),$oldest,'>='))throw new RuntimeException('保留版本发布资源不可删除');
            if($name==='Git tag')$tagCount++;
            else $releaseCount++;
        }
        if($name==='Git branch')$branchCount++;
        if(array_key_exists('archive_required',$row)){
            if($row['archive_required']!==true||$name!=='Git branch'||!str_starts_with($tag,'phonehub-publish-'))throw new RuntimeException('归档分支预览无效');
            $archiveCount++;
        }
        if(array_key_exists('archive_sha',$row)&&(!isset($row['archive_required'])||!is_string($row['archive_sha'])||
            !preg_match('/\A[a-f0-9]{40}\z/D',$row['archive_sha'])))throw new RuntimeException('归档提交标识无效');
        $seen[$tag.'/'.$name]=true;$bytes+=$size;
    }
    if($releaseCount>50||$branchCount>100)throw new RuntimeException('单次清理超过限制');
    foreach($rows as $row)if($row['name']==='PhoneHub.exe'&&!isset($seen[$row['tag'].'/Git tag']))
        throw new RuntimeException('历史安装包缺少对应标签清理计划');
    $blockers=$report['blockers']??[];$verified=$report['verified_versions']??$versions;
    if(!is_array($blockers)||!array_is_list($blockers)||count($blockers)>8||!is_array($verified)||!array_is_list($verified)||
        count($verified)>count($versions)||array_diff($verified,$versions)||count(array_unique($verified))!==count($verified)||
        ($blockers&&$rows)||(!$blockers&&$verified!==array_values($versions)))
        throw new RuntimeException('清理预览依赖验证状态无效');
    foreach($blockers as $reason)if(!is_string($reason)||strlen($reason)>300||preg_match('/[\x00-\x1f\x7f]/',$reason))
        throw new RuntimeException('清理预览诊断无效');
    $installerWarning=$report['installer_warning']??'';
    if(!is_string($installerWarning)||strlen($installerWarning)>300||preg_match('/[\x00-\x1f\x7f]/',$installerWarning))
        throw new RuntimeException('下载入口诊断无效');
    if($installerWarning!==''&&$branchCount!==count($rows))
        throw new RuntimeException('下载入口异常时只允许清理分支');
    $signed=$report['signed_versions']??$verified;$families=$report['covered_families']??[];
    if(!is_array($signed)||!array_is_list($signed)||array_diff($signed,$versions)||!is_array($families)||!array_is_list($families)||
        array_diff($families,['runtime','workbench','libraries','assets','agent']))
        throw new RuntimeException('清理预览来源无效');
    if($families){
        foreach($rows as $row){
            if(in_array($row['name'],['Git tag','PhoneHub.exe','Git branch'],true))continue;
            $family=explode('-',$row['name'],2)[0];
            if($row['tag']!=='phonehub-components'||!in_array($family,$families,true))
                throw new RuntimeException('清理附件超出已核对范围');
        }
    }
    $diagnostics=$report['diagnostics']??[];
    $diagnosticKeys=['dev_total','dev_protected_or_open','dev_no_verified_merge','dev_batch_remaining','dev_main_ancestor','launcher_total','launcher_candidates','publish_total','publish_current','publish_independent','publish_protected_or_open','publish_no_verified_workflow','publish_batch_remaining','publish_archive_candidates','publish_archive_unverified','publish_waiting_age','component_total','component_protected','component_candidates','bootstrap_total','bootstrap_candidates'];
    if(!is_array($diagnostics)||array_diff(array_keys($diagnostics),$diagnosticKeys))throw new RuntimeException('清理统计格式无效');
    foreach($diagnostics as $value)if(!is_int($value)||$value<0||$value>1000000)throw new RuntimeException('清理统计数值无效');
    return ['digest'=>$digest,'versions'=>array_values($versions),'protected_launchers'=>$protectedLaunchers,'diagnostics'=>$diagnostics,'verified_versions'=>$verified,'signed_versions'=>$signed,'covered_families'=>$families,'blockers'=>$blockers,'installer_warning'=>$installerWarning,
        'candidates'=>array_map(static fn($r)=>['tag'=>$r['tag'],'name'=>$r['name'],'size'=>$r['size']]+(!empty($r['archive_required'])?['archive_required'=>true]:[])+(isset($r['archive_sha'])?['archive_sha'=>$r['archive_sha']]:[]),$rows),'bytes'=>$bytes,'tag_count'=>$tagCount,'release_count'=>$releaseCount,'branch_count'=>$branchCount,'archive_count'=>$archiveCount];
}
function gh_maint_read_artifact(string $token,int $run,string $name,string $filename): array {
    $list=gh_maint_api('actions/runs/'.$run.'/artifacts?per_page=100',$token);
    $found=array_values(array_filter($list['artifacts']??[],static fn($r)=>($r['name']??'')===$name && empty($r['expired'])));
    if(count($found)!==1)throw new RuntimeException('未找到唯一有效的预览附件，请刷新或重新预览');
    $item=$found[0];$id=$item['id']??0;$digest=$item['digest']??'';
    if(!is_int($id)||$id<1||!is_string($digest)||!preg_match('/\Asha256:[a-f0-9]{64}\z/D',$digest)||($item['size_in_bytes']??1048577)>1048576)
        throw new RuntimeException('预览附件元数据无效');
    [$status,,$url]=gh_maint_http('https://api.github.com/repos/popowk/data/actions/artifacts/'.$id.'/zip',$token);
    if($status!==302||$url==='')throw new RuntimeException('无法获取预览附件');
    [$status,$zip]=gh_maint_http($url);
    if($status!==200||!hash_equals($digest,'sha256:'.hash('sha256',$zip)))throw new RuntimeException('预览附件校验失败');
    if(!class_exists('ZipArchive'))throw new RuntimeException('需要 PHP ZipArchive 扩展');
    $file=tempnam(APP_STORE,'gh-preview-');if($file===false)throw new RuntimeException('无法读取预览附件');
    try{
        if(file_put_contents($file,$zip)!==strlen($zip))throw new RuntimeException('预览附件写入失败');
        $z=new ZipArchive();
        if($z->open($file)!==true)throw new RuntimeException('预览附件无效');
        try{
            $entry=$z->statName($filename);
            if($z->numFiles!==1||!is_array($entry)||$entry['size']>1048576)throw new RuntimeException('预览文件格式无效');
            $raw=$z->getFromName($filename,1048577);
            $report=is_string($raw)?json_decode($raw,true,32):null;
            if(!is_array($report))throw new RuntimeException('预览内容无效');
            return $report;
        }finally{$z->close();}
    }finally{@unlink($file);}
}
function gh_maint_read_report(string $token,int $run): array {
    return gh_maint_report_validate(gh_maint_read_artifact($token,$run,'phonehub-cleanup-preview','preview.json'));
}
function gh_maint_receipt_validate(array $receipt,array $report): array {
    $digest=$receipt['digest']??null;$rows=$receipt['deleted']??null;$complete=$receipt['complete']??null;
    if(!is_string($digest)||!is_string($report['digest']??null)||!hash_equals($report['digest'],$digest)||
        !is_array($rows)||!array_is_list($rows)||!is_bool($complete)||count($rows)>count($report['candidates']))
        throw new RuntimeException('清理回执格式无效');
    $allowed=[];$archiveExpected=[];$archiveVerified=[];$archiveHead=null;$bytes=0;$tagCount=0;$releaseCount=0;$branchCount=0;
    foreach($report['candidates'] as $row){
        $allowed[$row['tag'].'/'.$row['name']]=$row['size'];
        if(isset($row['archive_sha']))$archiveExpected[$row['tag']]=$row['archive_sha'];
    }
    if(array_key_exists('archived',$receipt)||array_key_exists('archive_head',$receipt)){
        $archived=$receipt['archived']??null;$archiveHead=$receipt['archive_head']??null;
        if(!is_array($archived)||!array_is_list($archived)||!$archived||!is_string($archiveHead)||
            !preg_match('/\A[a-f0-9]{40}\z/D',$archiveHead))throw new RuntimeException('归档回执无效');
        foreach($archived as $entry){
            $tag=$entry['tag']??null;$sha=$entry['sha']??null;
            if(!is_string($tag)||!is_string($sha)||!isset($archiveExpected[$tag])||
                !hash_equals($archiveExpected[$tag],$sha)||isset($archiveVerified[$tag]))throw new RuntimeException('归档回执与预览不符');
            $archiveVerified[$tag]=$sha;
        }
    }
    if($complete&&count($archiveVerified)!==count($archiveExpected))throw new RuntimeException('归档回执不完整');
    foreach($rows as $row){
        if(!is_array($row)||!is_string($row['tag']??null)||!is_string($row['name']??null)||!is_int($row['size']??null))
            throw new RuntimeException('清理回执附件无效');
        $key=$row['tag'].'/'.$row['name'];
        if($row['name']==='Git branch'&&isset($archiveExpected[$row['tag']])&&!isset($archiveVerified[$row['tag']]))
            throw new RuntimeException('删除分支缺少归档回执');
        if(!isset($allowed[$key])||$allowed[$key]!==$row['size'])throw new RuntimeException('清理回执超出预览范围');
        if($row['name']==='Git tag')$tagCount++;
        elseif($row['name']==='PhoneHub.exe')$releaseCount++;
        elseif($row['name']==='Git branch')$branchCount++;
        $bytes+=$row['size'];unset($allowed[$key]);
    }
    if($complete&&$allowed)throw new RuntimeException('清理回执缺少已确认附件');
    $result=['count'=>count($rows),'bytes'=>$bytes,'complete'=>$complete,'tag_count'=>$tagCount,'release_count'=>$releaseCount,'branch_count'=>$branchCount];
    if($archiveHead!==null)$result+=['archive_head'=>$archiveHead,'archived_count'=>count($archiveVerified),'archived'=>$archiveVerified];
    return $result;
}
function gh_maint_refresh(string $token,array $job): array {
    if(empty($job)||in_array($job['state']??'',['ready','blocked','failed','success','unverified'],true))return $job;
    $run=(int)($job['run']??0);
    if(!$run){
        $list=gh_maint_api(GH_MAINT_WORKFLOW.'/runs?branch=main&event=workflow_dispatch&per_page=100',$token);
        $found=array_values(array_filter($list['workflow_runs']??[],static fn($r)=>($r['display_title']??'')==='PhoneHub cleanup '.$job['request']));
        if(count($found)!==1)return $job;
        $run=(int)$found[0]['id'];$job['run']=$run;gh_maint_write_job($job);
    }
    $r=gh_maint_api('actions/runs/'.$run,$token);
    if(($r['display_title']??'')!=='PhoneHub cleanup '.$job['request']||($r['head_branch']??'')!=='main'||($r['event']??'')!=='workflow_dispatch'||
        !in_array($r['path']??'',['.github/workflows/phonehub-release-cleanup.yml','.github/workflows/phonehub-release-cleanup.yml@refs/heads/main'],true))throw new RuntimeException('任务身份校验失败');
    if(($r['status']??'')!=='completed')return $job;
    $success=($r['conclusion']??'')==='success';
    if($job['mode']==='preview'){
        if(!$success){$job['state']='failed';}
        else{
            try{$job['report']=gh_maint_read_report($token,$run);$job['state']=empty($job['report']['blockers'])?'ready':'blocked';}
            catch(RuntimeException $e){$job['state']='failed';$job['report_error']='预览报告无法读取或校验，请重新预览';}
        }
    }else{
        $job['state']=$success?'success':'failed';
        try{
            if($job['mode']==='auto'){
                $job['report']=gh_maint_read_report($token,$run);
                if(!empty($job['report']['blockers']))$job['state']='blocked';
            }
            $job['receipt']=gh_maint_receipt_validate(gh_maint_read_artifact($token,$run,'phonehub-cleanup-result','result.json'),$job['report']);
            if($job['state']!=='blocked'&&(!$job['receipt']['complete']||!$success))$job['state']='failed';
        }catch(RuntimeException $e){
            // Old executions and interrupted runners may not have a receipt.
            // Never manufacture deletion counts from the preview.
            $job['report_error']='没有可验证的执行回执，请查看工作流并重新预览核对剩余附件';
            if($success)$job['state']='unverified';
        }
    }
    gh_maint_write_job($job);return $job;
}
function gh_maint_execute(string $action): array {
    require_owner();
    $job=gh_maint_read_job();$cipher=gh_maint_setting('github_cleanup_ciphertext');
    $busy=($job['state']??'')==='pending';
    if($action==='github_cleanup_save'){
        $token=gh_maint_validate_token($_POST['github_token']??null);
        $workflow=gh_maint_api(GH_MAINT_WORKFLOW,$token);
        if(($workflow['state']??'')!=='active')throw new RuntimeException('清理工作流未启用');
        gh_maint_setting('github_cleanup_ciphertext',gh_maint_crypt($token,true));
        if(!$busy)gh_maint_write_job([]);audit('github_cleanup_save','popowk/data');
        return ['ok'=>true,'message'=>'已加密保存；读取权限正常，触发权限将在预览时验证'];
    }
    if($action==='github_cleanup_remove'){
        if($busy)throw new RuntimeException('请先核对在途任务');
        gh_maint_setting('github_cleanup_ciphertext','');gh_maint_write_job([]);
        audit('github_cleanup_remove','popowk/data');return ['ok'=>true,'message'=>'已移除本地授权'];
    }
    if($cipher==='')throw new RuntimeException('请先配置 GitHub 授权');
    $token=gh_maint_crypt($cipher,false);
    if($action==='github_cleanup_status'){
        $job=gh_maint_refresh($token,$job);
        $state=(string)($job['state']??'');$run=(int)($job['run']??0);
        $result=['ok'=>true,'state'=>$state,'run'=>$run,'message'=>'已刷新任务状态'];
        // Unchanged running jobs need only a small JSON response. Render the
        // existing server-side panel when the run identity or state changes.
        if(($_POST['known_state']??null)!==$state||($_POST['known_run']??null)!==(string)$run){
            ob_start();gh_maint_render(true,$job);$result['html']=ob_get_clean();
        }
        return $result;
    }
    if(!in_array($action,['github_cleanup_preview','github_cleanup_apply','github_cleanup_auto'],true))throw new RuntimeException('未知清理操作');
    if($busy)throw new RuntimeException('有在途任务，请先刷新状态');
    $mode=match($action){'github_cleanup_apply'=>'apply','github_cleanup_auto'=>'auto',default=>'preview'};$digest='';
    if($mode==='auto'&&($_POST['confirmed']??'')!=='1')throw new RuntimeException('须先确认一键清理');
    if($mode==='apply'){
        $report=$job['report']??[];
        if(($job['state']??'')!=='ready'||($job['mode']??'')!=='preview'||empty($report['candidates'])||
            !is_string($_POST['plan_sha256']??null)||!hash_equals($report['digest'],$_POST['plan_sha256'])||
            ($_POST['confirmed']??'')!=='1')throw new RuntimeException('须先完成有效预览并确认清理');
        $digest=$report['digest'];
    }
    $request=bin2hex(random_bytes(16));
    $new=['state'=>'pending','mode'=>$mode,'request'=>$request,'run'=>0,'created'=>time()];
    if($mode==='apply')$new['report']=$report;
    // Persist before network I/O. An ambiguous dispatch must never cause automatic replay.
    gh_maint_write_job($new);
    audit('github_cleanup_'.$mode,'request='.$request);
    [$status,$raw]=gh_maint_http('https://api.github.com/repos/popowk/data/'.GH_MAINT_WORKFLOW.'/dispatches',$token,
        ['ref'=>'main','inputs'=>['mode'=>$mode,'plan_sha256'=>$digest,'request_id'=>$request]]);
    if(!in_array($status,[200,204],true)){
        if(in_array($status,[400,401,403,404,422],true)){$new['state']='failed';gh_maint_write_job($new);}
        throw new RuntimeException('GitHub 触发返回 HTTP '.$status.'；请核对任务状态');
    }
    $response=json_decode($raw,true);$run=$response['workflow_run_id']??0;
    if(is_int($run)&&$run>0){$new['run']=$run;gh_maint_write_job($new);}
    return ['ok'=>true,'message'=>'任务已提交'];
}
function gh_maint_action(string $action): never {
    require_owner();
    // Status polling does not change the admin session. Preserve CSRF and
    // authorization checks, but do not block navigation during GitHub I/O.
    if($action==='github_cleanup_status'&&session_status()===PHP_SESSION_ACTIVE&&!session_write_close())
        throw new RuntimeException('无法释放登录会话，请重试');
    $lock=hash('sha256','phonehub-github-maintenance|'.db()->query('SELECT DATABASE()')->fetchColumn());
    if((int)sql('SELECT GET_LOCK(?,2)',[$lock])->fetchColumn()!==1)throw new RuntimeException('维护任务繁忙');
    try{$result=gh_maint_execute($action);}finally{sql('SELECT RELEASE_LOCK(?)',[$lock]);}
    json_response($result);
}
/** Presentation only: do not make network calls or expose stored credentials. */
function gh_maint_view(): void {
    require_owner();
    gh_maint_render(gh_maint_setting('github_cleanup_ciphertext')!=='',gh_maint_read_job());
}
function gh_maint_render(bool $configured,array $job): void {
    $state=$job['state']??'';$busy=$state==='pending';$report=$job['report']??[];
    $receipt=$job['receipt']??null;$hasCandidates=!empty($report['candidates']);
    $canApply=$configured&&$state==='ready'&&$hasCandidates&&empty($report['blockers']);
    $status=match($state){
        'pending'=>match($job['mode']??''){'auto'=>'正在扫描并清理','apply'=>'清理进行中',default=>'正在预览'},
        'ready'=>!empty($report['installer_warning'])?($hasCandidates?'仅清理分支':'安装包暂受保护'):($hasCandidates?'待确认清理':'暂无可清理资源'),
        'blocked'=>'依赖未验证，禁止删除',
        'success'=>is_array($receipt)&&(int)$receipt['count']===0?'暂无可清理资源':'清理完成',
        'unverified'=>'删除结果未核实',
        'failed'=>'任务失败',
        default=>$configured?'待清理':'未配置',
    };
    $statusStyle=match($state){'success'=>'ok','blocked','failed','unverified'=>'danger',default=>'off'};
    // Prefer a verified execution receipt over the old preview. A failure
    // without a receipt must never imply that the preview was deleted.
    $metrics=is_array($receipt)?$receipt:($report?[
        'count'=>count($report['candidates']),'tag_count'=>$report['tag_count']??0,
        'release_count'=>$report['release_count']??0,'branch_count'=>$report['branch_count']??0,'bytes'=>$report['bytes'],
    ]:null);
    $metricLabel=is_array($receipt)?'已确认删除':($state==='ready'||$state==='blocked'?'本次预览':'原预览（非删除结果）');
    $versions=$report['versions']??[];
    ?>
    <details class="card admin-disclosure github-maintenance" id="github-maintenance" data-refresh-key="github-maintenance" <?=($configured||$job)?'open':''?>>
      <summary>GitHub 发布资源 <span class="pill <?=$configured?'ok':'off'?>"><?=$configured?'已授权':'未授权'?></span></summary>
      <div data-github-task-state="<?=h($state)?>" data-github-task-run="<?=(int)($job['run']??0)?>">
      <?php if($configured): ?>
        <div class="maintenance-toolbar">
          <div class="maintenance-state" role="status">
            <span class="pill <?=$statusStyle?>"><?=h($status)?></span>
            <?php if(!empty($job['run'])): ?><a class="maintenance-link" href="https://github.com/popowk/data/actions/runs/<?=(int)$job['run']?>" target="_blank" rel="noopener">运行日志</a><?php endif ?>
          </div>
          <div class="maintenance-actions">
            <?php if($busy): ?>
              <span class="maintenance-poll-feedback muted" data-github-poll-feedback aria-live="polite">自动刷新</span>
              <button class="btn" type="button" data-action="github-cleanup-status">刷新</button>
            <?php else: ?>
              <button class="btn primary" type="button" data-action="github-cleanup-auto">一键清理</button>
              <button class="btn" type="button" data-action="github-cleanup-preview"><?=$job?'重新预览':'预览清单'?></button>
              <?php if($canApply): ?><button class="btn danger-action maintenance-danger" type="button" data-action="github-cleanup-apply" data-digest="<?=h($report['digest'])?>" data-archive-count="<?=(int)($report['archive_count']??0)?>">确认清理 <?=count($report['candidates'])?> 项</button><?php endif ?>
            <?php endif ?>
          </div>
        </div>
      <?php endif ?>
      <?php if($metrics!==null): ?>
        <section class="maintenance-result" aria-label="<?=h($metricLabel)?>">
          <div class="maintenance-result-head"><strong><?=h($metricLabel)?></strong>
            <?php if($versions): ?><span class="muted">保留 <?=h(implode(' / ',$versions))?></span><?php endif ?>
          </div>
          <dl class="maintenance-metrics">
            <?php foreach(['组件附件'=>max(0,(int)$metrics['count']-(int)($metrics['tag_count']??0)-(int)($metrics['branch_count']??0)-(int)($metrics['release_count']??0)),
                '标签'=>(int)($metrics['tag_count']??0),'旧安装包'=>(int)($metrics['release_count']??0),'分支'=>(int)($metrics['branch_count']??0),
                '空间 (MiB)'=>number_format((int)$metrics['bytes']/1048576,1)] as $label=>$value): ?>
              <div><dt><?=h($label)?></dt><dd><?=h((string)$value)?></dd></div>
            <?php endforeach ?>
          </dl>
        </section>
      <?php endif ?>
      <?php if(!empty($receipt['archive_head'])&&!empty($receipt['archived_count'])): ?>
        <details class="help-details" data-refresh-key="github-archive-receipt"><summary>已核验归档 <?=(int)$receipt['archived_count']?> 个分支</summary>
          <div class="maintenance-archive-links"><a class="maintenance-link" href="https://github.com/popowk/data/commit/<?=h($receipt['archive_head'])?>" target="_blank" rel="noopener">归档提交</a><a class="maintenance-link" href="https://github.com/popowk/data/tree/archive/phonehub-publications" target="_blank" rel="noopener">归档分支</a></div>
          <p class="muted">通过原始提交恢复历史；不会自动重建发布分支。</p>
          <div class="table-scroll maintenance-table" tabindex="0" role="region" aria-label="归档历史"><table><thead><tr><th>原分支</th><th>原始提交</th></tr></thead><tbody>
          <?php foreach($receipt['archived'] as $tag=>$sha): ?><tr><td><?=h($tag)?></td><td><a class="maintenance-link" href="https://github.com/popowk/data/commit/<?=h($sha)?>" target="_blank" rel="noopener"><?=h(substr($sha,0,12))?></a></td></tr><?php endforeach ?>
          </tbody></table></div>
        </details>
      <?php endif ?>
      <?php if(!empty($job['report_error'])): ?><p class="maintenance-warning" role="status"><?=h($job['report_error'])?></p><?php endif ?>
      <?php if($state==='failed'&&is_array($receipt)): ?><p class="maintenance-warning" role="status">仅统计已确认的删除，重新预览核对剩余资源。</p><?php endif ?>
      <?php if(!empty($report['blockers'])): ?>
        <div class="maintenance-warning" role="status">
          <strong>依赖核对未完成</strong>
          <p>已核对 <?=h(implode(' / ',$report['verified_versions']??[]))?></p>
          <?php foreach($report['blockers'] as $reason): ?><div><?=h($reason)?></div><?php endforeach ?>
        </div>
      <?php endif ?>
      <?php if(!empty($report['installer_warning'])): ?>
        <div class="maintenance-warning" role="status">
          <strong>官网下载接口异常，仅开放分支清理</strong>
          <div>附件、Release 和标签暂时保留。</div>
          <details class="help-details"><summary>错误详情</summary><p><?=h($report['installer_warning'])?></p></details>
        </div>
      <?php endif ?>
      <?php if(!empty($report['diagnostics'])): ?>
        <details class="help-details" data-refresh-key="github-cleanup-diagnostics"><summary>扫描与保留原因</summary>
          <?php $diagnosticGroups=[
            '发布分支'=>['publish_total'=>'总数','publish_current'=>'当前及回退','publish_independent'=>'独立历史或无可证实后继','publish_archive_candidates'=>'可先归档再清理','publish_archive_unverified'=>'尚未通过归档资格核验','publish_waiting_age'=>'旧预览：时间保护','publish_protected_or_open'=>'受保护或关联开放 PR','publish_no_verified_workflow'=>'未核实发布成功','publish_batch_remaining'=>'待下批扫描'],
            '开发分支'=>['dev_total'=>'总数','dev_protected_or_open'=>'受保护或关联开放 PR','dev_no_verified_merge'=>'未核实合并','dev_batch_remaining'=>'待下批扫描','dev_main_ancestor'=>'已纳入 main 历史'],
            '组件附件'=>['component_total'=>'总数','component_protected'=>'依赖或类型受保护','component_candidates'=>'可清理'],
            '传统安装包'=>['bootstrap_total'=>'总数','bootstrap_candidates'=>'可清理'],
            '启动器'=>['launcher_total'=>'总数','launcher_candidates'=>'可清理'],
          ]; ?>
          <div class="maintenance-diagnostic-grid">
          <?php foreach($diagnosticGroups as $group=>$labels):
            if(!array_intersect_key($report['diagnostics'],$labels))continue; ?>
            <section class="maintenance-diagnostic-group" aria-label="<?=h($group)?>">
              <h3><?=h($group)?></h3><dl class="maintenance-diagnostic-list">
              <?php foreach($labels as $key=>$label): if(!isset($report['diagnostics'][$key]))continue; ?><div><dt><?=h($label)?></dt><dd><?=(int)$report['diagnostics'][$key]?></dd></div><?php endforeach ?>
              </dl>
            </section>
          <?php endforeach ?>
          </div>
        </details>
      <?php endif ?>
      <?php if($hasCandidates && !empty($report['archive_count']) && $state==='ready'): ?><div class="maintenance-archive-note"><strong><?=(int)$report['archive_count']?> 个分支先归档后清理</strong><span>历史保留至 <code>archive/phonehub-publications</code>；请勿删除或强制更新归档分支。</span></div><?php endif ?>
      <?php if($hasCandidates): ?>
        <details class="help-details" data-refresh-key="github-cleanup-files"><summary><?=is_array($receipt)?'原预览清单':'清理清单'?>（<?=count($report['candidates'])?> 项）</summary>
          <div class="table-scroll maintenance-table" tabindex="0" role="region" aria-label="清理资源明细"><table><thead><tr><th>资源</th><th>类型</th><th>大小</th></tr></thead><tbody>
            <?php foreach($report['candidates'] as $row):
              $type=match($row['name']){'Git tag'=>'标签','Git branch'=>!empty($row['archive_required'])?'先归档再清理':(str_starts_with($row['tag'],'phonehub-publish-')?'发布分支':'开发分支'),'PhoneHub.exe'=>str_starts_with($row['tag'],'phonehub-launcher-')?'启动器 / Release':'安装包 / Release',default=>'组件'};
              $resource=$type==='组件'?$row['name']:$row['tag'];
            ?><tr><td class="maintenance-resource"><?=h($resource)?></td><td><?=h($type)?></td><td><?=in_array($row['name'],['Git tag','Git branch'],true)?'—':h(number_format($row['size']/1048576,2)).' MiB'?></td></tr><?php endforeach ?>
          </tbody></table></div>
          <?php if(!empty($report['signed_versions'])): ?><p>签名目录 <?=h(implode(' / ',$report['signed_versions']))?></p><?php endif ?>
        </details>
      <?php endif ?>
      </div>
      <details class="help-details maintenance-authorization" data-refresh-key="github-auth-<?=$configured?'saved':'new'?>" <?=$configured?'':'open'?>>
        <summary><?=$configured?'授权设置':'配置授权'?></summary>
        <form class="settings-row" data-ajax="github_cleanup_save">
          <div class="field"><label for="github-token">GitHub Token</label><input id="github-token" type="password" name="github_token" autocomplete="new-password" required maxlength="251" placeholder="<?=$configured?'填写新令牌以替换':'github_pat_…'?>"></div>
          <div class="editor-actions"><button class="btn <?=$configured?'':'primary'?>" type="submit">检测并保存</button></div>
        </form>
        <div class="maintenance-auth-links">
          <a class="maintenance-link" href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">创建令牌</a>
          <?php if($configured): ?><button class="small-link danger-action" type="button" data-action="github-cleanup-remove" <?=$busy?'hidden disabled':''?>>移除授权</button><?php endif ?>
        </div>
        <p>仓库 popowk/data · Actions 读写 · Contents 只读</p>
      </details>
      <details class="help-details" data-refresh-key="github-cleanup-help"><summary>保留规则</summary>
        <p>保留当前版及上一版、未覆盖组件、当前启动器及其必要引用和至少两个最新传统安装包。 不再按发布时间限制清理；仅按已验证版本、依赖和引用关系判断。每次最多清理 50 个旧安装包及对应 Release、Tags，以及 100 个已核对的分支。保护 main、stable、当前及回退发布分支、归档历史和未合并开发代码。独立历史分支须先归档且核实全部历史可达，才可清理原分支。</p>
        <p>一键清理自动扫描并执行本批已核验资源；也可单独预览。清理前暂停客户端发布；旧下载链接将失效。下载地址异常时只开放已核对分支；依赖、签名或预览摘要无法核实时停止。令牌可替换，保留在途任务；移除网站授权不会撤销 GitHub Token。</p>
      </details>
    </details>
    <?php
}
