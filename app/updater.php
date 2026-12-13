<?php
declare(strict_types=1);
// GitHub 镜像更新器。仅由已登录管理员通过 index.php 调用。
// v0.5.61 is the signed migration bridge from main to the release channel.
const UPDATE_ARCHIVE = 'https://git.wksite.cn/popowk/data/archive/refs/heads/stable.zip';
const UPDATE_MAX_BYTES = 16777216;
const UPDATE_MAX_RUNTIME_BYTES = 16777216; // decompressed signed runtime
const UPDATE_FILES = [
    'index.php','install.php','version.json','.htaccess',
    'app/core.php','app/accounts.php','app/updater.php','app/features.php',
    'app/devices.php','app/device_admin.php','app/signing_admin.php',
    'app/releases.php','app/release_admin.php','app/automation.php','app/ai.php','app/mobile.php',
    'api/phonehub.php','api/extensions.php','automation/v1/index.php','docs/自动化核心更新API-v0.5.12.md','deploy/nginx-automation.conf','docs/客户端接入API-v0.5.md','docs/运维备份与升级.md','docs/设备管理与签名-v0.5.2.md','tools/backup-crypto.php','tools/backup-server.php','tools/sign-self-update.php','tools/bootstrap-self-update.php','assets/app.css','assets/app.js'
];

/**
 * V3-only signed inventory since v0.5.20. Its signed tombstone permits
 * deleting explicitly approved retired files; never arbitrary paths, storage
 * configuration, private keys or other business files.
 * The old device guide remains in this bridge release's signed inventory.
 */
const UPDATE_V3_REMOVABLE_FILES = ['app/gateway.php','docs/设备管理与签名-v0.5.2.md'];

/**
 * Fail before touching live files. The update catalog is an exact runtime
 * manifest: optional files must be removed from UPDATE_FILES intentionally.
 * TOKEN_PARSE checks PHP syntax without executing downloaded code.
 */
function update_validate_files(array $files,?array $requiredPaths=null): void {
    $requiredPaths=$requiredPaths??UPDATE_FILES;
    foreach ($requiredPaths as $path) {
        if (!array_key_exists($path,$files) || !is_string($files[$path]) || $files[$path]==='')
            throw new RuntimeException('更新包缺少必要文件：'.$path);
        if (strlen($files[$path])>2097152)
            throw new RuntimeException('更新文件过大：'.$path);
        if (str_ends_with($path,'.php')) {
            if (!str_starts_with(ltrim($files[$path]),'<?php'))
                throw new RuntimeException('PHP 更新文件不包含有效的 PHP 文件头：'.$path);
            try { token_get_all($files[$path], TOKEN_PARSE); }
            catch (ParseError $e) {
                throw new RuntimeException('PHP 更新文件存在语法错误：'.$path.'（'.$e->getMessage().'）');
            }
        }
    }
    if (count($files)!==count($requiredPaths) ||
        array_diff(array_keys($files),$requiredPaths))
        throw new RuntimeException('更新包包含未经授权的额外文件');
    $manifest=json_decode($files['version.json'],true);
    if (!is_array($manifest) || !is_string($manifest['version']??null))
        throw new RuntimeException('更新包 version.json 格式错误');
}
/**
 * Owner-provisioned pinned trust root for signed server updates.
 * Private signing key must remain OFF the web server and out of GitHub.
 * V3 requires a previously pinned public key. This is not trust-on-first-use.
 */
function update_trust_public_key(string $store): ?string {
    $path=rtrim($store,'/').'/self-update-trust.pub';
    if (is_link($path)) throw new RuntimeException('更新信任公钥不能是符号链接');
    if (!is_file($path)) return null;
    if (!extension_loaded('sodium')) throw new RuntimeException('独立签名更新需要 PHP sodium 扩展');
    $key=file_get_contents($path);
    if (!is_string($key) || strlen($key)!==SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES)
        throw new RuntimeException('更新签名信任公钥格式错误，已拒绝安装');
    return $key;
}
/**
 * V3 signed manifest format 2:
 * {"format":2,"version":"x.y.z","files":{"path":"sha256",...},"remove":[]}
 * Path set and permitted removals are constrained by installed policy.
 * The signature is verified BEFORE trusting even the filename list.
 */
function update_v3_catalog_paths(array $remove): array {
    if (array_filter($remove,static fn($p)=>!is_string($p)) ||
        $remove!==array_values(array_unique($remove)) ||
        array_diff($remove,UPDATE_V3_REMOVABLE_FILES))
        throw new RuntimeException('签名更新清单包含未经批准的删除目标');
    $list=array_values(array_diff(UPDATE_FILES,$remove));
    if (!in_array('app/updater.php',$list,true) ||
        !in_array('version.json',$list,true) || !in_array('index.php',$list,true))
        throw new RuntimeException('更新清单缺少不可删除的核心模块');
    return $list;
}
function update_v3_manifest(array $files,string $version,array $remove=[]): string {
    $paths=update_v3_catalog_paths($remove);
    if (array_diff(array_keys($files),$paths) || array_diff($paths,array_keys($files)))
        throw new RuntimeException('V3 清单文件集与安全策略不一致');
    update_validate_files($files,$paths);
    $hashes=[];
    foreach($paths as $path) $hashes[$path]=hash('sha256',$files[$path]);
    ksort($hashes,SORT_STRING);
    return json_encode(['format'=>2,'version'=>$version,'files'=>$hashes,'remove'=>$remove],
        JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
}
function update_v3_verify_catalog(string $version,?string $manifest,?string $signature,string $publicKey): array {
    if (!extension_loaded('sodium')) throw new RuntimeException('Ed25519 验签必须启用 sodium');
    $sig=is_string($signature)?base64_decode(trim($signature),true):false;
    if (!is_string($manifest) || !is_string($sig) ||
        strlen($sig)!==SODIUM_CRYPTO_SIGN_BYTES ||
        !sodium_crypto_sign_verify_detached($sig,$manifest,$publicKey))
        throw new RuntimeException('V3 更新签名缺失或不可信，拒绝安装');
    $data=json_decode($manifest,true);
    if (!is_array($data) || array_keys($data)!==['format','version','files','remove'] ||
        $data['format']!==2 || $data['version']!==$version ||
        !is_array($data['files']) || !is_array($data['remove']))
        throw new RuntimeException('V3 签名清单格式或版本错误');
    $paths=update_v3_catalog_paths($data['remove']);
    $actual=array_keys($data['files']);
    if (array_diff($paths,$actual) || array_diff($actual,$paths) ||
        count($actual)!==count($paths))
        throw new RuntimeException('V3 清单包含未知文件或缺少必要文件');
    foreach ($data['files'] as $path=>$hash) {
        if (!is_string($hash) || !preg_match('/^[a-f0-9]{64}$/D',$hash))
            throw new RuntimeException('V3 更新文件摘要格式错误');
    }
    return $data;
}
function update_v3_verify_files(array $files,array $catalog): void {
    $paths=update_v3_catalog_paths($catalog['remove']);
    update_validate_files($files,$paths);
    foreach ($paths as $path) {
        if (!hash_equals($catalog['files'][$path],hash('sha256',$files[$path])))
            throw new RuntimeException('V3 更新文件签名摘要不一致：'.$path);
    }
}

function update_download(string $destination): void {
    if (!extension_loaded('curl') || !extension_loaded('zip')) throw new RuntimeException('请在 PHP 中启用 curl 与 zip 扩展');
    $url=UPDATE_ARCHIVE;
    for ($redirect=0; $redirect<3; $redirect++) {
        if (parse_url($url,PHP_URL_SCHEME)!=='https' || parse_url($url,PHP_URL_HOST)!=='git.wksite.cn')
            throw new RuntimeException('更新地址被重定向至未授权的站点，已拒绝下载');
        $fp=fopen($destination,'wb');if (!$fp) throw new RuntimeException('更新缓存目录不可写');
        $size=0;$location='';
        $ch=curl_init($url);
        curl_setopt_array($ch,[
            CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>12,CURLOPT_TIMEOUT=>90,
            CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
            CURLOPT_USERAGENT=>'PhoneHub-Updater/'.app_version(),
            CURLOPT_HTTPHEADER=>['Accept: application/zip,application/octet-stream'],
            CURLOPT_HEADERFUNCTION=>static function($curl,$line) use (&$location) {
                if (stripos($line,'Location:')===0) $location=trim(substr($line,9));
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION=>static function($curl,$chunk) use ($fp,&$size) {
                $size+=strlen($chunk);
                return $size<=UPDATE_MAX_BYTES ? fwrite($fp,$chunk) : 0;
            }
        ]);
        $ok=curl_exec($ch);$status=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE);
        curl_close($ch);fclose($fp);
        if ($ok===false || $size>UPDATE_MAX_BYTES) throw new RuntimeException('更新下载失败或 ZIP 文件超过 16MB');
        if ($status>=300 && $status<400 && $location!=='') {
            if (str_starts_with($location,'/')) $location='https://git.wksite.cn'.$location;
            $url=$location;continue;
        }
        if ($status!==200 || $size<100) throw new RuntimeException('镜像站未返回有效 ZIP 文件（HTTP '.$status.'），请检查镜像下载接口');
        return;
    }
    throw new RuntimeException('更新下载重定向次数过多');
}

/** Read only indexed regular ZIP entries with bounded allocation.
 * Check declared size before decompressing even unsigned metadata. */
function update_zip_read(ZipArchive $zip,array $indices,string $name,int $limit): string {
    if (!isset($indices[$name])) throw new RuntimeException('更新包缺少文件：'.$name);
    $index=$indices[$name];
    $stat=$zip->statIndex($index);
    $size=is_array($stat)?($stat['size']??null):null;
    if (!is_int($size) || $size<1 || $size>$limit)
        throw new RuntimeException('更新文件大小异常：'.$name);
    if ($zip->getExternalAttributesIndex($index,$opsys,$attrs) && $opsys===ZipArchive::OPSYS_UNIX) {
        $type=(($attrs>>16)&0170000);
        if ($type!==0 && $type!==0100000)
            throw new RuntimeException('更新包含非常规文件，已拒绝：'.$name);
    }
    $bytes=$zip->getFromIndex($index,$size+1);
    if (!is_string($bytes) || strlen($bytes)!==$size)
        throw new RuntimeException('ZIP 文件读取或长度校验失败：'.$name);
    return $bytes;
}
/** Shared verifier for installation, browser trust activation and CLI bootstrap. */
function update_read_signed_zip(string $file,string $publicKey): array {
    $zip=new ZipArchive();
    if ($zip->open($file,ZipArchive::CHECKCONS)!==true)
        throw new RuntimeException('镜像下载内容并非有效或结构一致的 ZIP 文件');
    try {
        if ($zip->numFiles<1 || $zip->numFiles>500) throw new RuntimeException('ZIP 文件条目过多或为空');
        $indices=[];$prefix=null;
        for ($i=0;$i<$zip->numFiles;$i++) {
            $name=$zip->getNameIndex($i);
            if (!is_string($name) || $name==='' || isset($indices[$name]))
                throw new RuntimeException('ZIP 包含无效或重复的条目');
            $indices[$name]=$i;
            if (preg_match('~^[A-Za-z0-9_.-]+/version\.json$~D',$name)) {
                if ($prefix!==null) throw new RuntimeException('更新包存在多个版本根目录');
                $prefix=substr($name,0,-strlen('version.json'));
                if (in_array(rtrim($prefix,'/'),['.','..'],true))
                    throw new RuntimeException('更新根目录无效');
            }
        }
        if ($prefix===null) throw new RuntimeException('更新包缺少 version.json');
        $versionBytes=update_zip_read($zip,$indices,$prefix.'version.json',4096);
        $version=json_decode($versionBytes,true);
        $number=is_array($version)?($version['version']??null):null;
        if (!is_string($number) || strlen($number)>48 ||
            !preg_match('/^\d+\.\d+\.\d+(?:[-.][A-Za-z0-9.]+)?$/D',$number))
            throw new RuntimeException('远端版本号格式不正确');
        $manifest=update_zip_read($zip,$indices,$prefix.'deploy/self-update-manifest-v3.json',65536);
        $signature=update_zip_read($zip,$indices,$prefix.'deploy/self-update-manifest-v3.sig',512);
        $catalog=update_v3_verify_catalog($number,$manifest,$signature,$publicKey);
        $files=[];$total=0;
        foreach (array_keys($catalog['files']) as $path) {
            $limit=min(2097152,UPDATE_MAX_RUNTIME_BYTES-$total);
            $bytes=$path==='version.json'?$versionBytes:update_zip_read($zip,$indices,$prefix.$path,$limit);
            $total+=strlen($bytes);
            if ($total>UPDATE_MAX_RUNTIME_BYTES) throw new RuntimeException('签名运行文件总量超过 16MiB');
            $files[$path]=$bytes;
        }
        update_v3_verify_files($files,$catalog);
        return ['version'=>$number,'files'=>$files,'remove'=>$catalog['remove'],
            'signed'=>true,'signature_required'=>true,'signature_format'=>3];
    } finally {$zip->close();}
}
function update_archive(): array {
    $trusted=update_trust_public_key(APP_STORE);
    if ($trusted===null)
        throw new RuntimeException('V3 更新要求固定 Ed25519 公钥；请先安全配置 storage/self-update-trust.pub');
    if (!is_dir(APP_STORE) && !mkdir(APP_STORE,0700,true)) throw new RuntimeException('storage 目录不可写');
    $file=tempnam(APP_STORE,'update-');
    if ($file===false) throw new RuntimeException('无法创建更新缓存文件');
    try {
        update_download($file);
        return update_read_signed_zip($file,$trusted);
    } finally {@unlink($file);}
}
function missing_runtime_modules(): array {
    $required=['app/accounts.php','app/features.php','app/releases.php','app/release_admin.php','app/automation.php','automation/v1/index.php','app/ai.php',
        'app/devices.php','app/device_admin.php','app/signing_admin.php',
        'api/phonehub.php','api/extensions.php','tools/backup-crypto.php','tools/backup-server.php','tools/sign-self-update.php','tools/bootstrap-self-update.php'];
    return array_values(array_filter($required,static fn($name)=>!is_file(APP_ROOT.'/'.$name)));
}
/** Compare only verified candidates. A stale mirror never enables repair. */
function update_candidate_state(array $archive,string $current,string $root): array {
    $comparison=version_compare($archive['version'],$current);
    $missing=[];$repairFiles=[];
    if ($comparison===0) {
        foreach ($archive['files'] as $path=>$bytes) {
            $dest=$root.'/'.$path;
            $parent=$root;$unsafe=is_link($root);
            foreach (explode('/',dirname($path)) as $part) {
                if ($part==='.') continue;
                $parent.='/'.$part;
                if (is_link($parent)) {$unsafe=true;break;}
            }
            if ($unsafe || is_link($dest)) {$repairFiles[]=$path;continue;}
            if (!is_file($dest)) {$missing[]=$path;$repairFiles[]=$path;continue;}
            clearstatcache(true,$dest);
            if (filesize($dest)!==strlen($bytes) ||
                !hash_equals(hash('sha256',$bytes),(string)@hash_file('sha256',$dest)))
                $repairFiles[]=$path;
        }
        foreach ($archive['remove']??[] as $path) {
            if (file_exists($root.'/'.$path) || is_link($root.'/'.$path)) $repairFiles[]=$path;
        }
    }
    return ['available'=>$comparison>0 || ($comparison===0 && count($repairFiles)>0),
        'repair'=>$comparison===0 && count($repairFiles)>0,'mirror_older'=>$comparison<0,
        'missing_modules'=>$missing,'repair_files'=>$repairFiles];
}
/** One updater per installation, including read-only archive verification.
 * Fail fast instead of duplicating mirror downloads or checking partially
 * replaced runtime files. A check never authorizes a later installation.
 * @return resource
 */
function update_acquire_lock(string $store) {
    if (!is_dir($store) || is_link($store.'/update.lock'))
        throw new RuntimeException('更新存储或锁路径异常');
    $lock=fopen($store.'/update.lock','c+');
    if (!$lock) throw new RuntimeException('无法打开更新锁');
    if (!flock($lock,LOCK_EX|LOCK_NB)) {
        fclose($lock);
        throw new RuntimeException('另一个更新检查或安装任务正在执行，请稍后重试');
    }
    return $lock;
}
function update_release_lock($lock): void {
    flock($lock,LOCK_UN);fclose($lock);
}
function check_update(): array {
    $lock=update_acquire_lock(APP_STORE);
    try {
        if (update_recovery_pending(APP_STORE))
            return ['recovery_pending'=>true,'available'=>false,'current'=>app_version()];
        $archive=update_archive();
        $current=app_version();
        return [
            'current'=>$current, 'latest'=>$archive['version'],
            'signature_verified'=>$archive['signed'],
            'signature_required'=>$archive['signature_required'],
            'signature_format'=>$archive['signature_format']??null,
            'source'=>UPDATE_ARCHIVE
        ]+update_candidate_state($archive,$current,APP_ROOT);
    } finally {update_release_lock($lock);}
}
/**
 * Owner-only runtime preflight. Intentionally returns no credentials, absolute
 * filesystem paths, key contents, or publicly callable unauthenticated URL.
 */
function update_diagnostics(): array {
    $checks=[];
    $checks[]=['name'=>'PHP 运行版本','status'=>version_compare(PHP_VERSION,'8.2.0','>=')?'ok':'error',
        'detail'=>'PHP '.PHP_VERSION.'（要求 8.2+）'];
    foreach (['pdo_mysql','curl','zip','sodium'] as $extension) {
        $checks[]=['name'=>'PHP 扩展 '.$extension,'status'=>extension_loaded($extension)?'ok':'error',
            'detail'=>extension_loaded($extension)?'已启用':'未启用'];
    }
    $missing=missing_runtime_modules();
    $checks[]=['name'=>'核心程序模块','status'=>$missing?'error':'ok',
        'detail'=>$missing?'缺失：'.implode('、',$missing):'全部存在'];
    $checks[]=['name'=>'数据目录可写','status'=>is_dir(APP_STORE)&&is_writable(APP_STORE)?'ok':'error',
        'detail'=>is_dir(APP_STORE)&&is_writable(APP_STORE)?'读写检查通过':'storage 目录不存在或不可写'];
    $pending=update_recovery_pending(APP_STORE);
    $checks[]=['name'=>'升级中断恢复','status'=>$pending?'warning':'ok',
        'detail'=>$pending?'存在未完成升级记录，请由主管理员恢复':'没有待恢复升级'];
    $backups=APP_STORE.'/backups';
    $canBackup=is_dir($backups)?is_writable($backups):(is_dir(APP_STORE)&&is_writable(APP_STORE));
    $checks[]=['name'=>'程序回滚备份目录','status'=>$canBackup?'ok':'error',
        'detail'=>$canBackup?'具备写入备份的条件':'备份目录不可写'];
    try {
        $migrations=(int)db()->query('SELECT COALESCE(MAX(version),0) FROM phonehub_admin_migrations')->fetchColumn();
        $checks[]=['name'=>'MySQL 数据库','status'=>$migrations>=25?'ok':'warning',
            'detail'=>'连接正常；数据结构版本 '.$migrations];
    } catch(Throwable $e) {
        error_log('PhoneHub runtime diagnostics database failure: '.get_class($e));
        $checks[]=['name'=>'MySQL 数据库','status'=>'error','detail'=>'数据库连接或迁移状态异常，请检查 PHP 错误日志'];
    }
    $signatureReady=false;
    try { $signatureReady=update_trust_public_key(APP_STORE)!==null; }
    catch (Throwable $e) {
        error_log('PhoneHub update trust key invalid: '.get_class($e));
        $checks[]=['name'=>'服务端更新签名','status'=>'error','detail'=>'固定信任公钥不正确，更新将被拒绝'];
    }
    if (!array_filter($checks,static fn($x)=>$x['name']==='服务端更新签名')) {
        $checks[]=['name'=>'服务端更新签名','status'=>$signatureReady?'ok':'warning',
            'detail'=>$signatureReady?'已配置固定 Ed25519 公钥，更新必须验签':'尚未配置固定信任公钥，V3 更新将被拒绝'];
    }
    $checks[]=['name'=>'更新清单迁移准备','status'=>'ok',
        'detail'=>'仅支持 V3 固定公钥签名更新；仅允许签名白名单内的废弃文件清理'];
    $checks[]=['name'=>'Nginx 存储目录访问限制','status'=>'warning',
        'detail'=>'需在宝塔确认 /license/storage/ 被拒绝访问；本地文件检查无法证明公网访问控制'];
    $recipient=APP_STORE.'/backup-recipient.pub';
    $backupKeyOk=is_file($recipient) && !is_link($recipient) &&
        extension_loaded('sodium') && filesize($recipient)===SODIUM_CRYPTO_BOX_PUBLICKEYBYTES;
    $checks[]=['name'=>'加密备份接收公钥','status'=>$backupKeyOk?'ok':'warning',
        'detail'=>$backupKeyOk?'已配置 Curve25519 备份公钥；可由 CLI 工具生成加密备份':'未配置 32 字节备份公钥，或格式不正确；CLI 加密备份暂不可用'];
    $checks[]=['name'=>'备份加密工具','status'=>is_file(APP_ROOT.'/tools/backup-server.php') &&
        is_file(APP_ROOT.'/tools/backup-crypto.php')?'ok':'error',
        'detail'=>is_file(APP_ROOT.'/tools/backup-server.php') &&
        is_file(APP_ROOT.'/tools/backup-crypto.php')?'命令行加密备份工具文件存在（未执行数据库导出）':'加密备份工具文件不完整'];
    return ['checks'=>$checks,'summary'=>[
        'errors'=>count(array_filter($checks,static fn($x)=>$x['status']==='error')),
        'warnings'=>count(array_filter($checks,static fn($x)=>$x['status']==='warning'))
    ]];
}
function update_reset_opcache(): ?bool {
    if (!function_exists('opcache_reset')) return null;
    $enabled=filter_var((string)ini_get('opcache.enable'),FILTER_VALIDATE_BOOLEAN);
    if (!$enabled) return null;
    return @opcache_reset();
}
/**
 * Build every replacement in protected storage and back up every existing
 * destination before changing any live PHP file. Every destination is renamed
 * individually (atomic per file), so full zero-downtime multi-file atomics
 * still require a release-directory/symlink deployment outside this updater.
 *
 * The optional callback is a test-only failure injection point.
 */
/**
 * Check each path component under the trusted installation root. If $create
 * is false, the nearest existing ancestor must be writable; missing nested
 * directories are valid for new runtime modules.
 *
 * Never follow symlinks or overwrite a non-directory. The installer creates
 * missing directories only AFTER all files have been staged and backed up,
 * and records each one so rollback can remove empty directories it created.
 */
function update_target_parent(string $root,string $path,bool $create,array &$createdDirs): void {
    $relative=dirname($path);
    $dir=$root;
    if (is_link($dir) || !is_dir($dir))
        throw new RuntimeException('更新网站根目录不可用');
    if ($relative==='.') {
        if (!is_writable($dir)) throw new RuntimeException('更新目标目录不可写：'.$path);
        return;
    }
    foreach (explode('/',$relative) as $part) {
        if (!preg_match('/^[A-Za-z0-9_.-]+$/D',$part) || $part==='.' || $part==='..')
            throw new RuntimeException('更新目标目录路径无效：'.$path);
        $next=$dir.'/'.$part;
        if (is_link($next))
            throw new RuntimeException('更新路径包含符号链接：'.$path);
        if (is_dir($next)) {
            $dir=$next;
            continue;
        }
        if (file_exists($next))
            throw new RuntimeException('更新目标父目录不是目录：'.$path);
        if (!is_writable($dir))
            throw new RuntimeException('更新目标目录不可写：'.$path);
        if (!$create) return; // Remaining descendants cannot yet exist.
        if (!@mkdir($next,0755) || is_link($next) || !is_dir($next))
            throw new RuntimeException('无法安全创建更新目标目录：'.$path);
        $createdDirs[]=$next;
        $dir=$next;
    }
    if (!is_writable($dir)) throw new RuntimeException('更新目标目录不可写：'.$path);
}
/** Persistent rollback intent: publish only after all old files are backed up.
 * Recovery is repeatable; the journal remains until all originals are verified.
 * Callers must hold the same update.lock for installation and recovery.
 */
function update_recovery_pending(string $store): bool {
    $path=$store.'/update-recovery.json';
    return file_exists($path) || is_link($path);
}
function update_sync_file(string $path): void {
    $handle=fopen($path,'r+b');
    if (!$handle) throw new RuntimeException('无法同步更新备份文件');
    try {
        if (!fflush($handle) || !fsync($handle)) throw new RuntimeException('更新备份同步失败');
    } finally {fclose($handle);}
}
function update_write_recovery(string $store,array $journal): void {
    if (update_recovery_pending($store)) throw new RuntimeException('存在未恢复的更新任务');
    $path=$store.'/update-recovery.json';
    $tmp=tempnam($store,'.recovery-');
    if ($tmp===false) throw new RuntimeException('无法建立更新恢复记录');
    try {
        $bytes=json_encode($journal,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        if (!chmod($tmp,0600) || file_put_contents($tmp,$bytes,LOCK_EX)!==strlen($bytes))
            throw new RuntimeException('无法写入更新恢复记录');
        update_sync_file($tmp);
        if (!rename($tmp,$path)) throw new RuntimeException('无法发布更新恢复记录');
    } finally {if (is_file($tmp)) @unlink($tmp);}
}
function update_recover_pending(string $root,string $store): bool {
    $root=rtrim($root,'/');$store=rtrim($store,'/');
    if (!update_recovery_pending($store)) return false;
    $record=$store.'/update-recovery.json';
    if (is_link($record) || !is_file($record) || filesize($record)>65536)
        throw new RuntimeException('更新恢复记录异常，请人工检查备份');
    $j=json_decode((string)file_get_contents($record),true,512,JSON_THROW_ON_ERROR);
    if (!is_array($j) || ($j['format']??null)!==1 ||
        !is_string($j['backup']??null) || !preg_match('/^[0-9]{8}-[0-9]{6}-[a-f0-9]{12}$/D',$j['backup']) ||
        !is_array($j['files']??null) || !$j['files'] || !is_array($j['dirs']??null))
        throw new RuntimeException('更新恢复记录格式异常');
    $backup=$store.'/backups/'.$j['backup'];
    if (is_link($store.'/backups') || is_link($backup) || !is_dir($backup))
        throw new RuntimeException('更新恢复备份目录异常');
    $allowed=array_merge(UPDATE_FILES,UPDATE_V3_REMOVABLE_FILES);
    $possibleDirs=[];$unused=[];
    // Validate all backup hashes and destination types before any write.
    foreach ($j['files'] as $path=>$old) {
        if (!in_array($path,$allowed,true)) throw new RuntimeException('更新恢复路径不在白名单');
        for ($dir=dirname($path);$dir!=='.';$dir=dirname($dir)) $possibleDirs[$dir]=true;
        update_target_parent($root,$path,false,$unused);
        $dest=$root.'/'.$path;
        if (is_link($dest) || (file_exists($dest) && !is_file($dest)))
            throw new RuntimeException('更新恢复目标异常：'.$path);
        if ($old===null) continue;
        if (!is_array($old) || !is_string($old['sha256']??null) ||
            !preg_match('/^[a-f0-9]{64}$/D',$old['sha256']) ||
            !is_int($old['mode']??null) || $old['mode']<0 || $old['mode']>0777)
            throw new RuntimeException('更新恢复摘要异常：'.$path);
        update_target_parent($backup,$path,false,$unused);
        $source=$backup.'/'.$path;
        if (is_link($source) || !is_file($source) ||
            !hash_equals($old['sha256'],(string)hash_file('sha256',$source)))
            throw new RuntimeException('更新恢复备份校验失败：'.$path);
    }
    foreach ($j['dirs'] as $dir) {
        if (!is_string($dir) || !isset($possibleDirs[$dir]))
            throw new RuntimeException('更新恢复目录不在白名单');
        update_target_parent($root,$dir.'/placeholder',false,$unused);
    }
    $ordered=$j['files'];
    if (array_key_exists('version.json',$ordered)) {
        $version=$ordered['version.json'];unset($ordered['version.json']);$ordered['version.json']=$version;
    }
    foreach ($ordered as $path=>$old) {
        $dest=$root.'/'.$path;
        if ($old===null) {
            if (is_file($dest) && !unlink($dest)) throw new RuntimeException('无法移除中断更新新增文件：'.$path);
            continue;
        }
        clearstatcache(true,$dest);
        if (is_file($dest) && hash_equals($old['sha256'],(string)hash_file('sha256',$dest)) &&
            (fileperms($dest)&0777)===$old['mode']) continue;
        update_target_parent($root,$path,true,$unused);
        $tmp=tempnam(dirname($dest),'.phrb-');
        if ($tmp===false) throw new RuntimeException('无法建立回滚临时文件');
        try {
            if (!copy($backup.'/'.$path,$tmp) ||
                !hash_equals($old['sha256'],(string)hash_file('sha256',$tmp)))
                throw new RuntimeException('更新回滚写入失败：'.$path);
            update_sync_file($tmp);
            if (!chmod($tmp,$old['mode']) || !rename($tmp,$dest))
                throw new RuntimeException('更新回滚替换失败：'.$path);
        } finally {if (is_file($tmp)) @unlink($tmp);}
    }
    foreach ($ordered as $path=>$old) {
        $dest=$root.'/'.$path;clearstatcache(true,$dest);
        if ($old===null ? (file_exists($dest)||is_link($dest)) :
            (!is_file($dest)||is_link($dest)||!hash_equals($old['sha256'],(string)hash_file('sha256',$dest))))
            throw new RuntimeException('更新回滚最终校验失败：'.$path);
    }
    $dirs=array_unique($j['dirs']);
    usort($dirs,static fn($a,$b)=>strlen($b)<=>strlen($a));
    // Never delete a non-empty directory or user-owned content.
    foreach ($dirs as $dir) if (is_dir($root.'/'.$dir) && !is_link($root.'/'.$dir)) @rmdir($root.'/'.$dir);
    if (!unlink($record)) throw new RuntimeException('无法清除更新恢复记录');
    return true;
}
function update_install_files(array $files,string $root,string $store,?callable $beforeReplace=null,array $remove=[]): array {
    $allowed=update_v3_catalog_paths($remove);
    update_validate_files($files,$allowed);
    $root=rtrim($root,'/');
    $store=rtrim($store,'/');
    if (update_recovery_pending($store)) throw new RuntimeException('存在未恢复的更新任务，请先恢复');
    if (is_link($store.'/backups')) throw new RuntimeException('更新备份目录不能是符号链接');
    $nonce=bin2hex(random_bytes(6));
    $stage=$store.'/update-stage-'.$nonce;
    $backup=$store.'/backups/'.gmdate('Ymd-His').'-'.$nonce;
    if (!is_dir($store) || !mkdir($stage,0700))
        throw new RuntimeException('更新暂存目录不可写');
    $installed=[];$skipped=0;$changed=[];$createdDirs=[];$journalWritten=false;
    try {
        // Pre-stage and verify the full archive before any live replacement.
        foreach ($files as $path=>$bytes) {
            if (!in_array($path,UPDATE_FILES,true)) throw new RuntimeException('更新文件不在白名单内');
            $dest=$root.'/'.$path;
            if (is_link($dest))
                throw new RuntimeException('更新路径包含符号链接：'.$path);
            if (file_exists($dest) && !is_file($dest))
                throw new RuntimeException('更新目标不是普通文件：'.$path);
            update_target_parent($root,$path,false,$createdDirs);
            $source=$stage.'/'.$path;
            if (!is_dir(dirname($source)) && !mkdir(dirname($source),0700,true))
                throw new RuntimeException('创建更新暂存目录失败：'.$path);
            if (file_put_contents($source,$bytes,LOCK_EX)!==strlen($bytes) ||
                !hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$source)))
                throw new RuntimeException('更新文件暂存校验失败：'.$path);
        }

        // Check signed, allowlisted removals BEFORE touching any live file.
        // A symlinked target must never be followed or removed as an update.
        foreach ($remove as $path) {
            $dest=$root.'/'.$path;
            if (is_link($dest)) throw new RuntimeException('删除路径包含符号链接：'.$path);
            if (file_exists($dest) && !is_file($dest))
                throw new RuntimeException('删除目标不是普通文件：'.$path);
            update_target_parent($root,$path,false,$createdDirs);
        }
        if (!mkdir($backup,0700,true))
            throw new RuntimeException('无法创建更新备份目录');
        foreach (array_values(array_unique(array_merge(array_keys($files),$remove))) as $path) {
            $dest=$root.'/'.$path;
            if (!is_file($dest)) { $changed[$path]=false;continue; }
            $backupFile=$backup.'/'.$path;
            if (!is_dir(dirname($backupFile)) && !mkdir(dirname($backupFile),0700,true))
                throw new RuntimeException('创建更新备份目录失败：'.$path);
            if (!copy($dest,$backupFile) ||
                !hash_equals((string)hash_file('sha256',$dest),(string)hash_file('sha256',$backupFile)))
                throw new RuntimeException('更新备份校验失败：'.$path);
            update_sync_file($backupFile);
            $changed[$path]=$backupFile;
        }

        $originals=[];$newDirs=[];
        foreach ($changed as $path=>$old) {
            $originals[$path]=$old===false?null:[
                'sha256'=>hash_file('sha256',$old),'mode'=>fileperms($root.'/'.$path)&0777];
            for ($dir=dirname($path);$dir!=='.';$dir=dirname($dir))
                if (!is_dir($root.'/'.$dir)) $newDirs[$dir]=true;
        }
        update_write_recovery($store,['format'=>1,'backup'=>basename($backup),
            'files'=>$originals,'dirs'=>array_keys($newDirs)]);
        $journalWritten=true;

        // Install the version manifest last so an interrupted installation
        // cannot appear fully upgraded based on version.json alone.
        $ordered=$files;
        $version=$ordered['version.json'];unset($ordered['version.json']);
        $ordered['version.json']=$version;
        foreach ($ordered as $path=>$bytes) {
            if ($path==='version.json') {
                // Delete retired files only AFTER current modules have been
                // staged and backed up, but BEFORE publishing version.json.
                foreach ($remove as $retired) {
                    if ($beforeReplace!==null) $beforeReplace($retired,count($installed));
                    $retiredPath=$root.'/'.$retired;
                    if (is_link($retiredPath) ||
                        (file_exists($retiredPath) && !is_file($retiredPath)))
                        throw new RuntimeException('更新删除目标异常：'.$retired);
                    if (is_file($retiredPath)) {
                        if (!unlink($retiredPath)) throw new RuntimeException('旧文件删除失败：'.$retired);
                        $installed[]=$retired;
                    }
                }
            }
            if ($beforeReplace!==null) $beforeReplace($path,count($installed));
            $dest=$root.'/'.$path;
            update_target_parent($root,$path,true,$createdDirs);
            // Keep verified, already-correct regular files in place. The full
            // pre-stage, backup and recovery journal still cover every path.
            // Check permissions too: never skip an unsafe destination.
            clearstatcache(true,$dest);
            if (is_link($dest) || (file_exists($dest) && !is_file($dest)))
                throw new RuntimeException('更新目标异常：'.$path);
            if (is_file($dest) && (fileperms($dest)&0777)===0644 &&
                filesize($dest)===strlen($bytes) &&
                hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$dest))) {
                $skipped++;
                continue;
            }
            $dir=dirname($dest);
            $tmp=tempnam($dir,'.phup-');
            if ($tmp===false) throw new RuntimeException('创建更新目标临时文件失败：'.$path);
            try {
                if (!copy($stage.'/'.$path,$tmp) ||
                    !hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$tmp)))
                    throw new RuntimeException('更新目标写入校验失败：'.$path);
                update_sync_file($tmp);
                @chmod($tmp,0644);
                if (!rename($tmp,$dest)) throw new RuntimeException('更新文件替换失败：'.$path);
                $installed[]=$path;
            } finally {
                if (is_file($tmp)) @unlink($tmp);
            }
        }
        foreach ($remove as $retired) {
            if (file_exists($root.'/'.$retired) || is_link($root.'/'.$retired))
                throw new RuntimeException('旧文件删除后仍存在：'.$retired);
        }
        foreach ($ordered as $path=>$bytes) {
            if (!is_file($root.'/'.$path) ||
                !hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$root.'/'.$path)))
                throw new RuntimeException('更新安装后校验失败：'.$path);
        }
        if (!unlink($store.'/update-recovery.json')) throw new RuntimeException('无法提交更新恢复记录');
        $journalWritten=false;
        return ['backup'=>basename($backup),'installed_count'=>count($installed),'unchanged_count'=>$skipped];
    } catch(Throwable $e) {
        if (!$journalWritten) throw $e;
        try {update_recover_pending($root,$store);}
        catch(Throwable $rollback) {
            throw new RuntimeException($e->getMessage().'；自动恢复未完成，已保留恢复记录：'.$rollback->getMessage(),0,$e);
        }
        throw new RuntimeException($e->getMessage().'；已恢复升级前程序文件',0,$e);
    } finally {
        if (is_dir($stage)) {
            $iter=new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($stage,FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iter as $item) {
                if ($item->isDir() && !$item->isLink()) @rmdir($item->getPathname());
                else @unlink($item->getPathname());
            }
            @rmdir($stage);
        }
    }
}
/**
 * Reclaim only abandoned, strictly allowlisted staging trees. Call under
 * update.lock; never touch backups, active recovery or unknown files.
 * Best effort: an unrecognized or recently modified tree is left untouched.
 */
function update_prune_stale_stages(string $store,int $now): int {
    if (!is_dir($store) || is_link($store) || update_recovery_pending($store)) return 0;
    $cutoff=$now-86400;
    $allowed=array_fill_keys(UPDATE_FILES,true);$dirs=[];
    foreach (UPDATE_FILES as $path)
        for ($dir=dirname($path);$dir!=='.';$dir=dirname($dir)) $dirs[$dir]=true;
    $removed=0;$examined=0;
    foreach (new DirectoryIterator($store) as $entry) {
        if (!preg_match('/^update-stage-[a-f0-9]{12}$/D',$entry->getFilename()) ||
            $entry->isLink() || !$entry->isDir() || $entry->getMTime()>=$cutoff) continue;
        if (++$examined>10) break;
        $base=$entry->getPathname();$paths=[];$safe=true;
        try {
            $iterator=new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($base,FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($iterator as $item) {
                $relative=substr($item->getPathname(),strlen($base)+1);
                if ($item->isLink() || $item->getMTime()>=$cutoff ||
                    ($item->isDir() ? !isset($dirs[$relative]) : (!$item->isFile() || !isset($allowed[$relative])))) {
                    $safe=false;break;
                }
                $paths[]=[$item->getPathname(),$item->isDir()];
            }
            if (!$safe) continue;
            foreach ($paths as [$path,$directory]) {
                if (is_link($path) || !($directory ? @rmdir($path) : @unlink($path))) {
                    $safe=false;break;
                }
            }
            if ($safe && @rmdir($base)) $removed++;
        } catch (UnexpectedValueException $e) {
            // Unreadable staging tree: leave it for manual inspection.
            continue;
        }
    }
    return $removed;
}
function apply_update(): array {
    $lock=update_acquire_lock(APP_STORE);
    try {
        if (update_recover_pending(APP_ROOT,APP_STORE))
            return ['message'=>'已恢复中断升级前的程序文件，请重新检查更新',
                'version'=>app_version(),'recovered'=>true,'cache_reset'=>update_reset_opcache()];
        update_prune_stale_stages(APP_STORE,time());
        $archive=update_archive();
        $latest=$archive['version'];$current=app_version();
        $state=update_candidate_state($archive,$current,APP_ROOT);
        if ($state['mirror_older'])
            throw new RuntimeException('远端更新版本低于当前版本，已拒绝降级');
        if (!$state['available'])
            return ['message'=>'当前已经是最新版本，签名文件完整','version'=>$current];
        $result=update_install_files($archive['files'],APP_ROOT,APP_STORE,null,$archive['remove']??[]);
        $cacheReset=update_reset_opcache();
        $message=$cacheReset===false
            ? '更新文件安装成功，但 PHP OPcache 未确认刷新；请重启 PHP-FPM 或 Web 服务'
            : '更新成功，已验证安装文件并保留备份';
        return ['message'=>$message,'version'=>$latest,'backup'=>$result['backup'],
            'installed_count'=>$result['installed_count'],'unchanged_count'=>$result['unchanged_count'],'cache_reset'=>$cacheReset,
            'signature_verified'=>$archive['signed']];
    } finally {
        update_release_lock($lock);
    }
}

// Offline recovery does not require a working web admin or network mirror.
// Run as the site's normal service account, from a trusted local shell.
if (PHP_SAPI==='cli' && realpath($_SERVER['SCRIPT_FILENAME']??'')===__FILE__) {
    if (($argv[1]??'')!=='--recover') {fwrite(STDERR,"Usage: php app/updater.php --recover\n");exit(2);}
    $root=dirname(__DIR__);$store=$root.'/storage';
    try {
        $lock=update_acquire_lock($store);
        try {echo update_recover_pending($root,$store)?"Recovery complete. Restart PHP-FPM if needed.\n":"No pending recovery.\n";}
        finally {update_release_lock($lock);}
    } catch(Throwable $e) {fwrite(STDERR,$e->getMessage()."\n");exit(1);}
}
