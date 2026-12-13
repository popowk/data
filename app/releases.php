<?php
declare(strict_types=1);
// Client core release publishing, kept separate from admin panel software self-updates.
const CLIENT_RELEASE_LIMIT=52428800; // 50 MiB compressed
const SCRCPY_DEFAULT_DOWNLOAD_URL='https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip';
// Temporary placeholder only: replace with the official program download when available.
const MAIN_PROGRAM_DEFAULT_DOWNLOAD_URL='https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip';
const DOWNLOAD_URL_CACHE_SECONDS=300;

/**
 * Legacy encrypted packages retain exact IDs and independent versions while
 * sharing the parent Douyin product entitlement. Never grant a wildcard:
 * only the explicit notification sub-package maps to douyin.
 */
function phonehub_operation_package_scope(string $packageId): string {
    return $packageId==='douyin-notification'?'douyin':$packageId;
}
function phonehub_operation_package_allowed(string $packageId,array $entitlements): bool {
    return in_array($packageId,$entitlements,true)
        || in_array(phonehub_operation_package_scope($packageId),$entitlements,true);
}
function phonehub_operation_package_category(string $packageId): string {
    return match(phonehub_operation_package_scope($packageId)) {
        'douyin'=>'抖音',
        'xiaohongshu'=>'小红书',
        'mcp'=>'MCP',
        'mcp-codex'=>'Codex MCP',
        'mcp-harness'=>'DeepSeek Harness MCP',
        'skill'=>'Skill',
        default=>'其他操作包'
    };
}

/** Validate a public download target; the server never fetches or redirects to it. */
function phonehub_validate_download_url(string $url,string $resource): string {
    if (!in_array($resource,['scrcpy','main_program'],true))
        throw new RuntimeException('未知下载资源');
    $label=$resource==='scrcpy'?'scrcpy':'官网主程序';
    $url=trim($url);
    if ($url==='' || strlen($url)>512 || preg_match('/[\\x00-\\x20\\x7f]/',$url))
        throw new RuntimeException($label.'下载地址不能为空、包含空格或超过 512 字节');
    if (filter_var($url,FILTER_VALIDATE_URL)===false)
        throw new RuntimeException($label.'下载地址必须是完整 URL');
    $parts=parse_url($url);
    if (!is_array($parts) || strtolower((string)($parts['scheme']??''))!=='https'
        || !is_string($parts['host']??null)
        || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])
        || (isset($parts['port']) && $parts['port']!==443))
        throw new RuntimeException($label.'下载地址仅允许无凭据的 HTTPS 链接（标准 443 端口）');
    $host=$parts['host'];
    if (filter_var($host,FILTER_VALIDATE_IP)!==false ||
        filter_var($host,FILTER_VALIDATE_DOMAIN,FILTER_FLAG_HOSTNAME)===false ||
        !str_contains($host,'.'))
        throw new RuntimeException($label.'下载地址需要有效的公开域名，不接受 IP 或本地域名');
    $pattern=$resource==='scrcpy'?'~^/.+\\.zip$~iD':'~^/.+\\.(?:zip|exe|msi)$~iD';
    if (!preg_match($pattern,(string)($parts['path']??'')))
        throw new RuntimeException($label.'下载地址必须指向 '.($resource==='scrcpy'?'ZIP':'ZIP、EXE 或 MSI').' 文件');
    return $url;
}
function scrcpy_validate_download_url(string $url): string {
    return phonehub_validate_download_url($url,'scrcpy');
}
function main_program_validate_download_url(string $url): string {
    return phonehub_validate_download_url($url,'main_program');
}
function release_store(): string {
    $root=realpath(APP_STORE);
    if (!$root || is_link(APP_STORE)) throw new RuntimeException('服务器存储目录不可用');
    $path=$root.'/updates';
    if (is_link($path)) throw new RuntimeException('更新文件目录不能是符号链接');
    if (!is_dir($path) && !mkdir($path,0700,true)) throw new RuntimeException('更新文件目录不可写');
    $real=realpath($path);
    if (!$real || dirname($real)!==$root) throw new RuntimeException('更新文件目录路径校验失败');
    return $real;
}
function release_keypair(): array {
    if (!extension_loaded('sodium')) throw new RuntimeException('客户端签名发布需要 PHP sodium 扩展');
    $dir=release_store();
    $fp=fopen($dir.'/signing.lock','c+');
    if (!$fp || !flock($fp,LOCK_EX)) throw new RuntimeException('签名锁不可用');
    try {
        $private=$dir.'/signing.key';
        $public=$dir.'/signing.pub';
        if (is_file($private) && is_file($public)) {
            $secret=file_get_contents($private);
            $pub=file_get_contents($public);
            if (!is_string($secret) || strlen($secret)!==SODIUM_CRYPTO_SIGN_SECRETKEYBYTES ||
                !is_string($pub) || strlen($pub)!==SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES)
                throw new RuntimeException('签名密钥损坏，已停止发布');
            if (!hash_equals($pub,sodium_crypto_sign_publickey_from_secretkey($secret)))
                throw new RuntimeException('签名密钥不匹配，已停止发布');
            return [$secret,$pub];
        }
        if (is_file($private) || is_file($public)) throw new RuntimeException('只发现部分签名密钥，需管理员修复，禁止重新生成');
        $pair=sodium_crypto_sign_keypair();
        $secret=sodium_crypto_sign_secretkey($pair);
        $pub=sodium_crypto_sign_publickey($pair);
        $tmp=$private.'.'.bin2hex(random_bytes(8)).'.tmp';
        if (file_put_contents($tmp,$secret,LOCK_EX)!==strlen($secret)) throw new RuntimeException('无法保存签名私钥');
        @chmod($tmp,0600);
        if (!rename($tmp,$private)) { @unlink($tmp); throw new RuntimeException('签名私钥安装失败'); }
        if (file_put_contents($public,$pub,LOCK_EX)!==strlen($pub)) throw new RuntimeException('签名公钥安装失败');
        @chmod($public,0600);
        return [$secret,$pub];
    } finally {
        flock($fp,LOCK_UN); fclose($fp);
    }
}
function release_public_key(): string {
    $path=release_store().'/signing.pub';
    if (!is_file($path)) return '';
    $pub=file_get_contents($path);
    return is_string($pub) && strlen($pub)===SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES ? base64_encode($pub) : '';
}
function valid_version(string $str): bool {
    return preg_match('/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/D',$str)===1 && strlen($str)<=48;
}
function release_platform(string $name): string {
    if (!in_array($name,['core','douyin','xiaohongshu','mcp','skill','mcp-codex','mcp-harness'],true)) throw new RuntimeException('发布目标仅支持 core、douyin、xiaohongshu、mcp、skill、mcp-codex、mcp-harness');
    return $name;
}
function release_channel(string $channel): string {
    if (!in_array($channel,['stable','beta'],true)) throw new RuntimeException('发布渠道仅支持 stable 或 beta');
    return $channel;
}
function inspect_release_zip(string $path): void {
    if (!extension_loaded('zip')) throw new RuntimeException('PHP ZipArchive 扩展未启用');
    $zip=new ZipArchive();
    if ($zip->open($path,ZipArchive::CHECKCONS)!==true) throw new RuntimeException('更新包不是有效或结构不一致的 ZIP');
    try {
        if ($zip->numFiles<1 || $zip->numFiles>2000) throw new RuntimeException('更新包文件数量异常');
        $declaredTotal=0;$entries=[];$files=[];
        for ($i=0;$i<$zip->numFiles;$i++) {
            $name=$zip->getNameIndex($i);
            $stat=$zip->statIndex($i);
            if (!is_string($name) || $name==='' || strlen($name)>512 ||
                preg_match('/[\\x00-\\x1F\\x7F]/',$name) ||
                str_contains($name,'\\\\') || str_starts_with($name,'/'))
                throw new RuntimeException('ZIP 包存在不安全的文件路径');
            $trailingSlash=str_ends_with($name,'/');
            $relative=$trailingSlash?substr($name,0,-1):$name;
            $parts=explode('/',$relative);
            if ($relative==='' || count($parts)>32)
                throw new RuntimeException('ZIP 包存在无效或过深的目录路径');
            foreach ($parts as $part) {
                if ($part==='' || $part==='.' || $part==='..' || strlen($part)>255 ||
                    preg_match('/[<>:"|?*]/',$part) || preg_match('/[. ]$/',$part) ||
                    preg_match('/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\\..*)?$/iD',$part))
                    throw new RuntimeException('ZIP 包包含 Windows 不兼容或不安全的路径组件');
            }
            if (!is_array($stat)) throw new RuntimeException('ZIP 条目无法读取');
            $isDirectory=$trailingSlash;
            $os=0;$attr=0;
            if ($zip->getExternalAttributesIndex($i,$os,$attr) && $os===ZipArchive::OPSYS_UNIX) {
                $type=(($attr>>16)&0170000);
                if ($type!==0 && $type!==0100000 && $type!==0040000)
                    throw new RuntimeException('ZIP 不允许符号链接或设备节点');
                if ($type===0100000 && $trailingSlash)
                    throw new RuntimeException('ZIP 文件与目录标记不一致');
                if ($type===0040000) $isDirectory=true;
            }
            $normalized=strtolower($relative);
            if (isset($entries[$normalized]))
                throw new RuntimeException('ZIP 包包含重复或大小写冲突的路径');
            for ($depth=1;$depth<count($parts);$depth++) {
                $parent=strtolower(implode('/',array_slice($parts,0,$depth)));
                if (($entries[$parent]??null)==='file')
                    throw new RuntimeException('ZIP 包存在文件与子目录路径冲突');
            }
            if (!$isDirectory) {
                $prefix=$normalized.'/';
                foreach ($entries as $existing=>$existingType) {
                    if (str_starts_with($existing,$prefix))
                        throw new RuntimeException('ZIP 包存在文件与子目录路径冲突');
                }
            }
            $entries[$normalized]=$isDirectory?'dir':'file';
            $declared=(int)($stat['size']??-1);
            $compressed=(int)($stat['comp_size']??-1);
            if ($declared<0 || $compressed<0 || ($declared>0 && $compressed===0))
                throw new RuntimeException('ZIP 条目大小信息异常');
            $declaredTotal+=$declared;
            if ($declaredTotal>262144000)
                throw new RuntimeException('ZIP 解压后体积超过 250MB');
            if ($isDirectory) {
                if ($declared!==0) throw new RuntimeException('ZIP 目录条目不应包含文件数据');
            } else {
                $files[]=[$name,$declared];
            }
        }
        // Stream every file without extracting it. This verifies the actual
        // decompressed length/CRC while keeping memory bounded to one chunk.
        $actualTotal=0;
        foreach ($files as [$name,$declared]) {
            $stream=$zip->getStream($name);
            if (!is_resource($stream)) throw new RuntimeException('ZIP 文件无法安全读取：'.$name);
            $actual=0;
            try {
                while (!feof($stream)) {
                    $chunk=@fread($stream,65536);
                    if ($chunk===false) throw new RuntimeException('ZIP 文件校验失败：'.$name);
                    if ($chunk==='' && !feof($stream)) throw new RuntimeException('ZIP 文件读取异常：'.$name);
                    $length=strlen($chunk);
                    $actual+=$length;$actualTotal+=$length;
                    if ($actual>$declared || $actualTotal>262144000)
                        throw new RuntimeException('ZIP 实际解压数据超过声明大小或 250MB 限制');
                }
            } finally {fclose($stream);}
            if ($actual!==$declared) throw new RuntimeException('ZIP 文件实际大小与目录记录不一致：'.$name);
        }
    } finally {$zip->close();}
}
/**
 * One high-water mark per exact package ID or ZIP target/channel. The row is
 * a per-family publication mutex. Compare with existing records too so an
 * upgraded site and historical/imported releases are covered immediately.
 * Only successful publication advances the mark; never reset it on deletion.
 */
function release_version_floor(string $kind,string $target,string $channel='',bool $lock=false): string {
    if ($kind==='package') {
        if (!preg_match('/^[a-z0-9-]{1,32}$/D',$target)) throw new RuntimeException('操作包 ID 无效');
        $family='package:'.$target;
        $query='SELECT version FROM phonehub_packages WHERE package_id=?';
        $params=[$target];
    } elseif ($kind==='zip') {
        $target=release_platform($target);$channel=release_channel($channel);
        $family='zip:'.$target.':'.$channel;
        $query='SELECT version FROM phonehub_releases WHERE platform=? AND channel=?';
        $params=[$target,$channel];
    } else throw new RuntimeException('版本类型无效');
    if ($lock) {
        if(!db()->inTransaction()) throw new RuntimeException('发布需在事务中执行');
        sql("INSERT IGNORE INTO phonehub_release_floors(family,highest_version) VALUES(?,'')",[$family]);
    }
    $suffix=$lock?' FOR UPDATE':'';
    $highest=(string)(sql('SELECT highest_version FROM phonehub_release_floors WHERE family=?'.$suffix,[$family])->fetchColumn()?:'');
    foreach(sql($query.$suffix,$params)->fetchAll(PDO::FETCH_COLUMN) as $raw) {
        $v=(string)$raw;
        if ($highest==='' || ($kind==='package'?(int)$v>(int)$highest:version_compare($v,$highest,'>'))) $highest=$v;
    }
    return $highest;
}
function release_version_assert_newer(string $kind,string $target,string $channel,string $version): string {
    if ($kind==='package') {
        if (!preg_match('/^[1-9][0-9]{0,9}$/D',$version) || (int)$version>2147483647)
            throw new RuntimeException('操作包版本须为 1–2147483647 的整数');
    } elseif ($kind==='zip') {
        if (!valid_version($version)) throw new RuntimeException('版本号必须为 1.2.3 格式');
    } else throw new RuntimeException('版本类型无效');
    $floor=release_version_floor($kind,$target,$channel,true);
    if ($floor!=='') {
        if ($kind==='package') {
            if ((int)$version===(int)$floor)
                throw new RuntimeException('此操作包版本已存在或曾发布，请使用更高的版本号');
            if ((int)$version<(int)$floor)
                throw new RuntimeException('操作包版本必须高于历史最高版本 '.$floor);
        } elseif (!version_compare($version,$floor,'>')) {
            throw new RuntimeException('版本必须高于历史最高版本 '.$floor);
        }
    }
    return $floor;
}
function release_version_advance(string $kind,string $target,string $channel,string $version): void {
    if(!db()->inTransaction()) throw new RuntimeException('版本记录需在事务中更新');
    $family=$kind==='package'?'package:'.$target:'zip:'.$target.':'.$channel;
    sql('UPDATE phonehub_release_floors SET highest_version=? WHERE family=?',[$version,$family]);
}
function release_publish(array $file,array $post): array {
    require_global_admin();
    if (!isset($file['error']) || (int)$file['error']!==UPLOAD_ERR_OK || !is_uploaded_file((string)($file['tmp_name']??'')))
        throw new RuntimeException('上传失败；请检查 PHP upload_max_filesize/post_max_size 与网站限制');
    $tmp=(string)($file['tmp_name']??'');
    $actualSize=is_file($tmp)?(int)filesize($tmp):0;
    $size=(int)($file['size']??0);
    if ($size<=0 || $size>CLIENT_RELEASE_LIMIT || $actualSize!==$size)
        throw new RuntimeException('更新 ZIP 大小不正确或超过 50MB 限制');
    $original=basename((string)($file['name']??''));
    if (!preg_match('/^[a-zA-Z0-9_.-]{1,160}\.zip$/iD',$original)) throw new RuntimeException('文件名称须为英文字母、数字或下划线，且后缀为 ZIP');
    $platform=release_platform((string)($post['platform']??'core'));
    $channel=release_channel((string)($post['channel']??'stable'));
    $version=trim((string)($post['version']??''));
    $min=trim((string)($post['min_client']??'0.7.1'));
    if (!valid_version($version) || !valid_version($min)) throw new RuntimeException('版本号必须为 1.2.3 格式');
    $notes=trim((string)($post['notes']??''));
    if (strlen($notes)>1000 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/',$notes)) throw new RuntimeException('版本说明无效');
    inspect_release_zip((string)$file['tmp_name']);
    $store=release_store();
    $random=bin2hex(random_bytes(20)).'.zip';
    $path=$store.'/'.$random;
    if (!move_uploaded_file((string)$file['tmp_name'],$path)) throw new RuntimeException('保存更新 ZIP 失败');
    @chmod($path,0600);
    try {
        $hash=hash_file('sha256',$path);
        if (!is_string($hash)) throw new RuntimeException('更新文件校验失败');
        [$secret,$pub]=release_keypair();
        $manifest=[
            'format'=>1,'platform'=>$platform,'channel'=>$channel,'version'=>$version,
            'min_client'=>$min,'filename'=>$original,'size_bytes'=>filesize($path),
            'sha256'=>$hash,'notes'=>$notes,'released_at'=>gmdate('Y-m-d\TH:i:s\Z')
        ];
        $raw=json_encode($manifest,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
        $signature=base64_encode(sodium_crypto_sign_detached($raw,$secret));
        db()->beginTransaction();
        release_version_assert_newer('zip',$platform,$channel,$version);
        sql('INSERT INTO phonehub_releases(platform,channel,version,min_client,notes,filename,storage_name,size_bytes,sha256,manifest,signature) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
            [$platform,$channel,$version,$min,$notes,$original,$random,filesize($path),$hash,$raw,$signature]);
        $id=(int)db()->lastInsertId();
        release_version_advance('zip',$platform,$channel,$version);
        audit('release_publish',$platform.'/'.$channel.' v'.$version);
        db()->commit();
        return ['id'=>$id,'version'=>$version,'platform'=>$platform,'channel'=>$channel,'sha256'=>$hash,'public_key'=>base64_encode($pub)];
    } catch(Throwable $e) { if(db()->inTransaction())db()->rollBack(); @unlink($path);throw $e; }
}
function release_toggle(int $id): array {
    require_global_admin();
    $row=sql('SELECT id,platform,version,enabled FROM phonehub_releases WHERE id=?',[$id])->fetch();
    if (!$row) throw new RuntimeException('更新版本不存在');
    $next=!(int)$row['enabled']?1:0;
    sql('UPDATE phonehub_releases SET enabled=? WHERE id=?',[$next,$id]);
    audit('release_toggle',$row['platform'].' v'.$row['version'].' enabled='.$next);
    return ['message'=>$next?'版本已启用':'版本已停用','enabled'=>$next];
}
/**
 * Permanently remove an obsolete, disabled *client* core ZIP and its release
 * metadata. Never touches self-updater files, signatures, or active releases.
 * Only the protected owner may delete, with newer enabled core in the same
 * channel as a mandatory rollback-safe replacement.
 */
function release_delete_obsolete_core(int $id): array {
    require_owner();
    if ($id<1) throw new RuntimeException('旧版本 ID 不正确');
    require_once __DIR__.'/release_admin.php';
    $plan=release_cleanup_plan('core',false,$id);
    if (!$plan['candidates']) throw new RuntimeException('该版本不是可安全删除的已停用旧核心，请刷新后检查替代版本及文件状态');
    $result=release_cleanup_apply('core',$plan['snapshot'],$id);
    return ['deleted'=>$result['core_deleted']===1,'file_cleanup_pending'=>$result['file_cleanup_pending']>0,'message'=>$result['message']];
}
/**
 * Streaming semantic release ordering. Keeping only the highest N rows in
 * memory avoids interpreting most-recent database IDs as version precedence.
 * Tie-breaks prefer the newest ID, while semver always decides first.
 */
function release_top_version_rows(PDOStatement $cursor,int $limit): array {
    if($limit<1 || $limit>100) throw new RuntimeException('版本查询条数无效');
    $top=[];
    while($row=$cursor->fetch(PDO::FETCH_ASSOC)) {
        $top[]=$row;
        usort($top,static function(array $a,array $b): int {
            $compare=version_compare((string)$b['version'],(string)$a['version']);
            return $compare!==0?$compare:((int)$b['id']<=>(int)$a['id']);
        });
        if(count($top)>$limit)array_pop($top);
    }
    return $top;
}
function public_release(array $row,bool $includeMetadata=true): array {
    $signed=[
        'id'=>(int)$row['id'],'platform'=>$row['platform'],'channel'=>$row['channel'],
        'version'=>$row['version'],'min_client'=>$row['min_client'],
        'manifest'=>base64_encode((string)$row['manifest']),'signature'=>$row['signature']
    ];
    // The launcher pins its own key. Do not read the public-key file or
    // duplicate release notes for a bounded login offer.
    if($includeMetadata)$signed['public_key']=release_public_key();
    $signed+=['sha256'=>$row['sha256'],'size_bytes'=>(int)$row['size_bytes'],'filename'=>$row['filename']];
    if($includeMetadata)$signed['notes']=$row['notes'];
    return $signed;
}
