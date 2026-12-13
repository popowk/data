<?php
declare(strict_types=1);

require dirname(__DIR__).'/app/core.php';
require dirname(__DIR__).'/app/updater.php';

function verify(bool $condition,string $message): void {
    if (!$condition) throw new RuntimeException($message);
}
function delete_fixture(string $directory): void {
    if (!is_dir($directory)) return;
    $it=new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($directory,FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) $f->isDir()&&!$f->isLink()?rmdir($f->getPathname()):unlink($f->getPathname());
    rmdir($directory);
}
$root=sys_get_temp_dir().'/phonehub-updater-ci-'.bin2hex(random_bytes(5));
$store=$root.'/storage';
mkdir($store,0700,true);
try {
    $files=[];
    foreach(UPDATE_FILES as $path) {
        $bytes=file_get_contents(APP_ROOT.'/'.$path);
        verify(is_string($bytes),'missing repository file: '.$path);
        $files[$path]=$bytes;
        $dest=$root.'/'.$path;
        if (!is_dir(dirname($dest))) mkdir(dirname($dest),0700,true);
        verify(file_put_contents($dest,$bytes)!==false,'failed preparing fixture: '.$path);
        verify(chmod($dest,0644),'failed setting fixture mode: '.$path);
    }
    // A legacy two-pass upgrade reaches this point WITHOUT automation/v1.
    // Verify the installer may create both missing levels, not just one.
    $nested='automation/v1/index.php';
    verify(isset($files[$nested]),'nested automation entry point is missing from runtime catalog');
    verify(unlink($root.'/'.$nested),'cannot remove nested test fixture');
    verify(rmdir($root.'/automation/v1'),'cannot remove nested v1 fixture directory');
    verify(rmdir($root.'/automation'),'cannot remove nested automation fixture directory');
    verify(!file_exists($root.'/automation'),'nested fixture must start absent');

    file_put_contents($root.'/README.md',"This README is user-owned. Do not overwrite.\n");
    file_put_contents($store.'/config.php',"secret fixture - never replace\n");

    update_validate_files($files);
    $missing=$files;
    unset($missing['app/accounts.php']);
    try {
        update_validate_files($missing);
        throw new RuntimeException('missing accounts.php was accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'accounts.php'),'wrong missing file error');
    }
    $broken=$files;
    $broken['app/accounts.php']="<?php function broken( {";
    try {
        update_validate_files($broken);
        throw new RuntimeException('invalid PHP syntax was accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'PHP 更新文件存在语法错误'),'wrong parse error');
    }

    $changed=$files;
    $changed['app/accounts.php'].="\n// test upgraded accounts.php\n";
    $changed['assets/app.js'].="\n// test upgraded client asset\n";
    $version=json_decode($changed['version.json'],true,512,JSON_THROW_ON_ERROR);
    $version['version']='9.9.9';
    $changed['version.json']=json_encode($version,JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT)."\n";

    // Do not traverse a symlinked ancestor or treat an existing regular
    // file as a directory, even when the downstream file is allowlisted.
    $outside=$store.'/outside';
    verify(mkdir($outside,0700),'failed creating symlink target');
    verify(symlink($outside,$root.'/automation'),'failed creating symlink fixture');
    try {
        update_install_files($changed,$root,$store);
        throw new RuntimeException('symlinked parent was accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'符号链接'),'symlink rejection missing');
    }
    verify(unlink($root.'/automation'),'failed removing symlink fixture');
    file_put_contents($root.'/automation','blocking file');
    try {
        update_install_files($changed,$root,$store);
        throw new RuntimeException('non-directory parent was accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'不是目录'),'non-directory rejection missing');
    }
    verify(unlink($root.'/automation'),'failed removing blocking parent file');

    // Inject failure only after the new two-level file has been installed.
    // Rollback must restore every old file AND remove the new entry and dirs.
    try {
        update_install_files($changed,$root,$store,static function(string $path,int $installed): void {
            if ($path==='version.json')
                throw new RuntimeException('CI simulated failure');
        });
        throw new RuntimeException('simulated failure unexpectedly installed');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'CI simulated failure'),'unexpected rollback failure');
    }
    foreach($files as $path=>$bytes) {
        if ($path===$nested) {
            verify(!file_exists($root.'/'.$nested),'rollback left new nested file');
            continue;
        }
        verify(hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$root.'/'.$path)),
            'rollback content mismatch: '.$path);
    }
    verify(!file_exists($root.'/automation'),'rollback left new automation directory');
    // Exit a separate PHP process after live writes, bypassing catch/finally.
    // This models FPM worker termination without requiring POSIX signals.
    $worker=$store.'/ci-interrupt.php';
    $workerCode='<?php require '.var_export(APP_ROOT.'/app/updater.php',true).';'.
        '$files=unserialize(file_get_contents($argv[1]),["allowed_classes"=>false]);'.
        'update_install_files($files,$argv[2],$argv[3],static function($path,$n){if($path==="version.json")exit(73);});';
    file_put_contents($worker,$workerCode);
    $input=$store.'/ci-files.bin';file_put_contents($input,serialize($changed));
    $proc=proc_open([PHP_BINARY,$worker,$input,$root,$store],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    verify(is_resource($proc),'cannot start interruption fixture');
    fclose($pipes[0]);$stdout=stream_get_contents($pipes[1]);fclose($pipes[1]);
    $stderr=stream_get_contents($pipes[2]);fclose($pipes[2]);
    verify(proc_close($proc)===73,'interruption fixture did not exit at expected point: '.$stderr);
    verify(update_recovery_pending($store),'interrupted update lost persistent recovery record');
    verify(is_file($root.'/'.$nested),'interruption fixture did not install new nested file');
    $record=$store.'/update-recovery.json';
    $journal=json_decode(file_get_contents($record),true,512,JSON_THROW_ON_ERROR);
    $saved=$store.'/backups/'.$journal['backup'].'/app/accounts.php';
    $original=file_get_contents($saved);file_put_contents($saved,'corrupted');
    try {
        update_recover_pending($root,$store);
        throw new RuntimeException('corrupt recovery backup accepted');
    } catch(RuntimeException $e) {
        verify(str_contains($e->getMessage(),'备份校验失败'),'wrong recovery validation error');
    }
    verify(update_recovery_pending($store),'failed recovery lost journal');
    file_put_contents($saved,$original);
    verify(update_recover_pending($root,$store),'pending recovery not executed');
    verify(!update_recover_pending($root,$store),'recovery not idempotent');
    verify(!file_exists($root.'/automation'),'interrupted recovery left new directories');
    foreach($files as $path=>$bytes) {
        if ($path===$nested) continue;
        verify(file_get_contents($root.'/'.$path)===$bytes,'persistent rollback mismatch: '.$path);
    }
    $unchangedPath=$root.'/index.php';
    $preservedTime=time()-3600;
    verify(touch($unchangedPath,$preservedTime),'cannot set unchanged file timestamp');
    $result=update_install_files($changed,$root,$store);
    clearstatcache(true,$unchangedPath);
    verify(filemtime($unchangedPath)===$preservedTime,'unchanged file was rewritten');
    verify(is_file($store.'/backups/'.$result['backup'].'/index.php'),'unchanged file missing from full backup');
    verify(is_file($root.'/'.$nested),'fresh install failed to create nested API entry point');
    verify($result['installed_count']===4 && $result['unchanged_count']===count(UPDATE_FILES)-4,'installed/unchanged file count mismatch');
    foreach($changed as $path=>$bytes) {
        verify(hash_equals(hash('sha256',$bytes),(string)hash_file('sha256',$root.'/'.$path)),
            'installed file mismatch: '.$path);
    }
    verify(file_get_contents($root.'/README.md')==="This README is user-owned. Do not overwrite.\n",
        'user-owned README was overwritten');
    verify(file_get_contents($store.'/config.php')==="secret fixture - never replace\n",
        'storage/config.php was overwritten');
    verify(is_file($store.'/backups/'.$result['backup'].'/app/accounts.php'),
        'rollback backup missing app/accounts.php');
    // An upgraded v0.5.19 server still contains the old gateway stub.
    // This V3-only release must delete it using the signed remove tombstone.
    $gateway=$root.'/app/gateway.php';
    verify(file_put_contents($gateway,"<?php\n// retired v0.5.19 gateway stub\n")!==false,
        'cannot seed retired v0.5.19 gateway');
    $future=$changed;
    $removals=['app/gateway.php'];
    update_validate_files($future,update_v3_catalog_paths($removals));
    try {
        update_install_files($future,$root,$store,null,['storage/config.php']);
        throw new RuntimeException('unsigned storage deletion unexpectedly accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'未经批准'),'storage deletion policy was not enforced');
    }
    $gateway=$root.'/app/gateway.php';
    $gatewayBytes=file_get_contents($gateway);
    verify(is_string($gatewayBytes),'gateway fixture missing');
    $outsideProtected=$store.'/protected-gateway-test';
    file_put_contents($outsideProtected,"leave this protected\n");
    verify(rename($gateway,$gateway.'.backup-test'),'cannot prepare gateway symlink test');
    verify(symlink($outsideProtected,$gateway),'cannot create gateway symlink');
    try {
        update_install_files($future,$root,$store,null,$removals);
        throw new RuntimeException('symlinked signed deletion unexpectedly accepted');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'符号链接'),'gateway deletion symlink rejection missing');
    }
    verify(unlink($gateway),'cannot remove test gateway symlink');
    verify(rename($gateway.'.backup-test',$gateway),'cannot restore gateway test fixture');
    verify(file_get_contents($outsideProtected)==="leave this protected\n",
        'signed deletion modified a symlink target');

    try {
        update_install_files($future,$root,$store,
            static function(string $path,int $installed): void {
                if ($path==='version.json')
                    throw new RuntimeException('CI failure after signed gateway removal');
            },$removals);
        throw new RuntimeException('signed deletion rollback unexpectedly succeeded');
    } catch (RuntimeException $e) {
        verify(str_contains($e->getMessage(),'CI failure after signed gateway removal'),
            'signed deletion failure injection missing');
    }
    verify(is_file($gateway) && file_get_contents($gateway)===$gatewayBytes,
        'rollback failed to restore deleted gateway');
    verify(file_get_contents($store.'/config.php')==="secret fixture - never replace\n",
        'signed migration touched protected storage');

    $migration=update_install_files($future,$root,$store,null,$removals);
    verify(!file_exists($gateway) && !is_link($gateway),
        'signed migration left retired gateway in place');
    verify($migration['installed_count']===1 && $migration['unchanged_count']===count($future),
        'signed migration installed+removed count mismatch');
    verify(is_file($store.'/backups/'.$migration['backup'].'/app/gateway.php'),
        'removed file was not saved in rollback backup');
    verify(file_get_contents($root.'/README.md')==="This README is user-owned. Do not overwrite.\n",
        'migration touched README');
    $repeat=update_install_files($future,$root,$store,null,$removals);
    verify($repeat['installed_count']===0 && $repeat['unchanged_count']===count($future) && !file_exists($gateway),
        'repeat signed migration was not idempotent');
    $candidate=['version'=>'9.9.9','files'=>$future,'remove'=>$removals];
    $state=update_candidate_state($candidate,'9.9.9',$root);
    verify(!$state['available'] && !$state['repair'],'intact same-version installation should not need repair');
    file_put_contents($root.'/assets/app.js','damaged fixture');
    unlink($root.'/app/accounts.php');
    $state=update_candidate_state($candidate,'9.9.9',$root);
    verify($state['available'] && $state['repair'] &&
        in_array('assets/app.js',$state['repair_files'],true) &&
        in_array('app/accounts.php',$state['missing_modules'],true),'same-version drift repair not detected');
    $state=update_candidate_state($candidate,'10.0.0',$root);
    verify(!$state['available'] && $state['mirror_older'] && !$state['repair'],'older mirror enabled repair/downgrade');
    verify(update_candidate_state($candidate,'9.9.8',$root)['available'],'newer version not installable');
    $repair=update_install_files($future,$root,$store,null,$removals);
    verify($repair['installed_count']===2 && $repair['unchanged_count']===count($future)-2,'repair must only replace damaged or missing files');
    verify(!update_candidate_state($candidate,'9.9.9',$root)['available'],'same-version repair did not restore signed files');
    verify(chmod($root.'/assets/app.js',0600),'cannot change fixture permission');
    $modeRepair=update_install_files($future,$root,$store,null,$removals);
    clearstatcache(true,$root.'/assets/app.js');
    verify($modeRepair['installed_count']===1 && (fileperms($root.'/assets/app.js')&0777)===0644,'installer skipped file with incorrect permissions');
    echo "PASS: staged updater, nested directory creation, parent symlink/blocker rejection, rollback cleanup, hashes, signed gateway removal/rollback, same-version repair and README/storage preservation\n";
} finally {
    delete_fixture($root);
}
