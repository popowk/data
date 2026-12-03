<?php
declare(strict_types=1);

const APP_ROOT = __DIR__ . '/..';
const APP_STORE = APP_ROOT . '/storage';

ini_set('display_errors', '0');
date_default_timezone_set('UTC');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Content-Security-Policy: default-src \'self\'; script-src \'self\'; style-src \'self\'; img-src \'self\' data:; form-action \'self\'; frame-ancestors \'none\'');
if (session_status() !== PHP_SESSION_ACTIVE) {
    session_name('phadmin');
    session_set_cookie_params([
        'lifetime' => 0, 'path' => '/', 'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true, 'samesite' => 'Strict'
    ]);
    session_start();
}

function installed(): bool { return is_file(APP_STORE . '/config.php'); }
function config(): array {
    if (!installed()) throw new RuntimeException('请先完成网页安装');
    $value = require APP_STORE . '/config.php';
    if (!is_array($value)) throw new RuntimeException('配置文件无效');
    return $value;
}
function db(): PDO {
    static $conn = null;
    if ($conn instanceof PDO) return $conn;
    $cfg = config();
    $conn = new PDO(
        'mysql:host=' . $cfg['db_host'] . ';port=' . (int)$cfg['db_port'] . ';dbname=' . $cfg['db_name'] . ';charset=utf8mb4',
        $cfg['db_user'], $cfg['db_pass'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]
    );
    $conn->exec("SET time_zone = '+00:00'");
    migrate($conn);
    return $conn;
}
function schema(PDO $db): void {
    $statements = [
        "CREATE TABLE IF NOT EXISTS phonehub_users (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, enabled TINYINT NOT NULL DEFAULT 1, device_limit INT NOT NULL DEFAULT 3, license_until DATETIME NULL, entitlements JSON NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_sessions (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, user_id BIGINT UNSIGNED NOT NULL, device_id CHAR(64) NOT NULL, token_hash CHAR(64) NOT NULL UNIQUE, expires_at DATETIME NOT NULL, INDEX user_device(user_id, device_id), INDEX expiry(expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_login_attempts (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, bucket CHAR(64) NOT NULL, attempted_at DATETIME NOT NULL, INDEX throttle(bucket, attempted_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_packages (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, package_id VARCHAR(32) NOT NULL, version BIGINT NOT NULL, envelope MEDIUMTEXT NOT NULL, content_key VARCHAR(64) NOT NULL, enabled TINYINT NOT NULL DEFAULT 1, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE package_version(package_id, version)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_admins (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_groups (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100) NOT NULL UNIQUE, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_user_meta (user_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, group_id BIGINT UNSIGNED NULL, mobile_limit INT NOT NULL DEFAULT 0, notes VARCHAR(500) NOT NULL DEFAULT '', INDEX idx_group(group_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_admin_audit (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, admin_id BIGINT UNSIGNED NOT NULL, action VARCHAR(64) NOT NULL, target VARCHAR(150) NOT NULL, ip VARCHAR(45) NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, INDEX idx_when(created_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS phonehub_admin_attempts (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, bucket CHAR(64) NOT NULL, attempted_at DATETIME NOT NULL, INDEX idx_attempts(bucket,attempted_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
    ];
    foreach ($statements as $sql) $db->exec($sql);
}
/**
 * 数据结构版本化迁移：新版本可在此加入版本 2、3 等迁移，不需手动运行 SQL。
 * 迁移记录只在执行成功后写入；不重建、不删除已有授权数据。
 */
function migrate(PDO $conn): void {
    // Fast path: once the current schema is recorded, normal page/API requests do not
    // acquire a MySQL named lock or repeatedly query information_schema.
    try {
        $ready=(int)$conn->query("SELECT COALESCE(MAX(version),0) FROM phonehub_admin_migrations")->fetchColumn();
        if ($ready>=29) return;
    } catch (PDOException $e) {
        if ($e->getCode()!=='42S02') throw $e;
    }
    // A shared lock serializes first-install and pending migrations.
    if ((int)$conn->query("SELECT GET_LOCK('phonehub_admin_schema_v1',15)")->fetchColumn()!==1)
        throw new RuntimeException('数据库迁移繁忙，请稍后刷新');
    try {
    $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_admin_migrations (version INT NOT NULL PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $version=(int)$conn->query("SELECT COALESCE(MAX(version),0) FROM phonehub_admin_migrations")->fetchColumn();
    if ($version < 1) {
        schema($conn);
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(1,UTC_TIMESTAMP())");
    }
    if ($version < 2) {
        // MySQL 5.7 compatible migrations; DDL is idempotent to recover from interrupted updates.
        $hasColumn = static function(string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_admins' AND COLUMN_NAME=?");
            $stmt->execute([$name]); return (int)$stmt->fetchColumn() > 0;
        };
        if (!$hasColumn('role')) $conn->exec("ALTER TABLE phonehub_admins ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'admin'");
        if (!$hasColumn('enabled')) $conn->exec("ALTER TABLE phonehub_admins ADD COLUMN enabled TINYINT NOT NULL DEFAULT 1");
        if (!$hasColumn('auth_version')) $conn->exec("ALTER TABLE phonehub_admins ADD COLUMN auth_version INT NOT NULL DEFAULT 1");
        // The earliest existing administrator becomes the immutable primary administrator.
        $conn->exec("UPDATE phonehub_admins SET role='owner',enabled=1 WHERE id=(SELECT id FROM (SELECT MIN(id) AS id FROM phonehub_admins) AS first_admin)");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_mobile_devices (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL, phone_id CHAR(64) NOT NULL,
          display_name VARCHAR(120) NOT NULL DEFAULT '',
          enabled TINYINT NOT NULL DEFAULT 1,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          last_seen DATETIME NULL,
          UNIQUE KEY uniq_user_phone(user_id,phone_id),
          INDEX idx_user_enabled(user_id,enabled)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_package_downloads (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL, package_id VARCHAR(32) NOT NULL,
          device_id CHAR(64) NOT NULL, downloaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_user_date(user_id,downloaded_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_client_logs (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL,device_id CHAR(64) NOT NULL,
          level VARCHAR(12) NOT NULL,event VARCHAR(64) NOT NULL,
          message VARCHAR(2000) NOT NULL,created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_user_date(user_id,created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(2,UTC_TIMESTAMP())");
    }
    if ($version < 3) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_releases (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          platform VARCHAR(32) NOT NULL DEFAULT 'core',
          channel VARCHAR(16) NOT NULL DEFAULT 'stable',
          version VARCHAR(48) NOT NULL,
          min_client VARCHAR(48) NOT NULL DEFAULT '0.0.0',
          notes VARCHAR(1000) NOT NULL DEFAULT '',
          filename VARCHAR(255) NOT NULL,
          storage_name VARCHAR(90) NOT NULL,
          size_bytes BIGINT UNSIGNED NOT NULL,
          sha256 CHAR(64) NOT NULL,
          manifest MEDIUMTEXT NOT NULL,
          signature VARCHAR(128) NOT NULL,
          enabled TINYINT NOT NULL DEFAULT 1,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          UNIQUE KEY uq_release(platform,channel,version),
          INDEX idx_lookup(platform,channel,enabled)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(3,UTC_TIMESTAMP())");
    }
    if ($version < 4) {
        $hasUserColumn = static function(string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_users' AND COLUMN_NAME=?");
            $stmt->execute([$name]); return (int)$stmt->fetchColumn()>0;
        };
        if (!$hasUserColumn('ai_enabled')) $conn->exec("ALTER TABLE phonehub_users ADD COLUMN ai_enabled TINYINT NOT NULL DEFAULT 1");
        if (!$hasUserColumn('allow_client_ai_key')) $conn->exec("ALTER TABLE phonehub_users ADD COLUMN allow_client_ai_key TINYINT NOT NULL DEFAULT 0");
        if (!$hasUserColumn('ai_daily_limit')) $conn->exec("ALTER TABLE phonehub_users ADD COLUMN ai_daily_limit INT NOT NULL DEFAULT 100");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_ai_settings (
          setting_key VARCHAR(64) NOT NULL PRIMARY KEY,
          setting_value MEDIUMTEXT NOT NULL,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_ai_usage (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          request_id CHAR(32) NOT NULL UNIQUE,
          user_id BIGINT UNSIGNED NOT NULL,
          device_id CHAR(64) NOT NULL,
          mode VARCHAR(12) NOT NULL,
          model VARCHAR(48) NOT NULL,
          status VARCHAR(16) NOT NULL DEFAULT 'pending',
          http_status SMALLINT UNSIGNED NOT NULL DEFAULT 0,
          prompt_tokens INT UNSIGNED NOT NULL DEFAULT 0,
          completion_tokens INT UNSIGNED NOT NULL DEFAULT 0,
          elapsed_ms INT UNSIGNED NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_user_time(user_id,created_at),
          INDEX idx_global_time(created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_ai_settings(setting_key,setting_value) VALUES
          ('enabled','1'),('provider','deepseek'),('model','deepseek-flash'),
          ('client_key_enabled','0'),('max_tokens','4096'),('requests_per_minute','10')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(4,UTC_TIMESTAMP())");
    }
    if ($version < 5) {
        // Repair AI objects even for installations that recorded v4 before all DDL completed.
        $hasColumn=static function(string $table,string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");
            $stmt->execute([$table,$name]); return (int)$stmt->fetchColumn()>0;
        };
        foreach (['ai_enabled'=>"TINYINT NOT NULL DEFAULT 1",'allow_client_ai_key'=>"TINYINT NOT NULL DEFAULT 0",'ai_daily_limit'=>"INT NOT NULL DEFAULT 100"] as $column=>$definition) {
            if (!$hasColumn('phonehub_users',$column)) $conn->exec("ALTER TABLE phonehub_users ADD COLUMN ".$column." ".$definition);
        }
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_ai_settings (
          setting_key VARCHAR(64) NOT NULL PRIMARY KEY,
          setting_value MEDIUMTEXT NOT NULL,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_ai_usage (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          request_id CHAR(32) NOT NULL UNIQUE,
          user_id BIGINT UNSIGNED NOT NULL,
          device_id CHAR(64) NOT NULL,
          mode VARCHAR(12) NOT NULL,
          model VARCHAR(48) NOT NULL,
          status VARCHAR(16) NOT NULL DEFAULT 'pending',
          http_status SMALLINT UNSIGNED NOT NULL DEFAULT 0,
          prompt_tokens INT UNSIGNED NOT NULL DEFAULT 0,
          completion_tokens INT UNSIGNED NOT NULL DEFAULT 0,
          elapsed_ms INT UNSIGNED NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_user_time(user_id,created_at),
          INDEX idx_global_time(created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_ai_settings(setting_key,setting_value) VALUES
          ('enabled','1'),('provider','deepseek'),('model','deepseek-flash'),
          ('client_key_enabled','0'),('max_tokens','4096'),('requests_per_minute','10')");

        if (!$hasColumn('phonehub_mobile_devices','imei_hash'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD COLUMN imei_hash CHAR(64) NULL DEFAULT NULL");
        $hasIndex=static function(string $table,string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?");
            $stmt->execute([$table,$name]); return (int)$stmt->fetchColumn()>0;
        };
        if (!$hasIndex('phonehub_mobile_devices','idx_imei_hash'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD INDEX idx_imei_hash(imei_hash)");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_mobile_blacklist (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          identifier_type VARCHAR(16) NOT NULL,
          identifier_hash CHAR(64) NOT NULL,
          reason VARCHAR(255) NOT NULL DEFAULT '',
          enabled TINYINT NOT NULL DEFAULT 1,
          created_by BIGINT UNSIGNED NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          UNIQUE KEY uq_mobile_identifier(identifier_type,identifier_hash),
          INDEX idx_mobile_blacklist_enabled(enabled,identifier_type)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_feature_settings (
          setting_key VARCHAR(64) NOT NULL PRIMARY KEY,
          setting_value VARCHAR(8) NOT NULL DEFAULT '0',
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        // MCP and Skill stay globally disabled until the owner explicitly enables them.
        $conn->exec("INSERT IGNORE INTO phonehub_feature_settings(setting_key,setting_value) VALUES
          ('mcp_enabled','0'),('skill_enabled','0')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(5,UTC_TIMESTAMP())");
    }
    if ($version < 6) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_mobile_identity_meta (
          meta_key VARCHAR(64) NOT NULL PRIMARY KEY,
          meta_value VARCHAR(128) NOT NULL DEFAULT '',
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_mobile_identity_meta(meta_key,meta_value) VALUES('hmac_key_fingerprint','')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(6,UTC_TIMESTAMP())");
    }
    if ($version < 7) {
        // Existing legacy 'mcp' permissions remain unchanged; new subplatforms
        // always start disabled until individually enabled by the primary owner.
        $conn->exec("INSERT IGNORE INTO phonehub_feature_settings(setting_key,setting_value) VALUES
          ('mcp_codex_enabled','0'),('mcp_harness_enabled','0')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(7,UTC_TIMESTAMP())");
    }
    if ($version < 8) {
        $hasColumn=static function(string $table,string $name) use ($conn): bool {
            $q=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");
            $q->execute([$table,$name]);return (int)$q->fetchColumn()>0;
        };
        // Optional fields: old HMAC-only records remain intact and show
        // 'not collected' until a client supplies original identifiers.
        if (!$hasColumn('phonehub_mobile_devices','phone_model'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD COLUMN phone_model VARCHAR(120) NULL DEFAULT NULL");
        if (!$hasColumn('phonehub_mobile_devices','imei_encrypted'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD COLUMN imei_encrypted TEXT NULL");
        if (!$hasColumn('phonehub_mobile_devices','phone_number_encrypted'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD COLUMN phone_number_encrypted TEXT NULL");
        if (!$hasColumn('phonehub_mobile_devices','phone_number_hash'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD COLUMN phone_number_hash CHAR(64) NULL DEFAULT NULL");
        $hasIndex=static function(string $table,string $name) use ($conn): bool {
            $q=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?");
            $q->execute([$table,$name]);return (int)$q->fetchColumn()>0;
        };
        if (!$hasIndex('phonehub_mobile_devices','idx_phone_number_hash'))
            $conn->exec("ALTER TABLE phonehub_mobile_devices ADD INDEX idx_phone_number_hash(phone_number_hash)");
        // Reuse existing blacklist table (type VARCHAR(16)) for computer ID
        // and phone-number HMAC; no destructive migration of old entries.
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(8,UTC_TIMESTAMP())");
    }
    if ($version < 9) {
        // Opening presets are metadata, not billing/subscriptions. Existing
        // customers retain their exact quotas and grants.
        $column=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_user_meta' AND COLUMN_NAME='opening_plan_code'");
        $column->execute();
        if ((int)$column->fetchColumn()===0)
            $conn->exec("ALTER TABLE phonehub_user_meta ADD COLUMN opening_plan_code VARCHAR(24) NULL DEFAULT NULL");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(9,UTC_TIMESTAMP())");
    }
    if ($version < 10) {
        // Only opening quotas, no product catalog, price, payment or orders.
        // Existing account entitlements and opening_plan_code stay untouched.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_plan_templates (
          id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          plan_code VARCHAR(24) NOT NULL UNIQUE,
          name VARCHAR(64) NOT NULL,
          device_limit INT NOT NULL,
          mobile_limit INT NOT NULL,
          enabled TINYINT NOT NULL DEFAULT 1,
          sort_order INT NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_plan_templates
          (plan_code,name,device_limit,mobile_limit,enabled,sort_order) VALUES
          ('personal','单机版',1,1,1,10),
          ('standard','标准版',3,5,1,20),
          ('team','团队版',10,20,1,30)");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(10,UTC_TIMESTAMP())");
    }

    if ($version < 11) {
        // AI/CI release automation. All keys are hashed; staged ZIPs remain
        // private files and stable publication always needs owner approval.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_automation_tokens (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          label VARCHAR(96) NOT NULL, token_hash CHAR(64) NOT NULL UNIQUE,
          platforms TEXT NOT NULL, channels TEXT NOT NULL, permissions TEXT NOT NULL,
          source_ip VARCHAR(45) NULL, expires_at DATETIME NOT NULL,
          revoked_at DATETIME NULL, created_by BIGINT UNSIGNED NOT NULL,
          last_used_at DATETIME NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_expires(expires_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_automation_releases (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          token_id BIGINT UNSIGNED NOT NULL, idempotency_key VARCHAR(64) NOT NULL,
          platform VARCHAR(32) NOT NULL, channel VARCHAR(16) NOT NULL,
          version VARCHAR(48) NOT NULL, min_client VARCHAR(48) NOT NULL,
          notes VARCHAR(1000) NOT NULL DEFAULT '', filename VARCHAR(255) NOT NULL,
          storage_name VARCHAR(90) NOT NULL, size_bytes BIGINT UNSIGNED NOT NULL,
          sha256 CHAR(64) NOT NULL, commit_sha CHAR(40) NULL,
          build_run_id VARCHAR(100) NULL, status VARCHAR(16) NOT NULL DEFAULT 'prepared',
          approved_by BIGINT UNSIGNED NULL, approved_at DATETIME NULL,
          published_release_id BIGINT UNSIGNED NULL, published_at DATETIME NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          UNIQUE KEY uq_automation_idempotency(token_id,idempotency_key),
          UNIQUE KEY uq_automation_version(platform,channel,version),
          INDEX idx_status(status,created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_automation_rate (
          token_id BIGINT UNSIGNED NOT NULL, window_start DATETIME NOT NULL,
          requests INT UNSIGNED NOT NULL DEFAULT 0,
          PRIMARY KEY(token_id,window_start)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_automation_audit (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          token_id BIGINT UNSIGNED NULL, event VARCHAR(32) NOT NULL,
          release_id BIGINT UNSIGNED NULL, detail VARCHAR(120) NOT NULL DEFAULT '',
          source_ip VARCHAR(45) NOT NULL DEFAULT '',
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_automation_audit(created_at,token_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(11,UTC_TIMESTAMP())");
    }
    if ($version < 12) {
        // A full HTTPS URL cannot fit the feature switches' VARCHAR(8);
        // keep public download metadata in a separate, nonsecret table.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_download_settings (
          resource VARCHAR(32) NOT NULL PRIMARY KEY,
          download_url VARCHAR(512) NOT NULL,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_download_settings(resource,download_url)
          VALUES ('scrcpy','https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(12,UTC_TIMESTAMP())");
    }
    if ($version < 13) {
        // Second public URL is independently configurable. Preserve the
        // existing scrcpy setting, including any administrator changes.
        $conn->exec("INSERT IGNORE INTO phonehub_download_settings(resource,download_url)
          VALUES ('main_program','https://down.tmd.pet/scrcpy/scrcpy-win64-v5.0.1.zip')");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(13,UTC_TIMESTAMP())");
    }
    if ($version < 14) {
        // Only anonymized replacement counts; never store device hashes, tokens
        // or IP addresses as part of the automatic computer replacement audit.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_computer_replacement_events (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL,
          replaced_count SMALLINT UNSIGNED NOT NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_replacement_user_time(user_id,created_at),
          INDEX idx_replacement_time(created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(14,UTC_TIMESTAMP())");
    }
    if ($version < 15) {
        // Optional sampled PHP timing only. No customer/account/device data.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_api_perf_samples (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          action VARCHAR(32) NOT NULL,
          http_status SMALLINT UNSIGNED NOT NULL,
          total_ms INT UNSIGNED NOT NULL,
          db_ms INT UNSIGNED NOT NULL,
          query_count SMALLINT UNSIGNED NOT NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_perf_when(created_at),
          INDEX idx_perf_action_when(action,created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(15,UTC_TIMESTAMP())");
    }
    if ($version < 16) {
        // Append-only application audit of customer authorization changes.
        // No passwords, hashes, tokens, keys, raw notes or request bodies.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_account_change_events (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL,
          actor_id BIGINT UNSIGNED NOT NULL,
          actor_name VARCHAR(64) NOT NULL,
          source VARCHAR(24) NOT NULL,
          changes_json MEDIUMTEXT NOT NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_account_change_user_id(user_id,id),
          INDEX idx_account_change_created(created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(16,UTC_TIMESTAMP())");
    }
    if ($version < 17) {
        // Persistent, resumable group-bulk jobs. active_group_id is UNIQUE
        // while open, NULL when terminal; MySQL 5.7 permits multiple NULLs.
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_bulk_jobs (
          id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          group_id BIGINT UNSIGNED NOT NULL,
          active_group_id BIGINT UNSIGNED NULL,
          actor_id BIGINT UNSIGNED NOT NULL,
          actor_name VARCHAR(64) NOT NULL,
          targets_json TEXT NOT NULL,
          snapshot_hash CHAR(64) NOT NULL,
          status VARCHAR(16) NOT NULL DEFAULT 'pending',
          total_count INT UNSIGNED NOT NULL,
          processed_count INT UNSIGNED NOT NULL DEFAULT 0,
          changed_count INT UNSIGNED NOT NULL DEFAULT 0,
          conflict_count INT UNSIGNED NOT NULL DEFAULT 0,
          revoked_users INT UNSIGNED NOT NULL DEFAULT 0,
          revoked_sessions INT UNSIGNED NOT NULL DEFAULT 0,
          last_error VARCHAR(120) NOT NULL DEFAULT '',
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          completed_at DATETIME NULL,
          UNIQUE KEY uniq_bulk_active_group(active_group_id),
          INDEX idx_bulk_actor_when(actor_id,id),
          INDEX idx_bulk_group_when(group_id,id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_bulk_job_items (
          job_id BIGINT UNSIGNED NOT NULL,
          user_id BIGINT UNSIGNED NOT NULL,
          expected_json TEXT NOT NULL,
          state VARCHAR(16) NOT NULL DEFAULT 'pending',
          reason_code VARCHAR(32) NOT NULL DEFAULT '',
          PRIMARY KEY(job_id,user_id),
          INDEX idx_bulk_item_state(job_id,state,user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(17,UTC_TIMESTAMP())");
    }
    if ($version < 18) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_registration_settings (
          id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
          enabled TINYINT NOT NULL DEFAULT 0,
          plan_code VARCHAR(24) NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_registration_settings(id,enabled,plan_code) VALUES(1,0,NULL)");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_registration_attempts (
          id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
          ip_hash CHAR(64) NOT NULL, device_hash CHAR(64) NOT NULL,
          attempted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_reg_time(attempted_at),
          INDEX idx_reg_ip(ip_hash,attempted_at),
          INDEX idx_reg_device(device_hash,attempted_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(18,UTC_TIMESTAMP())");
    }
    if ($version < 19) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_announcements (
          id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
          title VARCHAR(100) NOT NULL, content TEXT NOT NULL,
          scope VARCHAR(12) NOT NULL, group_id BIGINT UNSIGNED NULL,
          enabled TINYINT NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          revision INT UNSIGNED NOT NULL DEFAULT 1,
          INDEX idx_announcement_scope(enabled,scope,group_id,id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_feedback (
          id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT UNSIGNED NOT NULL, username VARCHAR(64) NOT NULL,
          content TEXT NOT NULL, handled_at DATETIME NULL,
          handled_by BIGINT UNSIGNED NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_feedback_user_time(user_id,created_at),
          INDEX idx_feedback_handled(handled_at,id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(19,UTC_TIMESTAMP())");
    }
    if ($version < 20) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_release_floors (
          family VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
          highest_version VARCHAR(48) NOT NULL DEFAULT '',
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(20,UTC_TIMESTAMP())");
    }
    if ($version < 21) {
        $column=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_registration_settings' AND COLUMN_NAME=?");
        foreach([
            'group_id'=>'BIGINT UNSIGNED NULL',
            'license_days'=>'INT UNSIGNED NOT NULL DEFAULT 0',
            'entitlements'=>'JSON NULL',
            'ai_enabled'=>'TINYINT NOT NULL DEFAULT 0',
            'allow_client_ai_key'=>'TINYINT NOT NULL DEFAULT 0',
            'ai_daily_limit'=>'INT UNSIGNED NOT NULL DEFAULT 0'
        ] as $name=>$definition) {
            $column->execute([$name]);
            if (!(int)$column->fetchColumn()) $conn->exec("ALTER TABLE phonehub_registration_settings ADD COLUMN ".$name." ".$definition);
        }
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(21,UTC_TIMESTAMP())");
    }
    if ($version < 22) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_announcement_groups (
          announcement_id BIGINT UNSIGNED NOT NULL,
          group_id BIGINT UNSIGNED NOT NULL,
          PRIMARY KEY(announcement_id,group_id),
          INDEX idx_announcement_group(group_id,announcement_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $column=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");
        foreach([
            ['phonehub_announcements','pinned','TINYINT NOT NULL DEFAULT 0'],
            ['phonehub_announcements','starts_at','DATETIME NULL'],
            ['phonehub_announcements','expires_at','DATETIME NULL'],
            ['phonehub_feedback','handled_note','TEXT NULL']
        ] as [$table,$name,$definition]) {
            $column->execute([$table,$name]);
            if (!(int)$column->fetchColumn()) $conn->exec("ALTER TABLE ".$table." ADD COLUMN ".$name." ".$definition);
        }
        $conn->exec("INSERT IGNORE INTO phonehub_announcement_groups(announcement_id,group_id)
            SELECT id,group_id FROM phonehub_announcements WHERE scope='group' AND group_id IS NOT NULL");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(22,UTC_TIMESTAMP())");
    }
    if ($version < 23) {
        $column=$conn->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?");
        foreach([
            ['phonehub_users','last_active_at','DATETIME NULL'],
            ['phonehub_sessions','last_seen','DATETIME NULL']
        ] as [$table,$name,$definition]) {
            $column->execute([$table,$name]);
            if (!(int)$column->fetchColumn()) $conn->exec("ALTER TABLE ".$table." ADD COLUMN ".$name." ".$definition);
        }
        $index=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?");
        foreach([
            ['phonehub_users','idx_last_active_at',"ALTER TABLE phonehub_users ADD INDEX idx_last_active_at(last_active_at)"],
            ['phonehub_sessions','idx_user_last_seen',"ALTER TABLE phonehub_sessions ADD INDEX idx_user_last_seen(user_id,last_seen)"]
        ] as [$table,$name,$ddl]) {
            $index->execute([$table,$name]);
            if (!(int)$index->fetchColumn()) $conn->exec($ddl);
        }
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(23,UTC_TIMESTAMP())");
    }
    if ($version < 24) {
        // Cover the two high-volume admin lookups with composite, covering
        // indexes. InnoDB builds secondary indexes online on MySQL 5.7.
        $hasIndex=static function(string $table,string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?");
            $stmt->execute([$table,$name]);return (int)$stmt->fetchColumn()>0;
        };
        if (!$hasIndex('phonehub_package_downloads','idx_package_date'))
            $conn->exec("ALTER TABLE phonehub_package_downloads ADD INDEX idx_package_date(package_id,downloaded_at), ALGORITHM=INPLACE, LOCK=NONE");
        if (!$hasIndex('phonehub_sessions','idx_expiry_user_device'))
            $conn->exec("ALTER TABLE phonehub_sessions ADD INDEX idx_expiry_user_device(expires_at,user_id,device_id), ALGORITHM=INPLACE, LOCK=NONE");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(24,UTC_TIMESTAMP())");
    }
    if ($version < 25) {
        // Date-first indexes make preview counts and bounded retention deletes
        // range scans instead of full scans on growing event tables.
        $hasIndex=static function(string $table,string $name) use ($conn): bool {
            $stmt=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND INDEX_NAME=?");
            $stmt->execute([$table,$name]);return (int)$stmt->fetchColumn()>0;
        };
        if (!$hasIndex('phonehub_client_logs','idx_client_logs_created_at_id'))
            $conn->exec("ALTER TABLE phonehub_client_logs ADD INDEX idx_client_logs_created_at_id(created_at,id), ALGORITHM=INPLACE, LOCK=NONE");
        if (!$hasIndex('phonehub_package_downloads','idx_downloaded_at_id'))
            $conn->exec("ALTER TABLE phonehub_package_downloads ADD INDEX idx_downloaded_at_id(downloaded_at,id), ALGORITHM=INPLACE, LOCK=NONE");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(25,UTC_TIMESTAMP())");
    }
    if ($version < 26) {
        // Date-first index for offline/manual bounded retention of login
        // throttle history; login itself uses the existing bucket index.
        $index=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_login_attempts' AND INDEX_NAME='idx_login_attempted_at'");
        $index->execute();
        if (!(int)$index->fetchColumn())
            $conn->exec("ALTER TABLE phonehub_login_attempts ADD INDEX idx_login_attempted_at(attempted_at,id), ALGORITHM=INPLACE, LOCK=NONE");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(26,UTC_TIMESTAMP())");
    }
    if ($version < 27) {
        // Anonymous feedback never impersonates or links to an existing user.
        $columns=$conn->query("SELECT COLUMN_NAME,IS_NULLABLE FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_feedback'")->fetchAll(PDO::FETCH_KEY_PAIR);
        $changes=[];
        if (($columns['user_id']??'')!=='YES') $changes[]='MODIFY user_id BIGINT UNSIGNED NULL';
        foreach (['guest_ip_hash'=>'CHAR(64) NULL','guest_device_hash'=>'CHAR(64) NULL','contact'=>'VARCHAR(120) NULL'] as $column=>$definition)
            if (!isset($columns[$column])) $changes[]='ADD COLUMN '.$column.' '.$definition;
        if ($changes) $conn->exec('ALTER TABLE phonehub_feedback '.implode(',',$changes));
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(27,UTC_TIMESTAMP())");
    }
    if ($version < 28) {
        $index=$conn->prepare("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='phonehub_admin_attempts' AND INDEX_NAME='idx_admin_attempted_at'");
        $index->execute();
        if (!(int)$index->fetchColumn())
            $conn->exec("ALTER TABLE phonehub_admin_attempts ADD INDEX idx_admin_attempted_at(attempted_at,id), ALGORITHM=INPLACE, LOCK=NONE");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(28,UTC_TIMESTAMP())");
    }
    if ($version < 29) {
        $conn->exec("CREATE TABLE IF NOT EXISTS phonehub_deleted_customers (
          user_id BIGINT UNSIGNED NOT NULL PRIMARY KEY, username VARCHAR(64) NOT NULL,
          deleted_at DATETIME NOT NULL, INDEX idx_deleted_username(username,user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $conn->exec("INSERT IGNORE INTO phonehub_deleted_customers(user_id,username,deleted_at)
          SELECT d.user_id,d.username,d.created_at FROM (
            SELECT CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(target,' username=',1),'=',-1) AS UNSIGNED) AS user_id,
              SUBSTRING(target,LOCATE(' username=',target)+10) AS username,created_at
            FROM phonehub_admin_audit WHERE action='account_delete' AND target REGEXP '^id=[0-9]{1,18} username=.{1,64}
    } finally {
        $conn->query("SELECT RELEASE_LOCK('phonehub_admin_schema_v1')");
    }
}
function sql(string $statement, array $params = []): PDOStatement {
    $s = db()->prepare($statement); $s->execute($params); return $s;
}
function utf8_length(string $value): int { return preg_match_all('/./us', $value) ?: 0; }
function utf8_limit(string $value,int $limit): string { return implode('',array_slice(preg_split('//u',$value,-1,PREG_SPLIT_NO_EMPTY) ?: [],0,$limit)); }
function h(mixed $text): string { return htmlspecialchars((string)$text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function check_csrf(): void {
    $sent = (string)($_POST['csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    if (!hash_equals(csrf(), $sent)) throw new RuntimeException('请求已过期，请刷新页面后重试');
}
function admin_id(): int { return (int)($_SESSION['admin_id'] ?? 0); }
function require_admin(): void {
    static $verified=[];
    $id=admin_id();
    if (!$id) throw new RuntimeException('登录已失效，请重新登录');
    $sessionVersion=(int)($_SESSION['auth_version'] ?? 0);
    $cacheKey=$id.':'.$sessionVersion;
    if (isset($verified[$cacheKey])) return;
    $s=db()->prepare('SELECT enabled,auth_version FROM phonehub_admins WHERE id=?');
    $s->execute([$id]);
    $row=$s->fetch(PDO::FETCH_ASSOC);
    if (!$row || !(int)$row['enabled'] || (int)$row['auth_version'] !== $sessionVersion)
        throw new RuntimeException('管理员权限已变更，请重新登录');
    $verified[$cacheKey]=true;
}
function admin_role(): string {
    static $roles=[];
    $id=admin_id();
    if (!$id) return '';
    if (!array_key_exists($id,$roles))
        $roles[$id]=(string)sql('SELECT role FROM phonehub_admins WHERE id=?',[$id])->fetchColumn();
    return $roles[$id];
}
/**
 * Single-product admin roles. Fail closed for unknown roles, routes/actions.
 * This does NOT enforce reseller tenancy or customer data ownership.
 */
final class PhoneHubPermissionException extends RuntimeException {}
function phonehub_role_can_view(string $role,string $view): bool {
    // Keep the protected original owner, add two selectable roles. Legacy
    // viewers are never promoted silently during an upgrade.
    $viewer=['dashboard','accounts','groups','packages'];
    $staff=['accounts','devices','plans','client_logs'];
    $global=['dashboard','accounts','groups','group_bulk','devices','packages',
        'plans','client_logs','releases','cloud_features',
        'update','admins','audit','performance','account_history','communications'];
    return match($role) {
        'owner','global'=>in_array($view,$global,true),
        'admin'=>in_array($view,$staff,true),
        'viewer'=>in_array($view,$viewer,true),
        default=>false
    };
}
function phonehub_role_can_action(string $role,string $action): bool {
    $viewer=['logout'];
    $staff=array_merge($viewer,[
        'account_save','reset_sessions','revoke_session','account_password',
        'mobile_add','mobile_revoke','device_blacklist_add',
        'mobile_blacklist','mobile_unblacklist','plan_save','plan_toggle'
    ]);
    $global=array_merge($staff,[
        'account_delete','group_create','group_rename','group_delete','group_bulk','group_bulk_preview',
        'group_bulk_job_step','group_bulk_job_status','group_bulk_job_cancel',
        'release_publish','release_toggle','package_publish','package_toggle',
        'scrcpy_url_save','main_program_url_save','ai_settings_save','cloud_features_save',
        'history_cleanup_preview','history_cleanup_apply','registration_save','announcement_save','announcement_toggle','feedback_handle','feedback_reopen',
        'update_check','update_diagnostics'
    ]);
    // Only the protected original owner may change trust, runtime installation,
    // backup secret provisioning, machine credentials or admin authority.
    $owner=array_merge($global,[
        'signing_generate','signing_activate','backup_key_generate','update_apply',
        'automation_token_create','automation_token_revoke','automation_token_rotate',
        'automation_release_approve','automation_release_reject',
        'admin_create','admin_role_change','admin_toggle','admin_reset',
        'admin_delete','owner_password','release_delete','release_cleanup_preview','release_cleanup_apply'
    ]);
    return match($role) {
        'owner'=>in_array($action,$owner,true),
        'global'=>in_array($action,$global,true),
        'admin'=>in_array($action,$staff,true),
        'viewer'=>in_array($action,$viewer,true),
        default=>false
    };
}
function phonehub_role_label(string $role): string {
    return match($role) {
        'owner'=>'全局管理员（主账号）',
        'global'=>'全局管理员',
        'admin'=>'普通管理员',
        'viewer'=>'历史只读管理员',
        default=>'无效角色'
    };
}
function phonehub_require_view(string $view): void {
    require_admin();
    if (!phonehub_role_can_view(admin_role(),$view))
        throw new PhoneHubPermissionException('当前管理员无权访问此页面');
}
function phonehub_require_action(string $action): void {
    require_admin();
    if (!phonehub_role_can_action(admin_role(),$action))
        throw new PhoneHubPermissionException('当前管理员无权执行此操作');
}
function require_global_admin(): void {
    require_admin();
    if (!in_array(admin_role(),['owner','global'],true))
        throw new PhoneHubPermissionException('仅全局管理员可以执行此操作');
}
function require_owner(): void {
    require_admin();
    if (admin_role()!=='owner') throw new PhoneHubPermissionException('仅主管理员可以执行此操作');
}
/**
 * Select only primary keys for deep admin pages before hydrating wide rows.
 * SQL fragments must be fixed application-owned clauses; bind filter values
 * on the final statement. LIMIT in the derived query prevents MySQL 5.7
 * from merging it into the outer query. Keep the outer ORDER BY explicit.
 */
function phonehub_admin_page_ids(string $id,string $from,int $size,int $offset): string {
    if ($size<1 || $size>100 || $offset<0) throw new InvalidArgumentException('Invalid admin pagination bounds');
    return '(SELECT '.$id.' AS page_id'.$from.' ORDER BY '.$id.' DESC LIMIT '.$size.' OFFSET '.$offset.') AS page_ids';
}
/** Read a scalar UTF-8 admin search field; never cast GET arrays to strings. */
function phonehub_admin_search_text(mixed $raw,int $limit): string {
    if (!is_string($raw) || preg_match('//u',$raw)!==1) return '';
    return utf8_limit(trim($raw),$limit);
}
/** Pair with SQL LIKE ? ESCAPE '!'; independent of MySQL backslash mode. */
function phonehub_admin_like(string $text): string {
    return '%'.str_replace(['!','%','_'],['!!','!%','!_'],$text).'%';
}
/** Preserve the strict bounded page convention used by customer and log lists. */
function phonehub_admin_page(mixed $raw): int {
    $page=is_string($raw)||is_int($raw)?(string)$raw:'';
    return ctype_digit($page) && strlen($page)<=6 && (int)$page>0?min((int)$page,100000):1;
}
/**
 * Build bounded, parameterized customer list filters. No untrusted GET field
 * may enter SQL syntax or LIMIT/OFFSET.
 */
function phonehub_account_filters(array $query): array {
    $field=static fn(string $name): string =>
        is_string($query[$name]??null)?trim($query[$name]):'';
    $q=$field('q');
    if (strlen($q)>64 || ($q!=='' && !preg_match('/^[A-Za-z0-9_-]+$/D',$q))) $q='';
    $group=$field('group');
    if ($group!=='none' && (!ctype_digit($group) || strlen($group)>10 || (int)$group<1 || (int)$group>2147483647))
        $group='all';
    $status=$field('status');
    if (!in_array($status,['enabled','disabled'],true)) $status='all';
    $expiry=$field('expiry');
    if (!in_array($expiry,['expired','due7','due30','permanent','valid'],true)) $expiry='all';
    $usage=$field('usage');
    if (!in_array($usage,['pc80','mobile80'],true))$usage='all';
    $plan=$field('plan');
    if ($plan!=='legacy' && !preg_match('/^[A-Za-z0-9_-]{1,24}$/D',$plan)) $plan='all';
    $activity=$field('activity');
    if (!in_array($activity,['active7','active30','inactive30','never'],true)) $activity='all';
    $page=phonehub_admin_page($field('page'));
    $conditions=[];$params=[];
    if ($q!=='') {
        // '_' is permitted in account names; it must not become LIKE wildcard.
        $conditions[]="u.username LIKE ? ESCAPE '!'";
        $params[]=phonehub_admin_like($q);
    }
    if ($group==='none') $conditions[]='m.group_id IS NULL';
    elseif ($group!=='all') {$conditions[]='m.group_id=?';$params[]=(int)$group;}
    if ($status==='enabled') $conditions[]='u.enabled=1';
    elseif ($status==='disabled') $conditions[]='u.enabled=0';
    if ($usage==='pc80') {
        $conditions[]='u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP()) AND u.device_limit>0
            AND (SELECT COUNT(DISTINCT s.device_id) FROM phonehub_sessions s
                 WHERE s.user_id=u.id AND s.expires_at>UTC_TIMESTAMP())*5>=u.device_limit*4';
    } elseif ($usage==='mobile80') {
        $conditions[]='u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP()) AND m.mobile_limit>0
            AND (SELECT COUNT(*) FROM phonehub_mobile_devices d
                 WHERE d.user_id=u.id AND d.enabled=1)*5>=m.mobile_limit*4';
    }
    if ($expiry==='expired') $conditions[]='u.license_until < UTC_TIMESTAMP()';
    elseif ($expiry==='permanent') $conditions[]='u.license_until IS NULL';
    elseif ($expiry==='valid') $conditions[]='(u.license_until IS NULL OR u.license_until >= UTC_TIMESTAMP())';
    elseif ($expiry==='due7' || $expiry==='due30') {
        $conditions[]='u.license_until >= UTC_TIMESTAMP() AND u.license_until <= DATE_ADD(UTC_TIMESTAMP(), INTERVAL '.($expiry==='due7'?7:30).' DAY)';
    }
    if ($plan==='legacy') $conditions[]='m.opening_plan_code IS NULL';
    elseif ($plan!=='all') {$conditions[]='m.opening_plan_code=?';$params[]=$plan;}
    if ($activity==='active7') $conditions[]='u.last_active_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 7 DAY)';
    elseif ($activity==='active30') $conditions[]='u.last_active_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY)';
    elseif ($activity==='inactive30') $conditions[]='u.last_active_at IS NOT NULL AND u.last_active_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY)';
    elseif ($activity==='never') $conditions[]='u.last_active_at IS NULL';
    return ['where'=>$conditions?' WHERE '.implode(' AND ',$conditions):'',
        'params'=>$params,'q'=>$q,'group'=>$group,'status'=>$status,
        'expiry'=>$expiry,'usage'=>$usage,'plan'=>$plan,'activity'=>$activity,'page'=>$page,
        'needs_meta'=>$group!=='all' || $plan!=='all' || $usage==='mobile80'];
}
function phonehub_opening_plans(bool $activeOnly=true,?PDO $connection=null): array {
    // A supplied connection supports pre-install migration tests without
    // requiring storage/config.php or modifying production configuration.
    $pdo=$connection??db();
    $rows=$pdo->query('SELECT plan_code,name,device_limit,mobile_limit,enabled
        FROM phonehub_plan_templates '.($activeOnly?'WHERE enabled=1 ':'').'ORDER BY sort_order,id')->fetchAll(PDO::FETCH_ASSOC);
    $out=[];
    foreach ($rows as $row) {
        $out[(string)$row['plan_code']]=[
            'label'=>(string)$row['name'],
            'device_limit'=>(int)$row['device_limit'],
            'mobile_limit'=>(int)$row['mobile_limit'],
            'enabled'=>(int)$row['enabled']
        ];
    }
    return $out;
}
function phonehub_plan_label(?string $code,?array $plans=null): string {
    if ($code===null || $code==='') return '原有授权';
    if ($code==='custom') return '自定义';
    // List pages pass one preloaded template map so each customer row does not
    // issue another SELECT. Other callers retain the original self-contained API.
    $plans=$plans??phonehub_opening_plans(false);
    return $plans[$code]['label']??'已停用或未知套餐';
}
function random_password(int $length=20): string {
    $characters='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%+-';
    $out='';
    for ($i=0;$i<$length;$i++) $out.=$characters[random_int(0,strlen($characters)-1)];
    return $out;
}
function audit(string $action, string $target): void {
    sql('INSERT INTO phonehub_admin_audit(admin_id,action,target,ip) VALUES(?,?,?,?)',
        [admin_id(), $action, utf8_limit($target,150), (string)($_SERVER['REMOTE_ADDR'] ?? '')]);
}
/**
 * Allowlisted authorization fields only. Notes are compared in memory but
 * their text is never persisted in change events. Credential fields are never
 * queried, compared or stored by this subsystem.
 */
function phonehub_account_history_fields(): array {
    return [
      'username'=>'客户账号',
      'opening_plan_code'=>'开户套餐',
      'group_id'=>'客户分组 ID',
      'device_limit'=>'电脑授权名额',
      'mobile_limit'=>'安卓手机名额',
      'license_until'=>'授权截止时间',
      'entitlements'=>'平台与扩展权限',
      'enabled'=>'账号状态',
      'ai_enabled'=>'AI 功能',
      'allow_client_ai_key'=>'客户端自带 Key 权限',
      'ai_daily_limit'=>'AI 每日请求额度'
    ];
}
/**
 * Read a consistent, normalized snapshot of customers while caller holds
 * customer row locks inside an authorization-writing transaction.
 */
function phonehub_account_history_snapshots(array $ids): array {
    $ids=array_values(array_unique(array_filter(array_map('intval',$ids),static fn(int $id)=>$id>0)));
    $snapshots=[];
    foreach (array_chunk($ids,200) as $part) {
        $slots=implode(',',array_fill(0,count($part),'?'));
        $rows=sql('SELECT u.id,u.username,u.enabled,u.device_limit,u.license_until,u.entitlements,
                u.ai_enabled,u.allow_client_ai_key,u.ai_daily_limit,
                m.opening_plan_code,m.group_id,m.mobile_limit,m.notes
            FROM phonehub_users u LEFT JOIN phonehub_user_meta m ON m.user_id=u.id
            WHERE u.id IN ('.$slots.') ORDER BY u.id',$part)->fetchAll();
        foreach($rows as $row) {
            $entitlements=json_decode((string)$row['entitlements'],true);
            $entitlements=array_values(array_unique(array_filter(is_array($entitlements)?$entitlements:[],
                static fn($value)=>is_string($value))));
            sort($entitlements,SORT_STRING);
            $snapshots[(int)$row['id']]=[
              'username'=>(string)$row['username'],
              'opening_plan_code'=>$row['opening_plan_code']??null,
              'group_id'=>$row['group_id']===null?null:(int)$row['group_id'],
              'device_limit'=>(int)$row['device_limit'],
              'mobile_limit'=>(int)($row['mobile_limit']??0),
              'license_until'=>$row['license_until']??null,
              'entitlements'=>$entitlements,
              'enabled'=>(int)$row['enabled'],
              'ai_enabled'=>(int)$row['ai_enabled'],
              'allow_client_ai_key'=>(int)$row['allow_client_ai_key'],
              'ai_daily_limit'=>(int)$row['ai_daily_limit'],
              'notes'=>(string)($row['notes']??'')
            ];
        }
    }
    return $snapshots;
}
function phonehub_account_history_record(int $userId,string $source,array $before,array $after): bool {
    if (!db()->inTransaction())
        throw new RuntimeException('授权变更明细必须与授权更新在同一数据库事务内');
    if ($userId<1 || !in_array($source,['create','update','group_bulk','account_bulk','password_reset','delete'],true))
        throw new RuntimeException('授权变更明细参数无效');
    $changes=[];
    if (!in_array($source,['password_reset','delete'],true)) {
        foreach (phonehub_account_history_fields() as $field=>$label) {
            $from=$before[$field]??null;
            $to=$after[$field]??null;
            if ($source==='create' && $to===null) continue;
            if ($source==='create' || $from!==$to)
                $changes[$field]=['before'=>$from,'after'=>$to];
        }
        // Mark that notes changed without ever storing their sensitive text.
        if ((string)($before['notes']??'')!==(string)($after['notes']??''))
            $changes['notes']=['redacted'=>true];
        if (!$changes) return false;
    }
    // A reset has no field-level values. Persist an empty JSON object rather
    // than an array to preserve the structured-diff schema.
    $encoded=in_array($source,['password_reset','delete'],true)?'{}':
        json_encode($changes,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
    if (strlen($encoded)>16384) throw new RuntimeException('授权变更内容异常，请联系管理员');
    $actorId=admin_id();
    if ($actorId<1) throw new RuntimeException('授权变更缺少管理员身份');
    static $actors=[];
    if (!isset($actors[$actorId])) {
        $actors[$actorId]=(string)sql('SELECT username FROM phonehub_admins WHERE id=?',[$actorId])->fetchColumn();
        if ($actors[$actorId]==='') throw new RuntimeException('管理员账号不存在');
    }
    sql('INSERT INTO phonehub_account_change_events
        (user_id,actor_id,actor_name,source,changes_json,created_at)
        VALUES(?,?,?,?,?,UTC_TIMESTAMP())',
        [$userId,$actorId,$actors[$actorId],$source,$encoded]);
    return true;
}
function phonehub_account_history_value(string $field,mixed $value): string {
    if ($value===null) return $field==='license_until'?'永久':'—';
    if ($field==='license_until')return utc_to_cn((string)$value);
    if ($field==='group_id')return '分组 #'.(int)$value;
    if ($field==='entitlements') {
        if (!is_array($value) || !$value)return '无';
        $labels=['douyin'=>'抖音','xiaohongshu'=>'小红书','mcp'=>'MCP',
            'mcp-codex'=>'Codex MCP','mcp-harness'=>'DeepSeek Harness MCP',
            'skill'=>'Skill'];
        return implode('、',array_map(static fn($entry)=>$labels[(string)$entry]??(string)$entry,$value));
    }
    if (in_array($field,['enabled','ai_enabled','allow_client_ai_key'],true))
        return (int)$value===1?'开启':'关闭';
    if ($field==='opening_plan_code')
        return $value===''?'历史套餐（未指定）':(string)$value;
    return (string)$value;
}
function json_response(array $data, int $status=200): never {
    http_response_code($status); header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); exit;
}
function utc_to_cn(?string $utc): string {
    if (!$utc) return '永久';
    return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('Asia/Shanghai'))->format('Y-m-d H:i');
}
function input_to_utc(string $local): ?string {
    if ($local === '') return null;
    foreach (['Y-m-d\TH:i:s','Y-m-d\TH:i'] as $format) {
        $t = DateTimeImmutable::createFromFormat('!'.$format, $local, new DateTimeZone('Asia/Shanghai'));
        if ($t && $t->format($format) === $local) return $t->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
    throw new RuntimeException('授权截止时间格式错误');
}
function utc_to_input(?string $utc): string {
    if (!$utc) return '';
    return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('Asia/Shanghai'))->format('Y-m-d\TH:i:s');
}
function validate_user(string $name): void {
    if (!preg_match('/^[A-Za-z0-9_-]{3,64}$/D', $name)) throw new RuntimeException('账号名需为 3–64 位字母、数字、下划线或短横线');
}
function password_hash_safe(string $password): string {
    if (strlen($password) < 9 || strlen($password) > 128 || str_contains($password,chr(0)))
        throw new RuntimeException('密码长度必须为 9–128 字节，不能包含空字符');
    // Preserve hashing strength; bcrypt must never silently truncate a password.
    $argon2id=in_array('argon2id',password_algos(),true);
    if (!$argon2id && strlen($password)>72)
        throw new RuntimeException('当前服务器不支持超过 72 字节的密码');
    $algorithm=$argon2id?PASSWORD_ARGON2ID:PASSWORD_DEFAULT;
    $hash=password_hash($password,$algorithm);
    if (!is_string($hash) || $hash==='') throw new RuntimeException('服务器密码哈希功能不可用，请检查 PHP password 扩展');
    return $hash;
}
function app_version(): string {
    $data = json_decode((string)file_get_contents(APP_ROOT.'/version.json'), true);
    return (string)($data['version'] ?? '0.0.0');
}

          ) d LEFT JOIN phonehub_users u ON u.id=d.user_id WHERE u.id IS NULL AND d.user_id>0");
        $conn->exec("INSERT IGNORE INTO phonehub_admin_migrations(version,applied_at) VALUES(29,UTC_TIMESTAMP())");
    }
    } finally {
        $conn->query("SELECT RELEASE_LOCK('phonehub_admin_schema_v1')");
    }
}
function sql(string $statement, array $params = []): PDOStatement {
    $s = db()->prepare($statement); $s->execute($params); return $s;
}
function utf8_length(string $value): int { return preg_match_all('/./us', $value) ?: 0; }
function utf8_limit(string $value,int $limit): string { return implode('',array_slice(preg_split('//u',$value,-1,PREG_SPLIT_NO_EMPTY) ?: [],0,$limit)); }
function h(mixed $text): string { return htmlspecialchars((string)$text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function check_csrf(): void {
    $sent = (string)($_POST['csrf'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    if (!hash_equals(csrf(), $sent)) throw new RuntimeException('请求已过期，请刷新页面后重试');
}
function admin_id(): int { return (int)($_SESSION['admin_id'] ?? 0); }
function require_admin(): void {
    static $verified=[];
    $id=admin_id();
    if (!$id) throw new RuntimeException('登录已失效，请重新登录');
    $sessionVersion=(int)($_SESSION['auth_version'] ?? 0);
    $cacheKey=$id.':'.$sessionVersion;
    if (isset($verified[$cacheKey])) return;
    $s=db()->prepare('SELECT enabled,auth_version FROM phonehub_admins WHERE id=?');
    $s->execute([$id]);
    $row=$s->fetch(PDO::FETCH_ASSOC);
    if (!$row || !(int)$row['enabled'] || (int)$row['auth_version'] !== $sessionVersion)
        throw new RuntimeException('管理员权限已变更，请重新登录');
    $verified[$cacheKey]=true;
}
function admin_role(): string {
    static $roles=[];
    $id=admin_id();
    if (!$id) return '';
    if (!array_key_exists($id,$roles))
        $roles[$id]=(string)sql('SELECT role FROM phonehub_admins WHERE id=?',[$id])->fetchColumn();
    return $roles[$id];
}
/**
 * Single-product admin roles. Fail closed for unknown roles, routes/actions.
 * This does NOT enforce reseller tenancy or customer data ownership.
 */
final class PhoneHubPermissionException extends RuntimeException {}
function phonehub_role_can_view(string $role,string $view): bool {
    // Keep the protected original owner, add two selectable roles. Legacy
    // viewers are never promoted silently during an upgrade.
    $viewer=['dashboard','accounts','groups','packages'];
    $staff=['accounts','devices','plans','client_logs'];
    $global=['dashboard','accounts','groups','group_bulk','devices','packages',
        'plans','client_logs','releases','cloud_features',
        'update','admins','audit','performance','account_history','communications'];
    return match($role) {
        'owner','global'=>in_array($view,$global,true),
        'admin'=>in_array($view,$staff,true),
        'viewer'=>in_array($view,$viewer,true),
        default=>false
    };
}
function phonehub_role_can_action(string $role,string $action): bool {
    $viewer=['logout'];
    $staff=array_merge($viewer,[
        'account_save','reset_sessions','revoke_session','account_password',
        'mobile_add','mobile_revoke','device_blacklist_add',
        'mobile_blacklist','mobile_unblacklist','plan_save','plan_toggle'
    ]);
    $global=array_merge($staff,[
        'account_delete','group_create','group_rename','group_delete','group_bulk','group_bulk_preview',
        'group_bulk_job_step','group_bulk_job_status','group_bulk_job_cancel',
        'release_publish','release_toggle','package_publish','package_toggle',
        'scrcpy_url_save','main_program_url_save','ai_settings_save','cloud_features_save',
        'history_cleanup_preview','history_cleanup_apply','registration_save','announcement_save','announcement_toggle','feedback_handle','feedback_reopen',
        'update_check','update_diagnostics'
    ]);
    // Only the protected original owner may change trust, runtime installation,
    // backup secret provisioning, machine credentials or admin authority.
    $owner=array_merge($global,[
        'signing_generate','signing_activate','backup_key_generate','update_apply',
        'automation_token_create','automation_token_revoke','automation_token_rotate',
        'automation_release_approve','automation_release_reject',
        'admin_create','admin_role_change','admin_toggle','admin_reset',
        'admin_delete','owner_password','release_delete','release_cleanup_preview','release_cleanup_apply'
    ]);
    return match($role) {
        'owner'=>in_array($action,$owner,true),
        'global'=>in_array($action,$global,true),
        'admin'=>in_array($action,$staff,true),
        'viewer'=>in_array($action,$viewer,true),
        default=>false
    };
}
function phonehub_role_label(string $role): string {
    return match($role) {
        'owner'=>'全局管理员（主账号）',
        'global'=>'全局管理员',
        'admin'=>'普通管理员',
        'viewer'=>'历史只读管理员',
        default=>'无效角色'
    };
}
function phonehub_require_view(string $view): void {
    require_admin();
    if (!phonehub_role_can_view(admin_role(),$view))
        throw new PhoneHubPermissionException('当前管理员无权访问此页面');
}
function phonehub_require_action(string $action): void {
    require_admin();
    if (!phonehub_role_can_action(admin_role(),$action))
        throw new PhoneHubPermissionException('当前管理员无权执行此操作');
}
function require_global_admin(): void {
    require_admin();
    if (!in_array(admin_role(),['owner','global'],true))
        throw new PhoneHubPermissionException('仅全局管理员可以执行此操作');
}
function require_owner(): void {
    require_admin();
    if (admin_role()!=='owner') throw new PhoneHubPermissionException('仅主管理员可以执行此操作');
}
/**
 * Select only primary keys for deep admin pages before hydrating wide rows.
 * SQL fragments must be fixed application-owned clauses; bind filter values
 * on the final statement. LIMIT in the derived query prevents MySQL 5.7
 * from merging it into the outer query. Keep the outer ORDER BY explicit.
 */
function phonehub_admin_page_ids(string $id,string $from,int $size,int $offset): string {
    if ($size<1 || $size>100 || $offset<0) throw new InvalidArgumentException('Invalid admin pagination bounds');
    return '(SELECT '.$id.' AS page_id'.$from.' ORDER BY '.$id.' DESC LIMIT '.$size.' OFFSET '.$offset.') AS page_ids';
}
/** Read a scalar UTF-8 admin search field; never cast GET arrays to strings. */
function phonehub_admin_search_text(mixed $raw,int $limit): string {
    if (!is_string($raw) || preg_match('//u',$raw)!==1) return '';
    return utf8_limit(trim($raw),$limit);
}
/** Pair with SQL LIKE ? ESCAPE '!'; independent of MySQL backslash mode. */
function phonehub_admin_like(string $text): string {
    return '%'.str_replace(['!','%','_'],['!!','!%','!_'],$text).'%';
}
/** Preserve the strict bounded page convention used by customer and log lists. */
function phonehub_admin_page(mixed $raw): int {
    $page=is_string($raw)||is_int($raw)?(string)$raw:'';
    return ctype_digit($page) && strlen($page)<=6 && (int)$page>0?min((int)$page,100000):1;
}
/**
 * Build bounded, parameterized customer list filters. No untrusted GET field
 * may enter SQL syntax or LIMIT/OFFSET.
 */
function phonehub_account_filters(array $query): array {
    $field=static fn(string $name): string =>
        is_string($query[$name]??null)?trim($query[$name]):'';
    $q=$field('q');
    if (strlen($q)>64 || ($q!=='' && !preg_match('/^[A-Za-z0-9_-]+$/D',$q))) $q='';
    $group=$field('group');
    if ($group!=='none' && (!ctype_digit($group) || strlen($group)>10 || (int)$group<1 || (int)$group>2147483647))
        $group='all';
    $status=$field('status');
    if (!in_array($status,['enabled','disabled'],true)) $status='all';
    $expiry=$field('expiry');
    if (!in_array($expiry,['expired','due7','due30','permanent','valid'],true)) $expiry='all';
    $usage=$field('usage');
    if (!in_array($usage,['pc80','mobile80'],true))$usage='all';
    $plan=$field('plan');
    if ($plan!=='legacy' && !preg_match('/^[A-Za-z0-9_-]{1,24}$/D',$plan)) $plan='all';
    $activity=$field('activity');
    if (!in_array($activity,['active7','active30','inactive30','never'],true)) $activity='all';
    $page=phonehub_admin_page($field('page'));
    $conditions=[];$params=[];
    if ($q!=='') {
        // '_' is permitted in account names; it must not become LIKE wildcard.
        $conditions[]="u.username LIKE ? ESCAPE '!'";
        $params[]=phonehub_admin_like($q);
    }
    if ($group==='none') $conditions[]='m.group_id IS NULL';
    elseif ($group!=='all') {$conditions[]='m.group_id=?';$params[]=(int)$group;}
    if ($status==='enabled') $conditions[]='u.enabled=1';
    elseif ($status==='disabled') $conditions[]='u.enabled=0';
    if ($usage==='pc80') {
        $conditions[]='u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP()) AND u.device_limit>0
            AND (SELECT COUNT(DISTINCT s.device_id) FROM phonehub_sessions s
                 WHERE s.user_id=u.id AND s.expires_at>UTC_TIMESTAMP())*5>=u.device_limit*4';
    } elseif ($usage==='mobile80') {
        $conditions[]='u.enabled=1 AND (u.license_until IS NULL OR u.license_until>=UTC_TIMESTAMP()) AND m.mobile_limit>0
            AND (SELECT COUNT(*) FROM phonehub_mobile_devices d
                 WHERE d.user_id=u.id AND d.enabled=1)*5>=m.mobile_limit*4';
    }
    if ($expiry==='expired') $conditions[]='u.license_until < UTC_TIMESTAMP()';
    elseif ($expiry==='permanent') $conditions[]='u.license_until IS NULL';
    elseif ($expiry==='valid') $conditions[]='(u.license_until IS NULL OR u.license_until >= UTC_TIMESTAMP())';
    elseif ($expiry==='due7' || $expiry==='due30') {
        $conditions[]='u.license_until >= UTC_TIMESTAMP() AND u.license_until <= DATE_ADD(UTC_TIMESTAMP(), INTERVAL '.($expiry==='due7'?7:30).' DAY)';
    }
    if ($plan==='legacy') $conditions[]='m.opening_plan_code IS NULL';
    elseif ($plan!=='all') {$conditions[]='m.opening_plan_code=?';$params[]=$plan;}
    if ($activity==='active7') $conditions[]='u.last_active_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 7 DAY)';
    elseif ($activity==='active30') $conditions[]='u.last_active_at>=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY)';
    elseif ($activity==='inactive30') $conditions[]='u.last_active_at IS NOT NULL AND u.last_active_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 DAY)';
    elseif ($activity==='never') $conditions[]='u.last_active_at IS NULL';
    return ['where'=>$conditions?' WHERE '.implode(' AND ',$conditions):'',
        'params'=>$params,'q'=>$q,'group'=>$group,'status'=>$status,
        'expiry'=>$expiry,'usage'=>$usage,'plan'=>$plan,'activity'=>$activity,'page'=>$page,
        'needs_meta'=>$group!=='all' || $plan!=='all' || $usage==='mobile80'];
}
function phonehub_opening_plans(bool $activeOnly=true,?PDO $connection=null): array {
    // A supplied connection supports pre-install migration tests without
    // requiring storage/config.php or modifying production configuration.
    $pdo=$connection??db();
    $rows=$pdo->query('SELECT plan_code,name,device_limit,mobile_limit,enabled
        FROM phonehub_plan_templates '.($activeOnly?'WHERE enabled=1 ':'').'ORDER BY sort_order,id')->fetchAll(PDO::FETCH_ASSOC);
    $out=[];
    foreach ($rows as $row) {
        $out[(string)$row['plan_code']]=[
            'label'=>(string)$row['name'],
            'device_limit'=>(int)$row['device_limit'],
            'mobile_limit'=>(int)$row['mobile_limit'],
            'enabled'=>(int)$row['enabled']
        ];
    }
    return $out;
}
function phonehub_plan_label(?string $code,?array $plans=null): string {
    if ($code===null || $code==='') return '原有授权';
    if ($code==='custom') return '自定义';
    // List pages pass one preloaded template map so each customer row does not
    // issue another SELECT. Other callers retain the original self-contained API.
    $plans=$plans??phonehub_opening_plans(false);
    return $plans[$code]['label']??'已停用或未知套餐';
}
function random_password(int $length=20): string {
    $characters='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%+-';
    $out='';
    for ($i=0;$i<$length;$i++) $out.=$characters[random_int(0,strlen($characters)-1)];
    return $out;
}
function audit(string $action, string $target): void {
    sql('INSERT INTO phonehub_admin_audit(admin_id,action,target,ip) VALUES(?,?,?,?)',
        [admin_id(), $action, utf8_limit($target,150), (string)($_SERVER['REMOTE_ADDR'] ?? '')]);
}
/**
 * Allowlisted authorization fields only. Notes are compared in memory but
 * their text is never persisted in change events. Credential fields are never
 * queried, compared or stored by this subsystem.
 */
function phonehub_account_history_fields(): array {
    return [
      'username'=>'客户账号',
      'opening_plan_code'=>'开户套餐',
      'group_id'=>'客户分组 ID',
      'device_limit'=>'电脑授权名额',
      'mobile_limit'=>'安卓手机名额',
      'license_until'=>'授权截止时间',
      'entitlements'=>'平台与扩展权限',
      'enabled'=>'账号状态',
      'ai_enabled'=>'AI 功能',
      'allow_client_ai_key'=>'客户端自带 Key 权限',
      'ai_daily_limit'=>'AI 每日请求额度'
    ];
}
/**
 * Read a consistent, normalized snapshot of customers while caller holds
 * customer row locks inside an authorization-writing transaction.
 */
function phonehub_account_history_snapshots(array $ids): array {
    $ids=array_values(array_unique(array_filter(array_map('intval',$ids),static fn(int $id)=>$id>0)));
    $snapshots=[];
    foreach (array_chunk($ids,200) as $part) {
        $slots=implode(',',array_fill(0,count($part),'?'));
        $rows=sql('SELECT u.id,u.username,u.enabled,u.device_limit,u.license_until,u.entitlements,
                u.ai_enabled,u.allow_client_ai_key,u.ai_daily_limit,
                m.opening_plan_code,m.group_id,m.mobile_limit,m.notes
            FROM phonehub_users u LEFT JOIN phonehub_user_meta m ON m.user_id=u.id
            WHERE u.id IN ('.$slots.') ORDER BY u.id',$part)->fetchAll();
        foreach($rows as $row) {
            $entitlements=json_decode((string)$row['entitlements'],true);
            $entitlements=array_values(array_unique(array_filter(is_array($entitlements)?$entitlements:[],
                static fn($value)=>is_string($value))));
            sort($entitlements,SORT_STRING);
            $snapshots[(int)$row['id']]=[
              'username'=>(string)$row['username'],
              'opening_plan_code'=>$row['opening_plan_code']??null,
              'group_id'=>$row['group_id']===null?null:(int)$row['group_id'],
              'device_limit'=>(int)$row['device_limit'],
              'mobile_limit'=>(int)($row['mobile_limit']??0),
              'license_until'=>$row['license_until']??null,
              'entitlements'=>$entitlements,
              'enabled'=>(int)$row['enabled'],
              'ai_enabled'=>(int)$row['ai_enabled'],
              'allow_client_ai_key'=>(int)$row['allow_client_ai_key'],
              'ai_daily_limit'=>(int)$row['ai_daily_limit'],
              'notes'=>(string)($row['notes']??'')
            ];
        }
    }
    return $snapshots;
}
function phonehub_account_history_record(int $userId,string $source,array $before,array $after): bool {
    if (!db()->inTransaction())
        throw new RuntimeException('授权变更明细必须与授权更新在同一数据库事务内');
    if ($userId<1 || !in_array($source,['create','update','group_bulk','password_reset'],true))
        throw new RuntimeException('授权变更明细参数无效');
    $changes=[];
    if ($source!=='password_reset') {
        foreach (phonehub_account_history_fields() as $field=>$label) {
            $from=$before[$field]??null;
            $to=$after[$field]??null;
            if ($source==='create' && $to===null) continue;
            if ($source==='create' || $from!==$to)
                $changes[$field]=['before'=>$from,'after'=>$to];
        }
        // Mark that notes changed without ever storing their sensitive text.
        if ((string)($before['notes']??'')!==(string)($after['notes']??''))
            $changes['notes']=['redacted'=>true];
        if (!$changes) return false;
    }
    // A reset has no field-level values. Persist an empty JSON object rather
    // than an array to preserve the structured-diff schema.
    $encoded=$source==='password_reset'?'{}':
        json_encode($changes,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
    if (strlen($encoded)>16384) throw new RuntimeException('授权变更内容异常，请联系管理员');
    $actorId=admin_id();
    if ($actorId<1) throw new RuntimeException('授权变更缺少管理员身份');
    static $actors=[];
    if (!isset($actors[$actorId])) {
        $actors[$actorId]=(string)sql('SELECT username FROM phonehub_admins WHERE id=?',[$actorId])->fetchColumn();
        if ($actors[$actorId]==='') throw new RuntimeException('管理员账号不存在');
    }
    sql('INSERT INTO phonehub_account_change_events
        (user_id,actor_id,actor_name,source,changes_json,created_at)
        VALUES(?,?,?,?,?,UTC_TIMESTAMP())',
        [$userId,$actorId,$actors[$actorId],$source,$encoded]);
    return true;
}
function phonehub_account_history_value(string $field,mixed $value): string {
    if ($value===null) return $field==='license_until'?'永久':'—';
    if ($field==='license_until')return utc_to_cn((string)$value);
    if ($field==='group_id')return '分组 #'.(int)$value;
    if ($field==='entitlements') {
        if (!is_array($value) || !$value)return '无';
        $labels=['douyin'=>'抖音','xiaohongshu'=>'小红书','mcp'=>'MCP',
            'mcp-codex'=>'Codex MCP','mcp-harness'=>'DeepSeek Harness MCP',
            'skill'=>'Skill'];
        return implode('、',array_map(static fn($entry)=>$labels[(string)$entry]??(string)$entry,$value));
    }
    if (in_array($field,['enabled','ai_enabled','allow_client_ai_key'],true))
        return (int)$value===1?'开启':'关闭';
    if ($field==='opening_plan_code')
        return $value===''?'历史套餐（未指定）':(string)$value;
    return (string)$value;
}
function json_response(array $data, int $status=200): never {
    http_response_code($status); header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); exit;
}
function utc_to_cn(?string $utc): string {
    if (!$utc) return '永久';
    return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('Asia/Shanghai'))->format('Y-m-d H:i');
}
function input_to_utc(string $local): ?string {
    if ($local === '') return null;
    foreach (['Y-m-d\TH:i:s','Y-m-d\TH:i'] as $format) {
        $t = DateTimeImmutable::createFromFormat('!'.$format, $local, new DateTimeZone('Asia/Shanghai'));
        if ($t && $t->format($format) === $local) return $t->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
    throw new RuntimeException('授权截止时间格式错误');
}
function utc_to_input(?string $utc): string {
    if (!$utc) return '';
    return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone('Asia/Shanghai'))->format('Y-m-d\TH:i:s');
}
function validate_user(string $name): void {
    if (!preg_match('/^[A-Za-z0-9_-]{3,64}$/D', $name)) throw new RuntimeException('账号名需为 3–64 位字母、数字、下划线或短横线');
}
function password_hash_safe(string $password): string {
    if (strlen($password) < 9 || strlen($password) > 128 || str_contains($password,chr(0)))
        throw new RuntimeException('密码长度必须为 9–128 字节，不能包含空字符');
    // Preserve hashing strength; bcrypt must never silently truncate a password.
    $argon2id=in_array('argon2id',password_algos(),true);
    if (!$argon2id && strlen($password)>72)
        throw new RuntimeException('当前服务器不支持超过 72 字节的密码');
    $algorithm=$argon2id?PASSWORD_ARGON2ID:PASSWORD_DEFAULT;
    $hash=password_hash($password,$algorithm);
    if (!is_string($hash) || $hash==='') throw new RuntimeException('服务器密码哈希功能不可用，请检查 PHP password 扩展');
    return $hash;
}
function app_version(): string {
    $data = json_decode((string)file_get_contents(APP_ROOT.'/version.json'), true);
    return (string)($data['version'] ?? '0.0.0');
}

/** Historical lookup never grants access to deleted accounts. */
function phonehub_history_customer(int $id): ?array {
    $row=sql('SELECT id,username,0 AS deleted FROM phonehub_users WHERE id=?',[$id])->fetch();
    if ($row) return $row;
    $row=sql('SELECT user_id AS id,username,1 AS deleted FROM phonehub_deleted_customers WHERE user_id=?',[$id])->fetch();
    if ($row) return $row;
    if (sql('SELECT id FROM phonehub_account_change_events WHERE user_id=? LIMIT 1',[$id])->fetch())
        return ['id'=>$id,'username'=>'历史客户 #'.$id,'deleted'=>1];
    return null;
}
