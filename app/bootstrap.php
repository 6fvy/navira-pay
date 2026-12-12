<?php
declare(strict_types=1);

function np_load_env(string $file): void {
    if (!is_file($file) || !is_readable($file)) return;
    foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) continue;
        [$key, $value] = explode('=', $line, 2);
        $key = trim($key); $value = trim($value);
        if ($value !== '' && (($value[0] === '"' && substr($value, -1) === '"') || ($value[0] === "'" && substr($value, -1) === "'"))) $value = substr($value, 1, -1);
        if (getenv($key) === false) putenv($key . '=' . $value);
    }
}
np_load_env(dirname(__DIR__) . '/.env');
date_default_timezone_set(getenv('APP_TIMEZONE') ?: 'Asia/Tehran');
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
session_name('navirapay_admin');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>(getenv('SESSION_SECURE_COOKIE') === '1' || $isHttps),'httponly'=>true,'samesite'=>'Strict']);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

function np_env(string $key, string $default=''): string { return (string)(getenv($key) !== false ? getenv($key) : $default); }
function np_db(): PDO {
    static $pdo = null; if ($pdo instanceof PDO) return $pdo;
    $dsn = 'mysql:host='.np_env('DB_HOST','127.0.0.1').';port='.np_env('DB_PORT','3306').';dbname='.np_env('DB_NAME').';charset='.np_env('DB_CHARSET','utf8mb4');
    $pdo = new PDO($dsn, np_env('DB_USER'), np_env('DB_PASS'), [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
    return $pdo;
}
function np_setting(string $name, string $default=''): string {
    $q=np_db()->prepare('SELECT ValuePay FROM PaySetting WHERE NamePay=? LIMIT 1'); $q->execute([$name]); $v=$q->fetchColumn(); return $v===false?$default:(string)$v;
}
function np_setting_write(string $name, string $value): void {
    $q=np_db()->prepare('INSERT INTO PaySetting (NamePay,ValuePay) VALUES (?,?) ON DUPLICATE KEY UPDATE ValuePay=VALUES(ValuePay)'); $q->execute([$name,$value]);
}
function np_encrypt(string $plain): string {
    $raw=base64_decode(np_env('NAVIRAPAY_ENCRYPTION_KEY'),true); if ($raw===false || strlen($raw)!==32) throw new RuntimeException('کلید رمزنگاری ۳۲ بایتی در تنظیمات سرور تعریف نشده است.');
    $nonce=random_bytes(12); $tag=''; $cipher=openssl_encrypt($plain,'aes-256-gcm',$raw,OPENSSL_RAW_DATA,$nonce,$tag,'navirapay-provider-key-v1');
    if ($cipher===false) throw new RuntimeException('رمزنگاری کلید سرویس ناموفق بود.');
    return 'enc:v1:'.base64_encode($nonce.$tag.$cipher);
}
function np_decrypt(string $value): string {
    if (strpos($value,'enc:v1:')!==0) return $value;
    $raw=base64_decode(np_env('NAVIRAPAY_ENCRYPTION_KEY'),true); $packed=base64_decode(substr($value,7),true);
    if ($raw===false || strlen($raw)!==32 || $packed===false || strlen($packed)<29) return '';
    $plain=openssl_decrypt(substr($packed,28),'aes-256-gcm',$raw,OPENSSL_RAW_DATA,substr($packed,0,12),substr($packed,12,16),'navirapay-provider-key-v1'); return $plain===false?'':$plain;
}
function np_key_configured(string $setting): bool { return trim(np_decrypt(np_setting($setting)))!==''; }
function np_csrf(): string { if (empty($_SESSION['_csrf'])) $_SESSION['_csrf']=bin2hex(random_bytes(32)); return $_SESSION['_csrf']; }
function np_verify_csrf(): void { if (!hash_equals(np_csrf(),(string)($_POST['_csrf']??''))) { http_response_code(419); exit('درخواست منقضی شده است. صفحه را تازه‌سازی کنید.'); } }
function np_e($v): string { return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8'); }
function np_redirect(string $to): never { header('Location: '.$to); exit; }
function np_flash(string $type,string $message): void { $_SESSION['_flash']=['type'=>$type,'message'=>$message]; }
function np_take_flash(): ?array { $f=$_SESSION['_flash']??null; unset($_SESSION['_flash']); return $f; }
function np_logged_in(): bool { return !empty($_SESSION['np_admin']); }
function np_require_auth(): void { if (!np_logged_in()) np_redirect('?page=login'); }
function np_login_rate_file(): string {
    return rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'np-login-' . hash('sha256', (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown')) . '.json';
}
function np_login_rate_state(): array {
    $file=np_login_rate_file();
    if (!is_file($file)) return [];
    $data=json_decode((string)@file_get_contents($file),true);
    return is_array($data)?$data:[];
}
function np_login_allowed(): bool {
    $state=np_login_rate_state(); $now=time();
    $attempts=array_values(array_filter($state['attempts']??[],static fn($t)=>is_int($t)&&$t>$now-900));
    return count($attempts)<8 && (int)($state['blocked_until']??0)<=$now;
}
function np_login_record(bool $success): void {
    $file=np_login_rate_file(); $fp=@fopen($file,'c+'); if (!$fp) return; @chmod($file,0600);
    try {
        if (!flock($fp,LOCK_EX)) return;
        $raw=stream_get_contents($fp); $state=json_decode($raw?:'{}',true); if (!is_array($state)) $state=[];
        $now=time(); $attempts=array_values(array_filter($state['attempts']??[],static fn($t)=>is_int($t)&&$t>$now-900));
        if ($success) { $attempts=[]; $blocked=0; }
        else { $attempts[]=$now; $blocked=count($attempts)>=8?$now+900:0; }
        ftruncate($fp,0); rewind($fp); fwrite($fp,json_encode(['attempts'=>$attempts,'blocked_until'=>$blocked??(int)($state['blocked_until']??0)])); fflush($fp);
        flock($fp,LOCK_UN);
    } finally { fclose($fp); }
}
function np_login(string $username,string $password): bool {
    $expected=np_env('ADMIN_PASSWORD_HASH'); $user=np_env('ADMIN_USERNAME','admin');
    return $expected!=='' && hash_equals($user,$username) && password_verify($password,$expected);
}
function np_mask_key(string $value): string { $v=np_decrypt($value); if ($v==='') return ''; return str_repeat('•',max(8,min(18,strlen($v)-4))).substr($v,-4); }
function np_log(string $event,string $detail=''): void { $safe=preg_replace('/(key|token|password)\s*[:=]\s*[^\s,;]+/i','$1=[redacted]',$detail); error_log('[NaviraPayAdmin] '.$event.' '.substr($safe,0,240)); }
