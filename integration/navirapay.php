<?php
/**
 * Navira Pay (ناویرا پی) — TON (Gram) automatic + TRON (TRX) automatic
 * (unique exact amount via TronGrid) with manual hash fallback.
 * ======================================================================
 * Additive module: all logic lives here; index.php only dispatches to
 * navirapayDispatch(), keyboard.php only adds one button, admin.php only
 * adds two finance-menu rows. Crediting goes through the bot's existing
 * DirectPayment() balance-charge path (Payment_report row, id_invoice
 * "0|0" so it always credits balance and never creates a service).
 *
 * SECURITY: verification uses ONLY the public wallet address (plus an
 * optional Toncenter API key the admin enters in the panel). There is
 * deliberately NO seed-phrase / mnemonic field anywhere in this module.
 * Wallet addresses are never hardcoded; a method stays inactive until
 * the admin configures a valid wallet and switches it on.
 *
 * Money math: crypto amounts are integer unit strings (nanotons / sun),
 * conversion to toman floors. No float money math.
 */

// ---------------------------------------------------------------------
// Settings / storage
// ---------------------------------------------------------------------

function navirapayDefaults()
{
    return [
        'navirapay_ton_status' => 'off',
        'navirapay_trx_status' => 'off',
        'navirapay_ton_wallet' => '',
        'navirapay_trx_wallet' => '',
        'navirapay_ton_min' => '0.1',
        'navirapay_ton_max' => '1000',
        'navirapay_trx_min' => '3',
        'navirapay_trx_max' => '100000',
        'navirapay_ton_tutorial' => '',
        'navirapay_trx_tutorial' => '',
        'navirapay_expiry_min' => '60',
        'navirapay_cooldown_sec' => '30',
        'navirapay_toncenter_key' => '',
        'navirapay_spread_percent' => '0',
        'navirapay_price_cache' => '',
        'navirapay_tpl_menu' => '',
        'navirapay_tpl_ton' => '',
        'navirapay_tpl_trx' => '',
        'navirapay_tpl_trxauto' => '',
        // v5: TRX automatic (unique exact amount). Auto defaults ON but is
        // only offered once a TronGrid API key + valid wallet are set;
        // until then the manual hash flow below keeps working.
        'navirapay_trx_auto_status' => 'on',
        'navirapay_trx_manual_status' => 'on',
        'navirapay_trongrid_key' => '',
        'navirapay_trx_auto_expiry_min' => '30',
    ];
}

function navirapaySetting($name)
{
    $defaults = navirapayDefaults();
    $value = getPaySettingValue($name, $defaults[$name] ?? '');
    $value = $value === null ? ($defaults[$name] ?? '') : (string) $value;
    // v1 web panel encrypts provider credentials at rest. Decrypt only
    // these two settings when the installation key is configured.
    if (in_array($name, ['navirapay_toncenter_key', 'navirapay_trongrid_key'], true)
        && strpos($value, 'enc:v1:') === 0) {
        $master = getenv('NAVIRAPAY_ENCRYPTION_KEY') ?: '';
        $rawKey = base64_decode($master, true);
        $packed = base64_decode(substr($value, 7), true);
        if ($rawKey !== false && strlen($rawKey) === 32 && $packed !== false && strlen($packed) > 28) {
            $nonce = substr($packed, 0, 12);
            $tag = substr($packed, 12, 16);
            $cipher = substr($packed, 28);
            $plain = openssl_decrypt($cipher, 'aes-256-gcm', $rawKey, OPENSSL_RAW_DATA, $nonce, $tag, 'navirapay-provider-key-v1');
            if ($plain !== false) return $plain;
        }
        return '';
    }
    return (string) $value;
}

function navirapaySetSetting($name, $value)
{
    global $pdo;
    navirapayEnsureSetup();
    try {
        $stmt = $pdo->prepare("INSERT INTO PaySetting (NamePay, ValuePay) VALUES (?, ?) ON DUPLICATE KEY UPDATE ValuePay = VALUES(ValuePay)");
        $stmt->execute([$name, (string) $value]);
    } catch (Throwable $e) {
        // SQLite (tests) / older MySQL fallback
        $upd = $pdo->prepare("UPDATE PaySetting SET ValuePay = ? WHERE NamePay = ?");
        $upd->execute([(string) $value, $name]);
        if ($upd->rowCount() === 0) {
            $ins = $pdo->prepare("INSERT INTO PaySetting (NamePay, ValuePay) VALUES (?, ?)");
            $ins->execute([$name, (string) $value]);
        }
    }
    if (function_exists('clearSelectCache')) {
        clearSelectCache('PaySetting');
    }
}

function navirapayEnsureSetup()
{
    global $pdo;
    static $done = false;
    if ($done || !isset($pdo) || !$pdo) {
        return;
    }
    $done = true;
    try {
        $pdo->exec("CREATE TABLE IF NOT EXISTS navirapay_payments (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            id_order VARCHAR(64) NOT NULL,
            method VARCHAR(8) NOT NULL,
            id_user BIGINT NOT NULL DEFAULT 0,
            validation_hash VARCHAR(64) NULL,
            tx_hash VARCHAR(191) NULL,
            tx_lt VARCHAR(32) NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'pending',
            crypto_amount VARCHAR(64) NULL,
            manual_amount VARCHAR(64) NULL,
            rate_toman BIGINT NULL,
            amount_toman BIGINT NULL,
            wallet VARCHAR(128) NOT NULL DEFAULT '',
            attempts INT NOT NULL DEFAULT 0,
            last_check_at BIGINT NULL,
            manual TINYINT NOT NULL DEFAULT 0,
            admin_id BIGINT NULL,
            note VARCHAR(500) NULL,
            manual_msg_chat VARCHAR(64) NULL,
            manual_msg_id BIGINT NULL,
            alerted_at BIGINT NULL,
            api_failures INT NOT NULL DEFAULT 0,
            tracking_code VARCHAR(32) NULL,
            exact_amount VARCHAR(64) NULL,
            requested_toman BIGINT NULL,
            created_at BIGINT NOT NULL DEFAULT 0,
            expires_at BIGINT NOT NULL DEFAULT 0,
            paid_at BIGINT NULL,
            updated_at BIGINT NOT NULL DEFAULT 0,
            PRIMARY KEY (id),
            UNIQUE KEY uq_navirapay_order (id_order),
            UNIQUE KEY uq_navirapay_vhash (validation_hash),
            UNIQUE KEY uq_navirapay_txhash (tx_hash),
            KEY idx_navirapay_status (status),
            KEY idx_navirapay_user (id_user),
            KEY idx_navirapay_exact (exact_amount),
            KEY idx_navirapay_tracking (tracking_code)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        $stmt = $pdo->prepare("INSERT IGNORE INTO PaySetting (NamePay, ValuePay) VALUES (?, ?)");
        foreach (navirapayDefaults() as $name => $value) {
            $stmt->execute([$name, $value]);
        }
        // Manual-review forum topic row (idreport filled when topic is created/set).
        try {
            $pdo->exec("INSERT IGNORE INTO topicid (idreport, report) VALUES ('0', 'navirapay')");
        } catch (Throwable $e) {
            // topicid table may not exist on a fresh install yet; not fatal.
        }
    } catch (Throwable $e) {
        error_log('NaviraPay setup failed: ' . $e->getMessage());
    }
    // v2 columns on pre-existing tables (idempotent; duplicate-column
    // errors are expected and ignored). Separate try so a failed CREATE
    // (e.g. SQLite in tests) never blocks the migration.
    foreach (['alerted_at BIGINT NULL', 'api_failures INT NOT NULL DEFAULT 0',
        'tracking_code VARCHAR(32) NULL', 'exact_amount VARCHAR(64) NULL',
        'requested_toman BIGINT NULL'] as $colDef) {
        try {
            $pdo->exec("ALTER TABLE navirapay_payments ADD COLUMN " . $colDef);
        } catch (Throwable $e) {
            // column already exists
        }
    }
    // v5: tracking code mirrors the order id (np + 16 hex) for old rows.
    try {
        $pdo->exec("UPDATE navirapay_payments SET tracking_code = id_order
            WHERE tracking_code IS NULL OR tracking_code = ''");
    } catch (Throwable $e) {
        // column may not exist yet on a partially-migrated install
    }
}

// ---------------------------------------------------------------------
// Pure helpers: numbers (integer-string math, no floats for money)
// ---------------------------------------------------------------------

function navirapayNormalizeDigits($s)
{
    $s = (string) $s;
    $fa = ['۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹'];
    $ar = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
    $s = str_replace($fa, range(0, 9), $s);
    $s = str_replace($ar, range(0, 9), $s);
    return str_replace(['٫', '،', '٬'], ['.', ',', ','], $s);
}

/** "0.1" with 9 decimals -> "100000000". Returns null on invalid input. */
function navirapayDecimalToUnits($value, $decimals)
{
    $value = trim(navirapayNormalizeDigits($value));
    $value = str_replace(',', '', $value);
    if (!preg_match('/^(\d{1,15})(?:\.(\d{1,' . intval($decimals) . '}))?$/', $value, $m)) {
        return null;
    }
    $int = ltrim($m[1], '0');
    $frac = str_pad($m[2] ?? '', $decimals, '0');
    $units = ltrim($int . $frac, '0');
    return $units === '' ? '0' : $units;
}

/** "100000000" with 9 decimals -> "0.1" */
function navirapayUnitsToDecimal($units, $decimals)
{
    $units = ltrim((string) $units, '0');
    if ($units === '') {
        return '0';
    }
    if (strlen($units) <= $decimals) {
        $units = str_pad($units, $decimals + 1, '0', STR_PAD_LEFT);
    }
    $int = substr($units, 0, strlen($units) - $decimals);
    $frac = rtrim(substr($units, -$decimals), '0');
    return $frac === '' ? $int : $int . '.' . $frac;
}

/** Compare two non-negative integer strings: -1 / 0 / 1. */
function navirapayCmpIntStr($a, $b)
{
    $a = ltrim((string) $a, '0');
    $b = ltrim((string) $b, '0');
    if (strlen($a) !== strlen($b)) {
        return strlen($a) < strlen($b) ? -1 : 1;
    }
    if ($a === $b) {
        return 0;
    }
    return strcmp($a, $b) < 0 ? -1 : 1;
}

/**
 * floor(units * rate / 10^decimals) with exact string arithmetic.
 * $units: integer string (nano/sun), $rate: int toman per whole coin.
 * Returns int toman (capped well inside PHP int range by settings).
 */
function navirapayUnitsToToman($units, $rateToman, $decimals)
{
    $units = ltrim((string) $units, '0');
    $rateToman = intval($rateToman);
    if ($units === '' || $rateToman <= 0) {
        return 0;
    }
    // multiply integer string by int
    $carry = 0;
    $out = '';
    for ($i = strlen($units) - 1; $i >= 0; $i--) {
        $prod = intval($units[$i]) * $rateToman + $carry;
        $out = ($prod % 10) . $out;
        $carry = intdiv($prod, 10);
    }
    while ($carry > 0) {
        $out = ($carry % 10) . $out;
        $carry = intdiv($carry, 10);
    }
    // divide by 10^decimals (floor)
    if (strlen($out) <= $decimals) {
        return 0;
    }
    $toman = substr($out, 0, strlen($out) - $decimals);
    return intval($toman);
}

function navirapayCooldownRemaining($lastCheckAt, $cooldownSec, $now)
{
    if (!$lastCheckAt) {
        return 0;
    }
    $remaining = intval($lastCheckAt) + intval($cooldownSec) - intval($now);
    return $remaining > 0 ? $remaining : 0;
}

/** Cryptographically random URL-safe validation hash, e.g. 20 chars. */
function navirapayGenerateHash($length = 20)
{
    $alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    $out = '';
    while (strlen($out) < $length) {
        $bytes = random_bytes($length);
        for ($i = 0; $i < strlen($bytes) && strlen($out) < $length; $i++) {
            $b = ord($bytes[$i]);
            if ($b < 248) { // rejection sampling: 248 = 62*4, avoids modulo bias
                $out .= $alphabet[$b % 62];
            }
        }
    }
    return $out;
}

// ---------------------------------------------------------------------
// Pure helpers: TON address parsing / validation (friendly + raw, CRC16)
// ---------------------------------------------------------------------

function navirapayCrc16($data)
{
    $crc = 0;
    $len = strlen($data);
    for ($i = 0; $i < $len; $i++) {
        $crc ^= ord($data[$i]) << 8;
        for ($j = 0; $j < 8; $j++) {
            $crc = ($crc & 0x8000) ? (($crc << 1) ^ 0x1021) : ($crc << 1);
            $crc &= 0xFFFF;
        }
    }
    return $crc;
}

/**
 * Parse a TON address in friendly (EQ.../UQ..., 48 chars) or raw
 * ("0:HEX" / "-1:HEX") form. Returns
 * ['raw' => '0:HEXUPPER', 'workchain' => int, 'bounceable' => bool,
 *  'testnet' => bool] or null when invalid (incl. bad CRC).
 */
function navirapayTonParseAddress($address)
{
    $address = trim((string) $address);
    if (preg_match('/^(-1|0):([0-9a-fA-F]{64})$/', $address, $m)) {
        return [
            'raw' => $m[1] . ':' . strtoupper($m[2]),
            'workchain' => intval($m[1]),
            'bounceable' => true,
            'testnet' => false,
        ];
    }
    if (!preg_match('/^[A-Za-z0-9_\-]{48}$/', $address)) {
        return null;
    }
    $bin = base64_decode(strtr($address, '-_', '+/'), true);
    if ($bin === false || strlen($bin) !== 36) {
        return null;
    }
    $tag = ord($bin[0]);
    $testnet = (bool) ($tag & 0x80);
    $tagBase = $tag & 0x7F;
    if ($tagBase !== 0x11 && $tagBase !== 0x51) {
        return null;
    }
    $crcStored = (ord($bin[34]) << 8) | ord($bin[35]);
    if (navirapayCrc16(substr($bin, 0, 34)) !== $crcStored) {
        return null;
    }
    $workchain = ord($bin[1]);
    if ($workchain > 127) {
        $workchain -= 256;
    }
    if ($workchain !== 0 && $workchain !== -1) {
        return null;
    }
    return [
        'raw' => $workchain . ':' . strtoupper(bin2hex(substr($bin, 2, 32))),
        'workchain' => $workchain,
        'bounceable' => $tagBase === 0x11,
        'testnet' => $testnet,
    ];
}

/** Raw "0:HEX" -> friendly address (bounceable EQ... or non-bounceable UQ...). */
function navirapayTonFriendly($raw, $bounceable = true)
{
    $parsed = navirapayTonParseAddress($raw);
    if (!$parsed) {
        return null;
    }
    $parts = explode(':', $parsed['raw']);
    $payload = chr($bounceable ? 0x11 : 0x51) . chr($parsed['workchain'] & 0xFF) . hex2bin($parts[1]);
    $crc = navirapayCrc16($payload);
    $payload .= chr(($crc >> 8) & 0xFF) . chr($crc & 0xFF);
    return rtrim(strtr(base64_encode($payload), '+/', '-_'), '=');
}

function navirapayTonAddressValid($address)
{
    $parsed = navirapayTonParseAddress($address);
    return $parsed !== null && !$parsed['testnet'] && $parsed['workchain'] === 0;
}

// ---------------------------------------------------------------------
// Pure helpers: TRON address (base58check) + tx hash
// ---------------------------------------------------------------------

function navirapayBase58Decode($s)
{
    $alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    $map = array_flip(str_split($alphabet));
    $bytes = [0];
    $len = strlen($s);
    for ($i = 0; $i < $len; $i++) {
        if (!isset($map[$s[$i]])) {
            return null;
        }
        $carry = $map[$s[$i]];
        for ($j = 0; $j < count($bytes); $j++) {
            $carry += $bytes[$j] * 58;
            $bytes[$j] = $carry & 0xFF;
            $carry >>= 8;
        }
        while ($carry > 0) {
            $bytes[] = $carry & 0xFF;
            $carry >>= 8;
        }
    }
    $leading = 0;
    while ($leading < $len && $s[$leading] === '1') {
        $leading++;
    }
    $out = str_repeat("\x00", $leading);
    for ($i = count($bytes) - 1; $i >= 0; $i--) {
        $out .= chr($bytes[$i]);
    }
    return $out;
}

function navirapayTronAddressValid($address)
{
    $address = trim((string) $address);
    if (!preg_match('/^T[1-9A-HJ-NP-Za-km-z]{33}$/', $address)) {
        return false;
    }
    $bin = navirapayBase58Decode($address);
    if ($bin === null || strlen($bin) !== 25 || ord($bin[0]) !== 0x41) {
        return false;
    }
    $payload = substr($bin, 0, 21);
    $checksum = substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);
    return hash_equals($checksum, substr($bin, 21, 4));
}


/** Base58check TRON address (T...) -> lowercase hex form (41...), or null. */
function navirapayTronHexAddress($address)
{
    if (!navirapayTronAddressValid($address)) {
        return null;
    }
    $bin = navirapayBase58Decode(trim((string) $address));
    return strtolower(bin2hex(substr($bin, 0, 21)));
}

/** Hex TRON address (41..., optional 0x) -> base58check (T...), or null. */
function navirapayTronBase58Address($hex)
{
    $hex = strtolower(trim((string) $hex));
    if (strpos($hex, '0x') === 0) {
        $hex = substr($hex, 2);
    }
    if (!preg_match('/^41[0-9a-f]{40}$/', $hex)) {
        return null;
    }
    $payload = hex2bin($hex);
    $checksum = substr(hash('sha256', hash('sha256', $payload, true), true), 0, 4);
    $bin = $payload . $checksum;
    $alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    // base256 -> base58, leading zero bytes become leading '1's.
    $digits = [0];
    for ($i = 0; $i < strlen($bin); $i++) {
        $carry = ord($bin[$i]);
        for ($j = 0; $j < count($digits); $j++) {
            $carry += $digits[$j] << 8;
            $digits[$j] = $carry % 58;
            $carry = intdiv($carry, 58);
        }
        while ($carry > 0) {
            $digits[] = $carry % 58;
            $carry = intdiv($carry, 58);
        }
    }
    $out = '';
    for ($i = 0; $i < strlen($bin) && $bin[$i] === "\x00"; $i++) {
        $out .= '1';
    }
    for ($i = count($digits) - 1; $i >= 0; $i--) {
        $out .= $alphabet[$digits[$i]];
    }
    return $out;
}

/** Sun integer string -> TRX with EXACTLY 6 decimals, e.g. "12345801" -> "12.345801". */
function navirapayFormatSun6($sun)
{
    $sun = ltrim((string) $sun, '0');
    if ($sun === '') {
        return '0.000000';
    }
    $sun = str_pad($sun, 7, '0', STR_PAD_LEFT);
    return substr($sun, 0, -6) . '.' . substr($sun, -6);
}

/** Multiply a non-negative integer string by a small int; returns string. */
function navirapayMulIntStrByInt($units, $mul)
{
    $units = ltrim((string) $units, '0');
    $mul = intval($mul);
    if ($units === '' || $mul === 0) {
        return '0';
    }
    $carry = 0;
    $out = '';
    for ($i = strlen($units) - 1; $i >= 0; $i--) {
        $prod = intval($units[$i]) * $mul + $carry;
        $out = ($prod % 10) . $out;
        $carry = intdiv($prod, 10);
    }
    while ($carry > 0) {
        $out = ($carry % 10) . $out;
        $carry = intdiv($carry, 10);
    }
    return $out;
}

/**
 * ceil(toman * 1_000_000 / rateTomanPerTrx) in sun, exact integer math.
 * Returns integer string, or null on invalid input.
 */
function navirapayTomanToSunCeil($toman, $rateToman)
{
    $toman = intval($toman);
    $rateToman = intval($rateToman);
    if ($toman <= 0 || $rateToman <= 0) {
        return null;
    }
    $numerator = navirapayMulIntStrByInt((string) $toman, 1000000);
    // long division of integer string by int
    $quotient = '';
    $remainder = 0;
    for ($i = 0; $i < strlen($numerator); $i++) {
        $cur = $remainder * 10 + intval($numerator[$i]);
        $q = intdiv($cur, $rateToman);
        $remainder = $cur - $q * $rateToman;
        if ($quotient !== '' || $q > 0) {
            $quotient .= $q;
        }
    }
    if ($quotient === '') {
        $quotient = '0';
    }
    if ($remainder > 0) {
        $quotient = navirapayAddIntStr($quotient, '1');
    }
    return $quotient;
}

/**
 * Is $amountSun a rounded form of $exactSun (rounded/truncated to
 * 0..5 decimal places)? Captures "user rounded the exact amount"
 * without attaching unrelated deposits to an invoice.
 */
function navirapayIsRoundedForm($exactSun, $amountSun)
{
    $exact = intval($exactSun);
    $amount = intval($amountSun);
    if ($exact <= 0 || $amount <= 0 || $exact === $amount) {
        return false;
    }
    for ($decimals = 0; $decimals <= 5; $decimals++) {
        $unit = 1;
        for ($i = 0; $i < 6 - $decimals; $i++) {
            $unit *= 10;
        }
        $truncated = intdiv($exact, $unit) * $unit;
        $rounded = intdiv($exact + intdiv($unit, 2), $unit) * $unit;
        if ($amount === $truncated || $amount === $rounded) {
            return true;
        }
    }
    return false;
}

/**
 * Near-amount candidate rule for manual escalation: the amount is a
 * rounded form of the exact amount, or within 0.01 TRX (10000 sun) of
 * it (tiny fee deduction). Anything else is treated as unrelated.
 */
function navirapayTrxNearAmount($exactSun, $amountSun)
{
    if ((string) $exactSun === (string) $amountSun) {
        return false;
    }
    if (navirapayIsRoundedForm($exactSun, $amountSun)) {
        return true;
    }
    $diff = abs(intval($exactSun) - intval($amountSun));
    return $diff > 0 && $diff <= 10000;
}

/** Tracking code shown to user/admin: np + 16 lowercase hex (the order id). */
function navirapayTrackingCode(array $row)
{
    $code = trim((string) ($row['tracking_code'] ?? ''));
    if ($code !== '') {
        return $code;
    }
    return (string) ($row['id_order'] ?? '');
}

/** Normalize a TRON tx hash (also extracts it from an explorer URL). */
function navirapayTrxHashNormalize($input)
{
    $input = trim((string) $input);
    if (preg_match('/\b([0-9a-fA-F]{64})\b/', $input, $m)) {
        return strtolower($m[1]);
    }
    return null;
}

/** Extract a TON tx hash from raw text or a tonviewer/tonscan URL. */
function navirapayTonTxHashExtract($input)
{
    $input = trim((string) $input);
    if (preg_match('#(?:tonviewer\.com|tonscan\.org)/transaction/([A-Za-z0-9_\-+/=]{20,})#', $input, $m)) {
        return $m[1];
    }
    if (preg_match('/^[0-9a-fA-F]{64}$/', $input)) {
        return strtolower($input);
    }
    if (preg_match('/^[A-Za-z0-9+\/]{43}=$/', $input)) {
        return $input; // base64 tx hash as returned by Toncenter
    }
    return null;
}

// ---------------------------------------------------------------------
// Premium emoji slots + entity-safe message building (UTF-16 offsets)
// v2: designed texts (bold headings, expandable blockquote warnings,
// paragraph spacing) with real premium-emoji IDs as defaults. The IDs
// below are the bot's OWN existing custom emoji IDs (same set used by
// support_center.php scEmojiDefaults()); none are invented. Every slot
// stays changeable from the admin panel (send a premium emoji or type
// its numeric ID); clearing a slot falls back to the plain glyph.
// ---------------------------------------------------------------------

function navirapayEmojiSlots()
{
    return [
        'sparkle' => ['label' => 'عنوان متن', 'fallback' => "❇️"],
        'link' => ['label' => 'آدرس کیف پول', 'fallback' => "🖇"],
        'lock' => ['label' => 'هش اعتبارسنجی', 'fallback' => "🔐"],
        'satellite' => ['label' => 'شبکه تراکنش', 'fallback' => "📡"],
        'pointer' => ['label' => 'حداقل/حداکثر میزان شارژ', 'fallback' => "👈"],
        'time' => ['label' => 'مهلت پرداخت', 'fallback' => "⏳"],
        'alarm' => ['label' => 'هشدار کامنت', 'fallback' => "🚨"],
        'money' => ['label' => 'معادل موجودی', 'fallback' => "💸"],
        'gem' => ['label' => 'مبلغ رند / گرام', 'fallback' => "💎"],
        'up' => ['label' => 'ترون', 'fallback' => "🔺"],
        'warn' => ['label' => 'توجه', 'fallback' => "❗️"],
        'film' => ['label' => 'آموزش', 'fallback' => "🎞"],
        'check' => ['label' => 'دکمه بررسی / ثبت هش', 'fallback' => "🔍"],
        'receipt' => ['label' => 'رسید واریز', 'fallback' => "⭐"],
    ];
}

/** Default premium IDs per slot (bot's existing IDs; see header note). */
function navirapayDefaultEmojiIds()
{
    return [
        'sparkle' => '6332369420375040511',   // premium
        'link' => '6026265207108540629',      // wallet
        'lock' => '5471960722206366390',      // track
        'satellite' => '6069106664072553799', // quick/time
        'pointer' => '5226513232549664618',   // details
        'time' => '6069106664072553799',      // time
        'alarm' => '5257991477358763590',     // warn
        'money' => '6026160495805863139',     // add
        'gem' => '5199749070830197566',       // star/gift
        'up' => '6332398995519840476',        // up
        'warn' => '5257991477358763590',      // warn
        'film' => '5258461531464539536',      // faq
        'check' => '5116476703002068797',     // search
        'receipt' => '5258389041006518073',   // Wright's deposit-receipt emoji
    ];
}

/** slot => ['id' => custom_emoji_id|null, 'fallback' => char] */
function navirapayEmojiMap()
{
    $map = [];
    $defaults = navirapayDefaultEmojiIds();
    foreach (navirapayEmojiSlots() as $slot => $def) {
        $raw = getPaySettingValue('navirapay_emoji_' . $slot, '');
        $decoded = is_string($raw) && $raw !== '' ? json_decode($raw, true) : null;
        $id = $defaults[$slot] ?? null;
        $fallback = $def['fallback'];
        if (is_array($decoded)) {
            if (!empty($decoded['cleared'])) {
                $id = null;
            } elseif (!empty($decoded['id']) && ctype_digit((string) $decoded['id'])) {
                $id = (string) $decoded['id'];
            }
            if (!empty($decoded['fallback']) && is_string($decoded['fallback'])) {
                $fallback = $decoded['fallback'];
            }
        }
        $map[$slot] = ['id' => $id, 'fallback' => $fallback];
    }
    return $map;
}

function navirapayUtf16Len($s)
{
    return (int) (strlen(mb_convert_encoding((string) $s, 'UTF-16LE', 'UTF-8')) / 2);
}

/**
 * Build [text, entities] from segments. Segment forms:
 *   ['t' => 'plain']
 *   ['t' => '...', 'entity' => 'code']
 *   ['t' => '...', 'entities' => [['type'=>'bold'], ...]]
 *   ['t' => fallback, 'entity' => 'custom_emoji', 'id' => '123']
 *   ['t' => '...', 'entity' => 'text_link', 'url' => 'https://...']
 *   ['t' => '', 'open' => ['expandable_blockquote']]   range start
 *   ['t' => '...', 'close' => ['expandable_blockquote']] range end
 * Offsets/lengths are UTF-16 code units as Telegram requires.
 */
function navirapayBuildEntitiesText(array $segments)
{
    $text = '';
    $entities = [];
    $offset = 0;
    $openStack = []; // list of ['type'=>..., 'offset'=>...]
    foreach ($segments as $seg) {
        foreach ((array) ($seg['open'] ?? []) as $type) {
            $openStack[] = ['type' => $type, 'offset' => $offset];
        }
        $t = (string) ($seg['t'] ?? '');
        if ($t !== '') {
            $len = navirapayUtf16Len($t);
            $segEntities = [];
            if (!empty($seg['entity'])) {
                $e = ['type' => $seg['entity']];
                if ($seg['entity'] === 'custom_emoji') {
                    $e['id'] = (string) ($seg['id'] ?? '');
                }
                if ($seg['entity'] === 'text_link') {
                    $e['url'] = (string) ($seg['url'] ?? '');
                }
                $segEntities[] = $e;
            }
            foreach ((array) ($seg['entities'] ?? []) as $e) {
                $segEntities[] = $e;
            }
            foreach ($segEntities as $e) {
                $entity = ['type' => $e['type'], 'offset' => $offset, 'length' => $len];
                if ($e['type'] === 'custom_emoji') {
                    $entity['custom_emoji_id'] = (string) ($e['id'] ?? $e['custom_emoji_id'] ?? '');
                }
                if ($e['type'] === 'text_link') {
                    $entity['url'] = (string) ($e['url'] ?? '');
                }
                $entities[] = $entity;
            }
            $text .= $t;
            $offset += $len;
        }
        foreach ((array) ($seg['close'] ?? []) as $type) {
            for ($i = count($openStack) - 1; $i >= 0; $i--) {
                if ($openStack[$i]['type'] === $type) {
                    $start = $openStack[$i]['offset'];
                    array_splice($openStack, $i, 1);
                    if ($offset > $start) {
                        $entities[] = ['type' => $type, 'offset' => $start, 'length' => $offset - $start];
                    }
                    break;
                }
            }
        }
    }
    foreach ($openStack as $open) {
        if ($offset > $open['offset']) {
            $entities[] = ['type' => $open['type'], 'offset' => $open['offset'],
                'length' => $offset - $open['offset']];
        }
    }
    usort($entities, function ($a, $b) {
        return ($a['offset'] <=> $b['offset']) ?: ($b['length'] <=> $a['length']);
    });
    return [$text, $entities];
}

function navirapayEmojiSegment($slot, array $emojiMap)
{
    $e = $emojiMap[$slot] ?? ['id' => null, 'fallback' => ''];
    if (!empty($e['id'])) {
        return ['t' => $e['fallback'], 'entity' => 'custom_emoji', 'id' => $e['id']];
    }
    return ['t' => $e['fallback']];
}

/**
 * Substitute byte-spans in $text and adjust entity offsets (UTF-16).
 * Each span: [byteOffset, byteLength, replacement, extraEntity|null]
 * where extraEntity is e.g. ['type'=>'custom_emoji','custom_emoji_id'=>..]
 * applied to the replacement text. Entity rules: an entity fully
 * containing a span expands/shrinks with it; entities after a span
 * shift; an entity partially overlapping a span is dropped (never
 * corrupt offsets). Returns [newText, newEntities].
 */
function navirapaySubstituteSpans($text, array $entities, array $spans)
{
    if (!$spans) {
        return [$text, $entities];
    }
    usort($spans, function ($a, $b) { return $a[0] <=> $b[0]; });
    $spanInfo = [];
    foreach ($spans as $span) {
        $byteOff = intval($span[0]);
        $byteLen = intval($span[1]);
        $replacement = (string) $span[2];
        $uOff = navirapayUtf16Len(substr($text, 0, $byteOff));
        $uLen = navirapayUtf16Len(substr($text, $byteOff, $byteLen));
        $rLen = navirapayUtf16Len($replacement);
        $spanInfo[] = [
            'byte_off' => $byteOff, 'byte_len' => $byteLen,
            'u_off' => $uOff, 'u_end' => $uOff + $uLen,
            'delta' => $rLen - $uLen, 'r_len' => $rLen,
            'extra' => $span[3] ?? null,
        ];
    }
    $newText = $text;
    for ($i = count($spans) - 1; $i >= 0; $i--) {
        $newText = substr_replace($newText, (string) $spans[$i][2],
            intval($spans[$i][0]), intval($spans[$i][1]));
    }
    $newEntities = [];
    foreach ($entities as $entity) {
        $s = intval($entity['offset']);
        $e = $s + intval($entity['length']);
        $drop = false;
        $shiftS = 0;
        $shiftE = 0;
        foreach ($spanInfo as $sp) {
            if ($sp['u_end'] <= $s) {
                $shiftS += $sp['delta'];
                $shiftE += $sp['delta'];
            } elseif ($sp['u_off'] >= $e) {
                // span after entity: no change
            } elseif ($sp['u_off'] >= $s && $sp['u_end'] <= $e) {
                $shiftE += $sp['delta']; // contained: expand/shrink
            } else {
                $drop = true; // partial overlap
                break;
            }
        }
        if ($drop) {
            continue;
        }
        $entity['offset'] = $s + $shiftS;
        $entity['length'] = ($e + $shiftE) - ($s + $shiftS);
        if ($entity['length'] > 0) {
            $newEntities[] = $entity;
        }
    }
    $cumDelta = 0;
    foreach ($spanInfo as $sp) {
        if (!empty($sp['extra']) && $sp['r_len'] > 0) {
            $extra = $sp['extra'];
            $extra['offset'] = $sp['u_off'] + $cumDelta;
            $extra['length'] = $sp['r_len'];
            $newEntities[] = $extra;
        }
        $cumDelta += $sp['delta'];
    }
    usort($newEntities, function ($a, $b) {
        return ($a['offset'] <=> $b['offset']) ?: ($b['length'] <=> $a['length']);
    });
    return [$newText, $newEntities];
}

/**
 * Render a stored template ['text'=>..., 'entities'=>[...]] replacing
 * {placeholder} occurrences with $values. Unknown placeholders are
 * left as-is. Placeholder text inside entity urls is substituted too.
 * Trailing blank lines (e.g. empty {tutorial}) are trimmed.
 */
function navirapayRenderTemplate(array $tpl, array $values)
{
    $text = (string) ($tpl['text'] ?? '');
    $entities = is_array($tpl['entities'] ?? null) ? $tpl['entities'] : [];
    $spans = [];
    if (preg_match_all('/\{([a-z_]+)\}/', $text, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as $i => $whole) {
            $name = $m[1][$i][0];
            if (array_key_exists($name, $values)) {
                $spans[] = [$whole[1], strlen($whole[0]), (string) $values[$name], null];
            }
        }
    }
    list($text, $entities) = navirapaySubstituteSpans($text, $entities, $spans);
    foreach ($entities as &$entity) {
        if (($entity['type'] ?? '') === 'text_link' && !empty($entity['url'])) {
            foreach ($values as $k => $v) {
                $entity['url'] = str_replace('{' . $k . '}', (string) $v, $entity['url']);
            }
            if (!preg_match('#^https?://#i', $entity['url'])) {
                $entity['type'] = 'bold'; // broken link target: keep text, drop link
                unset($entity['url']);
            }
        }
    }
    unset($entity);
    $trimmed = rtrim($text);
    if ($trimmed !== $text) {
        $maxLen = navirapayUtf16Len($trimmed);
        $kept = [];
        foreach ($entities as $entity) {
            if ($entity['offset'] >= $maxLen) {
                continue;
            }
            if ($entity['offset'] + $entity['length'] > $maxLen) {
                $entity['length'] = $maxLen - $entity['offset'];
            }
            if ($entity['length'] > 0) {
                $kept[] = $entity;
            }
        }
        $entities = $kept;
        $text = $trimmed;
    }
    return [$text, $entities];
}

/** Placeholder metadata per template: name => Persian description. */
function navirapayTemplatePlaceholders($which)
{
    if ($which === 'ton') {
        return [
            'wallet' => 'آدرس کیف پول (اجباری)', 'hash' => 'هش اعتبارسنجی (اجباری)',
            'min' => 'حداقل گرام', 'max' => 'حداکثر گرام',
            'expiry' => 'مهلت پرداخت (دقیقه)', 'tutorial' => 'لینک آموزش',
        ];
    }
    if ($which === 'trx') {
        return [
            'wallet' => 'آدرس کیف پول (اجباری)',
            'min' => 'حداقل ترون', 'max' => 'حداکثر ترون',
            'expiry' => 'مهلت ثبت هش (دقیقه)', 'tutorial' => 'لینک آموزش',
        ];
    }
    if ($which === 'trxauto') {
        return [
            'wallet' => 'آدرس کیف پول (اجباری)',
            'amount_trx' => 'مبلغ دقیق ترون با ۶ رقم اعشار (اجباری)',
            'amount_toman' => 'مبلغ شارژ به تومان',
            'rate' => 'نرخ هر ترون به تومان',
            'min' => 'حداقل ترون', 'max' => 'حداکثر ترون',
            'expiry' => 'مهلت پرداخت (دقیقه)', 'tutorial' => 'لینک آموزش',
            'tracking' => 'کد پیگیری',
        ];
    }
    return [
        'min_ton' => 'حداقل گرام', 'max_ton' => 'حداکثر گرام',
        'min_trx' => 'حداقل ترون', 'max_trx' => 'حداکثر ترون',
        'expiry' => 'مهلت پرداخت (دقیقه)',
    ];
}

function navirapayTemplateLabels()
{
    return [
        'menu' => 'صفحه انتخاب روش (ناویرا پی)',
        'ton' => 'متن پرداخت گرام (TON)',
        'trx' => 'متن پرداخت ترون دستی (TRX)',
        'trxauto' => 'متن پرداخت ترون خودکار (مبلغ دقیق)',
    ];
}

/**
 * The designed default templates, expressed through the same
 * template+entity mechanism admins edit — what is previewed in the
 * panel is exactly what users receive. Wright's informational content
 * and warnings are all preserved; layout/spacing/emphasis redesigned.
 */
function navirapayDefaultTemplate($which)
{
    $em = navirapayEmojiMap();
    $bold = [['type' => 'bold']];
    $s = [];
    if ($which === 'menu') {
        $s[] = navirapayEmojiSegment('sparkle', $em);
        $s[] = ['t' => " ناویرا پی\n\n", 'entities' => $bold];
        $s[] = ['t' => "روش پرداخت را انتخاب کنید:\n\n"];
        $s[] = navirapayEmojiSegment('gem', $em);
        $s[] = ['t' => " گرام (TON)", 'entities' => $bold];
        $s[] = ['t' => " — تایید خودکار و شارژ لحظه‌ای پس از واریز\n"];
        $s[] = navirapayEmojiSegment('up', $em);
        $s[] = ['t' => " ترون (TRX)", 'entities' => $bold];
        $s[] = ['t' => " — پرداخت مبلغ دقیق فاکتور و شارژ خودکار\n\n"];
        $s[] = ['t' => '', 'open' => ['expandable_blockquote']];
        $s[] = navirapayEmojiSegment('warn', $em);
        $s[] = ['t' => " مبلغ شارژ با نرخ لحظه‌ای ارز در زمان تایید پرداخت محاسبه و به موجودی شما اضافه می‌شود.",
            'close' => ['expandable_blockquote']];
    } elseif ($which === 'ton') {
        $s[] = navirapayEmojiSegment('sparkle', $em);
        $s[] = ['t' => " شارژ حساب با گرام (TON)\n\n", 'entities' => $bold];
        $s[] = ['t' => "تعداد گرام [Ton] دلخواه را به کیف پول زیر واریز کنید و در بخش comment هش اعتبارسنجی را وارد نمایید تا معادل آن حساب شما شارژ شود.\n\n"];
        $s[] = navirapayEmojiSegment('link', $em);
        $s[] = ['t' => " آدرس کیف پول جهت واریز:\n", 'entities' => $bold];
        $s[] = ['t' => '{wallet}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('lock', $em);
        $s[] = ['t' => " هش اعتبارسنجی:\n", 'entities' => $bold];
        $s[] = ['t' => '{hash}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('satellite', $em);
        $s[] = ['t' => " شبکه تراکنش: "];
        $s[] = ['t' => "Gram [Toncoin]\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('pointer', $em);
        $s[] = ['t' => " حداقل میزان شارژ: "];
        $s[] = ['t' => "{min} گرام\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('pointer', $em);
        $s[] = ['t' => " حداکثر میزان شارژ: "];
        $s[] = ['t' => "{max} گرام\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('time', $em);
        $s[] = ['t' => " مهلت پرداخت این فاکتور: "];
        $s[] = ['t' => "{expiry} دقیقه\n\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('money', $em);
        $s[] = ['t' => " شما می‌توانید هرچقدر خواستید گرام ارسال کنید و معادل آن موجودی دریافت کنید.\n"];
        $s[] = navirapayEmojiSegment('gem', $em);
        $s[] = ['t' => " لطفا تعداد گرام ارسالی را رند انتخاب کنید.\n\n"];
        $s[] = navirapayEmojiSegment('warn', $em);
        $s[] = ['t' => " توجه:\n", 'entities' => $bold];
        $s[] = ['t' => '', 'open' => ['expandable_blockquote']];
        $s[] = navirapayEmojiSegment('alarm', $em);
        $s[] = ['t' => " حتما باید هش اعتبارسنجی در بخش comment موقع ارسال گرام نوشته شود، در غیر این صورت حساب شما شارژ نخواهد شد!\n"];
        $s[] = ['t' => "• لطفا بعد از واریز روی دکمه «بررسی» بزنید و آن را به ساعات دیگر نسپارید.\n"];
        $s[] = ['t' => "• اگر مقدار واریز شده کمتر از {min} گرام باشد حساب شما شارژ نخواهد شد.\n"];
        $s[] = ['t' => "• اگر به هر دلیلی در بخش comment هش را وارد نکنید یا اشتباه وارد کنید حساب شما شارژ نخواهد شد.\n"];
        $s[] = ['t' => "• به هیچ وجه از Encrypted Comment استفاده نکنید.\n"];
        $s[] = ['t' => "• هر هش اعتبارسنجی برای یک تراکنش است؛ اگر برای چند تراکنش استفاده کنید فقط آخرین تراکنش لحاظ خواهد شد و بقیه تراکنش‌ها سوخت می‌شود.",
            'close' => ['expandable_blockquote']];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('film', $em);
        $s[] = ['t' => " آموزش کامل شارژ حساب کاربری با گرام (تون)\n", 'entities' => $bold];
        $s[] = ['t' => '{tutorial}', 'entity' => 'text_link', 'url' => '{tutorial}'];
    } elseif ($which === 'trxauto') {
        $s[] = navirapayEmojiSegment('sparkle', $em);
        $s[] = ['t' => " شارژ حساب با ترون (TRX) — خودکار\n\n", 'entities' => $bold];
        $s[] = ['t' => "برای شارژ {amount_toman} تومان، مبلغ دقیق زیر را به کیف پول ما واریز کنید تا موجودی شما به‌صورت خودکار شارژ شود.\n\n"];
        $s[] = navirapayEmojiSegment('up', $em);
        $s[] = ['t' => " مبلغ دقیق قابل پرداخت (ترون):\n", 'entities' => $bold];
        $s[] = ['t' => '{amount_trx}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('link', $em);
        $s[] = ['t' => " آدرس کیف پول جهت واریز:\n", 'entities' => $bold];
        $s[] = ['t' => '{wallet}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('satellite', $em);
        $s[] = ['t' => " شبکه تراکنش: "];
        $s[] = ['t' => "TRON (TRX)\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('money', $em);
        $s[] = ['t' => " معادل شارژ: "];
        $s[] = ['t' => "{amount_toman} تومان\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('pointer', $em);
        $s[] = ['t' => " نرخ هر ترون: "];
        $s[] = ['t' => "{rate} تومان\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('time', $em);
        $s[] = ['t' => " مهلت پرداخت این فاکتور: "];
        $s[] = ['t' => "{expiry} دقیقه\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('lock', $em);
        $s[] = ['t' => " کد پیگیری: "];
        $s[] = ['t' => '{tracking}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('warn', $em);
        $s[] = ['t' => " توجه — بسیار مهم:\n", 'entities' => $bold];
        $s[] = ['t' => '', 'open' => ['expandable_blockquote']];
        $s[] = navirapayEmojiSegment('alarm', $em);
        $s[] = ['t' => " مبلغ را دقیقاً همین مقدار ارسال کنید؛ رُند نکنید! حتی یک رقم آخر هم مهم است، وگرنه پرداخت خودکار تایید نمی‌شود.\n", 'entities' => $bold];
        $s[] = ['t' => "• هر ۶ رقم اعشار مبلغ جزئی از کد شناسایی پرداخت شماست؛ مبلغ کمتر یا بیشتر، خودکار شارژ نمی‌شود.\n"];
        $s[] = ['t' => "• از کیف پول شخصی خودتان پرداخت کنید؛ اگر از صرافی بفرستید و صرافی کارمزد را از مبلغ کم کند، مبلغ دریافتی دقیق نخواهد بود و تایید خودکار انجام نمی‌شود.\n"];
        $s[] = ['t' => "• فقط ترون (TRX) روی شبکه TRON ارسال کنید؛ ارز یا شبکه دیگری ارسال نکنید.\n"];
        $s[] = ['t' => "• بعد از واریز روی دکمه «بررسی» بزنید؛ تایید شبکه معمولاً چند دقیقه طول می‌کشد.", 'close' => ['expandable_blockquote']];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('film', $em);
        $s[] = ['t' => " آموزش کامل شارژ حساب کاربری با ترون\n", 'entities' => $bold];
        $s[] = ['t' => '{tutorial}', 'entity' => 'text_link', 'url' => '{tutorial}'];
    } else { // trx manual
        $s[] = navirapayEmojiSegment('sparkle', $em);
        $s[] = ['t' => " شارژ حساب با ترون (TRX)\n\n", 'entities' => $bold];
        $s[] = ['t' => "تعداد ترون دلخواه را به کیف پول زیر واریز کنید تا معادل آن حساب شما شارژ شود.\n\n"];
        $s[] = navirapayEmojiSegment('link', $em);
        $s[] = ['t' => " آدرس کیف پول جهت واریز:\n", 'entities' => $bold];
        $s[] = ['t' => '{wallet}', 'entity' => 'code'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('satellite', $em);
        $s[] = ['t' => " شبکه تراکنش: "];
        $s[] = ['t' => "TRC20\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('pointer', $em);
        $s[] = ['t' => " حداقل میزان شارژ: "];
        $s[] = ['t' => "{min} ترون\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('pointer', $em);
        $s[] = ['t' => " حداکثر میزان شارژ: "];
        $s[] = ['t' => "{max} ترون\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('time', $em);
        $s[] = ['t' => " مهلت ثبت هش تراکنش: "];
        $s[] = ['t' => "{expiry} دقیقه\n\n", 'entities' => $bold];
        $s[] = navirapayEmojiSegment('money', $em);
        $s[] = ['t' => " شما می‌توانید هرچقدر خواستید ترون ارسال کنید و معادل آن موجودی دریافت کنید.\n"];
        $s[] = navirapayEmojiSegment('gem', $em);
        $s[] = ['t' => " لطفا تعداد ترون ارسالی را رند انتخاب کنید.\n\n"];
        $s[] = navirapayEmojiSegment('warn', $em);
        $s[] = ['t' => " توجه:\n", 'entities' => $bold];
        $s[] = ['t' => '', 'open' => ['expandable_blockquote']];
        $s[] = ['t' => "• اگر مقدار واریز شده کمتر از {min} ترون باشد، حساب شما شارژ نخواهد شد و مبلغ بازگشتی نخواهد داشت.\n"];
        $s[] = ['t' => "• لطفا ارزهای دیگری ارسال نکنید.",
            'close' => ['expandable_blockquote']];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('film', $em);
        $s[] = ['t' => " آموزش کامل شارژ حساب کاربری با ترون\n", 'entities' => $bold];
        $s[] = ['t' => '{tutorial}', 'entity' => 'text_link', 'url' => '{tutorial}'];
        $s[] = ['t' => "\n\n"];
        $s[] = navirapayEmojiSegment('check', $em);
        $s[] = ['t' => " بعد از واریز، هش تراکنش (TX Hash) را همین‌جا ارسال کنید تا برای تایید ثبت شود.",
            'entities' => $bold];
    }
    list($text, $entities) = navirapayBuildEntitiesText($s);
    return ['text' => $text, 'entities' => $entities];
}

/** Stored custom template if valid, else the designed default. */
function navirapayTemplate($which)
{
    $raw = getPaySettingValue('navirapay_tpl_' . $which, '');
    if (is_string($raw) && $raw !== '') {
        $decoded = json_decode($raw, true);
        if (is_array($decoded) && isset($decoded['text']) && is_string($decoded['text'])
            && navirapayValidateTemplate($which, $decoded['text'], $decoded['entities'] ?? []) === null) {
            return ['text' => $decoded['text'],
                'entities' => is_array($decoded['entities'] ?? null) ? $decoded['entities'] : []];
        }
    }
    return navirapayDefaultTemplate($which);
}

function navirapayTemplateIsCustom($which)
{
    $raw = getPaySettingValue('navirapay_tpl_' . $which, '');
    return is_string($raw) && $raw !== '';
}

/** Returns Persian error string, or null when the template is usable. */
function navirapayValidateTemplate($which, $text, $entities = [])
{
    $text = (string) $text;
    if (trim($text) === '') {
        return 'متن خالی است.';
    }
    if (navirapayUtf16Len($text) > 3500) {
        return 'متن خیلی طولانی است (حداکثر ۳۵۰۰ کاراکتر).';
    }
    if ($which === 'ton') {
        if (strpos($text, '{wallet}') === false) {
            return 'جای‌نگهدار {wallet} (آدرس کیف پول) در متن نیست؛ بدون آن کاربر آدرس را نمی‌بیند.';
        }
        if (strpos($text, '{hash}') === false) {
            return 'جای‌نگهدار {hash} (هش اعتبارسنجی) در متن نیست؛ بدون آن پرداخت قابل شناسایی نیست.';
        }
    }
    if ($which === 'trx' && strpos($text, '{wallet}') === false) {
        return 'جای‌نگهدار {wallet} (آدرس کیف پول) در متن نیست؛ بدون آن کاربر آدرس را نمی‌بیند.';
    }
    if ($which === 'trxauto') {
        if (strpos($text, '{wallet}') === false) {
            return 'جای‌نگهدار {wallet} (آدرس کیف پول) در متن نیست؛ بدون آن کاربر آدرس را نمی‌بیند.';
        }
        if (strpos($text, '{amount_trx}') === false) {
            return 'جای‌نگهدار {amount_trx} (مبلغ دقیق ترون) در متن نیست؛ بدون آن پرداخت خودکار قابل شناسایی نیست.';
        }
    }
    return null;
}

/**
 * Capture an admin-sent message as a template: keep text + formatting
 * entities (bold/blockquote/code/custom_emoji/text_link...), and turn
 * typed [NUMERIC_ID] brackets into real custom_emoji entities (same
 * convention as the rest of the bot), adjusting all offsets.
 */
function navirapayTemplateFromMessage(array $message)
{
    $text = (string) ($message['text'] ?? $message['caption'] ?? '');
    $rawEntities = $message['entities'] ?? $message['caption_entities'] ?? [];
    $allowed = ['bold', 'italic', 'underline', 'strikethrough', 'spoiler',
        'code', 'pre', 'blockquote', 'expandable_blockquote', 'custom_emoji', 'text_link'];
    $entities = [];
    foreach ((array) $rawEntities as $e) {
        if (!is_array($e) || !in_array($e['type'] ?? '', $allowed, true)) {
            continue;
        }
        $entity = ['type' => $e['type'], 'offset' => intval($e['offset'] ?? 0),
            'length' => intval($e['length'] ?? 0)];
        if ($e['type'] === 'custom_emoji') {
            if (!ctype_digit((string) ($e['custom_emoji_id'] ?? ''))) {
                continue;
            }
            $entity['custom_emoji_id'] = (string) $e['custom_emoji_id'];
        }
        if ($e['type'] === 'text_link') {
            $entity['url'] = (string) ($e['url'] ?? '');
        }
        if ($entity['length'] > 0) {
            $entities[] = $entity;
        }
    }
    // [ID] brackets -> ⭐ + custom_emoji entity
    $spans = [];
    if (preg_match_all('/\[(\d{5,32})\]/', $text, $m, PREG_OFFSET_CAPTURE)) {
        foreach ($m[0] as $i => $whole) {
            $spans[] = [$whole[1], strlen($whole[0]), "⭐",
                ['type' => 'custom_emoji', 'custom_emoji_id' => $m[1][$i][0]]];
        }
    }
    if ($spans) {
        list($text, $entities) = navirapaySubstituteSpans($text, $entities, $spans);
    }
    return ['text' => $text, 'entities' => $entities];
}

// ---------------------------------------------------------------------
// Customizable payment-method buttons (title + premium emoji icon)
// Defaults are exactly the current titles; nothing changes visually
// until the admin edits a button in the panel. Callback data is never
// changed — only label/icon.
// ---------------------------------------------------------------------

function navirapayButtonRegistry()
{
    // key => [admin label, lang key|null, default title (fa), glyph, default icon|null]
    return [
        // Navira Pay submenu buttons first: these are the Gram/Tron glass
        // buttons users tap inside the payment-methods flow, so they must
        // be immediately visible at the top of the customization list.
        'gram' => ['دکمه گرام (TON) — زیرمنوی ناویرا پی', null, 'گرام (TON) — خودکار', '💎', '5199749070830197566'],
        'trx' => ['دکمه ترون (TRX) — زیرمنوی ناویرا پی', null, 'ترون (TRX)', '🔺', '6332398995519840476'],
        'keeper' => ['پرداخت با کیپر', null, 'پرداخت با کیپر', '💎', '6332369420375040511'],
        'check' => ['بررسی پرداخت گرام', null, 'بررسی', '🔍', '5116476703002068797'],
        'back' => ['بازگشت (صفحه‌های ناویرا پی)', null, 'بازگشت', '🔙', '5368324170671202286'],
        'cart' => ['کارت به کارت', 'cartToCart', '💳 کارت به کارت', '💳', null],
        'plisio' => ['پرداخت کریپتو با Plisio', 'nowPayment', '💰 پرداخت کریپتو با Plisio', '💰', null],
        'nowpayments' => ['پرداخت کریپتو با NowPayments', 'cryptoPayment', '💰 پرداخت کریپتو با NowPayments', '💰', null],
        'digi_tron' => ['پرداخت مستقیم ترون (TRX)', 'nowPaymentTron', '💵 پرداخت مستقیم ترون (TRX)', '💵', null],
        'iranpay1' => ['درگاه پرداخت ریالی دوم', 'iranPay2', '💸 درگاه  پرداخت ریالی دوم', '💸', null],
        'iranpay2' => ['درگاه پرداخت ریالی سوم', 'iranPay3', '💸 درگاه  پرداخت ریالی سوم', '💸', null],
        'iranpay3' => ['درگاه پرداخت ریالی', 'iranPay1', '💸 درگاه  پرداخت ریالی', '💸', null],
        'aqayepardakht' => ['درگاه آقای پرداخت', 'aqayePardakht', '🔵 درگاه آقای پرداخت', '🔵', null],
        'zarinpal' => ['زرین پال', 'zarinPal', '🟡 زرین پال', '🟡', null],
        'tonpays' => ['واریز تومانی (TonPays)', 'tonPays', '💎 واریز تومانی ', '💎', null],
        'swapwalletgw' => ['پرداخت با رمزارز (SwapWallet)', 'swapWalletGw', '🟣 پرداخت با رمزارز (SwapWallet)', '🟣', null],
        'navirapay' => ['ناویرا پی', 'naviraPay', '💎 ناویرا پی', '💎', null],
        'paymentnotverify' => ['درگاه ریالی (بدون تایید)', 'paymentNotVerify', 'درگاه ریالی', '', null],
        'startelegram' => ['Star Telegram', 'starTelegram', '💫 Star Telegram', '💫', null],
    ];
}

/** Current title/icon for a button key: ['title'=>, 'icon'=>id|null, 'custom_title'=>bool] */
function navirapayButtonConfig($key)
{
    global $textbotlang;
    $reg = navirapayButtonRegistry()[$key] ?? null;
    if (!$reg) {
        return ['title' => $key, 'icon' => null, 'custom_title' => false];
    }
    $customTitle = trim((string) getPaySettingValue('navirapay_btn_' . $key . '_title', ''));
    $title = $customTitle;
    if ($title === '') {
        $title = ($reg[1] && !empty($textbotlang['textbot'][$reg[1]]))
            ? $textbotlang['textbot'][$reg[1]] : $reg[2];
    }
    $iconSetting = trim((string) getPaySettingValue('navirapay_btn_' . $key . '_icon', ''));
    if ($iconSetting === '0') {
        $icon = null; // explicitly cleared
    } elseif ($iconSetting !== '' && ctype_digit($iconSetting)) {
        $icon = $iconSetting;
    } else {
        $icon = $reg[4];
    }
    return ['title' => $title, 'icon' => $icon, 'custom_title' => $customTitle !== '',
        'glyph' => $reg[3], 'label' => $reg[0]];
}

/** Build an inline button for $key merged with $extra (callback/url/style). */
function navirapayButton($key, array $extra = [])
{
    $cfg = navirapayButtonConfig($key);
    $title = trim($cfg['title']);
    if (!empty($cfg['icon'])) {
        // Premium icon replaces the plain glyph at the start of the title.
        if ($cfg['glyph'] !== '' && strpos($title, $cfg['glyph']) === 0) {
            $title = trim(substr($title, strlen($cfg['glyph'])));
        }
        $title = trim(preg_replace('/^️\s*/u', '', $title));
    } elseif (in_array($key, ['gram', 'trx', 'keeper', 'check', 'back'], true)
        && $cfg['glyph'] !== '' && strpos($title, $cfg['glyph']) !== 0) {
        $title = $cfg['glyph'] . ' ' . $title;
    }
    if ($title === '') {
        $title = $cfg['label'];
    }
    $button = array_merge(['text' => $title], $extra);
    if (!empty($cfg['icon'])) {
        $button['icon_custom_emoji_id'] = $cfg['icon'];
    }
    if (function_exists('applyPremiumEmojiBracketToButton')) {
        $button = applyPremiumEmojiBracketToButton($button);
    }
    return $button;
}

/** Customizable «بازگشت» button pointing at $callback. */
function navirapayBackButton($callback)
{
    return navirapayButton('back', ['callback_data' => $callback]);
}

/** One-row keyboard with only the customizable back button. */
function navirapayBackKeyboard($callback)
{
    return json_encode(['inline_keyboard' => [[navirapayBackButton($callback)]]]);
}

/** Inline full-cancel button shown on every input prompt/error. */
function navirapayCancelButton($callback)
{
    return ['text' => '❌ انصراف', 'callback_data' => $callback, 'style' => 'danger'];
}

/**
 * Keyboard for input prompts and validation-error re-prompts: BOTH a
 * back button (to the parent page) and a full-cancel button, so escape
 * is always visible on the latest message.
 */
function navirapayPromptKeyboard($backCallback, $cancelCallback = 'navirapay_adm_cancel_ton')
{
    return json_encode(['inline_keyboard' => [
        [navirapayBackButton($backCallback), navirapayCancelButton($cancelCallback)],
    ]]);
}

/** Hint appended to every input prompt / error re-prompt. */
function navirapayEscapeHint()
{
    return "\n\n↩️ برای خروج از این مرحله، «لغو» یا /start بفرستید یا دکمه «انصراف» را بزنید.";
}

/** True for every Navira Pay step that waits for typed input. */
function navirapayIsInputStep($step)
{
    return (bool) preg_match('/^navirapay_(adm:|trx_hash:|trx_auto_hash:|trx_amount$|ton_manual_hash:)/', (string) $step);
}

/** Clear the pending step in DB and in the current request state. */
function navirapayClearStep($fromId)
{
    global $user;
    step('home', $fromId);
    if (is_array($user)) {
        $user['step'] = 'home';
    }
}

/**
 * Classify a typed message as an escape intent while a Navira Pay input
 * step is pending. EXACT whole-message matching only — a template that
 * merely contains the word «بازگشت» inside a longer text is not escape.
 * Returns 'start'|'passthrough'|'cancel'|'back'|null.
 *  - start/passthrough: clear the step and let the bot's main flow handle
 *    the message (/start, back-to-main-menu and admin-panel reply labels
 *    are all handled later in index.php/admin.php).
 *  - cancel/back: clear the step and return to the step's parent page.
 */
function navirapayEscapeKind($text)
{
    global $textbotlang;
    $t = trim((string) preg_replace('/\s+/u', ' ', (string) $text));
    if ($t === '') {
        return null;
    }
    $low = strtolower($t);
    if ($low === 'start' || preg_match('#^/start(@\w+)?(\s+.*)?$#', $low)) {
        return 'start';
    }
    if ($low === 'cancel' || preg_match('#^/cancel(@\w+)?$#', $low)) {
        return 'cancel';
    }
    $passthrough = [
        '🏠 بازگشت به منوی اصلی', '🏠 Back to main menu',
        '🏠 Вернуться в главное меню', '🏠 返回主菜单',
        '🏠 بازگشت به منوی مدیریت', '🏠 Back to management menu',
        '🏠 Вернуться в меню управления', '🏠 返回管理菜单',
        '▶️ بازگشت به منوی قبل', '▶️ Back to previous menu',
        '▶️ Вернуться в предыдущее меню', '▶️ 返回上一级菜单',
        '👨‍💼 پنل مدیریت', 'panel', '/panel',
    ];
    foreach ([
        $textbotlang['users']['backbtn'] ?? null,
        $textbotlang['Admin']['backAdminBtn'] ?? null,
        $textbotlang['Admin']['backMenuBtn'] ?? null,
        $textbotlang['Admin']['panelAdmin'] ?? null,
    ] as $label) {
        if (is_string($label) && $label !== '') {
            $passthrough[] = $label;
        }
    }
    if (in_array($t, $passthrough, true)) {
        return 'passthrough';
    }
    // Strip leading/trailing emoji/symbols: «🔙 بازگشت», «❌ لغو», «لغو ❌».
    $s = (string) preg_replace('/^[^\p{L}\p{N}\/]+/u', '', $t);
    $s = trim((string) preg_replace('/[^\p{L}\p{N}]+$/u', '', $s));
    if (in_array($s, ['لغو', 'انصراف'], true)) {
        return 'cancel';
    }
    if (in_array($s, ['بازگشت', 'برگشت', 'بازگشت به منوی اصلی', 'منوی اصلی',
        'بازگشت به منوی مدیریت', 'پنل مدیریت'], true)) {
        return 'back';
    }
    return null;
}

/**
 * Land the person on the parent page of the input step they just escaped
 * (same destination as that step's inline back button), with a short
 * confirmation. The step must already be cleared by the caller.
 */
function navirapayEscapeToParent($fromId, $step)
{
    $confirm = "❌ لغو شد؛ چیزی ذخیره نشد.\n\n";
    if (strpos((string) $step, 'navirapay_adm') === 0 && !navirapayIsAdmin($fromId)) {
        sendmessage($fromId, trim($confirm), navirapayBackKeyboard('navirapay'), 'HTML');
        return;
    }
    if (preg_match('/^navirapay_adm:tpl:(menu|ton|trx|trxauto)$/', (string) $step, $m)) {
        list($pageText, $pageKeyboard) = navirapayAdminTemplatePage($m[1]);
        navirapayAdminSendHtml($fromId, $confirm . $pageText, $pageKeyboard);
        return;
    }
    if (preg_match('/^navirapay_adm:emoji:/', (string) $step)) {
        list($pageText, $pageKeyboard) = navirapayAdminEmojiListPage();
        navirapayAdminSendHtml($fromId, $confirm . $pageText, $pageKeyboard);
        return;
    }
    if (preg_match('/^navirapay_adm:(?:btntitle|btnemoji):([a-z0-9_]+)$/', (string) $step, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        list($pageText, $pageKeyboard) = navirapayAdminButtonPage($m[1]);
        navirapayAdminSendHtml($fromId, $confirm . $pageText, $pageKeyboard);
        return;
    }
    if (preg_match('/^navirapay_adm:amount:(\d+)$/', (string) $step, $m)) {
        $row = navirapayGetById(intval($m[1]));
        if ($row && $row['status'] === 'manual_pending') {
            $keyboard = json_encode(['inline_keyboard' => [
                [['text' => '✅ تایید و شارژ', 'callback_data' => 'navirapay_adm_approve_' . $row['id'], 'style' => 'success'],
                 ['text' => '❌ رد درخواست', 'callback_data' => 'navirapay_adm_reject_' . $row['id'], 'style' => 'danger']],
                [navirapayBackButton('navirapay_adm_back_ton')],
            ]]);
            navirapayAdminSendHtml($fromId, $confirm
                . "🧾 درخواست بررسی دستی ناویرا پی\n🧾 سفارش: " . $row['id_order']
                . "\nوضعیت: در انتظار تصمیم ادمین (هنوز تایید یا رد نشده است).", $keyboard);
            return;
        }
    }
    if (preg_match('/^navirapay_adm:field:([a-z_]+)$/', (string) $step, $m)) {
        $method = strpos($m[1], 'trx') === 0 ? 'trx' : 'ton';
        sendmessage($fromId, $confirm . navirapayAdminSummary($method),
            navirapayAdminKeyboard($method), 'HTML');
        return;
    }
    if (strpos((string) $step, 'navirapay_adm') === 0) {
        sendmessage($fromId, $confirm . navirapayAdminSummary('ton'),
            navirapayAdminKeyboard('ton'), 'HTML');
        return;
    }
    // User steps (TRX hash / legacy): back to the Navira Pay menu.
    sendmessage($fromId, trim($confirm), null, 'HTML');
    if (navirapayAnyEnabled()) {
        list($menuText, $menuEntities, $menuKeyboard) = navirapayMenuPage();
        navirapayShowPage($fromId, null, $menuText, $menuEntities, $menuKeyboard);
    } else {
        sendmessage($fromId, "⛔️ ناویرا پی در حال حاضر فعال نیست.",
            navirapayBackKeyboard('navirapay_back_methods'), 'HTML');
    }
}

/**
 * Send an admin HTML message with an inline keyboard, degrading
 * gracefully: if Telegram rejects the keyboard because a premium
 * icon ID is unusable, retry once without button icons so the page
 * itself never silently disappears (the v2 buttons list had no such
 * fallback, so one bad icon could swallow the whole list message).
 */
function navirapayAdminSendHtml($chatId, $text, $keyboardJson = null)
{
    $res = sendmessage($chatId, $text, $keyboardJson, 'HTML');
    if (empty($res['ok']) && $keyboardJson
        && strpos((string) $keyboardJson, 'icon_custom_emoji_id') !== false
        && function_exists('stripInvalidCustomEmojiIconsFromKeyboard')) {
        $res = sendmessage($chatId, $text,
            stripInvalidCustomEmojiIconsFromKeyboard($keyboardJson), 'HTML');
    }
    return $res;
}

/**
 * Show an admin HTML page editing the callback message in place when
 * possible ("message is not modified" = success), stripping premium
 * button icons on rejection, and falling back to a new message only
 * when editing is impossible.
 */
function navirapayAdminShowHtml($chatId, $messageId, $text, $keyboardJson = null)
{
    if ($messageId) {
        $params = ['chat_id' => $chatId, 'message_id' => intval($messageId),
            'text' => $text, 'parse_mode' => 'HTML'];
        if ($keyboardJson) {
            $params['reply_markup'] = $keyboardJson;
        }
        $res = telegram('editMessageText', $params);
        if (!empty($res['ok'])
            || stripos((string) ($res['description'] ?? ''), 'message is not modified') !== false) {
            return $res;
        }
        if ($keyboardJson && strpos((string) $keyboardJson, 'icon_custom_emoji_id') !== false
            && function_exists('stripInvalidCustomEmojiIconsFromKeyboard')) {
            $params['reply_markup'] = stripInvalidCustomEmojiIconsFromKeyboard($keyboardJson);
            $res = telegram('editMessageText', $params);
            if (!empty($res['ok'])
                || stripos((string) ($res['description'] ?? ''), 'message is not modified') !== false) {
                return $res;
            }
        }
    }
    return navirapayAdminSendHtml($chatId, $text, $keyboardJson);
}

/** Chat id of the message a callback was tapped on (null if none). */
function navirapayCallbackChatId()
{
    global $update;
    $chatId = $update['callback_query']['message']['chat']['id'] ?? null;
    return $chatId === null ? null : (string) $chatId;
}

/**
 * Apply admin title/icon customization to the charge-section payment
 * keyboard ($step_payment built in keyboard.php). Buttons are matched
 * by callback_data (never by title text), so renaming is always safe.
 */
function navirapayCustomizePaymentKeyboard(array $stepPayment)
{
    $byCallback = [
        'cart_to_offline' => 'cart', 'plisio' => 'plisio', 'nowpayment' => 'nowpayments',
        'digitaltron' => 'digi_tron', 'iranpay1' => 'iranpay1', 'iranpay2' => 'iranpay2',
        'iranpay3' => 'iranpay3', 'aqayepardakht' => 'aqayepardakht', 'zarinpal' => 'zarinpal',
        'tonpays' => 'tonpays', 'swapwalletgw' => 'swapwalletgw', 'navirapay' => 'navirapay',
        'paymentnotverify' => 'paymentnotverify', 'startelegrams' => 'startelegram',
    ];
    if (empty($stepPayment['inline_keyboard']) || !is_array($stepPayment['inline_keyboard'])) {
        return $stepPayment;
    }
    foreach ($stepPayment['inline_keyboard'] as $r => $row) {
        foreach ((array) $row as $c => $btn) {
            if (!is_array($btn)) {
                continue;
            }
            $key = $byCallback[$btn['callback_data'] ?? ''] ?? null;
            if ($key === null && !empty($btn['url'])) {
                $key = 'cart'; // card-to-card PV link button
            }
            if ($key === null) {
                continue;
            }
            $extra = $btn;
            unset($extra['text'], $extra['icon_custom_emoji_id']);
            $stepPayment['inline_keyboard'][$r][$c] = navirapayButton($key, $extra);
        }
    }
    return $stepPayment;
}

/** Validate a button title; returns Persian error or null. */
function navirapayValidateButtonTitle($title)
{
    $title = trim((string) $title);
    if ($title === '') {
        return 'عنوان دکمه نمی‌تواند خالی باشد.';
    }
    if (preg_match('/[\r\n]/', $title)) {
        return 'عنوان دکمه نمی‌تواند چندخطی باشد.';
    }
    if (mb_strlen($title) > 64) {
        return 'عنوان دکمه حداکثر ۶۴ کاراکتر است.';
    }
    return null;
}

/**
 * Parse a premium-emoji ID from an admin message: a real custom_emoji
 * entity, a typed numeric ID, or [ID] bracket form. '0' means clear.
 * Returns ['id'=>string|null,'clear'=>bool] or null when unparsable.
 */
function navirapayParseEmojiIdInput($text, array $message = [])
{
    foreach (array_merge($message['entities'] ?? [], $message['caption_entities'] ?? []) as $entity) {
        if (($entity['type'] ?? '') === 'custom_emoji'
            && ctype_digit((string) ($entity['custom_emoji_id'] ?? ''))) {
            return ['id' => (string) $entity['custom_emoji_id'], 'clear' => false];
        }
    }
    $t = trim(navirapayNormalizeDigits((string) $text));
    if ($t === '0') {
        return ['id' => null, 'clear' => true];
    }
    if (preg_match('/^\[?(\d{5,32})\]?$/', $t, $m)) {
        return ['id' => $m[1], 'clear' => false];
    }
    return null;
}

// ---------------------------------------------------------------------
// Page rendering + send/edit-in-place helpers
// ---------------------------------------------------------------------

function navirapayMenuValues()
{
    $ton = navirapayMethodConfig('ton');
    $trx = navirapayMethodConfig('trx');
    return [
        'min_ton' => navirapayUnitsToDecimal($ton['min_units'] ?: '0', 9),
        'max_ton' => navirapayUnitsToDecimal($ton['max_units'] ?: '0', 9),
        'min_trx' => navirapayUnitsToDecimal($trx['min_units'] ?: '0', 6),
        'max_trx' => navirapayUnitsToDecimal($trx['max_units'] ?: '0', 6),
        'expiry' => (string) intval(navirapaySetting('navirapay_expiry_min')),
    ];
}

function navirapayTonValues(array $row, array $cfg)
{
    return [
        'wallet' => (string) ($row['wallet'] ?? $cfg['wallet']),
        'hash' => (string) ($row['validation_hash'] ?? ''),
        'min' => navirapayUnitsToDecimal($cfg['min_units'] ?: '0', 9),
        'max' => navirapayUnitsToDecimal($cfg['max_units'] ?: '0', 9),
        'expiry' => (string) intval(navirapaySetting('navirapay_expiry_min')),
        'tutorial' => (string) $cfg['tutorial'],
    ];
}

function navirapayTrxValues(array $row, array $cfg)
{
    return [
        'wallet' => (string) ($row['wallet'] ?? $cfg['wallet']),
        'min' => navirapayUnitsToDecimal($cfg['min_units'] ?: '0', 6),
        'max' => navirapayUnitsToDecimal($cfg['max_units'] ?: '0', 6),
        'expiry' => (string) intval(navirapaySetting('navirapay_expiry_min')),
        'tutorial' => (string) $cfg['tutorial'],
    ];
}


function navirapayTrxAutoValues(array $row, array $cfg)
{
    return [
        'wallet' => (string) ($row['wallet'] ?? $cfg['wallet']),
        'amount_trx' => navirapayFormatSun6($row['exact_amount'] ?? '0'),
        'amount_toman' => number_format(intval($row['requested_toman'] ?? $row['amount_toman'] ?? 0)),
        'rate' => number_format(intval($row['rate_toman'] ?? 0)),
        'min' => navirapayUnitsToDecimal($cfg['min_units'] ?: '0', 6),
        'max' => navirapayUnitsToDecimal($cfg['max_units'] ?: '0', 6),
        'expiry' => (string) intval(navirapaySetting('navirapay_trx_auto_expiry_min')),
        'tutorial' => (string) $cfg['tutorial'],
        'tracking' => navirapayTrackingCode($row),
    ];
}

function navirapayAppendStatus($text, array $entities, $status)
{
    if ($status === null || $status === '') {
        return [$text, $entities];
    }
    $suffix = "\n\n➖➖➖➖➖➖➖➖\n" . $status;
    $offset = navirapayUtf16Len($text) + navirapayUtf16Len("\n\n➖➖➖➖➖➖➖➖\n");
    $entities[] = ['type' => 'bold', 'offset' => $offset,
        'length' => navirapayUtf16Len($status)];
    return [$text . $suffix, $entities];
}

function navirapayMenuKeyboard()
{
    $rows = [];
    if (navirapayMethodConfig('ton')['enabled']) {
        $rows[] = [navirapayButton('gram', ['callback_data' => 'navirapay_ton', 'style' => 'primary'])];
    }
    if (navirapayMethodConfig('trx')['enabled']) {
        $rows[] = [navirapayButton('trx', ['callback_data' => 'navirapay_trx'])];
    }
    $rows[] = [navirapayButton('back', ['callback_data' => 'navirapay_back_methods'])];
    return json_encode(['inline_keyboard' => $rows]);
}

/** [text, entities, keyboardJson] for the Navira Pay menu page. */
function navirapayMenuPage()
{
    list($text, $entities) = navirapayRenderTemplate(
        navirapayTemplate('menu'), navirapayMenuValues());
    return [$text, $entities, navirapayMenuKeyboard()];
}

function navirapayTonKeyboard(array $row, array $cfg, $state = 'open')
{
    $rows = [];
    if ($state === 'open') {
        $keeperUrl = 'https://app.tonkeeper.com/transfer/' . rawurlencode($cfg['wallet'])
            . '?text=' . rawurlencode((string) $row['validation_hash']);
        $rows[] = [navirapayButton('keeper', ['url' => $keeperUrl, 'style' => 'primary'])];
        $rows[] = [navirapayButton('check',
            ['callback_data' => 'navirapay_check_' . $row['id_order'], 'style' => 'success'])];
    } elseif ($state === 'expired') {
        $rows[] = [['text' => '🧾 ساخت فاکتور جدید', 'callback_data' => 'navirapay_ton', 'style' => 'primary']];
    }
    // No user-facing manual-review button: problems are escalated to
    // the admin topic automatically by the bot itself.
    $rows[] = [navirapayButton('back', ['callback_data' => 'navirapay'])];
    return json_encode(['inline_keyboard' => $rows]);
}

function navirapayTrxKeyboard()
{
    return json_encode(['inline_keyboard' => [
        [navirapayButton('back', ['callback_data' => 'navirapay']),
         navirapayCancelButton('navirapay_cancel_user')],
    ]]);
}

/** [text, entities, keyboardJson] for a TON invoice page. */
function navirapayTonPage(array $row, array $cfg, $status = null, $state = 'open')
{
    list($text, $entities) = navirapayRenderTemplate(
        navirapayTemplate('ton'), navirapayTonValues($row, $cfg));
    list($text, $entities) = navirapayAppendStatus($text, $entities, $status);
    return [$text, $entities, navirapayTonKeyboard($row, $cfg, $state)];
}

/** [text, entities, keyboardJson] for a TRX request page. */
function navirapayTrxPage(array $row, array $cfg, $status = null)
{
    list($text, $entities) = navirapayRenderTemplate(
        navirapayTemplate('trx'), navirapayTrxValues($row, $cfg));
    list($text, $entities) = navirapayAppendStatus($text, $entities, $status);
    return [$text, $entities, navirapayTrxKeyboard()];
}


/**
 * Keyboard for a TRX-auto invoice page. States: open (check + paid-but-
 * not-confirmed fallback when manual fallback is on), review, done,
 * expired (new invoice + fallback). Back always present.
 */
function navirapayTrxAutoKeyboard(array $row, $state = 'open')
{
    $rows = [];
    if ($state === 'open') {
        $rows[] = [navirapayButton('check',
            ['callback_data' => 'navirapay_trxcheck_' . $row['id_order'], 'style' => 'success'])];
        if (navirapayTrxManualEnabled()) {
            $rows[] = [['text' => '🧾 پرداخت کردم ولی تایید نشد',
                'callback_data' => 'navirapay_trxmanual_' . $row['id_order']]];
        }
        $rows[] = [['text' => '✏️ تغییر مبلغ', 'callback_data' => 'navirapay_trxamount']];
    } elseif ($state === 'expired') {
        $rows[] = [navirapayButton('check',
            ['callback_data' => 'navirapay_trxcheck_' . $row['id_order'], 'style' => 'success'])];
        $rows[] = [['text' => '🧾 ساخت فاکتور جدید', 'callback_data' => 'navirapay_trx', 'style' => 'primary']];
        if (navirapayTrxManualEnabled()) {
            $rows[] = [['text' => '🧾 پرداخت کردم ولی تایید نشد',
                'callback_data' => 'navirapay_trxmanual_' . $row['id_order']]];
        }
    }
    $rows[] = [navirapayButton('back', ['callback_data' => 'navirapay'])];
    return json_encode(['inline_keyboard' => $rows]);
}

/** [text, entities, keyboardJson] for a TRX-auto invoice page. */
function navirapayTrxAutoPage(array $row, array $cfg, $status = null, $state = 'open')
{
    list($text, $entities) = navirapayRenderTemplate(
        navirapayTemplate('trxauto'), navirapayTrxAutoValues($row, $cfg));
    list($text, $entities) = navirapayAppendStatus($text, $entities, $status);
    return [$text, $entities, navirapayTrxAutoKeyboard($row, $state)];
}

/**
 * Wright's deposit receipt, exact design:
 * [premium emoji] کاربر گرامی مبلغ 398,090 تومان به کیف پول شما واریز گردید.
 *
 * با تشکر از پرداخت شما.🙏
 *
 * 🛒 کد پیگیری شما: npfe4ef5e0d82d7780
 * Returns [text, entities].
 */
function navirapayReceiptMessage(array $row, $toman)
{
    $em = navirapayEmojiMap();
    $segments = [
        navirapayEmojiSegment('receipt', $em),
        ['t' => " کاربر گرامی مبلغ " . number_format(intval($toman))
            . " تومان به کیف پول شما واریز گردید.\n\nبا تشکر از پرداخت شما.🙏\n\n🛒 کد پیگیری شما: "],
        ['t' => navirapayTrackingCode($row), 'entity' => 'code'],
    ];
    return navirapayBuildEntitiesText($segments);
}

/**
 * Beautified TonPays (واریز تومانی) invoice message, Persian path.
 * Same functional content as the old paymentInvoiceCreated2 text
 * (invoice number, toman amount, one-day validity, wait-for-success
 * warning, pay button below) with premium emoji, bold headings,
 * paragraph spacing, blockquote warning and copyable invoice number.
 * Returns [text, entities].
 */
function navirapayTonPaysInvoiceMessage($orderId, $priceFormat)
{
    $em = navirapayEmojiMap();
    $bold = [['type' => 'bold']];
    $segments = [
        navirapayEmojiSegment('sparkle', $em),
        ['t' => " فاکتور پرداخت واریز تومانی ایجاد شد.\n\n", 'entities' => $bold],
        navirapayEmojiSegment('lock', $em),
        ['t' => " شماره فاکتور:\n", 'entities' => $bold],
        ['t' => (string) $orderId, 'entity' => 'code'],
        ['t' => "\n\n"],
        navirapayEmojiSegment('money', $em),
        ['t' => " مبلغ فاکتور: ", 'entities' => $bold],
        ['t' => $priceFormat . " تومان\n\n", 'entities' => $bold],
        navirapayEmojiSegment('time', $em),
        ['t' => " اعتبار این فاکتور: ", 'entities' => $bold],
        ['t' => "یک روز\n\n", 'entities' => $bold],
        navirapayEmojiSegment('warn', $em),
        ['t' => " توجه:\n", 'entities' => $bold],
        ['t' => '', 'open' => ['expandable_blockquote']],
        ['t' => "• پس از پایان مهلت یک‌روزه، امکان پرداخت این فاکتور وجود ندارد.\n"],
        ['t' => "• لطفاً پس از پرداخت و موفق بودن تراکنش، کمی صبر کنید تا پیام پرداخت موفق را دریافت کنید؛ در غیر این صورت حساب شما شارژ نخواهد شد.",
            'close' => ['expandable_blockquote']],
        ['t' => "\n\n"],
        navirapayEmojiSegment('gem', $em),
        ['t' => " جهت پرداخت از دکمه زیر استفاده کنید 👇🏻", 'entities' => $bold],
    ];
    return navirapayBuildEntitiesText($segments);
}

/**
 * Send rendered text+entities with graceful degradation: rejected
 * premium emoji -> retry without custom_emoji entities / button
 * icons -> plain text. Never loses the message silently.
 */
function navirapaySendRendered($chatId, $text, array $entities, $keyboardJson = null, $threadId = null)
{
    $params = ['chat_id' => $chatId, 'text' => $text];
    if ($keyboardJson) {
        $params['reply_markup'] = $keyboardJson;
    }
    if ($threadId) {
        $params['message_thread_id'] = intval($threadId);
    }
    $prevSkip = $GLOBALS['nv_skip_translate'] ?? null;
    $GLOBALS['nv_skip_translate'] = true; // translation would break entity offsets
    try {
        if (!empty($entities)) {
            $params['entities'] = json_encode($entities);
        }
        $res = telegram('sendMessage', $params);
        if (empty($res['ok'])) {
            $filtered = array_values(array_filter($entities, function ($e) {
                return $e['type'] !== 'custom_emoji';
            }));
            if (count($filtered) !== count($entities)) {
                $params['entities'] = json_encode($filtered);
            }
            if (!empty($params['reply_markup']) && function_exists('stripInvalidCustomEmojiIconsFromKeyboard')) {
                $params['reply_markup'] = stripInvalidCustomEmojiIconsFromKeyboard($params['reply_markup']);
            }
            $res = telegram('sendMessage', $params);
        }
        if (empty($res['ok'])) {
            unset($params['entities']);
            $res = telegram('sendMessage', $params);
        }
        return $res;
    } finally {
        if ($prevSkip === null) {
            unset($GLOBALS['nv_skip_translate']);
        } else {
            $GLOBALS['nv_skip_translate'] = $prevSkip;
        }
    }
}

/**
 * Edit a message in place to a rendered page. "message is not
 * modified" counts as success. Any other edit failure (message too
 * old, photo message, deleted...) falls back to sending a new
 * message so navigation never dead-ends.
 */
function navirapayEditRendered($chatId, $messageId, $text, array $entities, $keyboardJson = null)
{
    if (!$messageId) {
        return navirapaySendRendered($chatId, $text, $entities, $keyboardJson);
    }
    $params = ['chat_id' => $chatId, 'message_id' => intval($messageId), 'text' => $text];
    if ($keyboardJson) {
        $params['reply_markup'] = $keyboardJson;
    }
    $prevSkip = $GLOBALS['nv_skip_translate'] ?? null;
    $GLOBALS['nv_skip_translate'] = true;
    try {
        if (!empty($entities)) {
            $params['entities'] = json_encode($entities);
        }
        $res = telegram('editMessageText', $params);
        if (!empty($res['ok'])
            || stripos((string) ($res['description'] ?? ''), 'message is not modified') !== false) {
            return ['ok' => true, 'edited' => true, 'result' => $res['result'] ?? null];
        }
        // Premium emoji rejected? Retry stripped before giving up on edit.
        $filtered = array_values(array_filter($entities, function ($e) {
            return $e['type'] !== 'custom_emoji';
        }));
        if (count($filtered) !== count($entities)
            || (!empty($params['reply_markup']) && strpos((string) $params['reply_markup'], 'icon_custom_emoji_id') !== false)) {
            if (!empty($filtered)) {
                $params['entities'] = json_encode($filtered);
            } else {
                unset($params['entities']);
            }
            if (!empty($params['reply_markup']) && function_exists('stripInvalidCustomEmojiIconsFromKeyboard')) {
                $params['reply_markup'] = stripInvalidCustomEmojiIconsFromKeyboard($params['reply_markup']);
            }
            $res = telegram('editMessageText', $params);
            if (!empty($res['ok'])
                || stripos((string) ($res['description'] ?? ''), 'message is not modified') !== false) {
                return ['ok' => true, 'edited' => true, 'result' => $res['result'] ?? null];
            }
        }
    } finally {
        if ($prevSkip === null) {
            unset($GLOBALS['nv_skip_translate']);
        } else {
            $GLOBALS['nv_skip_translate'] = $prevSkip;
        }
    }
    $res = navirapaySendRendered($chatId, $text, $entities, $keyboardJson);
    if (is_array($res)) {
        $res['edited'] = false;
    }
    return $res;
}

/** Show a page: edit the callback message when possible, else send. */
function navirapayShowPage($chatId, $messageId, $text, array $entities, $keyboardJson = null)
{
    if ($messageId) {
        return navirapayEditRendered($chatId, $messageId, $text, $entities, $keyboardJson);
    }
    return navirapaySendRendered($chatId, $text, $entities, $keyboardJson);
}

function navirapayCallbackMessageId()
{
    global $update, $message_id;
    $mid = $update['callback_query']['message']['message_id'] ?? null;
    if ($mid) {
        return intval($mid);
    }
    return !empty($message_id) ? intval($message_id) : null;
}

function navirapaySendTonInvoice($userId, array $row, array $cfg)
{
    list($text, $entities, $keyboard) = navirapayTonPage($row, $cfg);
    return navirapaySendRendered($userId, $text, $entities, $keyboard);
}

function navirapaySendTrxInvoice($userId, array $row, array $cfg)
{
    list($text, $entities, $keyboard) = navirapayTrxPage($row, $cfg);
    return navirapaySendRendered($userId, $text, $entities, $keyboard);
}

// ---------------------------------------------------------------------
// Method configuration
// ---------------------------------------------------------------------

function navirapayMethodConfig($method)
{
    $isTon = $method === 'ton';
    $decimals = $isTon ? 9 : 6;
    $wallet = trim(navirapaySetting($isTon ? 'navirapay_ton_wallet' : 'navirapay_trx_wallet'));
    $minHuman = trim(navirapaySetting($isTon ? 'navirapay_ton_min' : 'navirapay_trx_min'));
    $maxHuman = trim(navirapaySetting($isTon ? 'navirapay_ton_max' : 'navirapay_trx_max'));
    $minUnits = navirapayDecimalToUnits($minHuman, $decimals);
    $maxUnits = navirapayDecimalToUnits($maxHuman, $decimals);
    $walletValid = $isTon ? navirapayTonAddressValid($wallet) : navirapayTronAddressValid($wallet);
    if ($isTon && $walletValid && strpos($wallet, ':') !== false) {
        // Raw form entered: display/link the friendly UQ form instead.
        $wallet = navirapayTonFriendly($wallet, false) ?: $wallet;
    }
    $enabled = navirapaySetting($isTon ? 'navirapay_ton_status' : 'navirapay_trx_status') === 'on'
        && $walletValid
        && $minUnits !== null && $maxUnits !== null
        && navirapayCmpIntStr($minUnits, '0') > 0
        && navirapayCmpIntStr($maxUnits, $minUnits) >= 0;
    $autoEnabled = false;
    $manualEnabled = false;
    if (!$isTon) {
        // Auto is offered only when switched on AND a TronGrid API key
        // is configured AND the wallet is valid (fail closed).
        $autoEnabled = $enabled
            && navirapaySetting('navirapay_trx_auto_status') === 'on'
            && trim(navirapaySetting('navirapay_trongrid_key')) !== '';
        $manualEnabled = $enabled
            && navirapaySetting('navirapay_trx_manual_status') === 'on';
        // TRX method itself is usable only if at least one mode is.
        $enabled = $autoEnabled || $manualEnabled;
    }
    return [
        'method' => $method,
        'decimals' => $decimals,
        'auto_enabled' => $autoEnabled,
        'manual_enabled' => $manualEnabled,
        'wallet' => $wallet,
        'wallet_valid' => $walletValid,
        'min_human' => $minHuman,
        'max_human' => $maxHuman,
        'min_units' => $minUnits,
        'max_units' => $maxUnits,
        'tutorial' => trim(navirapaySetting($isTon ? 'navirapay_ton_tutorial' : 'navirapay_trx_tutorial')),
        'enabled' => $enabled,
        'coin_label' => $isTon ? 'گرام' : 'ترون',
    ];
}

function navirapayAnyEnabled()
{
    return navirapayMethodConfig('ton')['enabled'] || navirapayMethodConfig('trx')['enabled'];
}

function navirapayTrxAutoEnabled()
{
    return navirapayMethodConfig('trx')['auto_enabled'];
}

function navirapayTrxManualEnabled()
{
    return navirapayMethodConfig('trx')['manual_enabled'];
}

function navirapayTrxAutoExpirySeconds()
{
    $min = intval(navirapaySetting('navirapay_trx_auto_expiry_min'));
    if ($min < 5 || $min > 1440) {
        $min = 30;
    }
    return $min * 60;
}

function navirapayExpirySeconds()
{
    $min = intval(navirapaySetting('navirapay_expiry_min'));
    if ($min < 5 || $min > 10080) {
        $min = 60;
    }
    return $min * 60;
}

function navirapayCooldownSeconds()
{
    $sec = intval(navirapaySetting('navirapay_cooldown_sec'));
    if ($sec < 5 || $sec > 3600) {
        $sec = 30;
    }
    return $sec;
}

// ---------------------------------------------------------------------
// HTTP (injectable for tests via $GLOBALS['navirapay_http_get'])
// ---------------------------------------------------------------------

/** Returns ['code' => int, 'body' => string] or null on transport error. */
function navirapayHttpGet($url, array $headers = [], $timeout = 12)
{
    if (!empty($GLOBALS['navirapay_http_get']) && is_callable($GLOBALS['navirapay_http_get'])) {
        return call_user_func($GLOBALS['navirapay_http_get'], $url, $headers);
    }
    $curl = curl_init();
    curl_setopt_array($curl, [
        CURLOPT_URL => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => 6,
        CURLOPT_SSL_VERIFYPEER => 1,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
        CURLOPT_USERAGENT => 'NaviraPay/1.0',
    ]);
    $body = curl_exec($curl);
    $errno = curl_errno($curl);
    $code = curl_getinfo($curl, CURLINFO_HTTP_CODE);
    curl_close($curl);
    if ($errno || $body === false) {
        return null;
    }
    return ['code' => intval($code), 'body' => (string) $body];
}


/** POST JSON; returns ['code'=>int,'body'=>string] or null. Test-injectable. */
function navirapayHttpPostJson($url, array $payload, array $headers = [], $timeout = 12)
{
    if (!empty($GLOBALS['navirapay_http_post']) && is_callable($GLOBALS['navirapay_http_post'])) {
        return call_user_func($GLOBALS['navirapay_http_post'], $url, $payload, $headers);
    }
    $curl = curl_init();
    curl_setopt_array($curl, [
        CURLOPT_URL => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($payload),
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => 6,
        CURLOPT_SSL_VERIFYPEER => 1,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => array_merge(
            ['Accept: application/json', 'Content-Type: application/json'], $headers),
        CURLOPT_USERAGENT => 'NaviraPay/1.0',
    ]);
    $body = curl_exec($curl);
    $errno = curl_errno($curl);
    $code = curl_getinfo($curl, CURLINFO_HTTP_CODE);
    curl_close($curl);
    if ($errno || $body === false) {
        return null;
    }
    return ['code' => intval($code), 'body' => (string) $body];
}

// ---------------------------------------------------------------------
// Live price (fail closed: stale/unavailable => null, never invented)
// ---------------------------------------------------------------------

/**
 * Returns ['ton_usd'=>float,'trx_usd'=>float,'usd_irt'=>float,'at'=>int,
 * 'source'=>string] or null. Cache in PaySetting (120s fresh, usable up
 * to 600s when refetch fails; older than that => null).
 */
function navirapayFetchPrices()
{
    $now = time();
    $cacheRaw = navirapaySetting('navirapay_price_cache');
    $cache = $cacheRaw !== '' ? json_decode($cacheRaw, true) : null;
    if (is_array($cache) && !empty($cache['at']) && ($now - intval($cache['at'])) < 120
        && !empty($cache['ton_usd']) && !empty($cache['trx_usd']) && !empty($cache['usd_irt'])) {
        return $cache;
    }

    $tonUsd = null;
    $trxUsd = null;
    $source = '';

    // Primary: CoinGecko (with last_updated_at freshness check)
    $res = navirapayHttpGet('https://api.coingecko.com/api/v3/simple/price?ids=the-open-network,tron&vs_currencies=usd&include_last_updated_at=true');
    if ($res && $res['code'] === 200) {
        $data = json_decode($res['body'], true);
        $ton = $data['the-open-network'] ?? null;
        $trx = $data['tron'] ?? null;
        $fresh = function ($row) use ($now) {
            return is_array($row) && !empty($row['usd'])
                && (!isset($row['last_updated_at']) || ($now - intval($row['last_updated_at'])) < 1800);
        };
        if ($fresh($ton) && $fresh($trx)) {
            $tonUsd = floatval($ton['usd']);
            $trxUsd = floatval($trx['usd']);
            $source = 'coingecko';
        }
    }
    // Fallback: TonAPI rates
    if ($tonUsd === null || $trxUsd === null) {
        $res = navirapayHttpGet('https://tonapi.io/v2/rates?tokens=ton,trx&currencies=usd');
        if ($res && $res['code'] === 200) {
            $data = json_decode($res['body'], true);
            $ton = $data['rates']['TON']['prices']['USD'] ?? null;
            $trx = $data['rates']['TRX']['prices']['USD'] ?? null;
            if ($ton && $trx) {
                $tonUsd = floatval($ton);
                $trxUsd = floatval($trx);
                $source = 'tonapi';
            }
        }
    }
    // Sanity ranges; anything outside is treated as unavailable.
    if ($tonUsd === null || $trxUsd === null
        || $tonUsd < 0.01 || $tonUsd > 1000 || $trxUsd < 0.001 || $trxUsd > 100) {
        return navirapayPriceCacheIfUsable($cache, $now);
    }

    // USD -> toman: same bon-bast source the bot's rate_arze() uses,
    // with timeouts; fallback to the virtual-services USD rate when it
    // is fresh or an admin manual rate is configured.
    $usdIrt = null;
    $res = navirapayHttpGet('https://www.bon-bast.com/', [], 10);
    if ($res && $res['code'] === 200 && preg_match('/<span>\s*([\d,]+)\s*<\/span>/', $res['body'], $m)) {
        $usdIrt = floatval(str_replace(',', '', $m[1]));
        $source .= '+bonbast';
    }
    if ((!$usdIrt || $usdIrt < 10000 || $usdIrt > 10000000) && function_exists('vsGetUsdIrtRate') && function_exists('vsSetting')) {
        $cacheAt = intval(vsSetting('vs_rate_cache_time', 0));
        $manual = floatval(vsSetting('vs_usd_manual_rate', 0));
        if (($now - $cacheAt) < 1800 || $manual > 0) {
            $candidate = floatval(vsGetUsdIrtRate());
            if ($candidate >= 10000 && $candidate <= 10000000) {
                $usdIrt = $candidate;
                $source .= '+vsrate';
            }
        }
    }
    if (!$usdIrt || $usdIrt < 10000 || $usdIrt > 10000000) {
        return navirapayPriceCacheIfUsable($cache, $now);
    }

    $fresh = [
        'ton_usd' => $tonUsd,
        'trx_usd' => $trxUsd,
        'usd_irt' => $usdIrt,
        'at' => $now,
        'source' => $source,
    ];
    try {
        navirapaySetSetting('navirapay_price_cache', json_encode($fresh));
    } catch (Throwable $e) {
        // cache write failure must not block a valid fresh price
    }
    return $fresh;
}

function navirapayPriceCacheIfUsable($cache, $now)
{
    if (is_array($cache) && !empty($cache['at']) && ($now - intval($cache['at'])) <= 600
        && !empty($cache['ton_usd']) && !empty($cache['trx_usd']) && !empty($cache['usd_irt'])) {
        return $cache;
    }
    return null;
}

/**
 * Toman per whole coin (floored int), incl. optional admin spread %.
 * Null when no trustworthy live price exists (fail closed).
 */
function navirapayRateToman($method)
{
    $prices = navirapayFetchPrices();
    if (!$prices) {
        return null;
    }
    $usd = $method === 'ton' ? floatval($prices['ton_usd']) : floatval($prices['trx_usd']);
    $spread = floatval(navirapayNormalizeDigits(navirapaySetting('navirapay_spread_percent')));
    if ($spread < -50 || $spread > 50) {
        $spread = 0;
    }
    $rate = floor($usd * floatval($prices['usd_irt']) * (1 + $spread / 100));
    return $rate > 0 ? intval($rate) : null;
}

// ---------------------------------------------------------------------
// Toncenter v3: fetch + match incoming TON transfers
// Docs: GET https://toncenter.com/api/v3/transactions?account=&limit=&offset=&sort=desc
// X-API-Key header optional (1 RPS without key). Response:
// {transactions:[{hash,lt,now,description:{aborted,compute_ph:{success}},
//   in_msg:{source,destination(raw),value(nanotons string),bounced,
//           opcode,message_content:{decoded:{@type:"text_comment",comment}}}}]}
// ---------------------------------------------------------------------

function navirapayFetchTonTxs($wallet, $sinceTs)
{
    $headers = [];
    $key = trim(navirapaySetting('navirapay_toncenter_key'));
    if ($key !== '') {
        $headers[] = 'X-API-Key: ' . $key;
    }
    $txs = [];
    $limit = 100;
    for ($page = 0; $page < 5; $page++) {
        $url = 'https://toncenter.com/api/v3/transactions?account=' . rawurlencode($wallet)
            . '&limit=' . $limit . '&offset=' . ($page * $limit) . '&sort=desc';
        $res = navirapayHttpGet($url, $headers, 15);
        if (!$res) {
            return ['ok' => false, 'error' => 'connection', 'txs' => $txs];
        }
        if ($res['code'] === 429) {
            return ['ok' => false, 'error' => 'rate_limited', 'txs' => $txs];
        }
        if ($res['code'] !== 200) {
            return ['ok' => false, 'error' => 'http_' . $res['code'], 'txs' => $txs];
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data) || !isset($data['transactions']) || !is_array($data['transactions'])) {
            return ['ok' => false, 'error' => 'invalid_response', 'txs' => $txs];
        }
        $batch = $data['transactions'];
        $txs = array_merge($txs, $batch);
        if (count($batch) < $limit) {
            break;
        }
        $oldest = end($batch);
        if (isset($oldest['now']) && intval($oldest['now']) < intval($sinceTs) - 600) {
            break;
        }
    }
    return ['ok' => true, 'error' => null, 'txs' => $txs];
}

/**
 * Pure matcher over Toncenter v3 transaction arrays. Returns list of
 * incoming transfers to $walletRaw whose plain-text comment equals the
 * validation hash exactly (trimmed). Encrypted comments (opcode
 * 0x2167da4b, no text_comment decode), wrong/missing comments, bounced
 * or aborted txs never match.
 */
function navirapayMatchTonTxs(array $txs, $walletRaw, $validationHash, $createdAt)
{
    $matches = [];
    $walletRawUpper = strtoupper((string) $walletRaw);
    foreach ($txs as $tx) {
        if (!is_array($tx) || empty($tx['in_msg']) || !is_array($tx['in_msg'])) {
            continue;
        }
        $in = $tx['in_msg'];
        if (strtoupper((string) ($in['destination'] ?? '')) !== $walletRawUpper) {
            continue;
        }
        if (!empty($in['bounced'])) {
            continue;
        }
        $desc = $tx['description'] ?? [];
        if (!empty($desc['aborted'])) {
            continue;
        }
        if (isset($desc['compute_ph']['success']) && $desc['compute_ph']['success'] === false
            && empty($desc['compute_ph']['skipped'])) {
            continue;
        }
        $decoded = $in['message_content']['decoded'] ?? null;
        if (!is_array($decoded) || ($decoded['@type'] ?? ($decoded['type'] ?? '')) !== 'text_comment'
            || !isset($decoded['comment'])) {
            continue;
        }
        if (trim((string) $decoded['comment']) !== (string) $validationHash) {
            continue;
        }
        $now = intval($tx['now'] ?? ($in['created_at'] ?? 0));
        if ($now > 0 && $now < intval($createdAt) - 300) {
            continue; // before invoice existed (5 min clock-skew allowance)
        }
        $value = (string) ($in['value'] ?? '0');
        if (!preg_match('/^\d+$/', $value)) {
            continue;
        }
        $matches[] = [
            'tx_hash' => (string) ($tx['hash'] ?? ''),
            'lt' => (string) ($tx['lt'] ?? ''),
            'value_nano' => $value,
            'now' => $now,
            'source' => (string) ($in['source'] ?? ''),
        ];
    }
    // chronological, deduped by tx hash
    usort($matches, function ($a, $b) {
        return $a['now'] <=> $b['now'];
    });
    $seen = [];
    $out = [];
    foreach ($matches as $m) {
        if ($m['tx_hash'] !== '' && isset($seen[$m['tx_hash']])) {
            continue;
        }
        $seen[$m['tx_hash']] = true;
        $out[] = $m;
    }
    return $out;
}

/** Classify one matched transfer: ok|below_min|above_max|late */
function navirapayClassifyMatch($valueUnits, $minUnits, $maxUnits, $txNow, $expiresAt)
{
    if (navirapayCmpIntStr($valueUnits, $minUnits) < 0) {
        return 'below_min';
    }
    if ($txNow > 0 && $expiresAt > 0 && $txNow > $expiresAt) {
        return 'late';
    }
    if (navirapayCmpIntStr($valueUnits, $maxUnits) > 0) {
        return 'above_max';
    }
    return 'ok';
}

// ---------------------------------------------------------------------
// DB layer
// ---------------------------------------------------------------------

function navirapayGetByOrder($orderId)
{
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments WHERE id_order = ?");
    $stmt->execute([(string) $orderId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}

function navirapayGetById($id)
{
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments WHERE id = ?");
    $stmt->execute([intval($id)]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}

function navirapayGetByTxHash($txHash)
{
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments WHERE tx_hash = ?");
    $stmt->execute([(string) $txHash]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}

function navirapayLatestByStatus($method, $userId, $status)
{
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments
        WHERE id_user = ? AND method = ? AND status = ? ORDER BY id DESC LIMIT 1");
    $stmt->execute([intval($userId), $method, $status]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}

function navirapayUpdateRow($id, array $fields)
{
    global $pdo;
    $allowed = ['tx_hash', 'tx_lt', 'status', 'crypto_amount', 'manual_amount', 'rate_toman',
        'amount_toman', 'attempts', 'last_check_at', 'manual', 'admin_id', 'note',
        'manual_msg_chat', 'manual_msg_id', 'paid_at', 'expires_at',
        'alerted_at', 'api_failures', 'tracking_code', 'exact_amount', 'requested_toman'];
    $sets = [];
    $params = [];
    foreach ($fields as $k => $v) {
        if (!in_array($k, $allowed, true)) {
            continue;
        }
        $sets[] = $k . ' = ?';
        $params[] = $v;
    }
    if (!$sets) {
        return 0;
    }
    $sets[] = 'updated_at = ?';
    $params[] = time();
    $params[] = intval($id);
    $stmt = $pdo->prepare("UPDATE navirapay_payments SET " . implode(', ', $sets) . " WHERE id = ?");
    $stmt->execute($params);
    return $stmt->rowCount();
}

/**
 * Create (or reuse an open) invoice + its Payment_report row.
 * Payment_report starts Unpaid with price 0; the real toman amount is
 * written at credit time, then DirectPayment() credits the balance.
 */
function navirapayCreateInvoice($method, $userId)
{
    global $pdo;
    navirapayEnsureSetup();
    $cfg = navirapayMethodConfig($method);
    if (!$cfg['enabled']) {
        return ['ok' => false, 'reason' => 'disabled'];
    }
    $now = time();
    // Reuse an open invoice instead of spamming new hashes.
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments WHERE id_user = ? AND method = ? AND status = 'pending' AND expires_at > ? ORDER BY id DESC LIMIT 1");
    $stmt->execute([intval($userId), $method, $now]);
    $open = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($open) {
        return ['ok' => true, 'row' => $open, 'reused' => true, 'cfg' => $cfg];
    }
    // Creation rate limit: max 20 invoices / user / method / day.
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM navirapay_payments WHERE id_user = ? AND method = ? AND created_at > ?");
    $stmt->execute([intval($userId), $method, $now - 86400]);
    if (intval($stmt->fetchColumn()) >= 20) {
        return ['ok' => false, 'reason' => 'rate_limited'];
    }
    $orderId = 'np' . bin2hex(random_bytes(8));
    $hash = $method === 'ton' ? navirapayGenerateHash(20) : null;
    $expires = $now + navirapayExpirySeconds();
    $stmt = $pdo->prepare("INSERT INTO navirapay_payments
        (id_order, method, id_user, validation_hash, status, wallet, tracking_code, created_at, expires_at, updated_at)
        VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)");
    $stmt->execute([$orderId, $method, intval($userId), $hash, $cfg['wallet'], $orderId, $now, $expires, $now]);
    $stmt = $pdo->prepare("INSERT INTO Payment_report
        (id_user, id_order, time, price, payment_Status, Payment_Method, id_invoice, dec_not_confirmed)
        VALUES (?, ?, ?, 0, 'Unpaid', ?, '0|0', ?)");
    $stmt->execute([intval($userId), $orderId, date('Y/m/d H:i:s', $now),
        $method === 'ton' ? 'navirapay_ton' : 'navirapay_trx', $hash ?: '']);
    return ['ok' => true, 'row' => navirapayGetByOrder($orderId), 'reused' => false, 'cfg' => $cfg];
}

/**
 * The single idempotent credit path (auto + manual + cron all funnel
 * here). Atomic status claim first; only the winner credits.
 * Returns ['ok'=>bool,'reason'=>...,'toman'=>int]
 */
function navirapayCredit(array $row, $cryptoUnits, $rateToman, $txHash, $txLt, $manual, $adminId = null, $fixedToman = null)
{
    global $pdo, $textbotlang, $setting;
    navirapayEnsureSetup();
    $cfg = navirapayMethodConfig($row['method']);
    $decimals = $cfg['decimals'];
    // TRX-auto invoices credit the locked requested toman amount;
    // everything else converts at the given live rate (floored).
    $toman = $fixedToman !== null ? intval($fixedToman)
        : navirapayUnitsToToman($cryptoUnits, $rateToman, $decimals);
    if ($toman <= 0) {
        return ['ok' => false, 'reason' => 'zero_toman'];
    }
    if ($txHash) {
        $existing = navirapayGetByTxHash($txHash);
        if ($existing && intval($existing['id']) !== intval($row['id']) && $existing['status'] === 'paid') {
            return ['ok' => false, 'reason' => 'tx_already_used'];
        }
    }
    // Atomic claim.
    try {
        $claim = $pdo->prepare("UPDATE navirapay_payments
            SET status = 'paid', crypto_amount = ?, rate_toman = ?, amount_toman = ?,
                tx_hash = COALESCE(?, tx_hash), tx_lt = ?, manual = ?, admin_id = ?,
                paid_at = ?, updated_at = ?
            WHERE id = ? AND status IN ('pending','manual_pending','below_min','above_max','expired')");
        $claim->execute([(string) $cryptoUnits, intval($rateToman), $toman,
            $txHash ?: null, $txLt ?: null, $manual ? 1 : 0, $adminId,
            time(), time(), intval($row['id'])]);
    } catch (Throwable $e) {
        // Unique tx_hash collision etc: never credit on ambiguity.
        error_log('NaviraPay claim failed: ' . $e->getMessage());
        return ['ok' => false, 'reason' => 'claim_failed'];
    }
    if ($claim->rowCount() !== 1) {
        $fresh = navirapayGetById($row['id']);
        return ['ok' => false, 'reason' => ($fresh && $fresh['status'] === 'paid') ? 'already_paid' : 'not_claimable'];
    }
    try {
        $upd = $pdo->prepare("UPDATE Payment_report SET price = ?, dec_not_confirmed = ?
            WHERE id_order = ? AND payment_Status != 'paid'");
        $upd->execute([$toman, $txHash ?: ($row['validation_hash'] ?? ''), $row['id_order']]);
        if (!isset($textbotlang) || !is_array($textbotlang)) {
            $textbotlang = languagechange();
        }
        if (!isset($setting) || !is_array($setting)) {
            $setting = select("setting", "*");
        }
        DirectPayment($row['id_order']);
    } catch (Throwable $e) {
        // Roll the claim back to manual review; never paid-but-uncredited silently.
        error_log('NaviraPay credit failed: ' . $e->getMessage());
        navirapayUpdateRow($row['id'], ['status' => 'manual_pending', 'note' => 'credit_error']);
        $fresh = navirapayGetById($row['id']);
        if ($fresh) {
            navirapayNotifyManual($fresh, "⚠️ خطا در شارژ خودکار؛ لطفاً دستی بررسی کنید.");
        }
        return ['ok' => false, 'reason' => 'credit_error'];
    }
    // Wright's deposit receipt (exact design). The generic
    // DirectPayment balance-charged message is suppressed for
    // Navira Pay methods in function.php, so this is the only receipt.
    $human = navirapayUnitsToDecimal($cryptoUnits, $decimals);
    $coin = $row['method'] === 'ton' ? 'گرام (TON)' : 'ترون (TRX)';
    list($receiptText, $receiptEntities) = navirapayReceiptMessage($row, $toman);
    navirapaySendRendered($row['id_user'], $receiptText, $receiptEntities,
        navirapayBackKeyboard('navirapay'));
    navirapayReportPaid($row, $human, $coin, $rateToman, $toman, $txHash, $manual);
    return ['ok' => true, 'reason' => 'credited', 'toman' => $toman];
}

function navirapayTopicId()
{
    try {
        $row = select("topicid", "idreport", "report", "navirapay", "select");
        return intval($row['idreport'] ?? 0);
    } catch (Throwable $e) {
        return 0;
    }
}

/** Send to the «ناویرا پی» topic; fall back to payment-report topic, then admins. */
function navirapaySendToTopic($text, $keyboardJson = null)
{
    global $setting;
    if (!isset($setting) || !is_array($setting)) {
        $setting = select("setting", "*");
    }
    $chatId = trim((string) ($setting['Channel_Report'] ?? ''));
    if ($chatId !== '' && $chatId !== '0') {
        $thread = navirapayTopicId();
        if ($thread <= 0) {
            $fallback = select("topicid", "idreport", "report", "paymentreport", "select");
            $thread = intval($fallback['idreport'] ?? 0);
        }
        $params = ['chat_id' => $chatId, 'text' => $text, 'parse_mode' => 'HTML'];
        if ($thread > 0) {
            $params['message_thread_id'] = $thread;
        }
        if ($keyboardJson) {
            $params['reply_markup'] = $keyboardJson;
        }
        $res = telegram('sendMessage', $params);
        if (!empty($res['ok'])) {
            return ['chat_id' => $chatId, 'message_id' => $res['result']['message_id'] ?? null];
        }
        // Topic may have been deleted: retry in General.
        unset($params['message_thread_id']);
        $res = telegram('sendMessage', $params);
        if (!empty($res['ok'])) {
            return ['chat_id' => $chatId, 'message_id' => $res['result']['message_id'] ?? null];
        }
    }
    // Last resort: private message to every admin so nothing is lost.
    $adminIds = select("admin", "id_admin", null, null, "FETCH_COLUMN");
    $sent = null;
    if (is_array($adminIds)) {
        foreach ($adminIds as $adminId) {
            $res = sendmessage($adminId, $text, $keyboardJson, 'HTML');
            if (!empty($res['ok']) && $sent === null) {
                $sent = ['chat_id' => (string) $adminId, 'message_id' => $res['result']['message_id'] ?? null];
            }
        }
    }
    return $sent;
}

function navirapayReportPaid(array $row, $human, $coin, $rateToman, $toman, $txHash, $manual)
{
    $user = select("user", "*", "id", $row['id_user'], "select");
    $text = "💎 <b>پرداخت ناویرا پی</b> (" . ($manual ? 'دستی' : 'خودکار') . ")\n"
        . "👤 کاربر: <code>" . $row['id_user'] . "</code>" . (!empty($user['username']) ? " @" . htmlspecialchars((string) $user['username']) : '') . "\n"
        . "🪙 مقدار: " . $human . " " . $coin . "\n"
        . "💱 نرخ: " . number_format(intval($rateToman)) . " تومان\n"
        . "💰 شارژ: " . number_format(intval($toman)) . " تومان\n"
        . "🧾 سفارش: <code>" . $row['id_order'] . "</code>"
        . "\n🛒 کد پیگیری: <code>" . htmlspecialchars(navirapayTrackingCode($row)) . "</code>"
        . ($txHash ? "\n🔗 تراکنش: <code>" . htmlspecialchars((string) $txHash) . "</code>" : '');
    navirapaySendToTopic($text);
}

/** Post a manual-review request with approve/reject buttons (deduped by caller). */
function navirapayNotifyManual(array $row, $extra = '')
{
    $cfg = navirapayMethodConfig($row['method']);
    $user = select("user", "*", "id", $row['id_user'], "select");
    $coin = $row['method'] === 'ton' ? 'گرام (TON)' : 'ترون (TRX)';
    $text = "🧾 <b>درخواست بررسی دستی ناویرا پی</b>\n"
        . "🪙 روش: " . $coin . "\n"
        . "👤 کاربر: <code>" . $row['id_user'] . "</code>" . (!empty($user['username']) ? " @" . htmlspecialchars((string) $user['username']) : '') . "\n"
        . "🧾 سفارش: <code>" . $row['id_order'] . "</code>\n"
        . "🛒 کد پیگیری: <code>" . htmlspecialchars(navirapayTrackingCode($row)) . "</code>\n"
        . "🏦 ولت مقصد: <code>" . htmlspecialchars((string) $row['wallet']) . "</code>\n";
    if (!empty($row['exact_amount'])) {
        $text .= "🎯 مبلغ دقیق فاکتور: " . navirapayFormatSun6($row['exact_amount']) . " ترون"
            . (!empty($row['requested_toman'])
                ? " (معادل " . number_format(intval($row['requested_toman'])) . " تومان)" : '') . "\n";
    }
    if (!empty($row['validation_hash'])) {
        $text .= "🔐 هش اعتبارسنجی: <code>" . htmlspecialchars((string) $row['validation_hash']) . "</code>\n";
    }
    if (!empty($row['tx_hash'])) {
        $text .= "🔗 هش تراکنش: <code>" . htmlspecialchars((string) $row['tx_hash']) . "</code>\n";
        if ($row['method'] === 'trx') {
            $text .= "🌐 https://tronscan.org/#/transaction/" . $row['tx_hash'] . "\n";
        }
    }
    if (!empty($row['crypto_amount'])) {
        $text .= "💵 مقدار یافت‌شده: " . navirapayUnitsToDecimal($row['crypto_amount'], $cfg['decimals']) . " " . $cfg['coin_label'] . "\n";
    }
    if (!empty($row['note'])) {
        $text .= "📝 علت بررسی: " . navirapayNoteLabel($row['note'])
            . " (" . htmlspecialchars((string) $row['note']) . ")\n";
    }
    if ($extra !== '') {
        $text .= $extra . "\n";
    }
    $keyboard = json_encode(['inline_keyboard' => [[
        ['text' => '✅ تایید و شارژ', 'callback_data' => 'navirapay_adm_approve_' . $row['id'], 'style' => 'success'],
        ['text' => '❌ رد درخواست', 'callback_data' => 'navirapay_adm_reject_' . $row['id'], 'style' => 'danger'],
    ]]]);
    $sent = navirapaySendToTopic($text, $keyboard);
    if ($sent) {
        navirapayUpdateRow($row['id'], [
            'manual_msg_chat' => (string) $sent['chat_id'],
            'manual_msg_id' => $sent['message_id'] ? intval($sent['message_id']) : null,
        ]);
    }
    return $sent;
}

/** Human-readable Persian label for an escalation reason. */
function navirapayNoteLabel($note)
{
    $labels = [
        'below_min' => 'مبلغ کمتر از حداقل',
        'above_max' => 'مبلغ بیشتر از حداکثر',
        'late' => 'پرداخت بعد از انقضای فاکتور',
        'multiple_tx_same_hash' => 'چند تراکنش با یک هش اعتبارسنجی',
        'price_unavailable' => 'قیمت لحظه‌ای در دسترس نبود',
        'credit_error' => 'خطا در شارژ خودکار',
        'trx_manual' => 'ثبت هش تراکنش ترون توسط کاربر',
        'trx_rounded_amount' => 'مبلغ ترون رُند/غیردقیق ارسال شده',
        'trx_near_amount' => 'مبلغ ترون نزدیک به مبلغ دقیق فاکتور',
        'trx_late' => 'پرداخت ترون بعد از انقضای فاکتور',
        'trx_multiple_exact' => 'چند پرداخت با مبلغ دقیق یک فاکتور',
        'trx_hash_fallback' => 'ثبت هش توسط کاربر (تایید خودکار انجام نشد)',
        'resubmitted_after_reject' => 'ثبت دوباره پس از رد شدن',
        'user_manual' => 'درخواست دستی نسخه قبلی',
        'user_manual_no_hash' => 'درخواست دستی نسخه قبلی',
    ];
    if (isset($labels[$note])) {
        return $labels[$note];
    }
    if (strpos((string) $note, 'credit_') === 0) {
        return 'خطا در شارژ خودکار';
    }
    return (string) $note;
}

/**
 * Record a Toncenter API failure for a pending invoice. After a
 * threshold of consecutive failures the admin topic gets ONE alert
 * (deduped via alerted_at) — transient errors never spam the topic,
 * and the invoice stays pending so auto-credit can still recover.
 */
function navirapayNoteApiFailure(array $row, $error = '')
{
    global $pdo;
    $threshold = 5;
    try {
        $stmt = $pdo->prepare("UPDATE navirapay_payments
            SET api_failures = api_failures + 1, updated_at = ?
            WHERE id = ? AND status = 'pending'");
        $stmt->execute([time(), intval($row['id'])]);
    } catch (Throwable $e) {
        return false;
    }
    $fresh = navirapayGetById($row['id']);
    if (!$fresh || intval($fresh['api_failures'] ?? 0) < $threshold
        || !empty($fresh['alerted_at'])) {
        return false;
    }
    // Claim the alert atomically so cron+check races send it once.
    $claim = $pdo->prepare("UPDATE navirapay_payments SET alerted_at = ?
        WHERE id = ? AND alerted_at IS NULL");
    $claim->execute([time(), intval($row['id'])]);
    if ($claim->rowCount() !== 1) {
        return false;
    }
    $user = select("user", "*", "id", $fresh['id_user'], "select");
    $netName = $fresh['method'] === 'trx' ? 'ترون (TronGrid)' : 'تون (Toncenter)';
    $text = "⚠️ <b>خطای مکرر در بررسی شبکه " . $netName . " — ناویرا پی</b>\n"
        . "👤 کاربر: <code>" . $fresh['id_user'] . "</code>"
        . (!empty($user['username']) ? " @" . htmlspecialchars((string) $user['username']) : '') . "\n"
        . "🧾 سفارش: <code>" . $fresh['id_order'] . "</code>\n"
        . (!empty($fresh['validation_hash'])
            ? "🔐 هش اعتبارسنجی: <code>" . htmlspecialchars((string) $fresh['validation_hash']) . "</code>\n" : '')
        . (!empty($fresh['exact_amount'])
            ? "🎯 مبلغ دقیق فاکتور: " . navirapayFormatSun6($fresh['exact_amount']) . " ترون\n" : '')
        . "🛒 کد پیگیری: <code>" . htmlspecialchars(navirapayTrackingCode($fresh)) . "</code>\n"
        . "🏦 ولت مقصد: <code>" . htmlspecialchars((string) $fresh['wallet']) . "</code>\n"
        . "📝 خواندن تراکنش‌ها از شبکه چند بار پشت سر هم ناموفق بوده"
        . ($error !== '' ? " (" . htmlspecialchars((string) $error) . ")" : '')
        . ". فاکتور همچنان در وضعیت انتظار است و با برگشت شبکه خودکار بررسی می‌شود؛ "
        . "اگر کاربر پرداخت کرده و شارژ نشده، دستی بررسی کنید.";
    navirapaySendToTopic($text);
    return true;
}

/**
 * Move an invoice into manual review exactly once and notify the topic.
 * Returns true when this call performed the transition.
 */
function navirapayToManual(array $row, $note, $txHash = null, $cryptoUnits = null)
{
    global $pdo;
    $stmt = $pdo->prepare("UPDATE navirapay_payments
        SET status = 'manual_pending', note = ?, tx_hash = COALESCE(?, tx_hash),
            crypto_amount = COALESCE(?, crypto_amount), manual = 1, updated_at = ?
        WHERE id = ? AND status IN ('pending','below_min','above_max','expired')");
    try {
        $stmt->execute([$note, $txHash ?: null, $cryptoUnits ?: null, time(), intval($row['id'])]);
    } catch (Throwable $e) {
        error_log('NaviraPay to-manual failed: ' . $e->getMessage());
        return false;
    }
    if ($stmt->rowCount() !== 1) {
        return false;
    }
    $fresh = navirapayGetById($row['id']);
    if ($fresh) {
        navirapayNotifyManual($fresh);
    }
    return true;
}

/**
 * Shared TON processing for the check button and the cron poller.
 * $txs may be pre-fetched (cron shares one fetch across invoices).
 * Returns ['result' => credited|already_paid|not_found|api_error|
 *          price_unavailable|below_min|above_max|late|multiple, ...]
 */
function navirapayProcessTonInvoice(array $row, $txs = null)
{
    $cfg = navirapayMethodConfig('ton');
    $parsed = navirapayTonParseAddress($row['wallet']);
    if (!$parsed) {
        return ['result' => 'api_error', 'error' => 'bad_wallet'];
    }
    if ($txs === null) {
        $fetch = navirapayFetchTonTxs($row['wallet'], intval($row['created_at']));
        if (!$fetch['ok'] && empty($fetch['txs'])) {
            navirapayNoteApiFailure($row, $fetch['error']);
            return ['result' => 'api_error', 'error' => $fetch['error']];
        }
        if (!empty($row['api_failures'])) {
            navirapayUpdateRow($row['id'], ['api_failures' => 0]);
        }
        $txs = $fetch['txs'];
    }
    $matches = navirapayMatchTonTxs($txs, $parsed['raw'], $row['validation_hash'], intval($row['created_at']));
    if (count($matches) === 0) {
        return ['result' => 'not_found'];
    }
    if (count($matches) > 1) {
        // Same hash reused for several transfers: never guess — manual.
        $total = '0';
        foreach ($matches as $m) {
            $total = navirapayAddIntStr($total, $m['value_nano']);
        }
        navirapayToManual($row, 'multiple_tx_same_hash', $matches[0]['tx_hash'], $total);
        return ['result' => 'multiple', 'matches' => $matches];
    }
    $match = $matches[0];
    $class = navirapayClassifyMatch($match['value_nano'], $cfg['min_units'], $cfg['max_units'],
        $match['now'], intval($row['expires_at']));
    if ($class === 'below_min') {
        // No auto-credit below the minimum, but the bot itself reports
        // the payment to the admin topic (no user manual button).
        navirapayToManual($row, 'below_min', $match['tx_hash'], $match['value_nano']);
        return ['result' => 'below_min', 'match' => $match];
    }
    if ($class === 'above_max' || $class === 'late') {
        navirapayToManual($row, $class, $match['tx_hash'], $match['value_nano']);
        return ['result' => $class, 'match' => $match];
    }
    $rate = navirapayRateToman('ton');
    if ($rate === null) {
        // Found the money but no trustworthy price: never guess a rate,
        // hand it to the admin topic automatically.
        navirapayToManual($row, 'price_unavailable', $match['tx_hash'], $match['value_nano']);
        return ['result' => 'price_unavailable', 'match' => $match];
    }
    $credit = navirapayCredit($row, $match['value_nano'], $rate, $match['tx_hash'], $match['lt'], false);
    if ($credit['ok']) {
        return ['result' => 'credited', 'toman' => $credit['toman'], 'match' => $match];
    }
    if ($credit['reason'] === 'already_paid') {
        return ['result' => 'already_paid'];
    }
    if ($credit['reason'] !== 'credit_error') {
        // credit_error already notified the topic inside navirapayCredit.
        navirapayToManual($row, 'credit_' . $credit['reason'], $match['tx_hash'], $match['value_nano']);
    }
    return ['result' => 'api_error', 'error' => $credit['reason'], 'match' => $match];
}

function navirapayAddIntStr($a, $b)
{
    $a = ltrim((string) $a, '0');
    $b = ltrim((string) $b, '0');
    if ($a === '') return $b === '' ? '0' : $b;
    if ($b === '') return $a;
    $i = strlen($a) - 1;
    $j = strlen($b) - 1;
    $carry = 0;
    $out = '';
    while ($i >= 0 || $j >= 0 || $carry > 0) {
        $sum = $carry + ($i >= 0 ? intval($a[$i--]) : 0) + ($j >= 0 ? intval($b[$j--]) : 0);
        $out = ($sum % 10) . $out;
        $carry = intdiv($sum, 10);
    }
    return $out;
}


// ---------------------------------------------------------------------
// TronGrid v1: fetch + parse incoming native TRX transfers
// Docs (developers.tron.network): GET
// https://api.trongrid.io/v1/accounts/{address}/transactions
//   ?only_to=true&only_confirmed=true&limit=200 (max 200)
//   &order_by=block_timestamp,desc&min_block_timestamp={ms}
//   &fingerprint={meta.fingerprint of previous page, same filters}
// Header TRON-PRO-API-KEY. Response: {data:[{txID, block_timestamp(ms),
// ret:[{contractRet}], raw_data:{contract:[{type:"TransferContract",
// parameter:{value:{amount(sun), owner_address(hex), to_address(hex)}}}]}}],
// success:true, meta:{fingerprint, links:{next}}}
// ---------------------------------------------------------------------

function navirapayFetchTrxTxs($wallet, $sinceTs)
{
    $headers = [];
    $key = trim(navirapaySetting('navirapay_trongrid_key'));
    if ($key !== '') {
        $headers[] = 'TRON-PRO-API-KEY: ' . $key;
    }
    $txs = [];
    $fingerprint = null;
    $minMs = max(0, (intval($sinceTs) - 300)) * 1000;
    for ($page = 0; $page < 5; $page++) {
        $url = 'https://api.trongrid.io/v1/accounts/' . rawurlencode($wallet)
            . '/transactions?only_to=true&only_confirmed=true&limit=200'
            . '&order_by=block_timestamp,desc&min_block_timestamp=' . $minMs;
        if ($fingerprint !== null && $fingerprint !== '') {
            $url .= '&fingerprint=' . rawurlencode($fingerprint);
        }
        $res = navirapayHttpGet($url, $headers, 15);
        if (!$res) {
            return ['ok' => false, 'error' => 'connection', 'txs' => $txs];
        }
        if ($res['code'] === 429) {
            return ['ok' => false, 'error' => 'rate_limited', 'txs' => $txs];
        }
        if ($res['code'] !== 200) {
            return ['ok' => false, 'error' => 'http_' . $res['code'], 'txs' => $txs];
        }
        $data = json_decode($res['body'], true);
        if (!is_array($data) || !isset($data['data']) || !is_array($data['data'])) {
            return ['ok' => false, 'error' => 'invalid_response', 'txs' => $txs];
        }
        $batch = $data['data'];
        $txs = array_merge($txs, $batch);
        $fingerprint = $data['meta']['fingerprint'] ?? null;
        if (count($batch) < 200 || !$fingerprint) {
            break;
        }
    }
    return ['ok' => true, 'error' => null, 'txs' => $txs];
}

/**
 * Look up one transaction by hash via TronGrid solidified node APIs
 * (developers.tron.network): POST /walletsolidity/gettransactionbyid
 * for the tx body + POST /walletsolidity/gettransactioninfobyid for
 * the receipt (result not FAILED, receipt.result SUCCESS when present).
 * Returns the parsed incoming transfer to $wallet, or null.
 */
function navirapayFetchTrxTxByHash($txHash, $wallet)
{
    $headers = [];
    $key = trim(navirapaySetting('navirapay_trongrid_key'));
    if ($key !== '') {
        $headers[] = 'TRON-PRO-API-KEY: ' . $key;
    }
    $walletHex = navirapayTronHexAddress($wallet);
    if (!$walletHex) {
        return null;
    }
    $txId = strtolower((string) $txHash);
    $res = navirapayHttpPostJson('https://api.trongrid.io/walletsolidity/gettransactionbyid',
        ['value' => $txId], $headers, 15);
    if (!$res || $res['code'] !== 200) {
        return null;
    }
    $tx = json_decode($res['body'], true);
    if (!is_array($tx) || empty($tx['txID'])
        || strtolower((string) $tx['txID']) !== $txId) {
        return null;
    }
    // Solidified receipt check: never prefill from a failed tx.
    $infoRes = navirapayHttpPostJson(
        'https://api.trongrid.io/walletsolidity/gettransactioninfobyid',
        ['value' => $txId], $headers, 15);
    if ($infoRes && $infoRes['code'] === 200) {
        $info = json_decode($infoRes['body'], true);
        if (is_array($info) && !empty($info)) {
            if (($info['result'] ?? '') === 'FAILED') {
                return null;
            }
            $receiptResult = $info['receipt']['result'] ?? null;
            if ($receiptResult !== null && strtoupper((string) $receiptResult) !== 'SUCCESS') {
                return null;
            }
            if (!empty($info['blockTimeStamp'])) {
                $tx['block_timestamp'] = intval($info['blockTimeStamp']);
            }
        }
    }
    $parsed = navirapayParseTrxTxs([$tx], $walletHex, 0);
    foreach ($parsed as $t) {
        if ($t['tx_hash'] === $txId) {
            return $t;
        }
    }
    return null;
}

/**
 * Pure parser over TronGrid v1 transaction arrays. Returns incoming
 * native TRX transfers to $walletHex: confirmed shape only is fetched
 * (only_confirmed=true), contractRet must be SUCCESS when present,
 * TransferContract only, destination must match, amount in sun.
 */
function navirapayParseTrxTxs(array $txs, $walletHex, $createdAt)
{
    $out = [];
    $walletHex = strtolower((string) $walletHex);
    foreach ($txs as $tx) {
        if (!is_array($tx) || empty($tx['txID'])) {
            continue;
        }
        $ret = $tx['ret'][0]['contractRet'] ?? null;
        if ($ret !== null && strtoupper((string) $ret) !== 'SUCCESS') {
            continue;
        }
        $tsMs = intval($tx['block_timestamp'] ?? 0);
        if ($tsMs <= 0) {
            $tsMs = intval($tx['raw_data']['timestamp'] ?? 0);
        }
        $ts = $tsMs > 0 ? intdiv($tsMs, 1000) : 0;
        if ($ts > 0 && $createdAt > 0 && $ts < intval($createdAt) - 300) {
            continue; // before invoice existed (5 min clock-skew allowance)
        }
        $contracts = $tx['raw_data']['contract'] ?? [];
        if (!is_array($contracts)) {
            continue;
        }
        foreach ($contracts as $contract) {
            if (($contract['type'] ?? '') !== 'TransferContract') {
                continue;
            }
            $value = $contract['parameter']['value'] ?? [];
            $to = strtolower((string) ($value['to_address'] ?? ''));
            if (strpos($to, '0x') === 0) {
                $to = substr($to, 2);
            }
            if ($to !== $walletHex) {
                continue;
            }
            $amount = $value['amount'] ?? null;
            if ($amount === null || !preg_match('/^\d+$/', (string) $amount)) {
                continue;
            }
            $out[] = [
                'tx_hash' => strtolower((string) $tx['txID']),
                'amount_sun' => (string) $amount,
                'now' => $ts,
                'from' => (string) ($value['owner_address'] ?? ''),
            ];
        }
    }
    usort($out, function ($a, $b) {
        return $a['now'] <=> $b['now'];
    });
    return $out;
}

/**
 * Create a TRX-auto invoice for a locked toman amount: exact TRX amount
 * = ceil(toman/rate) in sun + a small unique identifier offset (1..9999
 * sun), unique among open/recent auto invoices (DB-checked, retried).
 * Returns ['ok'=>bool,'reason'=>...,'row'=>...,'cfg'=>...]
 */
function navirapayCreateTrxAutoInvoice($userId, $toman)
{
    global $pdo;
    navirapayEnsureSetup();
    $cfg = navirapayMethodConfig('trx');
    if (!$cfg['auto_enabled']) {
        return ['ok' => false, 'reason' => 'disabled', 'cfg' => $cfg];
    }
    $toman = intval($toman);
    if ($toman < 5000) {
        return ['ok' => false, 'reason' => 'amount_too_small', 'cfg' => $cfg];
    }
    $now = time();
    // Reuse the user's open auto invoice for the same amount.
    $stmt = $pdo->prepare("SELECT * FROM navirapay_payments
        WHERE id_user = ? AND method = 'trx' AND status = 'pending'
        AND exact_amount IS NOT NULL AND requested_toman = ? AND expires_at > ?
        ORDER BY id DESC LIMIT 1");
    $stmt->execute([intval($userId), $toman, $now]);
    $open = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($open) {
        return ['ok' => true, 'row' => $open, 'reused' => true, 'cfg' => $cfg];
    }
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM navirapay_payments
        WHERE id_user = ? AND method = 'trx' AND created_at > ?");
    $stmt->execute([intval($userId), $now - 86400]);
    if (intval($stmt->fetchColumn()) >= 20) {
        return ['ok' => false, 'reason' => 'rate_limited', 'cfg' => $cfg];
    }
    $rate = navirapayRateToman('trx');
    if ($rate === null) {
        return ['ok' => false, 'reason' => 'price_unavailable', 'cfg' => $cfg];
    }
    $baseSun = navirapayTomanToSunCeil($toman, $rate);
    if ($baseSun === null) {
        return ['ok' => false, 'reason' => 'price_unavailable', 'cfg' => $cfg];
    }
    if (navirapayCmpIntStr($baseSun, $cfg['min_units']) < 0) {
        return ['ok' => false, 'reason' => 'below_min', 'cfg' => $cfg, 'rate' => $rate];
    }
    if (navirapayCmpIntStr($baseSun, $cfg['max_units']) > 0) {
        return ['ok' => false, 'reason' => 'above_max', 'cfg' => $cfg, 'rate' => $rate];
    }
    // Unique exact amount among open/recent (7 days) auto invoices.
    $exactSun = null;
    for ($try = 0; $try < 60; $try++) {
        $offset = $try < 40 ? random_int(1, 9999) : 10000 + $try;
        $candidate = navirapayAddIntStr($baseSun, (string) $offset);
        if (navirapayCmpIntStr($candidate, $cfg['max_units']) > 0) {
            continue;
        }
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM navirapay_payments
            WHERE exact_amount = ? AND (status IN ('pending','manual_pending')
            OR created_at > ?)");
        $stmt->execute([$candidate, $now - 7 * 86400]);
        if (intval($stmt->fetchColumn()) === 0) {
            $exactSun = $candidate;
            break;
        }
    }
    if ($exactSun === null) {
        return ['ok' => false, 'reason' => 'amount_collision', 'cfg' => $cfg];
    }
    $orderId = 'np' . bin2hex(random_bytes(8));
    $expires = $now + navirapayTrxAutoExpirySeconds();
    $stmt = $pdo->prepare("INSERT INTO navirapay_payments
        (id_order, method, id_user, status, wallet, tracking_code, exact_amount,
         requested_toman, rate_toman, amount_toman, created_at, expires_at, updated_at)
        VALUES (?, 'trx', ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    $stmt->execute([$orderId, intval($userId), $cfg['wallet'], $orderId, $exactSun,
        $toman, $rate, $toman, $now, $expires, $now]);
    $stmt = $pdo->prepare("INSERT INTO Payment_report
        (id_user, id_order, time, price, payment_Status, Payment_Method, id_invoice, dec_not_confirmed)
        VALUES (?, ?, ?, ?, 'Unpaid', 'navirapay_trx', '0|0', ?)");
    $stmt->execute([intval($userId), $orderId, date('Y/m/d H:i:s', $now), $toman, $orderId]);
    return ['ok' => true, 'row' => navirapayGetByOrder($orderId),
        'reused' => false, 'cfg' => $cfg, 'rate' => $rate];
}

/**
 * Shared TRX-auto processing for the check button and the cron poller.
 * Exact amount inside the invoice window credits the locked toman
 * amount once; rounded/near amounts and late exact payments escalate
 * to the admin topic exactly once; unrelated deposits are ignored.
 * Returns ['result' => credited|already_paid|not_found|api_error|
 *          near|late|multiple, ...]
 */
function navirapayProcessTrxAutoInvoice(array $row, $txs = null)
{
    global $pdo;
    if (empty($row['exact_amount'])) {
        return ['result' => 'not_found'];
    }
    $cfg = navirapayMethodConfig('trx');
    $walletHex = navirapayTronHexAddress($row['wallet']);
    if (!$walletHex) {
        return ['result' => 'api_error', 'error' => 'bad_wallet'];
    }
    if ($txs === null) {
        $fetch = navirapayFetchTrxTxs($row['wallet'], intval($row['created_at']));
        if (!$fetch['ok'] && empty($fetch['txs'])) {
            navirapayNoteApiFailure($row, $fetch['error']);
            return ['result' => 'api_error', 'error' => $fetch['error']];
        }
        if (!empty($row['api_failures'])) {
            navirapayUpdateRow($row['id'], ['api_failures' => 0]);
        }
        $txs = $fetch['txs'];
    }
    $transfers = navirapayParseTrxTxs($txs, $walletHex, intval($row['created_at']));
    $exact = [];
    $near = [];
    foreach ($transfers as $t) {
        // A tx already claimed by another payment never attaches here.
        $existing = navirapayGetByTxHash($t['tx_hash']);
        if ($existing && intval($existing['id']) !== intval($row['id'])) {
            continue;
        }
        if ((string) $t['amount_sun'] === (string) $row['exact_amount']) {
            $exact[] = $t;
            continue;
        }
        if (!navirapayTrxNearAmount($row['exact_amount'], $t['amount_sun'])) {
            continue;
        }
        // Near candidate must not be another open invoice's exact amount.
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM navirapay_payments
            WHERE exact_amount = ? AND id != ? AND status IN ('pending','manual_pending')");
        $stmt->execute([$t['amount_sun'], intval($row['id'])]);
        if (intval($stmt->fetchColumn()) > 0) {
            continue;
        }
        // Only escalate near amounts inside/just after the window, so an
        // old unrelated deposit cannot attach to a fresh invoice.
        if ($t['now'] > 0 && $t['now'] > intval($row['expires_at']) + 3600) {
            continue;
        }
        $near[] = $t;
    }
    if (count($exact) > 1) {
        $total = '0';
        foreach ($exact as $m) {
            $total = navirapayAddIntStr($total, $m['amount_sun']);
        }
        navirapayToManual($row, 'trx_multiple_exact', $exact[0]['tx_hash'], $total);
        return ['result' => 'multiple', 'matches' => $exact];
    }
    if (count($exact) === 1) {
        $match = $exact[0];
        if ($match['now'] > 0 && $match['now'] > intval($row['expires_at'])) {
            navirapayToManual($row, 'trx_late', $match['tx_hash'], $match['amount_sun']);
            return ['result' => 'late', 'match' => $match];
        }
        $credit = navirapayCredit($row, $match['amount_sun'],
            intval($row['rate_toman'] ?? 0), $match['tx_hash'], null, false, null,
            intval($row['requested_toman'] ?? $row['amount_toman'] ?? 0));
        if ($credit['ok']) {
            return ['result' => 'credited', 'toman' => $credit['toman'], 'match' => $match];
        }
        if ($credit['reason'] === 'already_paid') {
            return ['result' => 'already_paid'];
        }
        if ($credit['reason'] !== 'credit_error') {
            navirapayToManual($row, 'credit_' . $credit['reason'],
                $match['tx_hash'], $match['amount_sun']);
        }
        return ['result' => 'api_error', 'error' => $credit['reason'], 'match' => $match];
    }
    if (count($near) >= 1) {
        // Rounded / slightly-off amount: bot itself sends it to the
        // admin topic for manual review (deduped by navirapayToManual).
        $match = $near[0];
        $note = navirapayIsRoundedForm($row['exact_amount'], $match['amount_sun'])
            ? 'trx_rounded_amount' : 'trx_near_amount';
        navirapayToManual($row, $note, $match['tx_hash'], $match['amount_sun']);
        return ['result' => 'near', 'match' => $match];
    }
    return ['result' => 'not_found'];
}

// ---------------------------------------------------------------------
// User flow
// ---------------------------------------------------------------------

function navirapayAnswerCallback($text = '', $alert = false)
{
    global $callback_query_id;
    if (!empty($callback_query_id)) {
        telegram('answerCallbackQuery', [
            'callback_query_id' => $callback_query_id,
            'text' => $text,
            'show_alert' => $alert,
        ]);
    }
}


/** Toman amount entered in the charge flow (Processing_value), or null. */
function navirapayChargeAmountContext()
{
    global $user;
    $value = $user['Processing_value'] ?? null;
    if ($value === null || !preg_match('/^\d{4,12}$/', trim((string) $value))) {
        return null;
    }
    $amount = intval($value);
    return $amount >= 5000 ? $amount : null;
}

/** Parse a typed toman amount (Persian digits / separators ok), or null. */
function navirapayParseTomanAmount($text)
{
    $t = trim(navirapayNormalizeDigits((string) $text));
    $t = str_replace([',', ' ', 'تومان'], '', $t);
    if (!preg_match('/^\d{4,12}$/', $t)) {
        return null;
    }
    return intval($t);
}

/** Ask for the TRX charge amount in toman (edit in place, back+cancel). */
function navirapayShowTrxAmountPrompt($fromId, $messageId, array $cfg)
{
    $rate = navirapayRateToman('trx');
    $lines = "🔺 <b>شارژ حساب با ترون (TRX) — خودکار</b>\n\n"
        . "مبلغ شارژ را به <b>تومان</b> ارسال کنید تا فاکتور پرداخت دقیق ترون ساخته شود.\n\n"
        . "👈 حداقل: " . $cfg['min_human'] . " ترون"
        . ($rate ? " (حدود " . number_format((int) floor(floatval($cfg['min_human']) * $rate)) . " تومان)" : '')
        . "\n👈 حداکثر: " . $cfg['max_human'] . " ترون"
        . ($rate ? " (حدود " . number_format((int) floor(floatval($cfg['max_human']) * $rate)) . " تومان)" : '')
        . ($rate ? "\n💱 نرخ لحظه‌ای هر ترون: " . number_format($rate) . " تومان" : '')
        . navirapayEscapeHint();
    navirapayAdminShowHtml($fromId, $messageId, $lines,
        navirapayPromptKeyboard('navirapay', 'navirapay_cancel_user'));
    step('navirapay_trx_amount', $fromId);
}

/** Create/reuse a TRX-auto invoice for $toman and show its page. */
function navirapayShowTrxAutoInvoice($fromId, $messageId, array $cfg, $toman)
{
    $created = navirapayCreateTrxAutoInvoice($fromId, $toman);
    if (!$created['ok']) {
        $rate = $created['rate'] ?? navirapayRateToman('trx');
        switch ($created['reason']) {
            case 'below_min':
                $msg = "⚠️ مبلغ شارژ کمتر از حداقل است. حداقل پرداخت "
                    . $cfg['min_human'] . " ترون"
                    . ($rate ? " (حدود " . number_format((int) ceil(floatval($cfg['min_human']) * $rate)) . " تومان)" : '')
                    . " است؛ مبلغ بیشتری وارد کنید.";
                break;
            case 'above_max':
                $msg = "⚠️ مبلغ شارژ بیشتر از حداکثر است. حداکثر پرداخت "
                    . $cfg['max_human'] . " ترون"
                    . ($rate ? " (حدود " . number_format((int) floor(floatval($cfg['max_human']) * $rate)) . " تومان)" : '')
                    . " است؛ مبلغ کمتری وارد کنید.";
                break;
            case 'price_unavailable':
                $msg = "⚠️ نرخ لحظه‌ای ترون در دسترس نیست؛ چند دقیقه دیگر دوباره تلاش کنید.";
                break;
            case 'rate_limited':
                $msg = "⛔️ تعداد فاکتورهای امروز شما زیاد شده است؛ کمی بعد دوباره تلاش کنید.";
                break;
            default:
                $msg = "⛔️ پرداخت خودکار ترون در حال حاضر فعال نیست.";
        }
        $rows = [[['text' => '✏️ تغییر مبلغ', 'callback_data' => 'navirapay_trxamount']]];
        if (navirapayTrxManualEnabled()) {
            $rows[] = [['text' => '🧾 ثبت هش دستی', 'callback_data' => 'navirapay_trxmanualmode']];
        }
        $rows[] = [navirapayButton('back', ['callback_data' => 'navirapay'])];
        navirapayShowPage($fromId, $messageId, $msg, [],
            json_encode(['inline_keyboard' => $rows]));
        step('home', $fromId);
        return;
    }
    $row = $created['row'];
    $state = time() > intval($row['expires_at']) ? 'expired' : 'open';
    list($text, $entities, $keyboard) = navirapayTrxAutoPage($row, $cfg, null, $state);
    navirapayShowPage($fromId, $messageId, $text, $entities, $keyboard);
    step('home', $fromId);
}

/**
 * Shared TRX tx-hash submission (manual mode + auto fallback).
 * Validates format/uniqueness, prefills the on-chain amount via
 * TronGrid lookup when possible, escalates to the admin topic once.
 */
function navirapayHandleTrxHashSubmission(array $row, $text, $fromId)
{
    $txHash = navirapayTrxHashNormalize($text);
    if ($txHash === null) {
        sendmessage($fromId, "❌ هش تراکنش معتبر نیست. هش ۶۴ کاراکتری تراکنش ترون را ارسال کنید:" . navirapayEscapeHint(), navirapayPromptKeyboard('navirapay', 'navirapay_cancel_user'), 'HTML');
        return;
    }
    $existing = navirapayGetByTxHash($txHash);
    if ($existing && intval($existing['id']) !== intval($row['id'])) {
        if ($existing['status'] === 'rejected' && intval($existing['id_user']) === intval($fromId)) {
            global $pdo;
            $stmt = $pdo->prepare("UPDATE navirapay_payments
                SET status = 'manual_pending', note = 'resubmitted_after_reject',
                    admin_id = NULL, manual = 1, updated_at = ?
                WHERE id = ? AND status = 'rejected'");
            $stmt->execute([time(), intval($existing['id'])]);
            if ($stmt->rowCount() === 1) {
                navirapayNotifyManual(navirapayGetById($existing['id']));
                sendmessage($fromId, "🧾 درخواست شما دوباره برای بررسی دستی ثبت شد.", navirapayBackKeyboard('navirapay'), 'HTML');
                step('home', $fromId);
                return;
            }
        }
        sendmessage($fromId, "❌ این هش تراکنش قبلاً ثبت شده است و قابل استفاده دوباره نیست. هش دیگری ارسال کنید:" . navirapayEscapeHint(), navirapayPromptKeyboard('navirapay', 'navirapay_cancel_user'), 'HTML');
        return;
    }
    if ($row['status'] === 'paid') {
        sendmessage($fromId, "✅ این فاکتور قبلاً شارژ شده است.", navirapayBackKeyboard('navirapay'), 'HTML');
        step('home', $fromId);
        return;
    }
    if ($row['status'] === 'manual_pending') {
        sendmessage($fromId, "🧾 درخواست شما قبلاً برای بررسی دستی ثبت شده است.", navirapayBackKeyboard('navirapay'), 'HTML');
        step('home', $fromId);
        return;
    }
    // Prefill actual amount from TronGrid when the tx is found on-chain
    // as an incoming transfer to our wallet; admin can still correct it.
    $found = navirapayFetchTrxTxByHash($txHash, $row['wallet']);
    $note = !empty($row['exact_amount']) ? 'trx_hash_fallback' : 'trx_manual';
    $moved = navirapayToManual($row, $note, $txHash,
        $found ? $found['amount_sun'] : null);
    if ($moved) {
        sendmessage($fromId, "✅ هش تراکنش ثبت شد و برای تایید دستی به ادمین ارسال شد.\nپس از تایید، معادل تومانی آن به موجودی شما اضافه می‌شود.", navirapayBackKeyboard('navirapay'), 'HTML');
    } else {
        sendmessage($fromId, "🧾 این درخواست قبلاً ثبت شده است.", navirapayBackKeyboard('navirapay'), 'HTML');
    }
    step('home', $fromId);
}

function navirapayDispatch()
{
    global $from_id, $datain, $text, $user, $admin_ids, $update, $message_id;
    $datain = (string) ($datain ?? '');
    $step = (string) ($user['step'] ?? '');

    // ---- Universal escape hatch: no input step can ever trap anyone ----
    // Runs before any step consumption. Typed /start, /cancel, «لغو»,
    // «انصراف», «بازگشت» and the bot's own reply-keyboard labels always
    // exit a pending Navira Pay input step instead of being consumed as
    // its input (the v2/v3 template-edit trap). Only intercepts while a
    // navirapay input step is pending; normal label use is untouched.
    if (navirapayIsInputStep($step)) {
        if ($datain !== '') {
            // Tapping any inline button cancels the pending input step;
            // handlers that prompt for input set their new step after.
            navirapayClearStep($from_id);
            $step = 'home';
            if (strpos($datain, 'navirapay') !== 0) {
                return false; // e.g. backuser: main flow handles it
            }
        } else {
            $escape = navirapayEscapeKind($text);
            if ($escape === 'start' || $escape === 'passthrough') {
                navirapayClearStep($from_id);
                return false; // index.php/admin.php handle it from here
            }
            if ($escape === 'cancel' || $escape === 'back') {
                navirapayClearStep($from_id);
                navirapayEscapeToParent($from_id, $step);
                return true;
            }
            if (in_array($text, navirapayAdminLabels(), true)) {
                // Pressing another Navira Pay admin reply button abandons
                // the pending input and opens that page instead.
                navirapayClearStep($from_id);
                $step = 'home';
            }
        }
    }

    $isNaviraPay = strpos($datain, 'navirapay') === 0
        || strpos($step, 'navirapay_') === 0
        || in_array($text, navirapayAdminLabels(), true);
    if (!$isNaviraPay) {
        return false;
    }
    navirapayEnsureSetup();

    // ---- Admin callbacks / settings / steps ----
    if (strpos($datain, 'navirapay_adm_') === 0 || strpos($datain, 'navirapay_setting_') === 0
        || strpos($step, 'navirapay_adm') === 0 || in_array($text, navirapayAdminLabels(), true)) {
        return navirapayAdminDispatch();
    }

    // ---- User: Navira Pay menu page (edit in place) ----
    if ($datain === 'navirapay') {
        navirapayAnswerCallback();
        step('home', $from_id);
        if (!navirapayAnyEnabled()) {
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay_back_methods'])],
            ]]);
            navirapayShowPage($from_id, navirapayCallbackMessageId(),
                "⛔️ ناویرا پی در حال حاضر فعال نیست.", [], $keyboard);
            return true;
        }
        list($text, $entities, $keyboard) = navirapayMenuPage();
        navirapayShowPage($from_id, navirapayCallbackMessageId(), $text, $entities, $keyboard);
        return true;
    }

    // ---- User: back to the payment-methods list (edit in place) ----
    if ($datain === 'navirapay_back_methods') {
        navirapayAnswerCallback();
        global $step_payment, $textbotlang;
        step('get_step_payment', $from_id);
        $title = $textbotlang['users']['Balance']['selectPayment'] ?? '💵 روش پرداخت خود را انتخاب نمایید';
        $mid = navirapayCallbackMessageId();
        if ($mid && !empty($step_payment)) {
            $res = telegram('editMessageText', [
                'chat_id' => $from_id, 'message_id' => $mid,
                'text' => $title, 'parse_mode' => 'HTML',
                'reply_markup' => $step_payment,
            ]);
            if (!empty($res['ok'])
                || stripos((string) ($res['description'] ?? ''), 'message is not modified') !== false) {
                return true;
            }
        }
        sendmessage($from_id, $title, $step_payment ?? null, 'HTML');
        return true;
    }

    if ($datain === 'navirapay_noop') {
        navirapayAnswerCallback();
        return true;
    }

    // ---- User: full cancel from an input prompt (e.g. TRX hash) ----
    if ($datain === 'navirapay_cancel_user') {
        navirapayAnswerCallback('❌ لغو شد.');
        navirapayClearStep($from_id);
        if (!navirapayAnyEnabled()) {
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay_back_methods'])],
            ]]);
            navirapayShowPage($from_id, navirapayCallbackMessageId(),
                "⛔️ ناویرا پی در حال حاضر فعال نیست.", [], $keyboard);
            return true;
        }
        list($menuText, $menuEntities, $menuKeyboard) = navirapayMenuPage();
        navirapayShowPage($from_id, navirapayCallbackMessageId(),
            $menuText, $menuEntities, $menuKeyboard);
        return true;
    }

    // ---- User: TON invoice page (edit in place; reuses open invoice) ----
    if ($datain === 'navirapay_ton') {
        navirapayAnswerCallback();
        $cfg = navirapayMethodConfig('ton');
        $mid = navirapayCallbackMessageId();
        // Already under admin review: show status, never a second invoice.
        $review = navirapayLatestByStatus('ton', $from_id, 'manual_pending');
        if ($review && $cfg['enabled']) {
            list($text, $entities, $keyboard) = navirapayTonPage($review, $cfg,
                "🧾 پرداخت شما در حال بررسی توسط ادمین است؛ پس از تایید، موجودی شارژ می‌شود.", 'review');
            navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
            step('home', $from_id);
            return true;
        }
        $created = navirapayCreateInvoice('ton', $from_id);
        if (!$created['ok']) {
            $msg = $created['reason'] === 'rate_limited'
                ? "⛔️ تعداد فاکتورهای امروز شما زیاد شده است؛ کمی بعد دوباره تلاش کنید."
                : "⛔️ پرداخت با گرام در حال حاضر فعال نیست.";
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay'])],
            ]]);
            navirapayShowPage($from_id, $mid, $msg, [], $keyboard);
            return true;
        }
        step('home', $from_id);
        list($text, $entities, $keyboard) = navirapayTonPage($created['row'], $created['cfg']);
        navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
        return true;
    }

    // ---- User: TRX page — automatic exact-amount when available,
    // otherwise the manual hash flow (v4 behavior) ----
    if ($datain === 'navirapay_trx') {
        navirapayAnswerCallback();
        $cfg = navirapayMethodConfig('trx');
        $mid = navirapayCallbackMessageId();
        $review = navirapayLatestByStatus('trx', $from_id, 'manual_pending');
        if ($review && $cfg['enabled']) {
            if (!empty($review['exact_amount'])) {
                list($text, $entities, $keyboard) = navirapayTrxAutoPage($review, $cfg,
                    "🧾 پرداخت شما در حال بررسی توسط ادمین است؛ پس از تایید، موجودی شارژ می‌شود.", 'review');
            } else {
                list($text, $entities, $keyboard) = navirapayTrxPage($review, $cfg,
                    "🧾 هش تراکنش شما ثبت شده و در حال بررسی توسط ادمین است؛ پس از تایید، موجودی شارژ می‌شود.");
            }
            navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
            step('home', $from_id);
            return true;
        }
        if (!$cfg['enabled']) {
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay'])],
            ]]);
            navirapayShowPage($from_id, $mid,
                "⛔️ پرداخت با ترون در حال حاضر فعال نیست.", [], $keyboard);
            return true;
        }
        if ($cfg['auto_enabled']) {
            // Toman amount from the charge flow (Processing_value), if set.
            $amount = navirapayChargeAmountContext();
            if ($amount === null) {
                // Reuse a still-open auto invoice, else ask for the amount.
                global $pdo;
                $stmt = $pdo->prepare("SELECT * FROM navirapay_payments
                    WHERE id_user = ? AND method = 'trx' AND status = 'pending'
                    AND exact_amount IS NOT NULL AND expires_at > ?
                    ORDER BY id DESC LIMIT 1");
                $stmt->execute([intval($from_id), time()]);
                $open = $stmt->fetch(PDO::FETCH_ASSOC);
                if ($open) {
                    list($text, $entities, $keyboard) = navirapayTrxAutoPage($open, $cfg);
                    navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
                    step('home', $from_id);
                    return true;
                }
                navirapayShowTrxAmountPrompt($from_id, $mid, $cfg);
                return true;
            }
            navirapayShowTrxAutoInvoice($from_id, $mid, $cfg, $amount);
            return true;
        }
        // Manual-only mode: exactly the v4 flow.
        $created = navirapayCreateInvoice('trx', $from_id);
        if (!$created['ok']) {
            $msg = $created['reason'] === 'rate_limited'
                ? "⛔️ تعداد درخواست‌های امروز شما زیاد شده است؛ کمی بعد دوباره تلاش کنید."
                : "⛔️ پرداخت با ترون در حال حاضر فعال نیست.";
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay'])],
            ]]);
            navirapayShowPage($from_id, $mid, $msg, [], $keyboard);
            return true;
        }
        list($text, $entities, $keyboard) = navirapayTrxPage($created['row'], $created['cfg']);
        navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
        step('navirapay_trx_hash:' . $created['row']['id_order'], $from_id);
        return true;
    }

    // ---- User: change TRX charge amount (prompt, edit in place) ----
    if ($datain === 'navirapay_trxamount') {
        navirapayAnswerCallback();
        $cfg = navirapayMethodConfig('trx');
        if (!$cfg['auto_enabled']) {
            navirapayAnswerCallback('⛔️ پرداخت خودکار ترون فعال نیست.', true);
            return true;
        }
        navirapayShowTrxAmountPrompt($from_id, navirapayCallbackMessageId(), $cfg);
        return true;
    }

    // ---- User step: TRX charge amount in toman ----
    if ($step === 'navirapay_trx_amount') {
        $cfg = navirapayMethodConfig('trx');
        $amount = navirapayParseTomanAmount($text);
        if ($amount === null || $amount < 5000) {
            sendmessage($from_id, "❌ مبلغ معتبر نیست. مبلغ شارژ را به تومان و عددی ارسال کنید (حداقل 5,000 تومان):"
                . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay', 'navirapay_cancel_user'), 'HTML');
            return true;
        }
        step('home', $from_id);
        navirapayShowTrxAutoInvoice($from_id, null, $cfg, $amount);
        return true;
    }

    // ---- User: TRX-auto check button (rate-limited, edit in place) ----
    if (preg_match('/^navirapay_trxcheck_([A-Za-z0-9]+)$/', $datain, $m)) {
        $row = navirapayGetByOrder($m[1]);
        if (!$row || intval($row['id_user']) !== intval($from_id)
            || $row['method'] !== 'trx' || empty($row['exact_amount'])) {
            navirapayAnswerCallback('فاکتور یافت نشد.', true);
            return true;
        }
        $cfg = navirapayMethodConfig('trx');
        $mid = navirapayCallbackMessageId();
        $showStatus = function ($status, $state) use ($from_id, $mid, $row, $cfg) {
            $fresh = navirapayGetById($row['id']) ?: $row;
            list($text, $entities, $keyboard) = navirapayTrxAutoPage($fresh, $cfg, $status, $state);
            navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
        };
        if ($row['status'] === 'paid') {
            navirapayAnswerCallback('✅ این فاکتور قبلاً پرداخت و شارژ شده است.', true);
            $showStatus("✅ این فاکتور پرداخت و موجودی شما شارژ شده است.", 'done');
            return true;
        }
        if ($row['status'] === 'manual_pending') {
            navirapayAnswerCallback('🧾 پرداخت شما در حال بررسی توسط ادمین است.', true);
            $showStatus("🧾 پرداخت شما در حال بررسی توسط ادمین است؛ پس از تایید، موجودی شارژ می‌شود.", 'review');
            return true;
        }
        if ($row['status'] === 'rejected') {
            navirapayAnswerCallback('❌ این فاکتور رد شده است؛ فاکتور جدید بسازید.', true);
            $showStatus("❌ این فاکتور توسط ادمین رد شده است.", 'expired');
            return true;
        }
        global $pdo;
        $now = time();
        $cooldown = navirapayCooldownSeconds();
        $claim = $pdo->prepare("UPDATE navirapay_payments
            SET last_check_at = ?, attempts = attempts + 1, updated_at = ?
            WHERE id = ? AND (last_check_at IS NULL OR last_check_at <= ?)");
        $claim->execute([$now, $now, intval($row['id']), $now - $cooldown]);
        if ($claim->rowCount() !== 1) {
            $fresh = navirapayGetById($row['id']);
            $wait = navirapayCooldownRemaining($fresh['last_check_at'] ?? $now, $cooldown, $now);
            navirapayAnswerCallback('⏳ لطفاً ' . max(1, $wait) . ' ثانیه دیگر دوباره بررسی کنید.', true);
            return true;
        }
        navirapayAnswerCallback('🔍 در حال بررسی تراکنش...');
        $result = navirapayProcessTrxAutoInvoice(navirapayGetById($row['id']));
        switch ($result['result']) {
            case 'credited':
                $showStatus("✅ پرداخت تایید و موجودی شما شارژ شد: "
                    . number_format(intval($result['toman'] ?? 0)) . " تومان", 'done');
                break;
            case 'already_paid':
                $showStatus("✅ این فاکتور قبلاً شارژ شده است.", 'done');
                break;
            case 'not_found':
                if ($now > intval($row['expires_at'])) {
                    $showStatus("⌛️ مهلت این فاکتور تمام شده و پرداختی با مبلغ دقیق پیدا نشد.\n"
                        . "اگر پرداخت کرده‌اید، از دکمه «پرداخت کردم ولی تایید نشد» هش تراکنش را ثبت کنید؛ در غیر این صورت فاکتور جدید بسازید.", 'expired');
                } else {
                    $showStatus("⏳ هنوز پرداختی با مبلغ دقیق این فاکتور پیدا نشد.\n"
                        . "اگر تازه واریز کرده‌اید چند دقیقه صبر کنید تا شبکه تایید کند و دوباره «بررسی» را بزنید. "
                        . "مطمئن شوید مبلغ را دقیقاً و بدون رُند کردن ارسال کرده‌اید.", 'open');
                }
                break;
            case 'near':
                $showStatus("🧾 مبلغ واریزی شما با مبلغ دقیق فاکتور یکسان نبود (احتمالاً رُند شده است).\n"
                    . "پرداخت شما خودکار برای بررسی دستی به ادمین ارسال شد؛ پس از تایید، موجودی شارژ می‌شود.", 'review');
                break;
            case 'late':
            case 'multiple':
                $showStatus("🧾 پرداخت شما دریافت شد و برای بررسی به ادمین ارسال شد. "
                    . "پس از تایید، موجودی شارژ می‌شود.", 'review');
                break;
            default:
                $fresh = navirapayGetById($row['id']);
                if ($fresh && $fresh['status'] === 'manual_pending') {
                    $showStatus("🧾 پرداخت شما برای بررسی به ادمین ارسال شد. "
                        . "پس از تایید، موجودی شارژ می‌شود.", 'review');
                } else {
                    $showStatus("⚠️ خطا در بررسی شبکه؛ چند دقیقه دیگر دوباره «بررسی» را بزنید.", 'open');
                }
        }
        return true;
    }

    // ---- User: paid but not confirmed -> submit tx hash (fallback) ----
    if (preg_match('/^navirapay_trxmanual_([A-Za-z0-9]+)$/', $datain, $m)) {
        $row = navirapayGetByOrder($m[1]);
        if (!$row || intval($row['id_user']) !== intval($from_id) || $row['method'] !== 'trx') {
            navirapayAnswerCallback('فاکتور یافت نشد.', true);
            return true;
        }
        if (!navirapayTrxManualEnabled()) {
            navirapayAnswerCallback('⛔️ ثبت دستی در حال حاضر فعال نیست.', true);
            return true;
        }
        if ($row['status'] === 'paid') {
            navirapayAnswerCallback('✅ این فاکتور قبلاً شارژ شده است.', true);
            return true;
        }
        if ($row['status'] === 'manual_pending') {
            navirapayAnswerCallback('🧾 درخواست شما قبلاً برای بررسی دستی ثبت شده است.', true);
            return true;
        }
        navirapayAnswerCallback();
        $cfg = navirapayMethodConfig('trx');
        $prompt = "🧾 هش تراکنش (TX Hash) پرداخت ترون خود را ارسال کنید تا برای بررسی دستی به ادمین فرستاده شود.\n\n"
            . "🛒 کد پیگیری: <code>" . htmlspecialchars(navirapayTrackingCode($row)) . "</code>"
            . (!empty($row['exact_amount'])
                ? "\n🎯 مبلغ دقیق فاکتور: <code>" . navirapayFormatSun6($row['exact_amount']) . "</code> ترون" : '')
            . navirapayEscapeHint();
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $prompt,
            navirapayPromptKeyboard('navirapay', 'navirapay_cancel_user'));
        step('navirapay_trx_auto_hash:' . $row['id_order'], $from_id);
        return true;
    }

    // ---- User: manual TRX mode chosen explicitly (auto unavailable) ----
    if ($datain === 'navirapay_trxmanualmode') {
        navirapayAnswerCallback();
        $cfg = navirapayMethodConfig('trx');
        $mid = navirapayCallbackMessageId();
        if (!$cfg['manual_enabled']) {
            navirapayAnswerCallback('⛔️ پرداخت دستی ترون فعال نیست.', true);
            return true;
        }
        $created = navirapayCreateInvoice('trx', $from_id);
        if (!$created['ok']) {
            $keyboard = json_encode(['inline_keyboard' => [
                [navirapayButton('back', ['callback_data' => 'navirapay'])],
            ]]);
            navirapayShowPage($from_id, $mid, "⛔️ پرداخت با ترون در حال حاضر فعال نیست.", [], $keyboard);
            return true;
        }
        // Reuse may return an auto invoice; manual page needs a manual row.
        $row = $created['row'];
        if (!empty($row['exact_amount'])) {
            list($text, $entities, $keyboard) = navirapayTrxAutoPage($row, $cfg);
            navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
            step('home', $from_id);
            return true;
        }
        list($text, $entities, $keyboard) = navirapayTrxPage($row, $cfg);
        navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
        step('navirapay_trx_hash:' . $row['id_order'], $from_id);
        return true;
    }

    // ---- User: TON check button (rate-limited; result edits the page) ----
    if (preg_match('/^navirapay_check_([A-Za-z0-9]+)$/', $datain, $m)) {
        $row = navirapayGetByOrder($m[1]);
        if (!$row || intval($row['id_user']) !== intval($from_id) || $row['method'] !== 'ton') {
            navirapayAnswerCallback('فاکتور یافت نشد.', true);
            return true;
        }
        $cfg = navirapayMethodConfig('ton');
        $mid = navirapayCallbackMessageId();
        $showStatus = function ($status, $state) use ($from_id, $mid, $row, $cfg) {
            $fresh = navirapayGetById($row['id']) ?: $row;
            list($text, $entities, $keyboard) = navirapayTonPage($fresh, $cfg, $status, $state);
            navirapayShowPage($from_id, $mid, $text, $entities, $keyboard);
        };
        if ($row['status'] === 'paid') {
            navirapayAnswerCallback('✅ این فاکتور قبلاً پرداخت و شارژ شده است.', true);
            $showStatus("✅ این فاکتور پرداخت و موجودی شما شارژ شده است.", 'done');
            return true;
        }
        if ($row['status'] === 'manual_pending') {
            navirapayAnswerCallback('🧾 پرداخت شما در حال بررسی توسط ادمین است.', true);
            $showStatus("🧾 پرداخت شما در حال بررسی توسط ادمین است؛ پس از تایید، موجودی شارژ می‌شود.", 'review');
            return true;
        }
        if ($row['status'] === 'rejected') {
            navirapayAnswerCallback('❌ این فاکتور رد شده است؛ فاکتور جدید بسازید.', true);
            $showStatus("❌ این فاکتور توسط ادمین رد شده است.", 'expired');
            return true;
        }
        global $pdo;
        $now = time();
        $cooldown = navirapayCooldownSeconds();
        $claim = $pdo->prepare("UPDATE navirapay_payments
            SET last_check_at = ?, attempts = attempts + 1, updated_at = ?
            WHERE id = ? AND (last_check_at IS NULL OR last_check_at <= ?)");
        $claim->execute([$now, $now, intval($row['id']), $now - $cooldown]);
        if ($claim->rowCount() !== 1) {
            $fresh = navirapayGetById($row['id']);
            $wait = navirapayCooldownRemaining($fresh['last_check_at'] ?? $now, $cooldown, $now);
            navirapayAnswerCallback('⏳ لطفاً ' . max(1, $wait) . ' ثانیه دیگر دوباره بررسی کنید.', true);
            return true;
        }
        navirapayAnswerCallback('🔍 در حال بررسی تراکنش...');
        $result = navirapayProcessTonInvoice(navirapayGetById($row['id']));
        switch ($result['result']) {
            case 'credited':
                $showStatus("✅ پرداخت تایید و موجودی شما شارژ شد: "
                    . number_format(intval($result['toman'] ?? 0)) . " تومان", 'done');
                break;
            case 'already_paid':
                $showStatus("✅ این فاکتور قبلاً شارژ شده است.", 'done');
                break;
            case 'not_found':
                if ($now > intval($row['expires_at'])) {
                    $showStatus("⌛️ مهلت این فاکتور تمام شده و تراکنشی با این هش پیدا نشد.\n"
                        . "اگر پرداخت کرده‌اید، پرداخت شما به‌صورت خودکار برای بررسی به ادمین ارسال می‌شود؛ در غیر این صورت فاکتور جدید بسازید.", 'expired');
                } else {
                    $showStatus("⏳ هنوز تراکنشی با این هش اعتبارسنجی پیدا نشد.\n"
                        . "اگر تازه واریز کرده‌اید چند دقیقه صبر کنید و دوباره «بررسی» را بزنید. "
                        . "مطمئن شوید هش را دقیقاً در بخش comment نوشته‌اید.", 'open');
                }
                break;
            case 'below_min':
                $showStatus("⚠️ مبلغ واریزی کمتر از حداقل (" . navirapayUnitsToDecimal($cfg['min_units'], 9)
                    . " گرام) است و طبق قوانین شارژ نمی‌شود.\n"
                    . "پرداخت شما برای بررسی به ادمین ارسال شد.", 'review');
                break;
            case 'above_max':
            case 'late':
            case 'multiple':
            case 'price_unavailable':
                $showStatus("🧾 پرداخت شما دریافت شد و برای بررسی به ادمین ارسال شد. "
                    . "پس از تایید، موجودی شارژ می‌شود.", 'review');
                break;
            default:
                $fresh = navirapayGetById($row['id']);
                if ($fresh && $fresh['status'] === 'manual_pending') {
                    $showStatus("🧾 پرداخت شما برای بررسی به ادمین ارسال شد. "
                        . "پس از تایید، موجودی شارژ می‌شود.", 'review');
                } else {
                    $showStatus("⚠️ خطا در بررسی شبکه؛ چند دقیقه دیگر دوباره «بررسی» را بزنید.", 'open');
                }
        }
        return true;
    }

    // Legacy v1 manual-review buttons on old messages: the bot now
    // escalates problems itself; there is no user submission flow.
    if (preg_match('/^navirapay_manual(skip)?_([A-Za-z0-9]+)$/', $datain, $m)) {
        navirapayAnswerCallback('🧾 اگر پرداختی انجام شده باشد، ربات آن را خودکار برای بررسی به ادمین ارسال می‌کند.', true);
        return true;
    }

    // ---- User step: TRX tx hash submission (manual + auto fallback) ----
    if (preg_match('/^navirapay_trx_(?:auto_)?hash:([A-Za-z0-9]+)$/', $step, $m)) {
        $row = navirapayGetByOrder($m[1]);
        if (!$row || intval($row['id_user']) !== intval($from_id)) {
            step('home', $from_id);
            return true;
        }
        navirapayHandleTrxHashSubmission($row, $text, $from_id);
        return true;
    }
    if (preg_match('/^navirapay_ton_manual_hash:/', $step)) {
        // Stale v1 step: manual submission no longer exists; the bot
        // escalates problems itself. Reset instead of trapping the user.
        step('home', $from_id);
        sendmessage($from_id, "🧾 اگر پرداختی انجام شده باشد، ربات آن را خودکار بررسی و در صورت نیاز برای ادمین ارسال می‌کند.", navirapayBackKeyboard('navirapay'), 'HTML');
        return true;
    }

    return false;
}

// ---------------------------------------------------------------------
// Admin flow
// ---------------------------------------------------------------------

/** Which admin settings page a field belongs to (for back/cancel/summary). */
function navirapayFieldMethod($key)
{
    return (strpos($key, 'trx') === 0 || $key === 'trongrid_key') ? 'trx' : 'ton';
}

function navirapayAdminFields()
{
    return [
        'ton_wallet' => ['label' => '💎 ولت تون', 'setting' => 'navirapay_ton_wallet', 'type' => 'ton_wallet'],
        'ton_min' => ['label' => '💎 حداقل تون', 'setting' => 'navirapay_ton_min', 'type' => 'ton_amount'],
        'ton_max' => ['label' => '💎 حداکثر تون', 'setting' => 'navirapay_ton_max', 'type' => 'ton_amount'],
        'ton_tutorial' => ['label' => '💎 آموزش تون', 'setting' => 'navirapay_ton_tutorial', 'type' => 'url'],
        'trx_wallet' => ['label' => '🔺 ولت ترون', 'setting' => 'navirapay_trx_wallet', 'type' => 'trx_wallet'],
        'trx_min' => ['label' => '🔺 حداقل ترون', 'setting' => 'navirapay_trx_min', 'type' => 'trx_amount'],
        'trx_max' => ['label' => '🔺 حداکثر ترون', 'setting' => 'navirapay_trx_max', 'type' => 'trx_amount'],
        'trx_tutorial' => ['label' => '🔺 آموزش ترون', 'setting' => 'navirapay_trx_tutorial', 'type' => 'url'],
        'expiry' => ['label' => '⏳ انقضای فاکتور', 'setting' => 'navirapay_expiry_min', 'type' => 'expiry'],
        'cooldown' => ['label' => '⏱ محدودیت بررسی', 'setting' => 'navirapay_cooldown_sec', 'type' => 'cooldown'],
        'toncenter_key' => ['label' => '🔑 کلید Toncenter', 'setting' => 'navirapay_toncenter_key', 'type' => 'api_key'],
        'trongrid_key' => ['label' => '🔑 کلید TronGrid', 'setting' => 'navirapay_trongrid_key', 'type' => 'api_key'],
        'trx_auto_expiry' => ['label' => '⏳ انقضای فاکتور ترون خودکار', 'setting' => 'navirapay_trx_auto_expiry_min', 'type' => 'expiry'],
        'spread' => ['label' => '📊 درصد اختلاف نرخ', 'setting' => 'navirapay_spread_percent', 'type' => 'spread'],
        'topic_id' => ['label' => '🧵 آیدی تاپیک', 'setting' => null, 'type' => 'topic_id'],
    ];
}

function navirapayAdminLabels()
{
    $labels = [];
    foreach (navirapayAdminFields() as $field) {
        $labels[] = $field['label'];
    }
    $labels[] = '🧪 تست اتصال تون';
    $labels[] = '🧪 تست اتصال ترون';
    $labels[] = '🤖 ترون خودکار';
    $labels[] = '🧾 ترون دستی';
    $labels[] = '🧵 ساخت تاپیک';
    $labels[] = '🎭 ایموجی پریمیوم';
    $labels[] = '📝 متن‌ها';
    $labels[] = '🎨 عنوان دکمه‌های پرداخت';
    $labels[] = '🎨 دکمه‌های گرام و ترون';
    return $labels;
}

function navirapayAdminKeyboard($method)
{
    global $textbotlang;
    $f = navirapayAdminFields();
    $p = $method === 'ton' ? 'ton' : 'trx';
    $rows = [
        [['text' => $f[$p . '_wallet']['label']]],
        [['text' => $f[$p . '_min']['label']], ['text' => $f[$p . '_max']['label']]],
        [['text' => $f[$p . '_tutorial']['label']]],
    ];
    if ($method === 'ton') {
        $rows[] = [['text' => '🧪 تست اتصال تون'], ['text' => $f['toncenter_key']['label']]];
    } else {
        $rows[] = [['text' => '🤖 ترون خودکار'], ['text' => '🧾 ترون دستی']];
        $rows[] = [['text' => '🧪 تست اتصال ترون'], ['text' => $f['trongrid_key']['label']]];
        $rows[] = [['text' => $f['trx_auto_expiry']['label']]];
    }
    $rows[] = [['text' => $f['expiry']['label']], ['text' => $f['cooldown']['label']]];
    $rows[] = [['text' => $f['spread']['label']], ['text' => '🎭 ایموجی پریمیوم']];
    $rows[] = [['text' => '🧵 ساخت تاپیک'], ['text' => $f['topic_id']['label']]];
    $rows[] = [['text' => '📝 متن‌ها'], ['text' => '🎨 عنوان دکمه‌های پرداخت']];
    $rows[] = [['text' => '🎨 دکمه‌های گرام و ترون']];
    $rows[] = [
        ['text' => $textbotlang['Admin']['backAdminBtn'] ?? '🔙 بازگشت'],
        ['text' => $textbotlang['Admin']['backMenuBtn'] ?? '🏠 منوی اصلی'],
    ];
    return json_encode(['keyboard' => $rows, 'resize_keyboard' => true]);
}

function navirapayAdminSummary($method)
{
    $cfg = navirapayMethodConfig($method);
    $coin = $method === 'ton' ? 'گرام (TON)' : 'ترون (TRX)';
    $status = navirapaySetting($method === 'ton' ? 'navirapay_ton_status' : 'navirapay_trx_status') === 'on' ? 'روشن ✅' : 'خاموش ⛔️';
    $text = "💎 <b>تنظیمات پرداخت — " . $coin . "</b>\n"
        . "وضعیت: " . $status . ($cfg['enabled'] ? '' : ' (تا وقتی ولت معتبر تنظیم نشود برای کاربر نمایش داده نمی‌شود)') . "\n"
        . "🏦 ولت: " . ($cfg['wallet'] !== '' ? '<code>' . htmlspecialchars($cfg['wallet']) . '</code>' : 'تنظیم نشده') . "\n"
        . "👈 حداقل: " . $cfg['min_human'] . " " . $cfg['coin_label'] . " | حداکثر: " . $cfg['max_human'] . " " . $cfg['coin_label'] . "\n"
        . "🎞 آموزش: " . ($cfg['tutorial'] !== '' ? htmlspecialchars($cfg['tutorial']) : 'تنظیم نشده') . "\n"
        . "⏳ انقضای فاکتور: " . navirapaySetting('navirapay_expiry_min') . " دقیقه | محدودیت بررسی: " . navirapaySetting('navirapay_cooldown_sec') . " ثانیه\n"
        . "📊 اختلاف نرخ: " . navirapaySetting('navirapay_spread_percent') . "٪\n"
        . "🧵 تاپیک بررسی دستی: " . (navirapayTopicId() > 0 ? navirapayTopicId() : 'ساخته نشده (از دکمه ساخت تاپیک استفاده کنید)') . "\n";
    if ($method === 'ton') {
        $text .= "🔑 کلید Toncenter: " . (trim(navirapaySetting('navirapay_toncenter_key')) !== '' ? 'تنظیم شده' : 'تنظیم نشده (اختیاری)') . "\n";
    } else {
        $text .= "🤖 پرداخت خودکار (مبلغ دقیق): "
            . (navirapaySetting('navirapay_trx_auto_status') === 'on' ? 'روشن' : 'خاموش')
            . ($cfg['auto_enabled'] ? ' ✅' : ' ⚠️ (کلید TronGrid یا ولت معتبر تنظیم نشده؛ به کاربر نمایش داده نمی‌شود)') . "\n"
            . "🧾 ثبت دستی هش (جایگزین): "
            . (navirapaySetting('navirapay_trx_manual_status') === 'on' ? 'روشن ✅' : 'خاموش ⛔️') . "\n"
            . "🔑 کلید TronGrid: " . (trim(navirapaySetting('navirapay_trongrid_key')) !== '' ? 'تنظیم شده' : 'تنظیم نشده (برای خودکار لازم است)') . "\n"
            . "⏳ انقضای فاکتور خودکار: " . navirapaySetting('navirapay_trx_auto_expiry_min') . " دقیقه\n";
    }
    $rate = navirapayRateToman($method);
    $text .= "💱 نرخ لحظه‌ای: " . ($rate ? number_format($rate) . ' تومان' : 'در دسترس نیست ⚠️');
    return $text;
}

function navirapayIsAdmin($fromId)
{
    global $admin_ids;
    if (!is_array($admin_ids) || !in_array($fromId, $admin_ids)) {
        // ids may come back as strings from PDO
        $found = false;
        if (is_array($admin_ids)) {
            foreach ($admin_ids as $id) {
                if ((string) $id === (string) $fromId) {
                    $found = true;
                    break;
                }
            }
        }
        if (!$found) {
            return false;
        }
    }
    $row = select("admin", "*", "id_admin", $fromId, "select");
    if (is_array($row) && isset($row['rule']) && $row['rule'] !== '' && $row['rule'] !== 'administrator') {
        return false;
    }
    return true;
}

/** [text, keyboardJson] — premium-emoji slot list page (back → settings). */
function navirapayAdminEmojiListPage()
{
    $emojiMap = navirapayEmojiMap();
    $rows = [];
    foreach (navirapayEmojiSlots() as $slot => $def) {
        $state = !empty($emojiMap[$slot]['id']) ? '✅ پریمیوم' : 'معمولی';
        $rows[] = [['text' => $def['fallback'] . ' ' . $def['label'] . ' — ' . $state,
            'callback_data' => 'navirapay_adm_emoji_' . $slot]];
    }
    $rows[] = [navirapayBackButton('navirapay_adm_back_ton')];
    return ["🎭 بخش موردنظر را انتخاب کنید، سپس یک ایموجی پریمیوم ارسال کنید تا جایگزین شود:",
        json_encode(['inline_keyboard' => $rows])];
}

/** [text, keyboardJson] — editable-texts list page (back → settings). */
function navirapayAdminTextsListPage()
{
    $rows = [];
    foreach (navirapayTemplateLabels() as $which => $label) {
        $state = navirapayTemplateIsCustom($which) ? 'سفارشی ✏️' : 'پیش‌فرض';
        $rows[] = [['text' => '📝 ' . $label . ' — ' . $state,
            'callback_data' => 'navirapay_adm_tpl_' . $which]];
    }
    $rows[] = [navirapayBackButton('navirapay_adm_back_ton')];
    return ["📝 <b>متن‌ها</b>\n"
        . "متن هر صفحه را می‌توانید با بولد، نقل‌قول (Quote) و ایموجی پریمیوم ویرایش کنید؛ "
        . "فرمت‌بندی و ایموجی‌های پیام شما دقیقاً حفظ می‌شود.",
        json_encode(['inline_keyboard' => $rows])];
}

/** [text, keyboardJson] — one editable text's page (back → texts list). */
function navirapayAdminTemplatePage($which)
{
    $rows = [
        [['text' => '👁 پیش‌نمایش متن', 'callback_data' => 'navirapay_adm_tplpreview_' . $which]],
        [['text' => '✏️ ویرایش متن', 'callback_data' => 'navirapay_adm_tpledit_' . $which]],
    ];
    if (navirapayTemplateIsCustom($which)) {
        $rows[] = [['text' => '♻️ بازگشت به متن پیش‌فرض', 'callback_data' => 'navirapay_adm_tplreset_' . $which]];
    }
    $rows[] = [navirapayBackButton('navirapay_adm_texts')];
    return ["📝 <b>" . navirapayTemplateLabels()[$which] . "</b>\n"
        . "وضعیت: " . (navirapayTemplateIsCustom($which) ? 'متن سفارشی شما' : 'متن پیش‌فرض طراحی‌شده'),
        json_encode(['inline_keyboard' => $rows])];
}

/**
 * [text, keyboardJson] — customizable-buttons list page (back → settings).
 * Gram/Tron and the other Navira Pay submenu buttons come FIRST (registry
 * order), then the charge-section payment-method buttons.
 */
function navirapayAdminButtonsListPage()
{
    $rows = [];
    // Payment gateways shown in the user's main payment-method screenshot are
    // intentionally omitted from this internal button-title editor. Their
    // payment handlers and visible checkout buttons remain untouched.
    $hiddenFromTitleEditor = ['cart','plisio','nowpayments','digi_tron','iranpay1','iranpay2',
        'iranpay3','aqayepardakht','zarinpal','tonpays','swapwalletgw',
        'paymentnotverify','startelegram'];
    foreach (navirapayButtonRegistry() as $key => $reg) {
        if (in_array($key, $hiddenFromTitleEditor, true)) continue;
        $rows[] = [navirapayButton($key, ['callback_data' => 'navirapay_adm_btn_' . $key])];
    }
    $rows[] = [navirapayBackButton('navirapay_adm_back_ton')];
    return ["🎨 <b>عنوان و ایموجی دکمه‌های پرداخت</b>\n"
        . "دکمه‌های اول لیست، دکمه‌های زیرمنوی ناویرا پی هستند: <b>گرام (TON)</b>، <b>ترون (TRX)</b>، "
        . "پرداخت با کیپر، بررسی و بازگشت. سایر درگاه‌های اصلی در این فهرست ویرایش نمی‌شوند "
        . "(مثل «واریز تومانی»).\n"
        . "دکمه موردنظر را انتخاب کنید تا عنوان و ایموجی پریمیومش را تغییر دهید؛ تغییر بلافاصله روی دکمه‌ای که کاربر می‌بیند اعمال می‌شود.",
        json_encode(['inline_keyboard' => $rows])];
}

/** [text, keyboardJson] — one button's customization page (back → list). */
function navirapayAdminButtonPage($key)
{
    $cfgBtn = navirapayButtonConfig($key);
    $rows = [
        [['text' => '✏️ تغییر عنوان', 'callback_data' => 'navirapay_adm_btntitle_' . $key],
         ['text' => '🎭 ایموجی پریمیوم', 'callback_data' => 'navirapay_adm_btnemoji_' . $key]],
        [['text' => '👁 پیش‌نمایش دکمه', 'callback_data' => 'navirapay_adm_btnpreview_' . $key]],
        [['text' => '🗑 حذف ایموجی', 'callback_data' => 'navirapay_adm_btnemojiclear_' . $key],
         ['text' => '♻️ بازگشت به پیش‌فرض', 'callback_data' => 'navirapay_adm_btnreset_' . $key]],
        [navirapayBackButton('navirapay_adm_buttons')],
    ];
    return ["🎨 <b>دکمه «" . htmlspecialchars($cfgBtn['label']) . "»</b>\n"
        . "عنوان فعلی: " . htmlspecialchars(trim($cfgBtn['title'])) . "\n"
        . "ایموجی پریمیوم: " . (!empty($cfgBtn['icon'])
            ? '<code>' . $cfgBtn['icon'] . '</code>' : 'ندارد (ایموجی معمولی داخل عنوان)'),
        json_encode(['inline_keyboard' => $rows])];
}

function navirapayAdminDispatch()
{
    global $from_id, $datain, $text, $user, $update, $setting;
    $datain = (string) ($datain ?? '');
    $step = (string) ($user['step'] ?? '');
    if (!navirapayIsAdmin($from_id)) {
        navirapayAnswerCallback('⛔️ دسترسی ادمین ندارید.', true);
        return true;
    }
    $fields = navirapayAdminFields();
    $labelToField = [];
    foreach ($fields as $key => $field) {
        $labelToField[$field['label']] = $key;
    }

    // Settings screens from the finance menu
    if ($datain === 'navirapay_setting_ton' || $datain === 'navirapay_setting_trx') {
        $method = $datain === 'navirapay_setting_ton' ? 'ton' : 'trx';
        navirapayAnswerCallback();
        sendmessage($from_id, navirapayAdminSummary($method), navirapayAdminKeyboard($method), 'HTML');
        step('home', $from_id);
        return true;
    }

    // Back to a settings screen (cancels any pending input step cleanly)
    if ($datain === 'navirapay_adm_back_ton' || $datain === 'navirapay_adm_back_trx') {
        $method = $datain === 'navirapay_adm_back_trx' ? 'trx' : 'ton';
        navirapayAnswerCallback();
        step('home', $from_id);
        sendmessage($from_id, navirapayAdminSummary($method), navirapayAdminKeyboard($method), 'HTML');
        return true;
    }

    // Full cancel from any admin input prompt: abandon the pending input
    // (nothing is saved) and land on the settings screen.
    if ($datain === 'navirapay_adm_cancel_ton' || $datain === 'navirapay_adm_cancel_trx'
        || $datain === 'navirapay_adm_cancel') {
        $method = $datain === 'navirapay_adm_cancel_trx' ? 'trx' : 'ton';
        navirapayAnswerCallback('❌ لغو شد.');
        navirapayClearStep($from_id);
        sendmessage($from_id, "❌ لغو شد؛ چیزی ذخیره نشد.\n\n" . navirapayAdminSummary($method),
            navirapayAdminKeyboard($method), 'HTML');
        return true;
    }

    // TRX auto/manual toggles
    if ($text === '🤖 ترون خودکار' || $text === '🧾 ترون دستی') {
        $settingName = $text === '🤖 ترون خودکار'
            ? 'navirapay_trx_auto_status' : 'navirapay_trx_manual_status';
        navirapaySetSetting($settingName,
            navirapaySetting($settingName) === 'on' ? 'off' : 'on');
        step('home', $from_id);
        sendmessage($from_id, "✅ ذخیره شد.\n\n" . navirapayAdminSummary('trx'),
            navirapayAdminKeyboard('trx'), 'HTML');
        return true;
    }

    // Connection test
    if ($text === '🧪 تست اتصال تون' || $text === '🧪 تست اتصال ترون') {
        $cfg = navirapayMethodConfig('ton');
        $lines = ["🧪 <b>تست اتصال تون</b>"];
        $lines[] = $cfg['wallet_valid']
            ? "✅ آدرس ولت معتبر است: <code>" . htmlspecialchars($cfg['wallet']) . "</code>"
            : "❌ آدرس ولت تنظیم نشده یا نامعتبر است.";
        if ($cfg['wallet_valid']) {
            $fetch = navirapayFetchTonTxs($cfg['wallet'], time() - 86400);
            $lines[] = $fetch['ok']
                ? "✅ اتصال به Toncenter برقرار است؛ " . count($fetch['txs']) . " تراکنش اخیر خوانده شد."
                : "❌ خواندن تراکنش از Toncenter ناموفق بود (" . htmlspecialchars((string) $fetch['error']) . ")."
                    . ($fetch['error'] === 'rate_limited' ? ' کلید API تنظیم کنید یا کمی صبر کنید.' : '');
        }
        $rate = navirapayRateToman('ton');
        $lines[] = $rate ? "✅ نرخ لحظه‌ای گرام: " . number_format($rate) . " تومان" : "❌ نرخ لحظه‌ای گرام در دسترس نیست.";
        $rateTrx = navirapayRateToman('trx');
        $lines[] = $rateTrx ? "✅ نرخ لحظه‌ای ترون: " . number_format($rateTrx) . " تومان" : "❌ نرخ لحظه‌ای ترون در دسترس نیست.";
        $trxCfg = navirapayMethodConfig('trx');
        $lines[] = "🤖 <b>ترون خودکار:</b> " . ($trxCfg['auto_enabled']
            ? 'فعال ✅'
            : 'غیرفعال ⚠️ (روشن بودن، ولت معتبر و کلید TronGrid لازم است)');
        $lines[] = $trxCfg['wallet_valid']
            ? "✅ آدرس ولت ترون معتبر است: <code>" . htmlspecialchars($trxCfg['wallet']) . "</code>"
            : "❌ آدرس ولت ترون تنظیم نشده یا نامعتبر است.";
        if (trim(navirapaySetting('navirapay_trongrid_key')) === '') {
            $lines[] = "❌ کلید TronGrid تنظیم نشده است؛ از trongrid.io کلید رایگان بگیرید و در تنظیمات ترون وارد کنید.";
        } elseif ($trxCfg['wallet_valid']) {
            $fetchTrx = navirapayFetchTrxTxs($trxCfg['wallet'], time() - 86400);
            $lines[] = $fetchTrx['ok']
                ? "✅ اتصال به TronGrid برقرار است؛ " . count($fetchTrx['txs']) . " تراکنش اخیر خوانده شد."
                : "❌ خواندن تراکنش از TronGrid ناموفق بود (" . htmlspecialchars((string) $fetchTrx['error']) . ")."
                    . ($fetchTrx['error'] === 'rate_limited' ? ' کمی صبر کنید یا پلن کلید را ارتقا دهید.' : '');
        }
        $lines[] = navirapayTopicId() > 0 ? "✅ تاپیک بررسی دستی تنظیم شده است." : "⚠️ تاپیک بررسی دستی ساخته نشده؛ درخواست‌ها به تاپیک گزارش پرداخت/ادمین‌ها می‌روند.";
        sendmessage($from_id, implode("\n", $lines),
            navirapayAdminKeyboard($text === '🧪 تست اتصال ترون' ? 'trx' : 'ton'), 'HTML');
        return true;
    }

    // Create the «ناویرا پی» forum topic in the report group
    if ($text === '🧵 ساخت تاپیک') {
        if (!isset($setting) || !is_array($setting)) {
            $setting = select("setting", "*");
        }
        $chatId = trim((string) ($setting['Channel_Report'] ?? ''));
        if ($chatId === '' || $chatId === '0') {
            sendmessage($from_id, "❌ ابتدا گروه گزارش ربات را تنظیم کنید.", navirapayAdminKeyboard('ton'), 'HTML');
            return true;
        }
        $res = telegram('createForumTopic', ['chat_id' => $chatId, 'name' => '💎 پرداخت‌های رمزارزی']);
        if (empty($res['ok'])) {
            sendmessage($from_id, "❌ ساخت تاپیک ناموفق بود: " . htmlspecialchars((string) ($res['description'] ?? 'خطای نامشخص'))
                . "\nمطمئن شوید ربات در گروه گزارش ادمین است و مجوز مدیریت تاپیک دارد.", navirapayAdminKeyboard('ton'), 'HTML');
            return true;
        }
        $threadId = intval($res['result']['message_thread_id']);
        global $pdo;
        $stmt = $pdo->prepare("INSERT INTO topicid (idreport, report) VALUES (?, 'navirapay')
            ON DUPLICATE KEY UPDATE idreport = VALUES(idreport)");
        try {
            $stmt->execute([$threadId]);
        } catch (Throwable $e) {
            update("topicid", "idreport", $threadId, "report", "navirapay");
        }
        if (function_exists('clearSelectCache')) {
            clearSelectCache('topicid');
        }
        sendmessage($from_id, "✅ تاپیک «💎 پرداخت‌های رمزارزی» ساخته شد. آیدی تاپیک: " . $threadId, navirapayAdminKeyboard('ton'), 'HTML');
        return true;
    }

    // Premium emoji slot picker
    if ($text === '🎭 ایموجی پریمیوم' || $datain === 'navirapay_adm_emojis') {
        navirapayAnswerCallback();
        step('home', $from_id); // arriving here cancels any pending emoji input
        list($pageText, $pageKeyboard) = navirapayAdminEmojiListPage();
        if ($datain === 'navirapay_adm_emojis') {
            navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        } else {
            navirapayAdminSendHtml($from_id, $pageText, $pageKeyboard);
        }
        return true;
    }
    if (preg_match('/^navirapay_adm_emoji_([a-z_]+)$/', $datain, $m) && isset(navirapayEmojiSlots()[$m[1]])) {
        navirapayAnswerCallback();
        $keyboard = json_encode(['inline_keyboard' => [
            [['text' => '🗑 حذف ایموجی پریمیوم این بخش', 'callback_data' => 'navirapay_adm_emojiclear_' . $m[1]]],
            [navirapayBackButton('navirapay_adm_emojis'), navirapayCancelButton('navirapay_adm_cancel_ton')],
        ]]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
            "🎭 برای بخش «" . navirapayEmojiSlots()[$m[1]]['label'] . "» یک ایموجی پریمیوم واقعی ارسال کنید، یا آیدی عددی آن را بنویسید (مثل <code>6332369420375040511</code>):" . navirapayEscapeHint(), $keyboard);
        step('navirapay_adm:emoji:' . $m[1], $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm_emojiclear_([a-z_]+)$/', $datain, $m) && isset(navirapayEmojiSlots()[$m[1]])) {
        navirapaySetSetting('navirapay_emoji_' . $m[1],
            json_encode(['cleared' => 1, 'fallback' => navirapayEmojiSlots()[$m[1]]['fallback']]));
        navirapayAnswerCallback('✅ ایموجی پریمیوم حذف شد و ایموجی معمولی استفاده می‌شود.', true);
        step('home', $from_id);
        list($pageText, $pageKeyboard) = navirapayAdminEmojiListPage();
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        return true;
    }
    if (preg_match('/^navirapay_adm:emoji:([a-z_]+)$/', $step, $m)) {
        $message = $update['message'] ?? [];
        $emojiId = function_exists('extractCustomEmojiIdFromMessage')
            ? extractCustomEmojiIdFromMessage($message) : null;
        if (!$emojiId) {
            foreach (array_merge($message['entities'] ?? [], $message['caption_entities'] ?? []) as $entity) {
                if (($entity['type'] ?? '') === 'custom_emoji'
                    && ctype_digit((string) ($entity['custom_emoji_id'] ?? ''))) {
                    $emojiId = (string) $entity['custom_emoji_id'];
                    break;
                }
            }
        }
        if (!$emojiId) {
            $parsed = navirapayParseEmojiIdInput($text, $message);
            if ($parsed && !$parsed['clear']) {
                $emojiId = $parsed['id'];
            }
        }
        if (!$emojiId) {
            navirapayAdminSendHtml($from_id, "❌ ایموجی پریمیوم یا آیدی عددی معتبر پیدا نشد. دوباره ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_emojis'));
            return true;
        }
        // Capture the fallback glyph the admin actually sent.
        $fallback = navirapayEmojiSlots()[$m[1]]['fallback'];
        foreach (($message['entities'] ?? []) as $entity) {
            if (($entity['type'] ?? '') === 'custom_emoji' && (string) ($entity['custom_emoji_id'] ?? '') === (string) $emojiId) {
                $utf16 = mb_convert_encoding((string) ($message['text'] ?? ''), 'UTF-16LE', 'UTF-8');
                $glyph = mb_convert_encoding(substr($utf16, intval($entity['offset']) * 2, intval($entity['length']) * 2), 'UTF-8', 'UTF-16LE');
                if ($glyph !== '') {
                    $fallback = $glyph;
                }
                break;
            }
        }
        navirapaySetSetting('navirapay_emoji_' . $m[1], json_encode(['id' => (string) $emojiId, 'fallback' => $fallback]));
        navirapayAdminSendHtml($from_id, "✅ ایموجی پریمیوم بخش «" . navirapayEmojiSlots()[$m[1]]['label'] . "» ذخیره شد.",
            navirapayBackKeyboard('navirapay_adm_emojis'));
        step('home', $from_id);
        return true;
    }

    // ---- Editable texts (menu / TON / TRX templates) ----
    if ($text === '📝 متن‌ها' || $datain === 'navirapay_adm_texts') {
        navirapayAnswerCallback();
        step('home', $from_id); // cancels any pending template input
        list($pageText, $pageKeyboard) = navirapayAdminTextsListPage();
        if ($datain === 'navirapay_adm_texts') {
            navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        } else {
            navirapayAdminSendHtml($from_id, $pageText, $pageKeyboard);
        }
        return true;
    }
    if (preg_match('/^navirapay_adm_tpl_(menu|ton|trx|trxauto)$/', $datain, $m)) {
        navirapayAnswerCallback();
        step('home', $from_id); // back from edit prompt cancels template input
        list($pageText, $pageKeyboard) = navirapayAdminTemplatePage($m[1]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        return true;
    }
    if (preg_match('/^navirapay_adm_tplpreview_(menu|ton|trx|trxauto)$/', $datain, $m)) {
        navirapayAnswerCallback();
        navirapayPreviewTemplate($from_id, $m[1]);
        return true;
    }
    if (preg_match('/^navirapay_adm_tplreset_(menu|ton|trx|trxauto)$/', $datain, $m)) {
        navirapaySetSetting('navirapay_tpl_' . $m[1], '');
        navirapayAnswerCallback('♻️ متن پیش‌فرض برگشت.', true);
        navirapayPreviewTemplate($from_id, $m[1]);
        step('home', $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm_tpledit_(menu|ton|trx|trxauto)$/', $datain, $m)) {
        navirapayAnswerCallback();
        $which = $m[1];
        $placeholders = [];
        foreach (navirapayTemplatePlaceholders($which) as $name => $desc) {
            $placeholders[] = '<code>{' . $name . '}</code> = ' . $desc;
        }
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
            "✏️ متن جدید «" . navirapayTemplateLabels()[$which] . "» را ارسال کنید.\n\n"
            . "• بولد، نقل‌قول (Quote)، کد و ایموجی پریمیوم داخل پیام شما حفظ می‌شود.\n"
            . "• ایموجی پریمیوم را یا واقعی بفرستید یا آیدی عددی‌اش را داخل براکت بنویسید، مثل <code>[6332369420375040511]</code>\n"
            . "• جای‌نگهدارها:\n" . implode("\n", $placeholders) . "\n\n"
            . "بعد از ذخیره، پیش‌نمایش متن با مقادیر نمونه برایتان ارسال می‌شود." . navirapayEscapeHint(),
            navirapayPromptKeyboard('navirapay_adm_tpl_' . $which));
        step('navirapay_adm:tpl:' . $which, $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm:tpl:(menu|ton|trx|trxauto)$/', $step, $m)) {
        $which = $m[1];
        $tpl = navirapayTemplateFromMessage($update['message'] ?? []);
        $error = navirapayValidateTemplate($which, $tpl['text'], $tpl['entities']);
        if ($error !== null) {
            navirapayAdminSendHtml($from_id, "❌ " . $error . "\nمتن را اصلاح کنید و دوباره ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_tpl_' . $which));
            return true;
        }
        navirapaySetSetting('navirapay_tpl_' . $which, json_encode($tpl));
        navirapayAdminSendHtml($from_id, "✅ متن «" . navirapayTemplateLabels()[$which] . "» ذخیره شد. پیش‌نمایش:",
            navirapayBackKeyboard('navirapay_adm_tpl_' . $which));
        navirapayPreviewTemplate($from_id, $which);
        step('home', $from_id);
        return true;
    }

    // ---- Customizable payment-method buttons ----
    if ($text === '🎨 عنوان دکمه‌های پرداخت' || $text === '🎨 دکمه‌های گرام و ترون'
        || $datain === 'navirapay_adm_buttons') {
        navirapayAnswerCallback();
        step('home', $from_id); // cancels any pending title/emoji input
        list($pageText, $pageKeyboard) = navirapayAdminButtonsListPage();
        if ($datain === 'navirapay_adm_buttons') {
            navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        } else {
            navirapayAdminSendHtml($from_id, $pageText, $pageKeyboard);
        }
        return true;
    }
    if (preg_match('/^navirapay_adm_btn_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapayAnswerCallback();
        step('home', $from_id); // back from title/emoji prompt cancels input
        list($pageText, $pageKeyboard) = navirapayAdminButtonPage($m[1]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(), $pageText, $pageKeyboard);
        return true;
    }
    if (preg_match('/^navirapay_adm_btnpreview_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapayAnswerCallback();
        navirapayPreviewButton($from_id, $m[1]);
        return true;
    }
    if (preg_match('/^navirapay_adm_btntitle_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapayAnswerCallback();
        $cfgBtn = navirapayButtonConfig($m[1]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
            "✏️ عنوان جدید دکمه «" . htmlspecialchars($cfgBtn['label']) . "» را ارسال کنید.\n"
            . "عنوان فعلی: " . htmlspecialchars(trim($cfgBtn['title'])) . "\n"
            . "می‌توانید آیدی عددی ایموجی پریمیوم را هم داخل براکت در عنوان بیاورید، مثل <code>[6026265207108540629] واریز تومانی</code>" . navirapayEscapeHint(),
            navirapayPromptKeyboard('navirapay_adm_btn_' . $m[1]));
        step('navirapay_adm:btntitle:' . $m[1], $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm:btntitle:([a-z0-9_]+)$/', $step, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        $key = $m[1];
        $title = trim((string) $text);
        // [ID] inside the title becomes the button's premium icon.
        if (preg_match('/\[(\d{5,32})\]/', $title, $im)) {
            navirapaySetSetting('navirapay_btn_' . $key . '_icon', $im[1]);
            $title = trim(preg_replace('/\s{2,}/', ' ',
                preg_replace('/\[\d{5,32}\]/', '', $title)));
        }
        $error = navirapayValidateButtonTitle($title);
        if ($error !== null) {
            navirapayAdminSendHtml($from_id, "❌ " . $error . "\nدوباره ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_btn_' . $key));
            return true;
        }
        navirapaySetSetting('navirapay_btn_' . $key . '_title', $title);
        navirapayAdminSendHtml($from_id, "✅ عنوان دکمه ذخیره شد و روی دکمه‌ای که کاربر می‌بیند اعمال شد. پیش‌نمایش:",
            navirapayBackKeyboard('navirapay_adm_btn_' . $key));
        navirapayPreviewButton($from_id, $key);
        step('home', $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm_btnemoji_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapayAnswerCallback();
        $cfgBtn = navirapayButtonConfig($m[1]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
            "🎭 برای دکمه «" . htmlspecialchars($cfgBtn['label']) . "» یکی از این‌ها را ارسال کنید:\n"
            . "• یک ایموجی پریمیوم واقعی از پنل ایموجی تلگرام\n"
            . "• آیدی عددی ایموجی پریمیوم، مثل <code>6026265207108540629</code> یا <code>[6026265207108540629]</code>\n"
            . "• عدد <code>0</code> برای حذف ایموجی" . navirapayEscapeHint(),
            navirapayPromptKeyboard('navirapay_adm_btn_' . $m[1]));
        step('navirapay_adm:btnemoji:' . $m[1], $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm:btnemoji:([a-z0-9_]+)$/', $step, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        $key = $m[1];
        $parsed = navirapayParseEmojiIdInput($text, $update['message'] ?? []);
        if ($parsed === null) {
            navirapayAdminSendHtml($from_id, "❌ ایموجی پریمیوم یا آیدی عددی معتبر پیدا نشد. دوباره ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_btn_' . $key));
            return true;
        }
        navirapaySetSetting('navirapay_btn_' . $key . '_icon',
            $parsed['clear'] ? '0' : $parsed['id']);
        navirapayAdminSendHtml($from_id, $parsed['clear']
            ? "✅ ایموجی پریمیوم دکمه حذف شد. پیش‌نمایش:"
            : "✅ ایموجی پریمیوم دکمه ذخیره شد و روی دکمه‌ای که کاربر می‌بیند اعمال شد. پیش‌نمایش:",
            navirapayBackKeyboard('navirapay_adm_btn_' . $key));
        navirapayPreviewButton($from_id, $key);
        step('home', $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm_btnemojiclear_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapaySetSetting('navirapay_btn_' . $m[1] . '_icon', '0');
        navirapayAnswerCallback('🗑 ایموجی پریمیوم دکمه حذف شد.', true);
        navirapayPreviewButton($from_id, $m[1]);
        step('home', $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm_btnreset_([a-z0-9_]+)$/', $datain, $m)
        && isset(navirapayButtonRegistry()[$m[1]])) {
        navirapaySetSetting('navirapay_btn_' . $m[1] . '_title', '');
        navirapaySetSetting('navirapay_btn_' . $m[1] . '_icon', '');
        navirapayAnswerCallback('♻️ دکمه به حالت پیش‌فرض برگشت.', true);
        navirapayPreviewButton($from_id, $m[1]);
        step('home', $from_id);
        return true;
    }

    // Back from manual amount entry / confirmation: cancels the pending
    // input and returns to the request undecided (no approve/reject/credit).
    if (preg_match('/^navirapay_adm_cancel_amount_(\d+)$/', $datain, $m)) {
        navirapayAnswerCallback();
        step('home', $from_id);
        $row = navirapayGetById(intval($m[1]));
        if (!$row || $row['status'] !== 'manual_pending') {
            navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
                "🧾 این درخواست دیگر در وضعیت بررسی دستی نیست.",
                navirapayBackKeyboard('navirapay_adm_back_ton'));
            return true;
        }
        $keyboard = json_encode(['inline_keyboard' => [
            [['text' => '✅ تایید و شارژ', 'callback_data' => 'navirapay_adm_approve_' . $row['id'], 'style' => 'success'],
             ['text' => '❌ رد درخواست', 'callback_data' => 'navirapay_adm_reject_' . $row['id'], 'style' => 'danger']],
            [navirapayBackButton('navirapay_adm_back_ton')],
        ]]);
        navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
            "🧾 درخواست بررسی دستی ناویرا پی\n🧾 سفارش: " . $row['id_order']
            . "\nوضعیت: در انتظار تصمیم ادمین (هنوز تایید یا رد نشده است).", $keyboard);
        return true;
    }

    // Manual approve / reject / confirm
    if (preg_match('/^navirapay_adm_(approve|reject|confirm|editamount)_(\d+)$/', $datain, $m)) {
        $row = navirapayGetById(intval($m[2]));
        if (!$row) {
            navirapayAnswerCallback('درخواست یافت نشد.', true);
            return true;
        }
        if ($m[1] === 'reject') {
            global $pdo;
            $stmt = $pdo->prepare("UPDATE navirapay_payments
                SET status = 'rejected', admin_id = ?, updated_at = ?
                WHERE id = ? AND status = 'manual_pending'");
            $stmt->execute([intval($from_id), time(), intval($row['id'])]);
            if ($stmt->rowCount() !== 1) {
                navirapayAnswerCallback('این درخواست قبلاً تعیین تکلیف شده است.', true);
                return true;
            }
            navirapayAnswerCallback('❌ درخواست رد شد.', true);
            navirapayEditManualMessage($row, "❌ درخواست ناویرا پی رد شد.\n🧾 سفارش: " . $row['id_order']);
            if (navirapayCallbackChatId() === (string) $from_id) {
                navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
                    "❌ درخواست ناویرا پی رد شد.\n🧾 سفارش: " . $row['id_order'],
                    navirapayBackKeyboard('navirapay_adm_back_ton'));
            }
            sendmessage($row['id_user'], "❌ درخواست پرداخت ناویرا پی شما تایید نشد.\n🧾 شماره سفارش: " . $row['id_order']
                . "\nاگر پرداختی انجام داده‌اید با پشتیبانی در تماس باشید.", navirapayBackKeyboard('navirapay'), 'HTML');
            return true;
        }
        if ($row['status'] !== 'manual_pending') {
            navirapayAnswerCallback('این درخواست قبلاً تعیین تکلیف شده است.', true);
            return true;
        }
        if ($m[1] === 'editamount') {
            navirapayAnswerCallback();
            $cfg = navirapayMethodConfig($row['method']);
            navirapayAdminSendHtml($from_id, "✏️ مقدار صحیح دریافتی به " . $cfg['coin_label'] . " را ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_cancel_amount_' . $row['id']));
            step('navirapay_adm:amount:' . $row['id'], $from_id);
            return true;
        }
        if ($m[1] === 'approve') {
            navirapayAnswerCallback();
            $cfg = navirapayMethodConfig($row['method']);
            if (!empty($row['crypto_amount'])) {
                // Amount already detected on-chain: prefill it and go
                // straight to confirmation; admin can still correct it.
                $rate = navirapayRateToman($row['method']);
                if (!$rate) {
                    navirapayAdminSendHtml($from_id, "⚠️ نرخ لحظه‌ای در دسترس نیست؛ کمی بعد دوباره تایید را بزنید.",
                        navirapayBackKeyboard('navirapay_adm_cancel_amount_' . $row['id']));
                    return true;
                }
                navirapayUpdateRow($row['id'], ['manual_amount' => $row['crypto_amount'], 'rate_toman' => $rate]);
                $toman = navirapayUnitsToToman($row['crypto_amount'], $rate, $cfg['decimals']);
                $keyboard = json_encode(['inline_keyboard' => [
                    [['text' => '✅ تایید نهایی و شارژ', 'callback_data' => 'navirapay_adm_confirm_' . $row['id'], 'style' => 'success']],
                    [['text' => '✏️ اصلاح مقدار', 'callback_data' => 'navirapay_adm_editamount_' . $row['id']],
                     ['text' => '❌ رد درخواست', 'callback_data' => 'navirapay_adm_reject_' . $row['id'], 'style' => 'danger']],
                    [navirapayBackButton('navirapay_adm_cancel_amount_' . $row['id'])],
                ]]);
                sendmessage($from_id, "🧾 سفارش: " . $row['id_order'] . "\n"
                    . "🪙 مقدار یافت‌شده در شبکه: " . navirapayUnitsToDecimal($row['crypto_amount'], $cfg['decimals']) . " " . $cfg['coin_label'] . "\n"
                    . "💱 نرخ لحظه‌ای: " . number_format($rate) . " تومان\n"
                    . "💰 معادل شارژ: " . number_format($toman) . " تومان\n\n"
                    . "برای شارژ، تایید نهایی را بزنید:", $keyboard, 'HTML');
                step('home', $from_id);
                return true;
            }
            navirapayAdminSendHtml($from_id, "✅ تایید درخواست " . $row['id_order'] . "\nمقدار دریافتی به " . $cfg['coin_label'] . " را ارسال کنید (مثلاً " . ($row['method'] === 'ton' ? '1.5' : '100') . "):" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_cancel_amount_' . $row['id']));
            step('navirapay_adm:amount:' . $row['id'], $from_id);
            return true;
        }
        // confirm
        if (empty($row['manual_amount'])) {
            navirapayAnswerCallback('ابتدا مقدار دریافتی را وارد کنید.', true);
            return true;
        }
        $rate = !empty($row['rate_toman']) && (time() - intval($row['updated_at'])) < 600
            ? intval($row['rate_toman']) : navirapayRateToman($row['method']);
        if (!$rate) {
            navirapayAnswerCallback('⚠️ نرخ لحظه‌ای در دسترس نیست؛ کمی بعد دوباره تایید کنید.', true);
            return true;
        }
        $credit = navirapayCredit($row, $row['manual_amount'], $rate, $row['tx_hash'], $row['tx_lt'], true, intval($from_id));
        if ($credit['ok']) {
            navirapayAnswerCallback('✅ شارژ انجام شد: ' . number_format($credit['toman']) . ' تومان', true);
            navirapayEditManualMessage($row, "✅ درخواست ناویرا پی تایید و شارژ شد.\n🧾 سفارش: " . $row['id_order']
                . "\n💰 مبلغ شارژ: " . number_format($credit['toman']) . " تومان");
            if (navirapayCallbackChatId() === (string) $from_id) {
                navirapayAdminShowHtml($from_id, navirapayCallbackMessageId(),
                    "✅ درخواست ناویرا پی تایید و شارژ شد.\n🧾 سفارش: " . $row['id_order']
                    . "\n💰 مبلغ شارژ: " . number_format($credit['toman']) . " تومان",
                    navirapayBackKeyboard('navirapay_adm_back_ton'));
            }
        } elseif ($credit['reason'] === 'already_paid') {
            navirapayAnswerCallback('این درخواست قبلاً شارژ شده است.', true);
        } else {
            navirapayAnswerCallback('⚠️ شارژ انجام نشد (' . $credit['reason'] . ')؛ دوباره تلاش کنید.', true);
        }
        step('home', $from_id);
        return true;
    }
    if (preg_match('/^navirapay_adm:amount:(\d+)$/', $step, $m)) {
        $row = navirapayGetById(intval($m[1]));
        if (!$row || $row['status'] !== 'manual_pending') {
            navirapayAdminSendHtml($from_id, "❌ این درخواست دیگر در وضعیت بررسی دستی نیست.",
                navirapayBackKeyboard('navirapay_adm_back_ton'));
            step('home', $from_id);
            return true;
        }
        $cfg = navirapayMethodConfig($row['method']);
        $units = navirapayDecimalToUnits($text, $cfg['decimals']);
        if ($units === null || navirapayCmpIntStr($units, '0') <= 0) {
            navirapayAdminSendHtml($from_id, "❌ مقدار معتبر نیست. مقدار دریافتی به " . $cfg['coin_label'] . " را عددی ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_cancel_amount_' . $row['id']));
            return true;
        }
        $rate = navirapayRateToman($row['method']);
        if (!$rate) {
            navirapayAdminSendHtml($from_id, "⚠️ نرخ لحظه‌ای در دسترس نیست؛ کمی بعد دوباره مقدار را ارسال کنید." . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_cancel_amount_' . $row['id']));
            return true;
        }
        $toman = navirapayUnitsToToman($units, $rate, $cfg['decimals']);
        navirapayUpdateRow($row['id'], ['manual_amount' => $units, 'rate_toman' => $rate]);
        $warn = '';
        if (navirapayCmpIntStr($units, $cfg['min_units']) < 0) {
            $warn = "\n⚠️ این مقدار کمتر از حداقل (" . $cfg['min_human'] . " " . $cfg['coin_label'] . ") است.";
        } elseif (navirapayCmpIntStr($units, $cfg['max_units']) > 0) {
            $warn = "\n⚠️ این مقدار بیشتر از حداکثر (" . $cfg['max_human'] . " " . $cfg['coin_label'] . ") است.";
        }
        $keyboard = json_encode(['inline_keyboard' => [
            [['text' => '✅ تایید نهایی و شارژ', 'callback_data' => 'navirapay_adm_confirm_' . $row['id'], 'style' => 'success'],
             ['text' => '❌ رد درخواست', 'callback_data' => 'navirapay_adm_reject_' . $row['id'], 'style' => 'danger']],
            [navirapayBackButton('navirapay_adm_cancel_amount_' . $row['id'])],
        ]]);
        sendmessage($from_id, "🧾 سفارش: " . $row['id_order'] . "\n"
            . "🪙 مقدار دریافتی: " . navirapayUnitsToDecimal($units, $cfg['decimals']) . " " . $cfg['coin_label'] . "\n"
            . "💱 نرخ لحظه‌ای: " . number_format($rate) . " تومان\n"
            . "💰 معادل شارژ: " . number_format($toman) . " تومان" . $warn
            . "\n\nبرای شارژ، تایید نهایی را بزنید:", $keyboard, 'HTML');
        step('home', $from_id);
        return true;
    }

    // Setting field prompt
    if (isset($labelToField[$text])) {
        $key = $labelToField[$text];
        $field = $fields[$key];
        $current = $field['type'] === 'topic_id'
            ? (string) navirapayTopicId()
            : navirapaySetting($field['setting']);
        if ($field['type'] === 'api_key') {
            $current = trim($current) !== '' ? 'تنظیم شده (برای حذف، 0 ارسال کنید)' : 'تنظیم نشده';
        }
        $hints = [
            'ton_wallet' => "آدرس عمومی ولت تون (EQ... یا UQ...) را ارسال کنید.\n⚠️ هرگز کلمات امنیتی (Seed) ولت را وارد نکنید؛ فقط آدرس عمومی لازم است.",
            'trx_wallet' => "آدرس ولت ترون (T...) را ارسال کنید.",
            'ton_amount' => "مقدار را به گرام ارسال کنید (مثلاً 0.1).",
            'trx_amount' => "مقدار را به ترون ارسال کنید (مثلاً 3).",
            'url' => "لینک آموزش را ارسال کنید (https://...)؛ برای حذف، 0 ارسال کنید.",
            'expiry' => "مهلت پرداخت فاکتور را به دقیقه ارسال کنید (۵ تا ۱۰۰۸۰).",
            'cooldown' => "حداقل فاصله بین دو بررسی کاربر را به ثانیه ارسال کنید (۵ تا ۳۶۰۰).",
            'api_key' => $key === 'trongrid_key'
                ? "کلید API ترون‌گرید را ارسال کنید؛ برای حذف، 0 ارسال کنید. (کلید از trongrid.io گرفته می‌شود)"
                : "کلید API را ارسال کنید؛ برای حذف، 0 ارسال کنید.", 
            'spread' => "درصد اختلاف نرخ را ارسال کنید (مثلاً -2 یعنی شارژ ۲٪ کمتر از نرخ بازار؛ 0 یعنی نرخ بازار).",
            'topic_id' => "آیدی عددی تاپیک بررسی دستی را ارسال کنید (0 یعنی بدون تاپیک اختصاصی).",
        ];
        navirapayAdminSendHtml($from_id, "⚙️ " . $field['label'] . "\nمقدار فعلی: " . ($current !== '' ? htmlspecialchars($current) : 'تنظیم نشده')
            . "\n\n" . ($hints[$field['type']] ?? 'مقدار جدید را ارسال کنید:') . navirapayEscapeHint(),
            navirapayPromptKeyboard('navirapay_adm_back_' . navirapayFieldMethod($key),
                'navirapay_adm_cancel_' . navirapayFieldMethod($key)));
        step('navirapay_adm:field:' . $key, $from_id);
        return true;
    }

    // Setting field value
    if (preg_match('/^navirapay_adm:field:([a-z_]+)$/', $step, $m) && isset($fields[$m[1]])) {
        $key = $m[1];
        $field = $fields[$key];
        $value = trim((string) $text);
        $error = navirapayValidateAdminValue($field['type'], $value, $key);
        if ($error !== null) {
            navirapayAdminSendHtml($from_id, "❌ " . $error . "\nدوباره ارسال کنید:" . navirapayEscapeHint(),
                navirapayPromptKeyboard('navirapay_adm_back_' . navirapayFieldMethod($key),
                    'navirapay_adm_cancel_' . navirapayFieldMethod($key)));
            return true;
        }
        if ($field['type'] === 'topic_id') {
            global $pdo;
            try {
                $stmt = $pdo->prepare("INSERT INTO topicid (idreport, report) VALUES (?, 'navirapay')
                    ON DUPLICATE KEY UPDATE idreport = VALUES(idreport)");
                $stmt->execute([intval($value)]);
            } catch (Throwable $e) {
                update("topicid", "idreport", intval($value), "report", "navirapay");
            }
            if (function_exists('clearSelectCache')) {
                clearSelectCache('topicid');
            }
        } else {
            if (($field['type'] === 'url' || $field['type'] === 'api_key') && $value === '0') {
                $value = '';
            }
            navirapaySetSetting($field['setting'], $value);
        }
        $method = navirapayFieldMethod($key);
        sendmessage($from_id, "✅ ذخیره شد.\n\n" . navirapayAdminSummary($method), navirapayAdminKeyboard($method), 'HTML');
        step('home', $from_id);
        return true;
    }

    return false;
}

function navirapayValidateAdminValue($type, $value, $key)
{
    switch ($type) {
        case 'ton_wallet':
            return navirapayTonAddressValid($value) ? null
                : 'آدرس ولت تون معتبر نیست (باید آدرس عمومی شبکه اصلی EQ/UQ باشد).';
        case 'trx_wallet':
            return navirapayTronAddressValid($value) ? null
                : 'آدرس ولت ترون معتبر نیست (باید با T شروع شود و چک‌سام درست داشته باشد).';
        case 'ton_amount':
        case 'trx_amount':
            $decimals = $type === 'ton_amount' ? 9 : 6;
            $units = navirapayDecimalToUnits($value, $decimals);
            if ($units === null || navirapayCmpIntStr($units, '0') <= 0) {
                return 'مقدار عددی بزرگ‌تر از صفر ارسال کنید.';
            }
            $method = strpos($key, 'trx_') === 0 ? 'trx' : 'ton';
            $cfg = navirapayMethodConfig($method);
            if (strpos($key, '_min') !== false && $cfg['max_units'] !== null
                && navirapayCmpIntStr($units, $cfg['max_units']) > 0) {
                return 'حداقل نمی‌تواند بیشتر از حداکثر فعلی (' . $cfg['max_human'] . ') باشد.';
            }
            if (strpos($key, '_max') !== false && $cfg['min_units'] !== null
                && navirapayCmpIntStr($units, $cfg['min_units']) < 0) {
                return 'حداکثر نمی‌تواند کمتر از حداقل فعلی (' . $cfg['min_human'] . ') باشد.';
            }
            return null;
        case 'url':
            if ($value === '0') return null;
            return (filter_var($value, FILTER_VALIDATE_URL) && preg_match('#^https://#i', $value))
                ? null : 'لینک معتبر با https ارسال کنید (یا 0 برای حذف).';
        case 'expiry':
            $v = intval(navirapayNormalizeDigits($value));
            $maxMin = $key === 'trx_auto_expiry' ? 1440 : 10080;
            return ($v >= 5 && $v <= $maxMin && (string) $v === trim(navirapayNormalizeDigits($value)))
                ? null : 'عدد دقیقه بین ۵ تا ' . $maxMin . ' ارسال کنید.';
        case 'cooldown':
            $v = intval(navirapayNormalizeDigits($value));
            return ($v >= 5 && $v <= 3600 && (string) $v === trim(navirapayNormalizeDigits($value)))
                ? null : 'عدد ثانیه بین ۵ تا ۳۶۰۰ ارسال کنید.';
        case 'api_key':
            return ($value !== '' && strlen($value) <= 512) ? null : 'کلید API معتبر ارسال کنید (یا 0 برای حذف).';
        case 'spread':
            $v = navirapayNormalizeDigits($value);
            return (is_numeric($v) && floatval($v) >= -50 && floatval($v) <= 50)
                ? null : 'درصدی بین ‎-50 تا 50 ارسال کنید.';
        case 'topic_id':
            return preg_match('/^\d{1,12}$/', navirapayNormalizeDigits($value))
                ? null : 'آیدی عددی تاپیک را ارسال کنید.';
    }
    return 'مقدار نامعتبر است.';
}

function navirapayEditManualMessage(array $row, $text)
{
    if (!empty($row['manual_msg_chat']) && !empty($row['manual_msg_id'])) {
        telegram('editMessageText', [
            'chat_id' => $row['manual_msg_chat'],
            'message_id' => intval($row['manual_msg_id']),
            'text' => $text,
            'reply_markup' => json_encode(['inline_keyboard' => []]),
        ]);
    }
}

/** Send the admin a rendered preview of a template with sample values. */
function navirapayPreviewTemplate($adminId, $which)
{
    $ton = navirapayMethodConfig('ton');
    $trx = navirapayMethodConfig('trx');
    if ($which === 'ton') {
        $values = [
            'wallet' => $ton['wallet'] !== '' ? $ton['wallet'] : 'UQSampleWalletAddressForPreviewOnly1234567',
            'hash' => 'SampleHash1234567890',
            'min' => navirapayUnitsToDecimal($ton['min_units'] ?: '0', 9),
            'max' => navirapayUnitsToDecimal($ton['max_units'] ?: '0', 9),
            'expiry' => (string) intval(navirapaySetting('navirapay_expiry_min')),
            'tutorial' => $ton['tutorial'] !== '' ? $ton['tutorial'] : 'https://t.me/example/1',
        ];
        $keyboard = navirapayTonKeyboard(
            ['id_order' => 'preview', 'validation_hash' => $values['hash']],
            array_merge($ton, ['wallet' => $values['wallet']]));
    } elseif ($which === 'trx') {
        $values = [
            'wallet' => $trx['wallet'] !== '' ? $trx['wallet'] : 'TSampleWalletAddressForPreviewOnly12345',
            'min' => navirapayUnitsToDecimal($trx['min_units'] ?: '0', 6),
            'max' => navirapayUnitsToDecimal($trx['max_units'] ?: '0', 6),
            'expiry' => (string) intval(navirapaySetting('navirapay_expiry_min')),
            'tutorial' => $trx['tutorial'] !== '' ? $trx['tutorial'] : 'https://t.me/example/1',
        ];
        $keyboard = navirapayTrxKeyboard();
    } elseif ($which === 'trxauto') {
        $sampleRow = ['wallet' => $trx['wallet'] !== '' ? $trx['wallet'] : 'TSampleWalletAddressForPreviewOnly12345',
            'exact_amount' => '12345801', 'requested_toman' => 398090,
            'rate_toman' => 32250, 'tracking_code' => 'npfe4ef5e0d82d7780',
            'id_order' => 'npfe4ef5e0d82d7780'];
        $values = navirapayTrxAutoValues($sampleRow,
            array_merge($trx, ['wallet' => $sampleRow['wallet'],
                'tutorial' => $trx['tutorial'] !== '' ? $trx['tutorial'] : 'https://t.me/example/1']));
        $keyboard = navirapayTrxAutoKeyboard($sampleRow);
    } else {
        $values = navirapayMenuValues();
        $keyboard = navirapayMenuKeyboard();
    }
    list($text, $entities) = navirapayRenderTemplate(navirapayTemplate($which), $values);
    $kb = json_decode($keyboard, true);
    if (is_array($kb) && !empty($kb['inline_keyboard'])) {
        foreach ($kb['inline_keyboard'] as $r => $row) {
            foreach ((array) $row as $c => $btn) {
                unset($kb['inline_keyboard'][$r][$c]['url']);
                $kb['inline_keyboard'][$r][$c]['callback_data'] = 'navirapay_noop';
            }
        }
        $kb['inline_keyboard'][] = [navirapayBackButton('navirapay_adm_tpl_' . $which)];
        $keyboard = json_encode($kb);
    }
    return navirapaySendRendered($adminId, $text, $entities, $keyboard);
}

/**
 * Send the admin a one-button preview. If Telegram rejects the premium
 * icon (invalid/unusable ID), warn and resend without it — the button
 * itself keeps working with its plain title either way.
 */
function navirapayPreviewButton($adminId, $key)
{
    $button = navirapayButton($key, ['callback_data' => 'navirapay_noop']);
    $keyboard = json_encode(['inline_keyboard' => [
        [$button],
        [navirapayBackButton('navirapay_adm_btn_' . $key)],
    ]]);
    $res = telegram('sendMessage', [
        'chat_id' => $adminId,
        'text' => '👁 پیش‌نمایش دکمه:',
        'reply_markup' => $keyboard,
    ]);
    if (empty($res['ok']) && !empty($button['icon_custom_emoji_id'])) {
        navirapayAdminSendHtml($adminId, "⚠️ تلگرام ایموجی پریمیوم با آیدی <code>"
            . htmlspecialchars((string) $button['icon_custom_emoji_id'])
            . "</code> را قبول نکرد؛ این آیدی معتبر نیست یا برای این ربات قابل استفاده نیست. "
            . "دکمه بدون آیکون نمایش داده می‌شود:",
            navirapayBackKeyboard('navirapay_adm_btn_' . $key));
        unset($button['icon_custom_emoji_id']);
        $res = telegram('sendMessage', [
            'chat_id' => $adminId,
            'text' => '👁 پیش‌نمایش دکمه (بدون آیکون):',
            'reply_markup' => json_encode(['inline_keyboard' => [
                [$button],
                [navirapayBackButton('navirapay_adm_btn_' . $key)],
            ]]),
        ]);
    }
    return $res;
}
