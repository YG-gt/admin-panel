<?php
// src/bootstrap.php — config, transport checks, security headers, session.
declare(strict_types=1);

require __DIR__ . '/security.php';
require __DIR__ . '/audit.php';
require __DIR__ . '/matrix.php';
require __DIR__ . '/departments.php';

/* ───────────────────────────── Config ───────────────────────────── */

function fail_closed(int $status, string $publicMessage, string $logMessage = ''): never {
    if ($logMessage !== '') {
        error_log('paranoia.matrix: ' . $logMessage);
    }
    http_response_code($status);
    header('Content-Type: text/plain; charset=UTF-8');
    header('Cache-Control: no-store');
    echo $publicMessage;
    exit;
}

foreach (['curl', 'mbstring', 'session', 'json'] as $ext) {
    if (!extension_loaded($ext)) {
        fail_closed(500, 'Configuration error.', 'required PHP extension is missing: ' . $ext);
    }
}

$configPath = getenv('PARANOIA_CONFIG') ?: dirname(__DIR__) . '/config.ini';
$config = is_file($configPath) ? parse_ini_file($configPath, true, INI_SCANNER_TYPED) : false;
if (!is_array($config)) {
    fail_closed(500, 'Configuration error.', 'config.ini not found or invalid at ' . $configPath);
}
$mx  = $config['matrix']   ?? [];
$sec = $config['security'] ?? [];

define('MATRIX_SERVER', rtrim((string)($mx['server'] ?? ''), '/'));
define('MATRIX_DOMAIN', strtolower((string)($mx['domain'] ?? '')));

define('LOG_FILE',                 (string)($sec['log_file'] ?? dirname(__DIR__) . '/admin-actions.log'));
define('STATE_DIR',                rtrim((string)($sec['state_dir'] ?? sys_get_temp_dir() . '/paranoia-matrix'), '/'));
define('MAX_FAILED_ATTEMPTS',      max(1, (int)($sec['max_failed_attempts'] ?? 5)));
define('LOCKOUT_SECONDS',          max(60, (int)($sec['lockout_seconds'] ?? 900)));
define('LOGIN_DELAY_MICROSECONDS', max(0, (int)($sec['login_delay_microseconds'] ?? 300000)));
define('SESSION_IDLE_SECONDS',     max(60, (int)($sec['session_idle_seconds'] ?? 900)));
define('SESSION_MAX_SECONDS',      max(300, (int)($sec['session_max_seconds'] ?? 28800)));
define('MIN_PASSWORD_LENGTH',      max(8, (int)($sec['min_password_length'] ?? 12)));
define('ALLOWED_IPS',              trim((string)($sec['allowed_ips'] ?? '')));
define('ALLOW_INSECURE_HTTP',      (bool)($sec['allow_insecure_http'] ?? false));

if (MATRIX_DOMAIN === '' || !preg_match('/^[a-z0-9.\-]+(:\d+)?$/', MATRIX_DOMAIN)) {
    fail_closed(500, 'Configuration error.', 'matrix.domain is missing or malformed');
}

// The homeserver URL must be HTTPS, or plain HTTP to loopback only
// (the recommended setup: panel and Synapse on one host, Synapse bound to 127.0.0.1).
$srv = parse_url(MATRIX_SERVER);
$srvScheme = strtolower((string)($srv['scheme'] ?? ''));
$srvHost   = strtolower(trim((string)($srv['host'] ?? ''), '[]'));
$srvIsLoopback = in_array($srvHost, ['127.0.0.1', '::1', 'localhost'], true);
if (!($srvScheme === 'https' || ($srvScheme === 'http' && $srvIsLoopback))) {
    fail_closed(500, 'Configuration error.', 'matrix.server must be https:// or http:// on loopback');
}

/* ───────────────────────────── Transport ───────────────────────────── */

define('IS_HTTPS', !empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off');
define('CLIENT_IP', (string)($_SERVER['REMOTE_ADDR'] ?? ''));   // never trust X-Forwarded-For here

if (!IS_HTTPS && !ALLOW_INSECURE_HTTP) {
    fail_closed(403, 'HTTPS is required.');
}
if (ALLOWED_IPS !== '' && !ip_allowed(CLIENT_IP, ALLOWED_IPS)) {
    audit_raw('-', 'blocked request from non-allowlisted address');
    fail_closed(403, 'Forbidden.');
}

/* ───────────────────────────── Headers ───────────────────────────── */

header_remove('X-Powered-By');
header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
     . "font-src 'self'; connect-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cross-Origin-Resource-Policy: same-origin');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
if (IS_HTTPS) {
    header('Strict-Transport-Security: max-age=63072000; includeSubDomains');
}

/* ───────────────────────────── Session ───────────────────────────── */

ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.use_trans_sid', '0');
ini_set('session.sid_length', '48');
ini_set('session.sid_bits_per_character', '6');
ini_set('session.gc_maxlifetime', (string)SESSION_MAX_SECONDS);

session_name(IS_HTTPS ? '__Host-pmx' : 'pmx');
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => IS_HTTPS,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

function is_logged_in(): bool {
    return !empty($_SESSION['admin_token']) && !empty($_SESSION['admin_user']);
}

function current_user(): string {
    return (string)($_SESSION['admin_user'] ?? '-');
}

function ua_fingerprint(): string {
    return hash('sha256', (string)($_SERVER['HTTP_USER_AGENT'] ?? ''));
}

/** Drop the PHP session and its cookie. Optionally revoke the Matrix token too. */
function end_session(bool $revokeToken = true): void {
    if ($revokeToken && !empty($_SESSION['admin_token'])) {
        mx_request('POST', '/_matrix/client/v3/logout', [], (string)$_SESSION['admin_token']);
    }
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 3600, 'path' => $p['path'], 'secure' => $p['secure'],
            'httponly' => true, 'samesite' => 'Strict',
        ]);
        session_destroy();
    }
}

function flash(string $type, string $message): void {
    $_SESSION['flash'][] = ['type' => $type, 'msg' => $message];
}

function take_flashes(): array {
    $f = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return is_array($f) ? $f : [];
}

function redirect(string $query = ''): never {
    header('Location: index.php' . ($query !== '' ? '?' . $query : ''), true, 303);
    exit;
}

// Expire sessions: idle timeout, absolute lifetime, and browser change.
if (is_logged_in()) {
    $now = time();
    $expired = ($now - (int)($_SESSION['t_seen'] ?? 0)) > SESSION_IDLE_SECONDS
            || ($now - (int)($_SESSION['t_login'] ?? 0)) > SESSION_MAX_SECONDS
            || !hash_equals((string)($_SESSION['ua'] ?? ''), ua_fingerprint());
    if ($expired) {
        audit('session expired');
        end_session();
        session_start();
        flash('error', 'Your session expired. Sign in again.');
    } else {
        $_SESSION['t_seen'] = $now;
    }
}
