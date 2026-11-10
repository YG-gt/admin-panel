<?php
// src/security.php — CSRF, login throttling, IP allowlist, validators, output escaping.
declare(strict_types=1);

function e(?string $s): string {
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ───────────────────────────── CSRF ───────────────────────────── */

function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string {
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/** Token check plus Fetch-Metadata / Origin check as a second, independent barrier. */
function csrf_ok(): bool {
    $sent = (string)($_POST['csrf_token'] ?? '');
    if (empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $sent)) {
        return false;
    }
    $site = strtolower((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? ''));
    if ($site !== '' && !in_array($site, ['same-origin', 'none'], true)) {
        return false;
    }
    $origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin !== '' && $origin !== 'null') {
        $host = (string)($_SERVER['HTTP_HOST'] ?? '');
        $oh = parse_url($origin, PHP_URL_HOST);
        $op = parse_url($origin, PHP_URL_PORT);
        if ($oh === null || strcasecmp($oh . ($op ? ':' . $op : ''), $host) !== 0) {
            return false;
        }
    }
    return true;
}

/* ───────────────────────────── Login throttling ─────────────────────────────
   Counters live on disk, keyed by client address and by username, so dropping
   the session cookie does not reset them (the old per-session counter did). */

function throttle_file(string $key): string {
    if (!is_dir(STATE_DIR)) {
        @mkdir(STATE_DIR, 0700, true);
    }
    return STATE_DIR . '/throttle-' . hash('sha256', $key) . '.json';
}

function throttle_read(string $key): array {
    $raw = @file_get_contents(throttle_file($key));
    $d = $raw ? json_decode($raw, true) : null;
    if (!is_array($d) || (time() - (int)($d['first'] ?? 0)) > LOCKOUT_SECONDS) {
        return ['count' => 0, 'first' => time()];
    }
    return $d;
}

function throttle_limit(string $key): int {
    // Usernames get a higher ceiling than addresses: enough to stop distributed
    // guessing, without letting one visitor lock an admin out with five typos.
    return str_starts_with($key, 'user:') ? MAX_FAILED_ATTEMPTS * 4 : MAX_FAILED_ATTEMPTS;
}

/** Seconds left on the lockout for any of the keys, or 0. */
function throttle_wait(array $keys): int {
    $wait = 0;
    foreach ($keys as $k) {
        $d = throttle_read($k);
        if ($d['count'] >= throttle_limit($k)) {
            $wait = max($wait, LOCKOUT_SECONDS - (time() - (int)$d['first']));
        }
    }
    return max(0, $wait);
}

function throttle_fail(array $keys): void {
    foreach ($keys as $k) {
        $d = throttle_read($k);
        $d['count']++;
        @file_put_contents(throttle_file($k), json_encode($d), LOCK_EX);
        @chmod(throttle_file($k), 0600);
    }
}

function throttle_clear(array $keys): void {
    foreach ($keys as $k) {
        @unlink(throttle_file($k));
    }
}

/* ───────────────────────────── IP allowlist ───────────────────────────── */

function ip_in_cidr(string $ip, string $cidr): bool {
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $a = @inet_pton($ip);
    $b = @inet_pton((string)$net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    $max  = strlen($a) * 8;
    $bits = $bits === null ? $max : (int)$bits;
    if ($bits < 0 || $bits > $max) {
        return false;
    }
    $bytes = intdiv($bits, 8);
    if ($bytes > 0 && substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    $rem = $bits % 8;
    if ($rem === 0) {
        return true;
    }
    $mask = 0xFF << (8 - $rem) & 0xFF;
    return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
}

function ip_allowed(string $ip, string $list): bool {
    foreach (preg_split('/[\s,]+/', $list, -1, PREG_SPLIT_NO_EMPTY) as $cidr) {
        if (ip_in_cidr($ip, $cidr)) {
            return true;
        }
    }
    return false;
}

/* ───────────────────────────── Validators ───────────────────────────── */

const USER_TYPES = ['' => 'User', 'moderator' => 'Moderator', 'teamlead' => 'Team lead'];

function valid_localpart(string $u): bool {
    return (bool)preg_match('/^[a-z0-9._=\-]{1,128}$/', $u);
}

/** A Matrix user ID on this homeserver. */
function valid_local_user_id(string $id): bool {
    return strlen($id) <= 255
        && (bool)preg_match('/^@[A-Za-z0-9._=\-\/+]+:' . preg_quote(MATRIX_DOMAIN, '/') . '$/i', $id);
}

function valid_room_id(string $id): bool {
    return strlen($id) <= 255
        && (bool)preg_match('/^![A-Za-z0-9._~\-\/+=]+(:[A-Za-z0-9.\-]+(:\d{1,5})?)?$/', $id);
}

function valid_user_type(string $t): bool {
    return array_key_exists($t, USER_TYPES);
}

/** Returns an error message, or null when the password is acceptable. */
function password_problem(string $p): ?string {
    if (mb_strlen($p) < MIN_PASSWORD_LENGTH) {
        return 'Password must be at least ' . MIN_PASSWORD_LENGTH . ' characters.';
    }
    if (strlen($p) > 512) {
        return 'Password is too long.';
    }
    return null;
}

function clamp_choice(mixed $value, array $allowed, int $default): int {
    $v = (int)$value;
    return in_array($v, $allowed, true) ? $v : $default;
}
