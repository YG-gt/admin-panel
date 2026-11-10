<?php
// src/audit.php — append-only audit log of admin actions.
declare(strict_types=1);

/** Strip anything that could forge a log line or break the format. */
function audit_clean(string $s, int $max = 400): string {
    $s = preg_replace('/[\x00-\x1F\x7F]|\xE2\x80[\xA8\xA9]/', ' ', $s) ?? '';
    $s = str_replace(['→', '|'], ['->', '/'], $s);
    return mb_substr(trim($s), 0, $max);
}

function audit_raw(string $actor, string $action): void {
    $ip = defined('CLIENT_IP') && CLIENT_IP !== '' ? CLIENT_IP : (string)($_SERVER['REMOTE_ADDR'] ?? '-');
    $line = sprintf(
        "[%s] %s → %s | ip=%s\n",
        date('Y-m-d H:i:s'),
        audit_clean($actor, 255) ?: '-',
        audit_clean($action),
        audit_clean($ip, 64)
    );
    $dir = dirname(LOG_FILE);
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    if (@file_put_contents(LOG_FILE, $line, FILE_APPEND | LOCK_EX) === false) {
        error_log('paranoia.matrix: cannot write audit log ' . LOG_FILE . ' — ' . trim($line));
    }
}

function audit(string $action): void {
    audit_raw(function_exists('current_user') ? current_user() : '-', $action);
}

/** Parsed log entries, newest first. Reads lines written by both the old and the new format. */
function audit_entries(): array {
    $out = [];
    if (!is_file(LOG_FILE)) {
        return $out;
    }
    $lines = @file(LOG_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    foreach ($lines as $line) {
        if (!preg_match('/^\[(.*?)\]\s+(.*?)\s+→\s+(.*)$/u', $line, $m)) {
            continue;
        }
        $action = $m[3];
        $ip = '';
        if (preg_match('/^(.*) \| ip=(\S+)$/u', $action, $mm)) {
            [$action, $ip] = [$mm[1], $mm[2]];
        }
        $out[] = ['ts' => $m[1], 'user' => $m[2], 'action' => $action, 'ip' => $ip];
    }
    return array_reverse($out);
}

/** Neutralise spreadsheet formulas in exported cells. */
function csv_safe(string $v): string {
    return ($v !== '' && strpbrk($v[0], "=+-@\t\r") !== false) ? "'" . $v : $v;
}
