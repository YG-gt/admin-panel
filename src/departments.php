<?php
declare(strict_types=1);

// Panel-only metadata, scoped to a homeserver. Never written to Matrix roles,
// profiles, room state or account data; survives code deployments in STATE_DIR.
function departments_path(): string {
    return STATE_DIR . '/departments-' . hash('sha256', MATRIX_DOMAIN) . '.json';
}

function departments_read(): array {
    $path = departments_path();
    if (!file_exists($path)) return [];
    if (filesize($path) > 8 * 1024 * 1024) throw new RuntimeException('Department storage is too large.');
    $raw = file_get_contents($path);
    if ($raw === false) throw new RuntimeException('Could not read department storage.');
    $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($data)) throw new RuntimeException('Invalid department storage.');
    foreach ($data as $uid => $name) {
        if (!is_string($uid) || !is_string($name)) throw new RuntimeException('Invalid department entry.');
    }
    return $data;
}

function department_valid(string $name): bool {
    return mb_check_encoding($name, 'UTF-8') && mb_strlen($name) <= 80
        && !preg_match('/[\x00-\x1f\x7f]/u', $name) && $name !== '__none__';
}

function department_save(string $uid, string $name): void {
    if (!department_valid($name)) throw new InvalidArgumentException('Invalid department name.');
    if (!is_dir(STATE_DIR) && !mkdir(STATE_DIR, 0700, true) && !is_dir(STATE_DIR)) {
        throw new RuntimeException('Could not create private panel storage.');
    }
    $lock = fopen(departments_path() . '.lock', 'c');
    if ($lock === false) throw new RuntimeException('Could not open department lock.');
    chmod(departments_path() . '.lock', 0600);
    $tmp = false;
    try {
        if (!flock($lock, LOCK_EX)) throw new RuntimeException('Could not lock department storage.');
        $data = departments_read();
        if ($name === '') unset($data[$uid]); else $data[$uid] = $name;
        $json = json_encode((object)$data, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        if (strlen($json) > 8 * 1024 * 1024) throw new RuntimeException('Department storage is full.');
        $tmp = tempnam(STATE_DIR, '.departments-');
        if ($tmp === false || !chmod($tmp, 0600)
            || file_put_contents($tmp, $json) !== strlen($json)
            || !rename($tmp, departments_path())) {
            throw new RuntimeException('Could not save department storage.');
        }
        $tmp = false;
    } finally {
        if ($tmp !== false && file_exists($tmp)) unlink($tmp);
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}

/** Full filtered result set for panel-only sorts, before pagination. Never silently cap. */
function panel_all_records(string $path, string $key, array $query): array {
    $out = [];
    $offset = 0;
    do {
        $res = mx_admin('GET', $path, null, array_merge($query, ['limit' => 500, 'from' => $offset]));
        if (!$res['ok']) throw new RuntimeException($res['error']);
        $chunk = $res['data'][$key] ?? [];
        if (!is_array($chunk)) throw new RuntimeException('Invalid list response.');
        $out = array_merge($out, $chunk);
        $total = (int)($res['data']['total'] ?? $res['data']['total_rooms'] ?? count($out));
        if ($total > 25000 || count($out) > 25000) {
            throw new RuntimeException('Narrow the search to at most 25,000 records for this sort or department filter.');
        }
        $offset += count($chunk);
        if (!$chunk && $offset < $total) throw new RuntimeException('The list changed while loading. Please retry.');
    } while ($offset < $total);
    return $out;
}

/** Nulls/empty values last in both directions; stable tie-break by Matrix ID. */
function panel_compare(mixed $a, mixed $b, string $direction): int {
    $emptyA = $a === null || $a === '';
    $emptyB = $b === null || $b === '';
    if ($emptyA !== $emptyB) return $emptyA ? 1 : -1;
    $cmp = is_numeric($a) && is_numeric($b) ? $a <=> $b : strnatcasecmp((string)$a, (string)$b);
    return $direction === 'b' ? -$cmp : $cmp;
}
