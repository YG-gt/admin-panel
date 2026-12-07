<?php
// src/matrix.php — the only place that talks to the homeserver.
declare(strict_types=1);

/**
 * @param string      $path  Absolute API path; callers rawurlencode() every dynamic segment.
 * @param array|null  $body  JSON body (null = no body).
 * @return array{ok:bool, code:int, data:array, error:string}
 */
function mx_request(
    string $method,
    string $path,
    #[\SensitiveParameter] ?array $body = null,    // may carry a password
    #[\SensitiveParameter] ?string $token = null,  // never shown in stack traces
    array $query = []
): array {
    $url = MATRIX_SERVER . $path . ($query ? '?' . http_build_query($query) : '');
    $isHttps = str_starts_with(MATRIX_SERVER, 'https://');

    $headers = ['Accept: application/json'];
    if ($token !== null) {
        $headers[] = 'Authorization: Bearer ' . $token;
    }

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL             => $url,
        CURLOPT_CUSTOMREQUEST   => strtoupper($method),
        CURLOPT_RETURNTRANSFER  => true,
        CURLOPT_CONNECTTIMEOUT  => 5,
        CURLOPT_TIMEOUT         => 30,
        CURLOPT_FOLLOWLOCATION  => false,
        CURLOPT_PROTOCOLS       => $isHttps ? CURLPROTO_HTTPS : CURLPROTO_HTTP,
        CURLOPT_SSL_VERIFYPEER  => true,
        CURLOPT_SSL_VERIFYHOST  => 2,
        CURLOPT_USERAGENT       => 'paranoia.matrix-admin',
    ]);
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body ?: new stdClass(), JSON_UNESCAPED_UNICODE));
    }
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

    $raw  = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($raw === false) {
        error_log('paranoia.matrix: homeserver request failed: ' . $err . ' (' . $method . ' ' . $path . ')');
        return ['ok' => false, 'code' => 0, 'data' => [], 'error' => 'The homeserver did not respond.'];
    }

    $data = json_decode((string)$raw, true);
    $data = is_array($data) ? $data : [];
    $ok   = $code >= 200 && $code < 300;

    $error = '';
    if (!$ok) {
        $detail = trim((string)($data['errcode'] ?? '') . ' ' . (string)($data['error'] ?? ''));
        $error  = 'HTTP ' . $code . ($detail !== '' ? ': ' . mb_substr($detail, 0, 200) : '');
    }
    return ['ok' => $ok, 'code' => $code, 'data' => $data, 'error' => $error];
}

/** Request as the signed-in admin. A revoked token ends the panel session. */
function mx_admin(string $method, string $path, ?array $body = null, array $query = []): array {
    $res = mx_request($method, $path, $body, (string)($_SESSION['admin_token'] ?? ''), $query);
    if ($res['code'] === 401) {
        audit('session ended: homeserver rejected the access token');
        end_session(false);
        session_start();
        flash('error', 'The homeserver ended your session. Sign in again.');
        redirect('page=login');
    }
    return $res;
}

/** Page through /_synapse/admin/v2/users. Returns active local users, capped. */
function mx_active_users(int $cap = 500): array {
    $out = [];
    $from = 0;
    while (count($out) < $cap) {
        $res = mx_admin('GET', '/_synapse/admin/v2/users', null,
            ['limit' => 500, 'from' => $from, 'deactivated' => 'false', 'guests' => 'false']);
        if (!$res['ok']) {
            break;
        }
        $chunk = $res['data']['users'] ?? [];
        foreach ($chunk as $u) {
            if (empty($u['deactivated']) && !empty($u['name'])) {
                $out[] = ['id' => (string)$u['name'], 'name' => (string)($u['displayname'] ?? '')];
            }
        }
        if (count($chunk) < 500) {
            break;
        }
        $from += 500;
    }
    return array_slice($out, 0, $cap);
}
