<?php
// src/handlers.php — every state-changing action. All of them run before any
// HTML is sent, verify CSRF, validate input, write to the audit log and finish
// with a redirect (POST → redirect → GET), so a reload never repeats an action.
declare(strict_types=1);

const U = '/_synapse/admin/v2/users/';

function post(string $key): string {
    $v = $_POST[$key] ?? '';
    return is_string($v) ? $v : '';
}

/** Query string that returns to the list the form was submitted from. */
function back_query(string $page): string {
    $keep = [
        'users' => ['page_num', 'per_page', 'search', 'show_deactivated', 'sort', 'dir', 'department', 'group_departments'],
        'rooms' => ['r_page', 'r_per_page', 'r_search', 'r_sort', 'r_dir'],
        'logs'  => ['l_page', 'l_per_page', 'q', 'l_sort', 'l_dir'],
    ][$page] ?? [];
    $q = ['page' => $page];
    foreach ($keep as $k) {
        if (isset($_GET[$k]) && is_string($_GET[$k]) && $_GET[$k] !== '') {
            $q[$k] = $_GET[$k];
        }
    }
    return http_build_query($q);
}

function finish(array $res, string $okMessage, string $failMessage, string $auditOk): void {
    if ($res['ok']) {
        audit($auditOk);
        flash('success', $okMessage);
    } else {
        audit('FAILED ' . $auditOk . ' (' . $res['error'] . ')');
        flash('error', $failMessage . ' ' . $res['error']);
    }
}

function handle_post(string $page): never {
    $action = post('action');

    if (!csrf_ok()) {
        audit('rejected request: CSRF check failed (' . $action . ')');
        flash('error', 'The form expired. Reload the page and try again.');
        redirect(is_logged_in() ? back_query($page) : 'page=login');
    }

    if ($action === 'login') {
        handle_login();
    }
    if (!is_logged_in()) {
        redirect('page=login');
    }

    switch ($action) {
        case 'logout':
            audit('logout');
            end_session();
            redirect('page=login');

        /* ───────────── Users ───────────── */

        case 'create_user':
            $u    = strtolower(trim(post('new_username')));
            $p    = post('new_password');
            $name = mb_substr(trim(post('displayname')), 0, 100);
            $type = post('user_type');
            $admin = post('is_admin') !== '';
            $dept = (trim(post('new_department')) !== '' ? trim(post('new_department')) : trim(post('department')));
            if (!valid_localpart($u)) {
                flash('error', 'Username may contain only a–z, 0–9 and . _ = -');
            } elseif ($problem = password_problem($p)) {
                flash('error', $problem);
            } elseif (!department_valid($dept)) {
                flash('error', 'Department must be at most 80 characters without control characters.');
            } elseif (!valid_user_type($type)) {
                flash('error', 'Unknown role.');
            } else {
                $uid = '@' . $u . ':' . MATRIX_DOMAIN;
                // Refuse to overwrite: PUT on an existing user would silently reset their password.
                $exists = mx_admin('GET', U . rawurlencode($uid));
                if ($exists['ok']) {
                    flash('error', $uid . ' already exists.');
                    break;
                }
                $body = ['password' => $p, 'admin' => $admin];
                if ($name !== '') $body['displayname'] = $name;
                if ($type !== '') $body['user_type'] = $type;
                $res = mx_admin('PUT', U . rawurlencode($uid), $body);
                if ($res['ok'] && $dept !== '') {
                    try { department_save($uid, $dept); }
                    catch (Throwable $ex) {
                        error_log('paranoia.matrix: department save failed: ' . $ex->getMessage());
                        flash('error', 'The account was created, but its department could not be saved. Retry from Manage.');
                    }
                }
                finish($res, 'Created ' . $uid . '.', 'Could not create the user.',
                    'create user ' . $uid . ($admin ? ' (admin)' : '') . ($type !== '' ? ' (' . $type . ')' : ''));
            }
            break;

        case 'deactivate_user':
            $uid = post('user_id');
            if (!valid_local_user_id($uid)) {
                flash('error', 'Invalid user ID.');
            } elseif (strcasecmp($uid, current_user()) === 0) {
                flash('error', 'You cannot deactivate your own account.');
            } else {
                $res = mx_admin('PUT', U . rawurlencode($uid), ['deactivated' => true]);
                finish($res, 'Deactivated ' . $uid . '.', 'Could not deactivate the user.', 'deactivate ' . $uid);
            }
            break;

        case 'reactivate_user':
            $uid = post('user_id');
            $p   = post('new_password');
            if (!valid_local_user_id($uid)) {
                flash('error', 'Invalid user ID.');
            } elseif ($problem = password_problem($p)) {
                flash('error', $problem);
            } else {
                // Synapse requires a new password when an account is reactivated.
                $res = mx_admin('PUT', U . rawurlencode($uid), ['deactivated' => false, 'password' => $p]);
                finish($res, 'Reactivated ' . $uid . '.', 'Could not reactivate the user.', 'reactivate ' . $uid);
            }
            break;

        case 'toggle_admin':
            $uid  = post('user_id');
            $make = post('make_admin') === '1';
            if (!valid_local_user_id($uid)) {
                flash('error', 'Invalid user ID.');
            } elseif (!$make && strcasecmp($uid, current_user()) === 0) {
                flash('error', 'You cannot remove your own admin rights.');
            } else {
                $res = mx_admin('PUT', U . rawurlencode($uid), ['admin' => $make]);
                finish($res, ($make ? 'Admin rights granted to ' : 'Admin rights removed from ') . $uid . '.',
                    'Could not change admin rights.', ($make ? 'grant' : 'revoke') . ' admin ' . $uid);
            }
            break;

        case 'change_password':
            $uid = post('user_id');
            $p   = post('new_password');
            if (!valid_local_user_id($uid)) {
                flash('error', 'Invalid user ID.');
            } elseif ($problem = password_problem($p)) {
                flash('error', $problem);
            } else {
                $res = mx_admin('PUT', U . rawurlencode($uid), ['password' => $p, 'logout_devices' => true]);
                finish($res, 'Password changed for ' . $uid . '. All their devices were signed out.',
                    'Could not change the password.', 'change password ' . $uid);
            }
            break;

        case 'change_department':
            $uid = post('user_id');
            $dept = (trim(post('new_department')) !== '' ? trim(post('new_department')) : trim(post('department')));
            if (!valid_local_user_id($uid) || !department_valid($dept)) {
                flash('error', 'Choose a valid user and a department of at most 80 characters.');
            } else {
                $exists = mx_admin('GET', U . rawurlencode($uid));
                if (!$exists['ok']) {
                    flash('error', 'Could not verify this account. Department was not changed.');
                    break;
                }
                try {
                    department_save($uid, $dept);
                    audit('department ' . $uid . ' -> ' . ($dept !== '' ? $dept : '(none)'));
                    flash('success', 'Department updated.');
                } catch (Throwable $ex) {
                    error_log('paranoia.matrix: department save failed: ' . $ex->getMessage());
                    flash('error', 'Could not save the department. Check panel storage permissions.');
                }
            }
            break;

        case 'change_user_type':
            $uid  = post('user_id');
            $type = post('new_user_type');
            if (!valid_local_user_id($uid)) {
                flash('error', 'Invalid user ID.');
            } elseif (!valid_user_type($type)) {
                flash('error', 'Unknown role.');
            } else {
                $res = mx_admin('PUT', U . rawurlencode($uid), ['user_type' => $type === '' ? null : $type]);
                finish($res, 'Role updated for ' . $uid . '.', 'Could not update the role.',
                    'change user_type ' . $uid . ' -> ' . ($type === '' ? '(default)' : $type));
            }
            break;

        case 'send_notice':
            $msg    = trim(post('notice_body'));
            $target = post('target');
            if ($msg === '' || mb_strlen($msg) > 4000) {
                flash('error', 'Write a message of up to 4000 characters.');
                break;
            }
            if ($target === 'all') {
                $recipients = array_column(mx_active_users(25000), 'id');
            } elseif (valid_local_user_id($target)) {
                $recipients = [$target];
            } else {
                flash('error', 'Choose a recipient.');
                break;
            }
            if (!$recipients) {
                flash('error', 'No recipients found.');
                break;
            }
            $sent = 0; $failed = 0; $lastError = '';
            foreach ($recipients as $uid) {
                $r = mx_admin('PUT', '/_synapse/admin/v1/send_server_notice/' . bin2hex(random_bytes(8)),
                    ['user_id' => $uid, 'content' => ['msgtype' => 'm.text', 'body' => $msg]]);
                if ($r['ok']) { $sent++; } else { $failed++; $lastError = $r['error']; }
            }
            audit('server notice to ' . ($target === 'all' ? 'all active users' : $target)
                . ' (sent ' . $sent . ', failed ' . $failed . ')');
            if ($failed === 0) {
                flash('success', 'Notice sent to ' . $sent . ' ' . ($sent === 1 ? 'user' : 'users') . '.');
            } else {
                flash('error', 'Sent ' . $sent . ', failed ' . $failed . '. Last error: ' . $lastError);
            }
            break;

        /* ───────────── Rooms ───────────── */

        case 'create_room':
            $name   = mb_substr(trim(post('room_name')), 0, 255);
            $public = post('room_visibility') === 'public';
            $space  = post('room_kind') === 'space';
            $e2ee   = post('encrypted') !== '' && !$space && !$public;
            if ($name === '') {
                flash('error', 'Enter a name.');
                break;
            }
            $body = [
                'name'       => $name,
                'preset'     => $public ? 'public_chat' : 'private_chat',
                'visibility' => $public ? 'public' : 'private',
            ];
            if ($space) {
                $body['creation_content'] = ['type' => 'm.space'];
            }
            if ($e2ee) {
                $body['initial_state'] = [[
                    'type' => 'm.room.encryption', 'state_key' => '',
                    'content' => ['algorithm' => 'm.megolm.v1.aes-sha2'],
                ]];
            }
            $res  = mx_admin('POST', '/_matrix/client/v3/createRoom', $body);
            $kind = $space ? 'space' : 'room';
            $rid  = (string)($res['data']['room_id'] ?? '');
            finish($res, 'Created ' . $kind . ' “' . $name . '” (' . $rid . ').', 'Could not create the ' . $kind . '.',
                'create ' . $kind . ' "' . $name . '" ' . $rid . ($e2ee ? ' (encrypted)' : ''));
            break;

        case 'invite_to_room':
            $rid = post('invite_room_id');
            $uid = post('invite_user_id');
            if (!valid_room_id($rid) || !valid_local_user_id($uid)) {
                flash('error', 'Choose both a room and a user.');
            } else {
                $res = mx_admin('POST', '/_matrix/client/v3/rooms/' . rawurlencode($rid) . '/invite', ['user_id' => $uid]);
                finish($res, 'Invited ' . $uid . ' to ' . $rid . '.', 'Could not invite the user.',
                    'invite ' . $uid . ' to room ' . $rid);
            }
            break;

        case 'add_child_to_space':
            $sid = post('space_id');
            $cid = post('child_id');
            if (!valid_room_id($sid) || !valid_room_id($cid)) {
                flash('error', 'Choose both a space and a room.');
            } else {
                $res = mx_admin('PUT',
                    '/_matrix/client/v3/rooms/' . rawurlencode($sid) . '/state/m.space.child/' . rawurlencode($cid),
                    ['via' => [MATRIX_DOMAIN], 'suggested' => post('suggested') !== '']);
                finish($res, 'Added ' . $cid . ' to space ' . $sid . '.', 'Could not add the room to the space.',
                    'space add child ' . $cid . ' -> ' . $sid);
            }
            break;

        case 'delete_room':
            $rid = post('room_id');
            if (!valid_room_id($rid)) {
                flash('error', 'Invalid room ID.');
            } else {
                $res = mx_admin('DELETE', '/_synapse/admin/v2/rooms/' . rawurlencode($rid), ['block' => false, 'purge' => true]);
                finish($res, 'Deletion started for ' . $rid . '.', 'Could not delete the room.', 'delete room ' . $rid);
            }
            break;

        /* ───────────── Logs ───────────── */

        case 'export_logs':
            audit('export audit log');
            header('Content-Type: text/csv; charset=UTF-8');
            header('Content-Disposition: attachment; filename="matrix-audit-' . date('Y-m-d-H-i-s') . '.csv"');
            $out = fopen('php://output', 'w');
            fputcsv($out, ['Timestamp', 'User', 'Address', 'Action']);
            foreach (array_reverse(audit_entries()) as $r) {
                fputcsv($out, array_map('csv_safe', [$r['ts'], $r['user'], $r['ip'], $r['action']]));
            }
            fclose($out);
            exit;

        default:
            flash('error', 'Unknown action.');
    }

    redirect(back_query($page));
}

function handle_login(): never {
    if (is_logged_in()) {
        redirect('page=users');
    }
    $username = strtolower(trim(post('username')));
    $password = post('password');
    // Accept "@name:domain" as well as "name".
    if (preg_match('/^@([^:]+):' . preg_quote(MATRIX_DOMAIN, '/') . '$/', $username, $m)) {
        $username = $m[1];
    }

    $keys = ['ip:' . CLIENT_IP, 'user:' . $username];
    $deny = static function (string $message, string $auditNote) use ($keys, $username): never {
        throttle_fail($keys);
        audit_raw('-', 'login failed for "' . $username . '": ' . $auditNote);
        usleep(LOGIN_DELAY_MICROSECONDS + random_int(0, 150000));
        flash('error', $message);
        redirect('page=login');
    };

    if (($wait = throttle_wait($keys)) > 0) {
        audit_raw('-', 'login blocked by rate limit for "' . $username . '"');
        flash('error', 'Too many failed attempts. Try again in ' . (int)ceil($wait / 60) . ' min.');
        redirect('page=login');
    }
    if ($password === '' || !valid_localpart($username)) {
        $deny('Wrong username or password.', 'malformed credentials');
    }

    $login = mx_request('POST', '/_matrix/client/v3/login', [
        'type'       => 'm.login.password',
        'identifier' => ['type' => 'm.id.user', 'user' => $username],
        'password'   => $password,
        'initial_device_display_name' => 'paranoia.matrix admin panel',
    ]);
    if ($login['code'] === 0) {
        flash('error', 'The homeserver did not respond. Try again shortly.');
        redirect('page=login');
    }
    if ($login['code'] === 429) {
        flash('error', 'The homeserver is rate-limiting sign-ins. Wait a minute and try again.');
        redirect('page=login');
    }
    $token  = (string)($login['data']['access_token'] ?? '');
    $userId = (string)($login['data']['user_id'] ?? '');
    if (!$login['ok'] || $token === '' || !valid_local_user_id($userId)) {
        $deny('Wrong username or password.', 'rejected by homeserver');
    }

    // Admins only. A valid non-admin login gets the same message and its token is revoked.
    $adm = mx_request('GET', '/_synapse/admin/v1/users/' . rawurlencode($userId) . '/admin', null, $token);
    if (!$adm['ok'] || ($adm['data']['admin'] ?? false) !== true) {
        mx_request('POST', '/_matrix/client/v3/logout', [], $token);
        $deny('Wrong username or password.', 'not a server admin');
    }

    throttle_clear($keys);
    session_regenerate_id(true);
    $_SESSION = [
        'admin_token' => $token,
        'admin_user'  => $userId,
        't_login'     => time(),
        't_seen'      => time(),
        'ua'          => ua_fingerprint(),
        'csrf_token'  => bin2hex(random_bytes(32)),
    ];
    audit('login ok');
    redirect('page=users');
}
