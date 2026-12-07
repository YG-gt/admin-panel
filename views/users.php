<?php
declare(strict_types=1);

$pageNum = max(1, (int)($_GET['page_num'] ?? 1));
$perPage = clamp_choice($_GET['per_page'] ?? 50, [10, 50, 100], 50);
$search  = is_string($_GET['search'] ?? null) ? mb_substr(trim($_GET['search']), 0, 100) : '';
$showDeactivated = !empty($_GET['show_deactivated']);

$sort = is_string($_GET['sort'] ?? null) && in_array($_GET['sort'], ['name', 'user_type', 'deactivated', 'department', 'creation_ts', 'last_seen_ts'], true) ? $_GET['sort'] : 'name';
$direction = ($_GET['dir'] ?? '') === 'b' ? 'b' : 'f';
$department = is_string($_GET['department'] ?? null) ? mb_substr(trim($_GET['department']), 0, 80) : '';
$groupDepartments = !empty($_GET['group_departments']);
$departments = [];
$departmentNames = [];
$users = [];
$total = 0;
$list = ['ok' => true, 'error' => ''];
$query = ['guests' => 'false'];
if ($search !== '') $query['name'] = $search;
if ($showDeactivated) $query['deactivated'] = 'true';
try {
    $departments = departments_read();
    $departmentNames = array_values(array_unique(array_values($departments)));
    natcasesort($departmentNames);
    if ($department !== '' || $groupDepartments || in_array($sort, ['department', 'user_type'], true)) {
        $users = panel_all_records('/_synapse/admin/v2/users', 'users', $query);
        if ($department !== '') {
            $users = array_values(array_filter($users, static fn($u) =>
                $department === '__none__' ? ($departments[$u['name']] ?? '') === '' : ($departments[$u['name']] ?? '') === $department));
        }
        usort($users, static function ($a, $b) use ($sort, $direction, $departments, $groupDepartments) {
            $da = $departments[$a['name']] ?? '';
            $db = $departments[$b['name']] ?? '';
            if ($groupDepartments && ($cmp = panel_compare($da, $db, 'f')) !== 0) return $cmp;
            $value = static fn($u) => match ($sort) {
                'department' => $departments[$u['name']] ?? '',
                'user_type' => !empty($u['admin']) ? 'Admin' : (USER_TYPES[$u['user_type'] ?? ''] ?? 'User'),
                default => $u[$sort] ?? null,
            };
            return panel_compare($value($a), $value($b), $direction) ?: strcmp($a['name'], $b['name']);
        });
        $total = count($users);
        $pageNum = min($pageNum, max(1, (int)ceil($total / $perPage)));
        $users = array_slice($users, ($pageNum - 1) * $perPage, $perPage);
    } else {
        $query += ['limit' => $perPage, 'from' => ($pageNum - 1) * $perPage, 'order_by' => $sort, 'dir' => $direction];
        $list = mx_admin('GET', '/_synapse/admin/v2/users', null, $query);
        $users = $list['ok'] ? ($list['data']['users'] ?? []) : [];
        $total = $list['ok'] ? (int)($list['data']['total'] ?? count($users)) : 0;
    }
} catch (Throwable $ex) {
    error_log('paranoia.matrix: users/department listing failed: ' . $ex->getMessage());
    $list = ['ok' => false, 'error' => 'Could not load the full user list or department storage. Try a narrower search or check the panel logs.'];
    $users = [];
    $total = 0;
}
$pages = max(1, (int)ceil($total / $perPage));
$activeUsers = mx_active_users(500);
$filtered = $search !== '' || $showDeactivated || $perPage !== 50 || $department !== '' || $groupDepartments;
$base = ['page' => 'users', 'per_page' => $perPage, 'search' => $search, 'sort' => $sort, 'dir' => $direction,
         'department' => $department] + ($showDeactivated ? ['show_deactivated' => 1] : [])
         + ($groupDepartments ? ['group_departments' => 1] : []);
?>

<header class="page-head">
  <div>
    <h1>Users</h1>
    <p class="count"><?= $total ?> <?= $total === 1 ? 'account' : 'accounts' ?><?= $filtered ? ' match the filter' : ' on this server' ?></p>
  </div>
  <div class="page-actions">
    <button class="btn" type="button" data-open="dlg-notice">Send notice</button>
    <button class="btn btn-primary" type="button" data-open="dlg-create">Create user</button>
  </div>
</header>

<?php if (!$list['ok']): ?>
  <div class="notice notice-bad" role="alert">Could not load users. <?= e($list['error']) ?></div>
<?php endif; ?>

<form method="get" action="index.php" class="toolbar">
  <input type="hidden" name="page" value="users">
  <input type="hidden" name="sort" value="<?= e($sort) ?>">
  <input type="hidden" name="dir" value="<?= e($direction) ?>">
  <input class="grow" type="search" name="search" placeholder="Search by name or ID" value="<?= e($search) ?>" aria-label="Search users">
  <select name="per_page" aria-label="Rows per page">
    <?php foreach ([10, 50, 100] as $n): ?>
      <option value="<?= $n ?>"<?= $perPage === $n ? ' selected' : '' ?>><?= $n ?> rows</option>
    <?php endforeach; ?>
  </select>
  <select name="department" aria-label="Filter by department">
    <option value="">All departments</option>
    <option value="__none__"<?= $department === '__none__' ? ' selected' : '' ?>>No department</option>
    <?php foreach ($departmentNames as $dept): ?>
      <option value="<?= e($dept) ?>"<?= $department === $dept ? ' selected' : '' ?>><?= e($dept) ?></option>
    <?php endforeach; ?>
  </select>
  <label class="check"><input type="checkbox" name="group_departments" value="1"<?= $groupDepartments ? ' checked' : '' ?>> Group by department</label>
  <label class="check"><input type="checkbox" name="show_deactivated" value="1"<?= $showDeactivated ? ' checked' : '' ?>> Include deactivated</label>
  <button class="btn" type="submit">Apply</button>
  <?php if ($filtered): ?><a class="btn btn-quiet" href="<?= e(url(['page' => 'users'])) ?>">Reset</a><?php endif; ?>
</form>

<div class="table-wrap">
  <table class="table">
    <thead>
      <tr>
        <?= sort_header('User', 'name', $sort, $direction, $base, 'sort', 'dir') ?>
        <?= sort_header('Role', 'user_type', $sort, $direction, $base, 'sort', 'dir') ?>
        <?= sort_header('Department', 'department', $sort, $direction, $base, 'sort', 'dir') ?>
        <?= sort_header('Status', 'deactivated', $sort, $direction, $base, 'sort', 'dir') ?>
        <?= sort_header('Created (UTC)', 'creation_ts', $sort, $direction, $base, 'sort', 'dir') ?>
        <?= sort_header('Last connection (UTC)', 'last_seen_ts', $sort, $direction, $base, 'sort', 'dir') ?>
        <th class="col-action"><span class="sr-only">Actions</span></th>
      </tr>
    </thead>
    <tbody>
    <?php if (!$users): ?>
      <tr><td colspan="7" class="empty">
        <?= $filtered ? 'No accounts match this filter. Reset it to see everyone.' : 'No accounts yet. Create the first one.' ?>
      </td></tr>
    <?php endif; ?>
    <?php $lastDepartment = null; foreach ($users as $u):
        $uid   = (string)($u['name'] ?? '');
        if ($uid === '') continue;
        $name  = (string)($u['displayname'] ?? '');
        $admin = !empty($u['admin']);
        $dead  = !empty($u['deactivated']);
        $type  = (string)($u['user_type'] ?? '');
        $self  = strcasecmp($uid, current_user()) === 0;
        $userDepartment = $departments[$uid] ?? '';
        $lastSeen = !empty($u['last_seen_ts']) ? gmdate('Y-m-d H:i', (int)($u['last_seen_ts'] / 1000)) : '—';
        $created = !empty($u['creation_ts']) ? gmdate('Y-m-d H:i', (int)($u['creation_ts'] / 1000)) : '—';
    ?>
      <?php if ($groupDepartments && $lastDepartment !== $userDepartment): $lastDepartment = $userDepartment; ?>
        <tr class="department-heading"><th colspan="7" scope="rowgroup"><?= e($userDepartment !== '' ? $userDepartment : 'No department') ?></th></tr>
      <?php endif; ?>
      <tr<?= $dead ? ' class="is-off"' : '' ?>>
        <td>
          <div class="who">
            <span class="who-name"><?= e($name !== '' ? $name : local_name($uid)) ?><?= $self ? ' <span class="tag">you</span>' : '' ?></span>
            <span class="mono who-id"><?= e($uid) ?></span>
          </div>
        </td>
        <td>
          <?php if ($admin): ?><span class="badge badge-accent">Admin</span><?php endif; ?>
          <?php if ($type !== ''): ?><span class="badge"><?= e(USER_TYPES[$type] ?? $type) ?></span><?php endif; ?>
          <?php if (!$admin && $type === ''): ?><span class="muted">User</span><?php endif; ?>
        </td>
        <td><?= $userDepartment !== '' ? e($userDepartment) : '<span class="muted">—</span>' ?></td>
        <td><?= $dead ? '<span class="badge badge-bad">Deactivated</span>' : '<span class="badge badge-ok">Active</span>' ?></td>
        <td class="nowrap muted"><?= e($created) ?></td>
        <td class="nowrap muted" title="Last client connection recorded by Synapse. Background sync counts; this is not the last message."><?= e($lastSeen) ?></td>
        <td class="col-action">
          <button class="btn btn-sm" type="button" data-open="dlg-user"
                  data-uid="<?= e($uid) ?>"
                  data-name="<?= e($name !== '' ? $name : local_name($uid)) ?>"
                  data-type="<?= e($type) ?>"
                  data-department="<?= e($userDepartment) ?>"
                  data-flags="<?= ($dead ? 'inactive' : 'active') . ($admin ? ' admin' : ' not-admin') . ($self ? ' self' : ' not-self') ?>">Manage</button>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>

<?= pager($pageNum, $pages, $base, 'page_num') ?>

<!-- Manage one user -->
<dialog id="dlg-user" class="dialog" aria-labelledby="user-title">
  <header class="dialog-head">
    <div>
      <h2 id="user-title" data-fill-text="name">User</h2>
      <p class="mono muted" data-fill-text="uid"></p>
    </div>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>

  <section class="panel" data-when="active">
    <h3>Password</h3>
    <form method="post" action="<?= here() ?>" class="stack"
          data-confirm="Change this user's password? All their devices will be signed out." data-confirm-label="Change password">
      <input type="hidden" name="action" value="change_password">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <?= password_field('pw-change') ?>
      <div><button class="btn" type="submit">Change password</button></div>
    </form>
  </section>

  <section class="panel" data-when="active">
    <h3>Role</h3>
    <form method="post" action="<?= here() ?>" class="inline">
      <input type="hidden" name="action" value="change_user_type">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <select name="new_user_type" data-fill-value="type" aria-label="Role">
        <?php foreach (USER_TYPES as $value => $label): ?>
          <option value="<?= e($value) ?>"><?= e($label) ?></option>
        <?php endforeach; ?>
      </select>
      <button class="btn" type="submit">Save role</button>
    </form>
  </section>

  <section class="panel">
    <h3>Department</h3>
    <form method="post" action="<?= here() ?>" class="stack">
      <input type="hidden" name="action" value="change_department">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <select name="department" data-fill-value="department" aria-label="Department">
        <option value="">No department</option>
        <?php foreach ($departmentNames as $dept): ?>
          <option value="<?= e($dept) ?>"><?= e($dept) ?></option>
        <?php endforeach; ?>
      </select>
      <label class="field">New department (optional)<input name="new_department" maxlength="80" autocomplete="off" data-clear></label>
      <p class="hint">Only groups users in this panel. Does not change chat access or roles.</p>
      <div><button class="btn" type="submit">Save department</button></div>
    </form>
  </section>

  <section class="panel" data-when="active not-admin">
    <h3>Server admin</h3>
    <p class="hint">Admins can read and change everything on this server, including other accounts.</p>
    <form method="post" action="<?= here() ?>"
          data-confirm="Give this user full control of the server?" data-confirm-label="Make admin">
      <input type="hidden" name="action" value="toggle_admin">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <input type="hidden" name="make_admin" value="1">
      <button class="btn" type="submit">Make admin</button>
    </form>
  </section>

  <section class="panel" data-when="active admin not-self">
    <h3>Server admin</h3>
    <form method="post" action="<?= here() ?>"
          data-confirm="Remove admin rights from this user?" data-confirm-label="Remove admin">
      <input type="hidden" name="action" value="toggle_admin">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <input type="hidden" name="make_admin" value="0">
      <button class="btn btn-danger" type="submit">Remove admin</button>
    </form>
  </section>

  <section class="panel panel-danger" data-when="active not-self">
    <h3>Deactivate account</h3>
    <p class="hint">The user is signed out everywhere and can no longer sign in.</p>
    <form method="post" action="<?= here() ?>"
          data-confirm="Deactivate this account? The user will be signed out everywhere." data-confirm-label="Deactivate">
      <input type="hidden" name="action" value="deactivate_user">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <button class="btn btn-danger" type="submit">Deactivate</button>
    </form>
  </section>

  <section class="panel" data-when="self">
    <p class="hint">This is your own account. You cannot deactivate it or remove its admin rights from here.</p>
  </section>

  <section class="panel" data-when="inactive">
    <h3>Reactivate account</h3>
    <p class="hint">The homeserver needs a new password to bring a deactivated account back.</p>
    <form method="post" action="<?= here() ?>" class="stack">
      <input type="hidden" name="action" value="reactivate_user">
      <?= csrf_field() ?>
      <input type="hidden" name="user_id" data-fill-value="uid">
      <?= password_field('pw-reactivate') ?>
      <div><button class="btn btn-primary" type="submit">Reactivate</button></div>
    </form>
  </section>
</dialog>

<!-- Create user -->
<dialog id="dlg-create" class="dialog" aria-labelledby="create-title">
  <header class="dialog-head">
    <h2 id="create-title">Create user</h2>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>
  <form method="post" action="<?= here() ?>" class="stack">
    <input type="hidden" name="action" value="create_user">
    <?= csrf_field() ?>
    <div class="field">
      <label for="new-username">Username</label>
      <div class="affix">
        <span>@</span>
        <input id="new-username" name="new_username" required pattern="[a-z0-9._=\-]+" maxlength="128"
               autocomplete="off" autocapitalize="none" spellcheck="false">
        <span>:<?= e(MATRIX_DOMAIN) ?></span>
      </div>
      <p class="hint">Lowercase letters, digits and . _ = -</p>
    </div>
    <div class="field">
      <label for="new-displayname">Display name <span class="muted">(optional)</span></label>
      <input id="new-displayname" name="displayname" maxlength="100" autocomplete="off">
    </div>
    <div class="field">
      <label for="new-department">Department</label>
      <select id="new-department" name="department">
        <option value="">No department</option>
        <?php foreach ($departmentNames as $dept): ?>
          <option value="<?= e($dept) ?>"><?= e($dept) ?></option>
        <?php endforeach; ?>
      </select>
      <input name="new_department" maxlength="80" placeholder="Or enter a new department" aria-label="New department" autocomplete="off">
    </div>
    <?= password_field('pw-create', 'Password') ?>
    <div class="field">
      <label for="new-type">Role</label>
      <select id="new-type" name="user_type">
        <?php foreach (USER_TYPES as $value => $label): ?>
          <option value="<?= e($value) ?>"><?= e($label) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <label class="check"><input type="checkbox" name="is_admin" value="1"> Server admin (full control of the server)</label>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button class="btn btn-primary" type="submit">Create user</button>
    </div>
  </form>
</dialog>

<!-- Server notice -->
<dialog id="dlg-notice" class="dialog" aria-labelledby="notice-title">
  <header class="dialog-head">
    <h2 id="notice-title">Send notice</h2>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>
  <form method="post" action="<?= here() ?>" class="stack">
    <input type="hidden" name="action" value="send_notice">
    <?= csrf_field() ?>
    <div class="field">
      <label for="notice-target">Recipient</label>
      <select id="notice-target" name="target" required>
        <option value="" disabled selected>Choose a recipient</option>
        <option value="all">All active users</option>
        <?php foreach ($activeUsers as $au): ?>
          <option value="<?= e($au['id']) ?>"><?= e($au['name'] !== '' ? $au['name'] . ' (' . local_name($au['id']) . ')' : $au['id']) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="field">
      <label for="notice-body">Message</label>
      <textarea id="notice-body" name="notice_body" rows="5" maxlength="4000" required></textarea>
      <p class="hint">Arrives from the server's notices account. Needs <code>server_notices</code> set up in homeserver.yaml.</p>
    </div>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button class="btn btn-primary" type="submit">Send notice</button>
    </div>
  </form>
</dialog>
