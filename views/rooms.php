<?php
declare(strict_types=1);

$rPage   = max(1, (int)($_GET['r_page'] ?? 1));
$rPer    = clamp_choice($_GET['r_per_page'] ?? 50, [10, 50, 100], 50);
$rSearch = is_string($_GET['r_search'] ?? null) ? mb_substr(trim($_GET['r_search']), 0, 100) : '';

$rSort = is_string($_GET['r_sort'] ?? null) && in_array($_GET['r_sort'], ['name', 'room_type', 'join_rules', 'joined_members', 'encryption', 'creator'], true) ? $_GET['r_sort'] : 'name';
$rDir = ($_GET['r_dir'] ?? '') === 'b' ? 'b' : 'f';
$query = [];
if ($rSearch !== '') $query['search_term'] = $rSearch;
$list = ['ok' => true, 'error' => ''];
$rooms = [];
$total = 0;
try {
    if ($rSort === 'room_type') {
        $rooms = panel_all_records('/_synapse/admin/v1/rooms', 'rooms', $query);
        usort($rooms, static fn($a, $b) => panel_compare(($a['room_type'] ?? '') === 'm.space' ? 'Space' : 'Room',
            ($b['room_type'] ?? '') === 'm.space' ? 'Space' : 'Room', $rDir) ?: strcmp($a['room_id'], $b['room_id']));
        $total = count($rooms);
        $rPage = min($rPage, max(1, (int)ceil($total / $rPer)));
        $rooms = array_slice($rooms, ($rPage - 1) * $rPer, $rPer);
    } else {
        // Synapse's forward member-count order is descending; the header uses ascending.
        $apiDir = $rSort === 'joined_members' ? ($rDir === 'f' ? 'b' : 'f') : $rDir;
        $query += ['limit' => $rPer, 'from' => ($rPage - 1) * $rPer, 'order_by' => $rSort, 'dir' => $apiDir];
        $list = mx_admin('GET', '/_synapse/admin/v1/rooms', null, $query);
        $rooms = $list['ok'] ? ($list['data']['rooms'] ?? []) : [];
        $total = $list['ok'] ? (int)($list['data']['total_rooms'] ?? count($rooms)) : 0;
    }
} catch (Throwable $ex) {
    error_log('paranoia.matrix: room sorting failed: ' . $ex->getMessage());
    $list = ['ok' => false, 'error' => 'Could not load rooms for sorting. Narrow the search or retry.'];
    $rooms = [];
}
$pages = max(1, (int)ceil($total / $rPer));

// Options for the dialogs (first 500 rooms / users).
$all = mx_admin('GET', '/_synapse/admin/v1/rooms', null, ['limit' => 500]);
$allRooms = $all['ok'] ? ($all['data']['rooms'] ?? []) : [];
$is_space = static fn(array $r): bool => in_array((string)($r['room_type'] ?? ''), ['m.space', 'space'], true);
$spaces   = array_values(array_filter($allRooms, $is_space));
$plain    = array_values(array_filter($allRooms, static fn($r) => !$is_space($r)));
$activeUsers = mx_active_users(500);

$room_label = static function (array $r): string {
    $name = (string)($r['name'] ?? '');
    return ($name !== '' ? $name : 'Unnamed') . ' (' . (string)($r['room_id'] ?? '') . ')';
};
$filtered = $rSearch !== '' || $rPer !== 50;
$base = ['page' => 'rooms', 'r_per_page' => $rPer, 'r_search' => $rSearch, 'r_sort' => $rSort, 'r_dir' => $rDir];
?>

<header class="page-head">
  <div>
    <h1>Rooms</h1>
    <p class="count"><?= $total ?> <?= $total === 1 ? 'room' : 'rooms' ?><?= $filtered ? ' match the filter' : ' on this server' ?></p>
  </div>
  <div class="page-actions">
    <button class="btn" type="button" data-open="dlg-invite">Invite user</button>
    <button class="btn" type="button" data-open="dlg-space">Add to space</button>
    <button class="btn btn-primary" type="button" data-open="dlg-room">Create room</button>
  </div>
</header>

<?php if (!$list['ok']): ?>
  <div class="notice notice-bad" role="alert">Could not load rooms. <?= e($list['error']) ?></div>
<?php endif; ?>

<form method="get" action="index.php" class="toolbar">
  <input type="hidden" name="page" value="rooms">
  <input type="hidden" name="r_sort" value="<?= e($rSort) ?>">
  <input type="hidden" name="r_dir" value="<?= e($rDir) ?>">
  <input class="grow" type="search" name="r_search" placeholder="Search by name or ID" value="<?= e($rSearch) ?>" aria-label="Search rooms">
  <select name="r_per_page" aria-label="Rows per page">
    <?php foreach ([10, 50, 100] as $n): ?>
      <option value="<?= $n ?>"<?= $rPer === $n ? ' selected' : '' ?>><?= $n ?> rows</option>
    <?php endforeach; ?>
  </select>
  <button class="btn" type="submit">Apply</button>
  <?php if ($filtered): ?><a class="btn btn-quiet" href="<?= e(url(['page' => 'rooms'])) ?>">Reset</a><?php endif; ?>
</form>

<div class="table-wrap">
  <table class="table">
    <thead>
      <tr>
        <?= sort_header('Room', 'name', $rSort, $rDir, $base, 'r_sort', 'r_dir', '') ?>
        <?= sort_header('Kind', 'room_type', $rSort, $rDir, $base, 'r_sort', 'r_dir', '') ?>
        <?= sort_header('Access', 'join_rules', $rSort, $rDir, $base, 'r_sort', 'r_dir', '') ?>
        <?= sort_header('Members', 'joined_members', $rSort, $rDir, $base, 'r_sort', 'r_dir', 'num') ?>
        <?= sort_header('Encryption', 'encryption', $rSort, $rDir, $base, 'r_sort', 'r_dir', '') ?>
        <?= sort_header('Creator', 'creator', $rSort, $rDir, $base, 'r_sort', 'r_dir', '') ?>
        <th class="col-action"><span class="sr-only">Actions</span></th>
      </tr>
    </thead>
    <tbody>
    <?php if (!$rooms): ?>
      <tr><td colspan="7" class="empty">
        <?= $filtered ? 'No rooms match this filter. Reset it to see all rooms.' : 'No rooms yet. Create the first one.' ?>
      </td></tr>
    <?php endif; ?>
    <?php foreach ($rooms as $r):
        $rid   = (string)($r['room_id'] ?? '');
        if ($rid === '') continue;
        $name  = (string)($r['name'] ?? '');
        $space = $is_space($r);
        $public = !empty($r['public']);
        $rules = (string)($r['join_rules'] ?? 'invite');
        $enc   = !empty($r['encryption']);
        $creator = (string)($r['creator'] ?? '');
    ?>
      <tr>
        <td>
          <div class="who">
            <span class="who-name"><?= $name !== '' ? e($name) : '<span class="muted">Unnamed</span>' ?></span>
            <span class="mono who-id"><?= e($rid) ?></span>
          </div>
        </td>
        <td><?= $space ? '<span class="badge badge-accent">Space</span>' : '<span class="muted">Room</span>' ?></td>
        <td><?= $public ? '<span class="badge badge-warn">Public</span>' : '<span class="muted">' . e(ucfirst($rules)) . '</span>' ?></td>
        <td class="num"><?= (int)($r['joined_members'] ?? 0) ?></td>
        <td>
          <?php if ($space): ?><span class="muted">—</span>
          <?php elseif ($enc): ?><span class="badge badge-ok">Encrypted</span>
          <?php else: ?><span class="badge badge-warn">Not encrypted</span>
          <?php endif; ?>
        </td>
        <td class="mono muted"><?= $creator !== '' ? e(local_name($creator)) : '—' ?></td>
        <td class="col-action">
          <form method="post" action="<?= here() ?>"
                data-confirm="Delete “<?= e($name !== '' ? $name : $rid) ?>”? Everyone is removed and the history is purged. This cannot be undone."
                data-confirm-label="Delete room">
            <input type="hidden" name="action" value="delete_room">
            <?= csrf_field() ?>
            <input type="hidden" name="room_id" value="<?= e($rid) ?>">
            <button class="btn btn-sm btn-danger-quiet" type="submit">Delete</button>
          </form>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>

<?= pager($rPage, $pages, $base, 'r_page') ?>

<!-- Create room / space -->
<dialog id="dlg-room" class="dialog" aria-labelledby="room-title">
  <header class="dialog-head">
    <h2 id="room-title">Create room</h2>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>
  <form method="post" action="<?= here() ?>" class="stack">
    <input type="hidden" name="action" value="create_room">
    <?= csrf_field() ?>
    <div class="field">
      <label for="room-name">Name</label>
      <input id="room-name" name="room_name" required maxlength="255" autocomplete="off">
    </div>
    <div class="pair">
      <div class="field">
        <label for="room-kind">Kind</label>
        <select id="room-kind" name="room_kind">
          <option value="room">Room</option>
          <option value="space">Space</option>
        </select>
      </div>
      <div class="field">
        <label for="room-vis">Access</label>
        <select id="room-vis" name="room_visibility">
          <option value="private">Private (invite only)</option>
          <option value="public">Public</option>
        </select>
      </div>
    </div>
    <label class="check"><input type="checkbox" name="encrypted" value="1" checked> End-to-end encrypted</label>
    <p class="hint">Encryption applies to private rooms only and cannot be switched off later.</p>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button class="btn btn-primary" type="submit">Create room</button>
    </div>
  </form>
</dialog>

<!-- Invite -->
<dialog id="dlg-invite" class="dialog" aria-labelledby="invite-title">
  <header class="dialog-head">
    <h2 id="invite-title">Invite user</h2>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>
  <form method="post" action="<?= here() ?>" class="stack">
    <input type="hidden" name="action" value="invite_to_room">
    <?= csrf_field() ?>
    <div class="field">
      <label for="invite-room">Room or space</label>
      <select id="invite-room" name="invite_room_id" required>
        <option value="" disabled selected>Choose a room</option>
        <?php foreach ($allRooms as $r): ?>
          <option value="<?= e((string)($r['room_id'] ?? '')) ?>"><?= e($room_label($r)) ?><?= $is_space($r) ? ' (space)' : '' ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="field">
      <label for="invite-user">User</label>
      <select id="invite-user" name="invite_user_id" required>
        <option value="" disabled selected>Choose a user</option>
        <?php foreach ($activeUsers as $au): ?>
          <option value="<?= e($au['id']) ?>"><?= e($au['name'] !== '' ? $au['name'] . ' (' . local_name($au['id']) . ')' : $au['id']) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <p class="hint">The invite is sent from your admin account, so it must be a member of the room.</p>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button class="btn btn-primary" type="submit">Invite user</button>
    </div>
  </form>
</dialog>

<!-- Add room to space -->
<dialog id="dlg-space" class="dialog" aria-labelledby="space-title">
  <header class="dialog-head">
    <h2 id="space-title">Add to space</h2>
    <button type="button" class="btn btn-quiet btn-sm" data-close aria-label="Close">Close</button>
  </header>
  <?php if (!$spaces): ?>
    <p class="hint">There are no spaces yet. Create one first: Create room, kind “Space”.</p>
    <div class="dialog-actions"><button type="button" class="btn" data-close>Close</button></div>
  <?php else: ?>
  <form method="post" action="<?= here() ?>" class="stack">
    <input type="hidden" name="action" value="add_child_to_space">
    <?= csrf_field() ?>
    <div class="field">
      <label for="space-id">Space</label>
      <select id="space-id" name="space_id" required>
        <option value="" disabled selected>Choose a space</option>
        <?php foreach ($spaces as $s): ?>
          <option value="<?= e((string)($s['room_id'] ?? '')) ?>"><?= e($room_label($s)) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="field">
      <label for="child-id">Room</label>
      <select id="child-id" name="child_id" required>
        <option value="" disabled selected>Choose a room</option>
        <?php foreach ($plain as $r): ?>
          <option value="<?= e((string)($r['room_id'] ?? '')) ?>"><?= e($room_label($r)) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <label class="check"><input type="checkbox" name="suggested" value="1"> Suggest this room to space members</label>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button class="btn btn-primary" type="submit">Add to space</button>
    </div>
  </form>
  <?php endif; ?>
</dialog>
