<?php
declare(strict_types=1);

$q   = is_string($_GET['q'] ?? null) ? mb_substr(trim($_GET['q']), 0, 100) : '';
$lpp = clamp_choice($_GET['l_per_page'] ?? 50, [10, 25, 50, 100, 200], 50);
$lp  = max(1, (int)($_GET['l_page'] ?? 1));

$entries = audit_entries();
if ($q !== '') {
    $entries = array_values(array_filter($entries, static fn($en) =>
        stripos($en['ts'], $q) !== false || stripos($en['user'], $q) !== false
        || stripos($en['action'], $q) !== false || stripos($en['ip'], $q) !== false));
}
$lSort = is_string($_GET['l_sort'] ?? null) && in_array($_GET['l_sort'], ['ts', 'user', 'ip', 'action'], true) ? $_GET['l_sort'] : 'ts';
$lDir = ($_GET['l_dir'] ?? 'b') === 'f' ? 'f' : 'b';
usort($entries, static fn($a, $b) => panel_compare($a[$lSort], $b[$lSort], $lDir));
$total = count($entries);
$pages = max(1, (int)ceil($total / $lpp));
$rows  = array_slice($entries, ($lp - 1) * $lpp, $lpp);
$filtered = $q !== '' || $lpp !== 50;
$base = ['page' => 'logs', 'l_per_page' => $lpp, 'q' => $q, 'l_sort' => $lSort, 'l_dir' => $lDir];
?>

<header class="page-head">
  <div>
    <h1>Audit log</h1>
    <p class="count"><?= $total ?> <?= $total === 1 ? 'entry' : 'entries' ?><?= $q !== '' ? ' match the filter' : '' ?></p>
  </div>
  <div class="page-actions">
    <form method="post" action="<?= here() ?>">
      <input type="hidden" name="action" value="export_logs">
      <?= csrf_field() ?>
      <button class="btn" type="submit">Download CSV</button>
    </form>
  </div>
</header>

<form method="get" action="index.php" class="toolbar">
  <input type="hidden" name="page" value="logs">
  <input type="hidden" name="l_sort" value="<?= e($lSort) ?>">
  <input type="hidden" name="l_dir" value="<?= e($lDir) ?>">
  <input class="grow" type="search" name="q" placeholder="Filter by admin, address or action" value="<?= e($q) ?>" aria-label="Filter log">
  <select name="l_per_page" aria-label="Rows per page">
    <?php foreach ([10, 25, 50, 100, 200] as $n): ?>
      <option value="<?= $n ?>"<?= $lpp === $n ? ' selected' : '' ?>><?= $n ?> rows</option>
    <?php endforeach; ?>
  </select>
  <button class="btn" type="submit">Apply</button>
  <?php if ($filtered): ?><a class="btn btn-quiet" href="<?= e(url(['page' => 'logs'])) ?>">Reset</a><?php endif; ?>
</form>

<div class="table-wrap">
  <table class="table table-log">
    <thead>
      <tr>
        <?= sort_header('Time', 'ts', $lSort, $lDir, $base, 'l_sort', 'l_dir') ?>
        <?= sort_header('Admin', 'user', $lSort, $lDir, $base, 'l_sort', 'l_dir') ?>
        <?= sort_header('Address', 'ip', $lSort, $lDir, $base, 'l_sort', 'l_dir') ?>
        <?= sort_header('Action', 'action', $lSort, $lDir, $base, 'l_sort', 'l_dir') ?>
      </tr>
    </thead>
    <tbody>
      <?php if (!$rows): ?>
        <tr><td colspan="4" class="empty"><?= $q !== '' ? 'Nothing matches this filter.' : 'Nothing recorded yet. Admin actions appear here as they happen.' ?></td></tr>
      <?php endif; ?>
      <?php foreach ($rows as $en):
          $bad = (bool)preg_match('/^(FAILED|login failed|login blocked|rejected|blocked)/', $en['action']);
      ?>
        <tr<?= $bad ? ' class="is-bad"' : '' ?>>
          <td class="nowrap mono muted"><?= e($en['ts']) ?></td>
          <td class="mono"><?= e($en['user']) ?></td>
          <td class="mono muted"><?= e($en['ip'] !== '' ? $en['ip'] : '—') ?></td>
          <td><?= e($en['action']) ?></td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<?= pager($lp, $pages, $base, 'l_page') ?>
