<?php /** @var string $page  @var string $content  @var array $flashes */ ?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <meta name="color-scheme" content="dark light">
  <title><?= e(ucfirst($page)) ?> — <?= e(MATRIX_DOMAIN) ?> admin</title>
  <link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="<?= asset('app.css') ?>">
  <script src="<?= asset('app.js') ?>" defer></script>
</head>
<body>
<?php
$flashHtml = '';
foreach ($flashes as $f) {
    $ok = ($f['type'] ?? '') === 'success';
    $flashHtml .= '<div class="notice ' . ($ok ? 'notice-ok' : 'notice-bad') . '" role="' . ($ok ? 'status' : 'alert') . '">'
                . e((string)($f['msg'] ?? '')) . '</div>';
}
?>
<?php if (!is_logged_in()): ?>
  <main class="gate">
    <?= $flashHtml ?>
    <?= $content ?>
  </main>
<?php else: ?>
  <div class="shell">
    <aside class="rail">
      <a class="brand" href="<?= e(url(['page' => 'users'])) ?>">
        <span class="brand-mark" aria-hidden="true"></span>
        <span>
          <span class="brand-name">Admin panel</span>
          <span class="brand-host"><?= e(MATRIX_DOMAIN) ?></span>
        </span>
      </a>

      <nav class="nav" aria-label="Sections">
        <?php foreach (['users' => 'Users', 'rooms' => 'Rooms', 'logs' => 'Audit log'] as $key => $label): ?>
          <a href="<?= e(url(['page' => $key])) ?>"<?= $page === $key ? ' class="active" aria-current="page"' : '' ?>><?= e($label) ?></a>
        <?php endforeach; ?>
      </nav>

      <div class="rail-foot">
        <div class="me" title="<?= e(current_user()) ?>">
          <span class="me-label">Signed in as</span>
          <span class="mono"><?= e(current_user()) ?></span>
        </div>
        <form method="post" action="<?= e(url(['page' => $page])) ?>">
          <input type="hidden" name="action" value="logout">
          <?= csrf_field() ?>
          <button class="btn btn-quiet" type="submit">Sign out</button>
        </form>
      </div>
    </aside>

    <main class="main">
      <?= $flashHtml ?>
      <?= $content ?>
    </main>
  </div>

  <dialog id="dlg-confirm" class="dialog dialog-sm" aria-labelledby="confirm-title">
    <h2 id="confirm-title">Confirm</h2>
    <p id="confirm-text"></p>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button type="button" class="btn btn-danger" id="confirm-yes">Confirm</button>
    </div>
  </dialog>
<?php endif; ?>
</body>
</html>
