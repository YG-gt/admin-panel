<section class="gate-card">
  <div class="brand brand-lg">
    <span class="brand-mark" aria-hidden="true"></span>
    <span>
      <span class="brand-name">Admin panel</span>
      <span class="brand-host"><?= e(MATRIX_DOMAIN) ?></span>
    </span>
  </div>

  <h1>Sign in</h1>
  <p class="lede">Server administrators only. Every sign-in attempt is recorded.</p>

  <form method="post" action="<?= e(url(['page' => 'login'])) ?>" class="stack">
    <input type="hidden" name="action" value="login">
    <?= csrf_field() ?>

    <div class="field">
      <label for="username">Username</label>
      <input id="username" name="username" required autofocus autocomplete="username"
             autocapitalize="none" spellcheck="false" maxlength="255">
    </div>

    <div class="field">
      <label for="password">Password</label>
      <input id="password" type="password" name="password" required autocomplete="current-password" maxlength="512">
    </div>

    <button class="btn btn-primary btn-block" type="submit">Sign in</button>
  </form>
</section>
