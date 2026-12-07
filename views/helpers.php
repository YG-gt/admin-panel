<?php
// views/helpers.php — small rendering helpers. Everything printed goes through e().
declare(strict_types=1);

function url(array $params): string {
    return 'index.php?' . http_build_query($params);
}

function sort_header(string $label, string $column, string $current, string $direction,
                     array $base, string $sortKey, string $dirKey, string $class = ''): string {
    $active = $column === $current;
    $next = $active && $direction === 'f' ? 'b' : 'f';
    $aria = $active ? ($direction === 'f' ? 'ascending' : 'descending') : 'none';
    $params = array_merge($base, [$sortKey => $column, $dirKey => $next]);
    $icon = $active ? ($direction === 'f' ? '↑' : '↓') : '↕';
    return '<th class="' . e($class) . '" aria-sort="' . $aria . '"><a class="sort-link" href="'
        . e(url($params)) . '" title="Sort by ' . e($label) . ' ' . ($next === 'f' ? 'ascending' : 'descending') . '">'
        . e($label) . '<span class="sort-icon" aria-hidden="true">' . $icon . '</span></a></th>';
}

/** Current URL (page + filters) so forms post back to the list they sit on. */
function here(): string {
    $q = [];
    foreach ($_GET as $k => $v) {
        if (is_string($k) && is_string($v) && $v !== '') {
            $q[$k] = $v;
        }
    }
    return e(url($q));
}

function asset(string $file): string {
    $path = dirname(__DIR__) . '/public/assets/' . $file;
    return e('assets/' . $file . '?v=' . (is_file($path) ? filemtime($path) : 0));
}

function pager(int $current, int $pages, array $base, string $key): string {
    if ($pages <= 1) {
        return '';
    }
    $link = static fn(int $n, string $label, string $rel = '') =>
        '<a href="' . e(url($base + [$key => $n])) . '"' . ($rel ? ' rel="' . $rel . '"' : '') . '>' . e($label) . '</a>';
    $h = '<nav class="pager" aria-label="Pages">';
    if ($current > 1) {
        $h .= $link($current - 1, 'Previous', 'prev');
    }
    $from = max(1, $current - 2);
    $to   = min($pages, $current + 2);
    if ($from > 1) {
        $h .= $link(1, '1') . ($from > 2 ? '<span class="gap">…</span>' : '');
    }
    for ($i = $from; $i <= $to; $i++) {
        $h .= $i === $current ? '<span class="current" aria-current="page">' . $i . '</span>' : $link($i, (string)$i);
    }
    if ($to < $pages) {
        $h .= ($to < $pages - 1 ? '<span class="gap">…</span>' : '') . $link($pages, (string)$pages);
    }
    if ($current < $pages) {
        $h .= $link($current + 1, 'Next', 'next');
    }
    return $h . '</nav>';
}

function local_name(string $mxid): string {
    return preg_replace('/:' . preg_quote(MATRIX_DOMAIN, '/') . '$/i', '', $mxid) ?? $mxid;
}

function password_field(string $id, string $label = 'New password'): string {
    return '<div class="field">'
        . '<label for="' . e($id) . '">' . e($label) . '</label>'
        . '<div class="with-action">'
        . '<input id="' . e($id) . '" type="password" name="new_password" required minlength="' . MIN_PASSWORD_LENGTH . '"'
        . ' maxlength="512" autocomplete="new-password" spellcheck="false">'
        . '<button type="button" class="btn" data-generate="' . e($id) . '">Generate</button>'
        . '</div>'
        . '<p class="hint">At least ' . MIN_PASSWORD_LENGTH . ' characters. A generated password stays visible so you can copy it.</p>'
        . '</div>';
}
