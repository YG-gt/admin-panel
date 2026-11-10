<?php
// public/index.php — the only PHP file inside the web root.
declare(strict_types=1);

require dirname(__DIR__) . '/src/bootstrap.php';
require dirname(__DIR__) . '/src/handlers.php';

$pages = ['login', 'users', 'rooms', 'logs'];
$page  = is_string($_GET['page'] ?? null) ? $_GET['page'] : '';
if (!in_array($page, $pages, true)) {
    $page = is_logged_in() ? 'users' : 'login';
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'POST') {
    handle_post($page);
}
if (!in_array($method, ['GET', 'HEAD'], true)) {
    http_response_code(405);
    header('Allow: GET, HEAD, POST');
    exit;
}

if (!is_logged_in() && $page !== 'login') {
    redirect('page=login');
}
if (is_logged_in() && $page === 'login') {
    redirect('page=users');
}

$views = dirname(__DIR__) . '/views';
require $views . '/helpers.php';

ob_start();
require $views . '/' . $page . '.php';   // $page is from the fixed list above
$content = ob_get_clean();

$flashes = take_flashes();
require $views . '/layout.php';
