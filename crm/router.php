<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$root = __DIR__ . '/app';

if (str_starts_with($path, '/client/') && !str_contains($path, '..')) {
    $file = $root . $path;
    if (!is_file($file)) {
        http_response_code(404);
        return true;
    }
    $types = ['js' => 'text/javascript', 'css' => 'text/css', 'json' => 'application/json', 'svg' => 'image/svg+xml', 'png' => 'image/png', 'woff2' => 'font/woff2', 'woff' => 'font/woff', 'ttf' => 'font/ttf', 'map' => 'application/json', 'tpl' => 'text/plain'];
    $extension = pathinfo($file, PATHINFO_EXTENSION);
    header('Content-Type: ' . ($types[$extension] ?? 'application/octet-stream'));
    readfile($file);
    return true;
}

chdir($root . '/public');

if (str_starts_with($path, '/api/v1')) {
    $_SERVER['SCRIPT_NAME'] = '/api/v1/index.php';
    $_SERVER['SCRIPT_FILENAME'] = $root . '/public/api/v1/index.php';
    chdir($root . '/public/api/v1');
    require $root . '/public/api/v1/index.php';
    return true;
}

$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = $root . '/public/index.php';
require $root . '/public/index.php';
