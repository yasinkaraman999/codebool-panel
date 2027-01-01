<?php
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if (!in_array($path, ['/', '/health'], true)) {
    http_response_code(404);
    echo json_encode(['error' => 'not_found']);
    exit;
}
echo json_encode([
    'service' => 'cloudpanel-php-demo',
    'status' => 'ok',
    'runtime' => 'PHP ' . PHP_VERSION,
    'handler' => PHP_SAPI,
    'time' => gmdate('c'),
], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
