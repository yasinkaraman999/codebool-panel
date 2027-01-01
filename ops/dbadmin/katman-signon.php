<?php
/*
 * Katman: phpMyAdmin single sign-on (SignonURL in config.inc.php).
 *
 * The panel's "Web arayüzü" button opens /dbadmin/katman-signon.php with a
 * one-time token (POST /sites/{id}/databases/{db}/web-session). This script
 * redeems it over loopback for a per-database MariaDB account (kw-<hex>),
 * stores it in the KatmanSignon session phpMyAdmin reads, and redirects into
 * phpMyAdmin. Without a valid token (or when phpMyAdmin sends the user back
 * after the 2-hour account expiry) it only explains how to open it again.
 */
declare(strict_types=1);

const KATMAN_REDEEM = 'http://127.0.0.1:18080/internal/dbadmin/redeem';
const KATMAN_USER_RE = '/\Akw-[0-9a-f]{16}\z/';
const KATMAN_TOKEN_RE = '/\A[A-Za-z0-9_-]{20,100}\z/';
const KATMAN_DB_RE = '/\A[a-z][a-z0-9-]{2,30}\z/';

function katman_page(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    header('Referrer-Policy: no-referrer');
    header('X-Frame-Options: DENY');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'");
    echo '<!doctype html><html lang="tr"><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width,initial-scale=1"><title>phpMyAdmin</title>'
        . '<body style="font:15px/1.6 system-ui,sans-serif;margin:15vh auto;max-width:520px;padding:0 20px;color:#1f2933">'
        . '<h1 style="font-size:20px">Veritabanı yönetimi (phpMyAdmin)</h1><p>'
        . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p></body></html>';
    exit;
}

function katman_redeem(string $token): ?array
{
    $context = stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Content-Type: application/json\r\n",
        'content' => json_encode(['token' => $token]),
        'timeout' => 10,
        'ignore_errors' => true,
    ]]);
    $raw = @file_get_contents(KATMAN_REDEEM, false, $context);
    $headers = function_exists('http_get_last_response_headers')
        ? (http_get_last_response_headers() ?? [])
        : ($http_response_header ?? []);
    if ($raw === false || !isset($headers[0]) || !preg_match('~\s200\s~', $headers[0])) {
        return null;
    }
    $data = json_decode($raw, true);
    if (!is_array($data) || !isset($data['username'], $data['password'], $data['database'])
        || !is_string($data['username']) || !preg_match(KATMAN_USER_RE, $data['username'])
        || !is_string($data['password']) || $data['password'] === ''
        || !is_string($data['database']) || !preg_match(KATMAN_DB_RE, $data['database'])) {
        return null;
    }
    return $data;
}

$token = $_GET['katman_token'] ?? null;
if ($token === null) {
    katman_page(200, 'phpMyAdmin yalnız Katman panelinden açılır: abonelik → Veritabanları → veritabanı → Web arayüzü. '
        . 'Oturum 2 saat sürer; süresi dolduysa panelden yeniden açın.');
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET' || !is_string($token) || !preg_match(KATMAN_TOKEN_RE, $token)) {
    katman_page(403, 'Bağlantı geçersiz. Paneldeki Veritabanları sekmesinden yeniden açın.');
}
$data = katman_redeem($token);
if ($data === null) {
    katman_page(403, 'Bağlantının süresi dolmuş ya da zaten kullanılmış. Paneldeki Veritabanları sekmesinden yeniden açın.');
}

ini_set('session.use_cookies', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.use_strict_mode', '1');
session_set_cookie_params(['lifetime' => 0, 'path' => '/dbadmin/', 'domain' => '',
    'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_name('KatmanSignon');
session_start();
session_regenerate_id(true);
$_SESSION = [
    'PMA_single_signon_user' => $data['username'],
    'PMA_single_signon_password' => $data['password'],
    'PMA_single_signon_HMAC_secret' => bin2hex(random_bytes(32)),
];
session_write_close();

header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('Location: /dbadmin/index.php?route=/database/structure&db=' . rawurlencode($data['database']), true, 303);
exit;
