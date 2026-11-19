<?php
require_once __DIR__ . '/php/session.php';

// Clear all session data
$_SESSION = [];

// Expire the session cookie in the browser
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();

    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params['path'],
        $params['domain'],
        $params['secure'],
        $params['httponly']
    );
}

// Destroy the server-side session
session_destroy();

// Prevent browser caching of protected pages
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Cache-Control: post-check=0, pre-check=0', false);
header('Pragma: no-cache');
header('Expires: 0');

// Redirect to login
header(
    'Location: login.php' .
    (($_GET['timeout'] ?? '') === '1'
        ? '?timeout=1'
        : '')
);
exit;
