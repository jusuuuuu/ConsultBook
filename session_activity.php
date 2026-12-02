<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function respond(int $status, array $data): void
{
    http_response_code($status);
    echo json_encode($data);
    exit;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');

    respond(405, [
        'ok' => false,
        'error' => 'Method not allowed'
    ]);
}

$now = time();

$userId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT
);

$role = $_SESSION['role'] ?? null;
$admin = (string)($_SESSION['is_admin'] ?? '');

$validSession = (
    $userId !== false &&
    $userId !== null &&
    $userId > 0 &&
    is_string($_SESSION['username'] ?? null) &&
    trim($_SESSION['username']) !== '' &&
    in_array($role, ['student', 'instructor'], true) &&
    in_array($admin, ['0', '1'], true) &&
    cbSessionRemainingSeconds($_SESSION, $now) > 0
);

// Reject expired or invalid sessions
if (!$validSession) {
    $_SESSION = [];
    session_destroy();

    respond(401, [
        'ok' => false,
        'error' => 'Session expired'
    ]);
}

// POST requests renew activity only after CSRF verification
if ($method === 'POST') {

    $submittedToken = $_POST['csrf_token'] ?? null;
    $storedToken = $_SESSION['csrf_token'] ?? null;

    if (
        !is_string($submittedToken) ||
        !is_string($storedToken) ||
        !hash_equals($storedToken, $submittedToken)
    ) {
        // Record the rejected POST without extending the idle session.
        try {
            require_once __DIR__ . '/php/db.php';
            require_once __DIR__ . '/php/functions.php';
            $auditConn = getDB();
            logActivity(
                $auditConn,
                'CSRF_REJECTED',
                $_SESSION['username'] ?? null,
                (int)$userId,
                'Invalid session-activity CSRF token.'
            );
            $auditConn->close();
        } catch (Throwable $auditError) {
            error_log('CSRF audit logging failed: ' . $auditError->getMessage());
        }
        respond(403, [
            'ok' => false,
            'error' => 'Invalid CSRF token'
        ]);
    }

    // In demo mode, only an explicit, CSRF-verified Stay Signed In
    // request can restart the ten-second clock. Routine activity cannot.
    if (CB_SESSION_DEMO_MODE) {
        if (($_POST['renew_demo'] ?? '') === '1') {
            $_SESSION['cb_demo_started_at'] = $now;
        }
    } else {
        $_SESSION['last_activity'] = $now;
    }
}

// GET only checks status.
// It never extends the session.
respond(200, [
    'ok' => true,
    'seconds_remaining' => cbSessionRemainingSeconds($_SESSION, $now)
]);
