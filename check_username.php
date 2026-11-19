<?php
// ConsultBook: read-only live username availability check.
// Registration remains responsible for enforcing the unique database index.
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function usernameResponse(int $status, array $data): void
{
    http_response_code($status);
    echo json_encode($data);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    usernameResponse(405, [
        'valid' => false,
        'available' => false,
        'message' => 'Method not allowed.'
    ]);
}

$username = $_GET['username'] ?? null;

if (!is_string($username)) {
    usernameResponse(400, [
        'valid' => false,
        'available' => false,
        'message' => 'Provide a username.'
    ]);
}

$length = strlen($username);
if (
    $length < CB_USERNAME_MIN_LENGTH ||
    $length > CB_USERNAME_MAX_LENGTH ||
    !preg_match('/^[A-Za-z][A-Za-z0-9]*$/D', $username)
) {
    usernameResponse(400, [
        'valid' => false,
        'available' => false,
        'message' => sprintf(
            'Username must have %d-%d characters, start with a letter, and contain only letters and numbers.',
            CB_USERNAME_MIN_LENGTH,
            CB_USERNAME_MAX_LENGTH
        )
    ]);
}

try {
    $conn = getDB();
    $stmt = $conn->prepare('SELECT 1 FROM users WHERE username = ? LIMIT 1');
    $stmt->bind_param('s', $username);
    $stmt->execute();
    $stmt->store_result();
    $taken = $stmt->num_rows > 0;
    $stmt->close();
    $conn->close();

    usernameResponse(200, [
        'valid' => true,
        'available' => !$taken,
        'message' => $taken ? 'This username is already taken.' : 'Username is available right now.'
    ]);
} catch (Throwable $e) {
    error_log('ConsultBook username availability error: ' . $e->getMessage());
    usernameResponse(503, [
        'valid' => false,
        'available' => false,
        'message' => 'Availability checking is temporarily unavailable.'
    ]);
}
