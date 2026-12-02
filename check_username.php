<?php
// Read-only availability check for registration's unique account fields.
// register.php still performs all authoritative validation and duplicate checks.
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function registrationAvailabilityResponse(int $status, array $data): void
{
    http_response_code($status);
    echo json_encode($data);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    registrationAvailabilityResponse(405, [
        'valid' => false,
        'available' => false,
        'message' => 'Method not allowed.'
    ]);
}

// Keep existing ?username=... requests compatible with username_availability.js.
$field = $_GET['field'] ?? 'username';
$columns = [
    'username' => 'username',
    'email' => 'email',
    'student_id' => 'student_id'
];

if (!is_string($field) || !isset($columns[$field])) {
    registrationAvailabilityResponse(400, [
        'valid' => false,
        'available' => false,
        'message' => 'Invalid registration field.'
    ]);
}

$value = $_GET['value'] ?? ($field === 'username' ? ($_GET['username'] ?? null) : null);
if (!is_string($value)) {
    registrationAvailabilityResponse(400, [
        'valid' => false,
        'available' => false,
        'message' => 'Provide a valid value.'
    ]);
}

$value = trim($value);
if ($field === 'email') {
    $value = strtolower($value);
}

$valid = match ($field) {
    'username' => strlen($value) >= CB_USERNAME_MIN_LENGTH
        && strlen($value) <= CB_USERNAME_MAX_LENGTH
        && preg_match('/^[A-Za-z][A-Za-z0-9]*$/D', $value) === 1,
    'email' => strlen($value) <= 100
        && filter_var($value, FILTER_VALIDATE_EMAIL) !== false,
    'student_id' => preg_match('/^\d{4}-\d{4}$/D', $value) === 1,
};

if (!$valid) {
    registrationAvailabilityResponse(400, [
        'valid' => false,
        'available' => false,
        'message' => 'Invalid field format.'
    ]);
}

try {
    // The column comes only from the fixed whitelist above, never user SQL.
    $conn = getDB();
    $stmt = $conn->prepare('SELECT 1 FROM users WHERE ' . $columns[$field] . ' = ? LIMIT 1');
    $stmt->bind_param('s', $value);
    $stmt->execute();
    $stmt->store_result();
    $taken = $stmt->num_rows > 0;
    $stmt->close();
    $conn->close();

    $takenMessages = [
        'username' => 'This username is already taken.',
        'email' => 'This email is already registered.',
        'student_id' => 'This ID Number is already registered.'
    ];

    registrationAvailabilityResponse(200, [
        'valid' => true,
        'available' => !$taken,
        'message' => $taken ? $takenMessages[$field] : 'Available.'
    ]);
} catch (Throwable $e) {
    error_log('ConsultBook registration availability error: ' . $e->getMessage());
    registrationAvailabilityResponse(503, [
        'valid' => false,
        'available' => false,
        'message' => 'Availability checking is temporarily unavailable.'
    ]);
}
