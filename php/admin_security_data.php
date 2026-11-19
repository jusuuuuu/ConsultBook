<?php
/**
 * ConsultBook - read-only security dashboard JSON data.
 * This request does NOT renew the authenticated session's idle timer.
 */
declare(strict_types=1);

require_once __DIR__ . '/session.php';
require_once __DIR__ . '/security_policy.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

$loggedIn = !empty($_SESSION['user_id']);
$isAdmin = (string)($_SESSION['is_admin'] ?? '0') === '1';
$lastActivity = (int)($_SESSION['last_activity'] ?? 0);
$sessionValid = $lastActivity > 0
    && (time() - $lastActivity) <= CB_IDLE_TIMEOUT_SECONDS;

if (!$loggedIn || !$isAdmin || !$sessionValid) {
    http_response_code(403);
    exit; // Absolutely no monitoring data for unauthenticated requests.
}

// JSON polling is NOT user activity; do not update last_activity.
session_write_close();

require_once __DIR__ . '/db.php';

try {
    $conn = getDB();
    $timezoneStmt = $conn->prepare("SET time_zone = '+08:00'");
    if (!$timezoneStmt->execute()) {
        throw new RuntimeException('Unable to set database timezone.');
    }
    $timezoneStmt->close();

    function cbAdminCount(mysqli $db, string $sql): int
    {
        $stmt = $db->prepare($sql);
        $stmt->execute();
        $result = $stmt->get_result();
        $count = (int)($result->fetch_assoc()['c'] ?? 0);
        $stmt->close();
        return $count;
    }

    function cbAdminStaticSelect(mysqli $db, string $sql): mysqli_result
    {
        $stmt = $db->prepare($sql);
        $stmt->execute();
        $result = $stmt->get_result();
        $stmt->close();
        return $result;
    }

    $summary = [
        'login_success' => cbAdminCount($conn, "SELECT COUNT(*) c FROM activity_logs WHERE event_type = 'LOGIN_SUCCESS' AND DATE(created_at) = CURDATE()"),
        'login_failed' => cbAdminCount($conn, "SELECT COUNT(*) c FROM activity_logs WHERE event_type IN ('LOGIN_FAILED','LOCKOUT_TIER_1','LOCKOUT_TIER_2','LOCKOUT_TIER_3') AND DATE(created_at) = CURDATE()"),
        'locked_accounts' => cbAdminCount($conn, 'SELECT COUNT(*) c FROM users WHERE lockout_until > NOW()'),
        'blocked_ips' => cbAdminCount($conn, 'SELECT COUNT(*) c FROM ip_blocks WHERE blocked_until > NOW()'),
        'otp_sent' => cbAdminCount($conn, "SELECT COUNT(*) c FROM activity_logs WHERE event_type = 'OTP_SENT' AND DATE(created_at) = CURDATE()"),
        'otp_failed' => cbAdminCount($conn, "SELECT COUNT(*) c FROM activity_logs WHERE event_type = 'OTP_FAILED' AND DATE(created_at) = CURDATE()"),
        'emails_sent' => cbAdminCount($conn, "SELECT COUNT(*) c FROM activity_logs WHERE event_type = 'ALERT_EMAIL_SENT' AND DATE(created_at) = CURDATE()"),
    ];

    // Build a full 24-hour series, including hours with no failures.
    $now = new DateTimeImmutable('now', new DateTimeZone('Asia/Manila'));
    $hourStart = $now->setTime((int)$now->format('H'), 0, 0);
    $hourCounts = [];
    $hourResult = cbAdminStaticSelect($conn, "
        SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:00:00') AS hour_key,
               COUNT(*) AS total
        FROM activity_logs
        WHERE event_type IN ('LOGIN_FAILED','LOCKOUT_TIER_1','LOCKOUT_TIER_2','LOCKOUT_TIER_3')
          AND created_at >= DATE_SUB(
              DATE_FORMAT(NOW(), '%Y-%m-%d %H:00:00'), INTERVAL 23 HOUR
          )
        GROUP BY hour_key
    ");
    while ($r = $hourResult->fetch_assoc()) {
        $hourCounts[$r['hour_key']] = (int)$r['total'];
    }
    $hourly = [];
    for ($offset = 23; $offset >= 0; $offset--) {
        $slot = $hourStart->modify("-{$offset} hours");
        $key = $slot->format('Y-m-d H:00:00');
        $hourly[] = [
            'label' => $slot->format('M d, H:00'),
            'short_label' => $slot->format('H:00'),
            'count' => $hourCounts[$key] ?? 0,
        ];
    }

    // IP addresses most associated with failed login attempts.
    $ipRows = [];
    $ipQuery = cbAdminStaticSelect($conn, "
        SELECT l.ip_address, COUNT(*) AS failures,
               EXISTS (
                   SELECT 1 FROM ip_blocks b
                   WHERE b.ip_address = l.ip_address
                     AND b.blocked_until > NOW()
               ) AS is_blocked
        FROM activity_logs l
        WHERE l.event_type IN ('LOGIN_FAILED','LOCKOUT_TIER_1','LOCKOUT_TIER_2','LOCKOUT_TIER_3')
          AND l.created_at > NOW() - INTERVAL 24 HOUR
        GROUP BY l.ip_address
        ORDER BY failures DESC, l.ip_address ASC
        LIMIT 5
    ");
    while ($r = $ipQuery->fetch_assoc()) {
        $ipRows[] = [
            'ip' => (string)$r['ip_address'],
            'failures' => (int)$r['failures'],
            'blocked' => (bool)$r['is_blocked'],
        ];
    }

    $flags = [];
    $flagsQuery = cbAdminStaticSelect($conn, "
        SELECT pattern_name, target, details, created_at
        FROM security_flags
        ORDER BY created_at DESC, id DESC LIMIT 25
    ");
    while ($r = $flagsQuery->fetch_assoc()) {
        $flags[] = $r;
    }

    // The four required event filters. Use prepared statement parameters.
    $where = [];
    $params = [];
    $dateFields = ['date_from' => '>=', 'date_to' => '<'];
    foreach ($dateFields as $name => $operator) {
        $value = trim((string)($_GET[$name] ?? ''));
        $date = DateTimeImmutable::createFromFormat('!Y-m-d', $value);
        if ($value !== '' && $date !== false && $date->format('Y-m-d') === $value) {
            if ($name === 'date_from') {
                $where[] = 'created_at >= ?';
                $params[] = $value . ' 00:00:00';
            } else {
                $where[] = 'created_at < DATE_ADD(?, INTERVAL 1 DAY)';
                $params[] = $value . ' 00:00:00';
            }
        }
    }

    $eventType = trim((string)($_GET['event_type'] ?? ''));
    if ($eventType !== '' && strlen($eventType) <= 50) {
        $where[] = 'event_type = ?';
        $params[] = $eventType;
    }
    $username = trim((string)($_GET['username'] ?? ''));
    if ($username !== '' && strlen($username) <= 100) {
        $where[] = "username_typed LIKE ? ESCAPE '!'";
        $params[] = '%' . str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $username) . '%';
    }
    $ip = trim((string)($_GET['ip'] ?? ''));
    if ($ip !== '' && strlen($ip) <= 45) {
        $where[] = 'ip_address = ?';
        $params[] = $ip;
    }

    $query = "SELECT id, created_at, event_type, username_typed, user_id,
                     ip_address, user_agent, details FROM activity_logs";
    if ($where) {
        $query .= ' WHERE ' . implode(' AND ', $where);
    }
    $query .= ' ORDER BY id DESC LIMIT 50';
    $stmt = $conn->prepare($query);
    $stmt->execute($params); // PHP 8.2+ (the version used by XAMPP).
    $recent = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    echo json_encode([
        'summary' => $summary,
        'hourly_failures' => $hourly,
        'top_ips' => $ipRows,
        'flags' => $flags,
        'recent_events' => $recent,
        'generated_at' => $now->format('Y-m-d H:i:s') . ' PHT',
    ], JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    $conn->close();
} catch (Throwable $e) {
    error_log('ConsultBook dashboard endpoint: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'Unable to load monitoring data.']);
}
