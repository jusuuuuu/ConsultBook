<?php
// =========================================
// CONSULTBOOK - SHARED PROTECTED HEADER
// =========================================

// Load secure session configuration
require_once __DIR__ . '/php/session.php';

// Load centralized security settings
require_once __DIR__ . '/php/security_policy.php';

// Prevent protected pages from being cached
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

// =========================================
// 1. CHECK AUTHENTICATION
// =========================================

if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

// =========================================
// 2. SERVER-SIDE IDLE TIMEOUT
// =========================================

$current_time = time();

if (CB_SESSION_DEMO_MODE) {
    // Start the fixed demo clock on the first authenticated workspace page.
    // Do not restart it on page loads or user activity.
    if (!isset($_SESSION['cb_demo_started_at'])) {
        $_SESSION['cb_demo_started_at'] = $current_time;
    }
} else {
    // Clean up a previous demo clock when normal mode is restored.
    unset($_SESSION['cb_demo_started_at']);
}

$session_expired = cbSessionRemainingSeconds($_SESSION, $current_time) === 0;

if ($session_expired) {

    // Clear session information
    $_SESSION = [];

    // Destroy the expired session
    session_destroy();

    // Redirect to login with timeout indicator
    header('Location: login.php?timeout=1');
    exit;
}

// =========================================
// 3. VALIDATE SESSION INFORMATION
// =========================================

$current_user_id = $_SESSION['user_id'] ?? null;
$current_username = $_SESSION['username'] ?? null;
$is_admin = $_SESSION['is_admin'] ?? 0;
$current_role = $_SESSION['role'] ?? null;

$valid_roles = ['student', 'instructor'];

if (
    empty($current_user_id) ||
    empty($current_username) ||
    !in_array((string)$is_admin, ['0', '1'], true) ||
    !in_array($current_role, $valid_roles, true)
) {

    // Invalid session information
    $_SESSION = [];
    session_destroy();

    header('Location: login.php?invalid_session=1');
    exit;
}

// Convert admin status into a boolean
$is_admin = ((string)$is_admin === '1');

// =========================================
// 4. UPDATE SESSION ACTIVITY
// =========================================

// Normal mode renews on activity. Demo mode is deliberately non-renewable.
if (!CB_SESSION_DEMO_MODE) {
    $_SESSION['last_activity'] = $current_time;
}

// =========================================
// 5. DATABASE AND SHARED FUNCTIONS
// =========================================

require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';

$conn = getDB();

?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ConsultBook</title>
  <link rel="stylesheet" href="css/style.css?v=idle-modal-2">
  <link rel="stylesheet" href="css/classic_footer.css?v=1">
  <link rel="stylesheet" href="css/redesign.css?v=3">
</head>
<?php
$cbSidebarRole = $is_admin ? 'admin' : $current_role;
$cbPage = basename((string)($_SERVER['SCRIPT_NAME'] ?? 'dashboard.php'));
$cbLinks = [
  ['dashboard.php', '⌂', 'Dashboard'],
];
if ($cbSidebarRole === 'student') {
  $cbLinks[] = ['book_consultation.php', '▣', 'Book a Consultation'];
  $cbLinks[] = ['my_bookings.php', '▤', 'My Bookings'];
} elseif ($cbSidebarRole === 'instructor') {
  $cbLinks[] = ['manage_availability.php', '◷', 'My Availability'];
  $cbLinks[] = ['my_schedule.php', '▤', 'My Schedule'];
} else {
  $cbLinks[] = ['admin_dashboard.php', '◈', 'Security Monitor'];
}
$cbLinks[] = ['profile.php', '♙', 'My Profile'];
?>
<body class="cb-redesign cb-protected cb-role-<?= htmlspecialchars($cbSidebarRole, ENT_QUOTES, 'UTF-8') ?>">
  <div class="cb-app">
    <aside class="cb-sidebar" aria-label="Account navigation">
      <a class="cb-brandline" href="dashboard.php" aria-label="ConsultBook Dashboard">
        <span class="cb-brand-mark" aria-hidden="true">CB</span>
        <span><strong>ConsultBook</strong></span>
      </a>
      <nav aria-label="Main navigation">
        <p class="cb-sidebar-title"><?= htmlspecialchars(ucfirst($cbSidebarRole), ENT_QUOTES, 'UTF-8') ?> workspace</p>
        <div class="cb-sidebar-links">
          <?php foreach ($cbLinks as $cbLink): ?>
            <a class="cb-nav-item" href="<?= htmlspecialchars($cbLink[0], ENT_QUOTES, 'UTF-8') ?>" <?= ($cbPage === $cbLink[0] || ($cbPage === 'account_password.php' && $cbLink[0] === 'profile.php')) ? 'aria-current="page"' : '' ?>>
              <span aria-hidden="true"><?= htmlspecialchars($cbLink[1], ENT_QUOTES, 'UTF-8') ?></span>
              <span><?= htmlspecialchars($cbLink[2], ENT_QUOTES, 'UTF-8') ?></span>
            </a>
          <?php endforeach; ?>
        </div>
      </nav>
      <div class="cb-sidebar-bottom">
        <div class="cb-side-user">
          <span class="cb-avatar" aria-hidden="true"><?= htmlspecialchars(strtoupper(substr((string)$current_username, 0, 2)), ENT_QUOTES, 'UTF-8') ?></span>
          <div><b><?= htmlspecialchars((string)$current_username, ENT_QUOTES, 'UTF-8') ?></b>
            <span><?= $is_admin ? 'Administrator' : ($current_role === 'instructor' ? 'Instructor account' : 'Student account') ?></span></div>
        </div>
        <a class="cb-side-logout" href="logout.php">↪ Log Out</a>
      </div>
    </aside>
    <div class="cb-main-area">
      <div class="cb-main-header"><span class="cb-date-chip">◷ <?= htmlspecialchars(date('l, j F Y'), ENT_QUOTES, 'UTF-8') ?></span></div>
      <main class="dashboard-main">
