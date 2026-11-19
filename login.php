<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/security_notifications.php';

require_once 'php/db.php';
require_once 'php/functions.php';
require_once 'php/mailer.php';

$conn = getDB();
$errors = [];
$show_forgot = false;
$lockout_seconds = null;

// =========================================
// CONSULTBOOK CENTRALIZED SECURITY SETTINGS
// =========================================

// IP blocking
$MAX_IP_FAILS = CB_IP_BLOCK_THRESHOLD;
$IP_BLOCK_TIME = CB_IP_BLOCK_DURATION_MINUTES;

// Progressive account lockout
$LOCKOUT_T1 = CB_LOCKOUT_TIER_1_SECONDS;
$LOCKOUT_T2 = CB_LOCKOUT_TIER_2_SECONDS;
$LOCKOUT_T3 = CB_LOCKOUT_TIER_3_SECONDS;

// Login OTP expiration
$OTP_EXPIRY_MINS = CB_OTP_EXPIRY_MINUTES;

$ip = $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';

// 1. Check if IP is currently blocked
$ip_stmt = $conn->prepare("SELECT blocked_until FROM ip_blocks WHERE ip_address = ? AND blocked_until > NOW()");
$ip_stmt->bind_param("s", $ip);
$ip_stmt->execute();
$ip_res = $ip_stmt->get_result()->fetch_assoc();
$ip_stmt->close();

if ($ip_res) {
    $errors[] = "Your IP address is temporarily blocked due to too many failed attempts. Try again later.";
} 
// 2. Check IP failure threshold (Protection 5)
else {
    $ip_check = $conn->prepare("
        SELECT COUNT(*) AS fails
        FROM activity_logs
        WHERE event_type IN (
            'LOGIN_FAILED',
            'LOCKOUT_TIER_1',
            'LOCKOUT_TIER_2',
            'LOCKOUT_TIER_3'
        )
        AND ip_address = ?
        AND created_at > NOW() - INTERVAL 10 MINUTE
    "); 
    $ip_check->bind_param("s", $ip);
    $ip_check->execute();
    $fails = $ip_check->get_result()->fetch_assoc()['fails'];
    $ip_check->close();

    if ($fails >= $MAX_IP_FAILS) {
        $block_until = date('Y-m-d H:i:s', strtotime("+$IP_BLOCK_TIME minutes"));
        $block = $conn->prepare("INSERT INTO ip_blocks (ip_address, blocked_until) VALUES (?, ?) ON DUPLICATE KEY UPDATE blocked_until = ?");
        $block->bind_param("sss", $ip, $block_until, $block_until);
        $block->execute();
        $block->close();
        
        logActivity($conn, 'IP_BLOCKED', 'System', null, "IP $ip blocked for $IP_BLOCK_TIME mins.");
        $errors[] = "Your IP address is temporarily blocked due to too many failed attempts.";
    }
}

// 3. Handle Form Submission
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($errors)) {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', 'Login Form');
        die("Security Error: Invalid CSRF token.");
    }

    $user_captcha = is_string($_POST['captcha'] ?? null)
        ? strtolower(trim($_POST['captcha']))
        : '';
    if (!isset($_SESSION['captcha_answer']) || $user_captcha !== $_SESSION['captcha_answer']) {
        $errors[] = "Invalid username or password.";
        logActivity($conn, 'CAPTCHA_FAILED', 'Login');
    }
    unset($_SESSION['captcha_answer']);

    $username = is_string($_POST['username'] ?? null)
        ? trim($_POST['username'])
        : '';
    $password = is_string($_POST['password'] ?? null)
        ? $_POST['password']
        : '';

    if (empty($errors)) {
        $stmt = $conn->prepare("SELECT id, username, password_hash, failed_attempts, lockout_until, is_verified, email FROM users WHERE username = ?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if ($user) {
            // Check if Locked Out
            if ($user['lockout_until'] && strtotime($user['lockout_until']) > time()) {
                $lockout_seconds = max(0, (int)(strtotime($user['lockout_until']) - time()));
                $errors[] = "Account locked. Please wait";
                    $show_forgot = true;
            } else {
                // Verify Password
                if (password_verify($password, $user['password_hash'])) {
                    
                    // Check if Verified (Registration OTP)
                    if ($user['is_verified'] == 0) {
                        $errors[] = "Account not verified. Plxamppease check your email for the registration OTP.";
                    } else {

                        // Count recent incorrect login OTP attempts
                        // across all login sessions for this account
                        $otp_limit_stmt = $conn->prepare("
                            SELECT COUNT(*) AS failures
                            FROM activity_logs
                            WHERE user_id = ?
                              AND event_type = 'OTP_FAILED'
                              AND (
                                  details LIKE 'Wrong or invalid OTP.%'
                                  OR details LIKE 'Wrong OTP entered.%'
                              )
                              AND created_at > NOW() - INTERVAL 15 MINUTE
                        ");

                        $otp_limit_stmt->bind_param(
                            "i",
                            $user['id']
                        );

                        $otp_limit_stmt->execute();

                        $recent_otp_failures = (int)$otp_limit_stmt
                            ->get_result()
                            ->fetch_assoc()['failures'];

                        $otp_limit_stmt->close();

                        if ($recent_otp_failures >= 3) {

                            $errors[] = "Too many incorrect verification codes. Please try again after 15 minutes.";

                        } else {

                            // Generate six-digit OTP
                            $otp_code = str_pad(
                                random_int(0, 999999),
                                6,
                                '0',
                                STR_PAD_LEFT
                            );

                            $otp_hash = password_hash(
                                $otp_code,
                                PASSWORD_DEFAULT
                            );

                            $expires_at = date(
                                'Y-m-d H:i:s',
                                strtotime("+$OTP_EXPIRY_MINS minutes")
                            );

                            // Save login OTP
                            $otp_stmt = $conn->prepare("
                                INSERT INTO otps (
                                    user_id,
                                    otp_hash,
                                    purpose,
                                    expires_at
                                )
                                VALUES (?, ?, 'login', ?)
                            ");

                            $otp_stmt->bind_param(
                                "iss",
                                $user['id'],
                                $otp_hash,
                                $expires_at
                            );

                            $otp_stmt->execute();
                            $otp_stmt->close();

                            if (sendOTPEmail($user['email'], $otp_code, 'login')) {
                                logActivity(
                                    $conn, 'OTP_SENT', $username, $user['id'],
                                    'Login OTP sent.'
                                );

                                // Temporary login session exists only when
                                // Gmail accepted the verification message.
                                $_SESSION['temp_login_id'] = $user['id'];
                                $_SESSION['temp_username'] = $user['username'];
                                $_SESSION['temp_login_time'] = time();
                                $_SESSION['temp_otp_failures'] = 0;

                                header('Location: verify_otp.php');
                                exit;
                            }

                            logActivity(
                                $conn, 'OTP_SEND_FAILED', $username, $user['id'],
                                'Login OTP delivery failed.'
                            );
                            $errors[] = 'Unable to send a verification email. Please try signing in again.';
                        }
                    }
                } else {
                    // WRONG PASSWORD
                    $new_fails = $user['failed_attempts'] + 1;
                    $lock_until = NULL;
                    $event = 'LOGIN_FAILED';

                    if ($new_fails == 3) {
                        $lock_until = date('Y-m-d H:i:s', strtotime("+$LOCKOUT_T1 seconds"));
                        $event = 'LOCKOUT_TIER_1';
                    } elseif ($new_fails == 6) {
                        $lock_until = date('Y-m-d H:i:s', strtotime("+$LOCKOUT_T2 seconds"));
                        $event = 'LOCKOUT_TIER_2';
                    } elseif ($new_fails >= 9) {
                        $lock_until = date('Y-m-d H:i:s', strtotime("+$LOCKOUT_T3 seconds"));
                        $event = 'LOCKOUT_TIER_3';
                        $new_fails = 0; // Reset counter after tier 3
                    }

                    $update = $conn->prepare("UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?");
                    $update->bind_param("isi", $new_fails, $lock_until, $user['id']);
                    $update->execute();
                    $update->close();

                    logActivity($conn, $event, $username, $user['id'], "Failed login attempt.");
                    // Generate a local security notice only when
                    // a new progressive lockout tier is reached.

                    if (in_array(
                        $event,
                        [
                            'LOCKOUT_TIER_1',
                            'LOCKOUT_TIER_2',
                            'LOCKOUT_TIER_3'
                        ],
                        true
                    )) {
                        cbSendLockoutNotification(
                            $conn,
                            (int)$user['id'],
                            (string)$user['username'],
                            (string)$user['email'],
                            $event,
                            'login'
                        );
                    }
                    
                    if ($lock_until) {
                        $lockout_seconds = max(0, (int)(strtotime($lock_until) - time()));
                        $errors[] = "Too many failed attempts. Account locked for";
                        $show_forgot = true;
                    } else {
                        $errors[] = "Invalid username or password.";
                    }
                }
            }
        } else {
            // USERNAME NOT FOUND
            logActivity($conn, 'LOGIN_FAILED', $username, null, "Username not found.");
            $errors[] = "Invalid username or password.";
            // Simulate delay to prevent timing attacks
            usleep(rand(200000, 500000)); 
        }
    }
}

$csrf = generateCSRF();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/login_page.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>
<body class="cb-redesign cb-public cb-page-login">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
    <main class="page-container">
        <section class="branding-section" aria-label="ConsultBook introduction">
      <div class="cb-brandline">
        <span class="cb-brand-mark" aria-hidden="true">CB</span>
        <div><strong>ConsultBook</strong><small>Student Consultation Booking System</small></div>
      </div>
      <div class="cb-login-intro">
        <h1>Consultations,<br>booked without the<br>back-and-forth.</h1>
        <p>Find an open slot with your instructor, confirm in seconds, and keep every session in one place.</p>
        <div class="cb-example-slot" aria-label="Example consultation card">
          <div class="cb-slot-day"><small>MON</small><strong>15</strong></div>
          <div><b>09:00 – 10:00 AM</b><span>Example consultation appointment</span></div>
          <em>Open</em>
        </div>
        <div class="cb-example-slot" aria-label="Example consultation card">
          <div class="cb-slot-day"><small>TUE</small><strong>16</strong></div>
          <div><b>10:00 – 11:00 AM</b><span>Example consultation appointment</span></div>
          <em>Open</em>
        </div>
      </div>
      <p class="cb-login-secure">◇ Secure access for students and faculty · Two-step verification</p>
    </section>

        <section class="form-section">
            <div class="form-container">
                <div class="form-header">
                    <span class="cb-auth-eyebrow">Sign in</span>
                    <h2>Welcome back</h2>
                    <p>Sign in to manage your consultations.</p>
                </div>

                <?php if (!empty($errors)): ?>
                    <div class="form-feedback error cb-login-feedback">
                        <?php foreach ($errors as $e): ?>
                            <div>
                                <?= htmlspecialchars((string)$e, ENT_QUOTES, 'UTF-8') ?>
                                <?php if ($lockout_seconds !== null && in_array($e, [
                                    'Account locked. Please wait',
                                    'Too many failed attempts. Account locked for'
                                ], true)): ?>
                                    <span id="countdown" data-time="<?= (int)$lockout_seconds ?>"><?= (int)$lockout_seconds ?></span> seconds.
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php if (isset($_SESSION['register_success'])): ?>
                    <div class="form-feedback success cb-login-feedback">
                        <?= htmlspecialchars((string)$_SESSION['register_success'], ENT_QUOTES, 'UTF-8'); unset($_SESSION['register_success']); ?>
                    </div>
                <?php endif; ?>

                <form action="login.php" method="POST">
                    <input type="hidden" name="csrf_token" value="<?= $csrf ?>">

                    <div class="form-group">
                        <label>Username<span class="cb-required">*</span></label>
                        <input type="text" name="username" placeholder="Enter your username" autocomplete="username" required value="<?= htmlspecialchars(is_string($_POST['username'] ?? null) ? $_POST['username'] : '', ENT_QUOTES, 'UTF-8') ?>">
                    </div>

                    <div class="form-group">
                        <label>Password<span class="cb-required">*</span></label>
                        <div class="password-wrapper">
                            <input type="password" name="password" id="password" placeholder="Enter your password" autocomplete="current-password" required>
                            <button type="button" class="password-toggle" id="togglePass">Show</button>
                        </div>
                    </div>

                    
                    <div class="form-group">
                        <label>
                            CAPTCHA<span class="cb-required">*</span>
                        </label>
                        <div class="cb-login-captcha-row">
                            <img
                                src="captcha.php"
                                alt="CAPTCHA"
                                id="loginCaptcha"
                                class="cb-login-captcha-image"
                                role="button"
                                tabindex="0"
                                aria-label="Refresh CAPTCHA"
                            >
                            <input
                                type="text"
                                name="captcha"
                                placeholder="Enter 5 chars"
                                required
                                class="cb-login-captcha-input"
                            >
                        </div>
                    </div>

                    <button type="submit" class="primary-button" id="loginBtn">Log In</button>
     
                    <div class="cb-login-links">
                        <?php if ($show_forgot): ?>
                            <a
                                href="forgot_password.php"
                                class="cb-login-forgot"
                            >
                                Forgot Password? Reset Here
                            </a>
                        <?php else: ?>
                            <a
                                href="register.php"
                                class="cb-login-register"
                            >
                                Please register here
                            </a>
                        <?php endif; ?>
                    </div>
                </form>
            </div>
        </section>
    </main>
    <script src="js/login_page.js?v=1" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>