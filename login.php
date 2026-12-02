<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/security_notifications.php';

require_once 'php/db.php';
require_once 'php/functions.php';
require_once 'php/mailer.php';

$conn = getDB();
$errors = [];
$show_forgot = ($_SESSION['cb_login_form_failures'] ?? 0) >= CB_FORGOT_LINK_FAILURES;
$lockout_seconds = null;
$remaining_attempts = null; // Only for a registered account after an incorrect password.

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
                    unset($_SESSION['cb_login_form_failures']);
                    $show_forgot = false;
                    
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
                    $_SESSION['cb_login_form_failures'] =
                        (int)($_SESSION['cb_login_form_failures'] ?? 0) + 1;
                    $show_forgot = $_SESSION['cb_login_form_failures'] >= CB_FORGOT_LINK_FAILURES;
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
                        // The stored counter is authoritative (including recovery failures).
                        // Each lockout tier follows three failed credential attempts.
                        $remaining_attempts = 3 - ($new_fails % 3);
                        $errors[] = "Invalid username or password.";
                    }
                }
            }
        } else {
            // USERNAME NOT FOUND
            $_SESSION['cb_login_form_failures'] =
                (int)($_SESSION['cb_login_form_failures'] ?? 0) + 1;
            $show_forgot = $_SESSION['cb_login_form_failures'] >= CB_FORGOT_LINK_FAILURES;
            logActivity($conn, 'LOGIN_FAILED', $username, null, "Username not found.");
            $errors[] = "Invalid username or password.";
            // Simulate delay to prevent timing attacks
            usleep(rand(200000, 500000)); 
        }
    }
}

// Redirect failed login submissions to a fresh GET page. In particular,
// returning from Forgot Password must not revisit a POST in browser history.
// Only messages, countdown data and username are saved; never the password.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $_SESSION['cb_login_feedback'] = [
        'errors' => $errors,
        'remaining_attempts' => $remaining_attempts,
        'lockout_deadline' => $lockout_seconds === null ? null : time() + $lockout_seconds,
        'username' => $username ?? ''
    ];
    header('Location: login.php', true, 303);
    exit;
}

$login_username_value = '';
$login_feedback = $_SESSION['cb_login_feedback'] ?? null;
unset($_SESSION['cb_login_feedback']);
if (is_array($login_feedback)) {
    foreach (($login_feedback['errors'] ?? []) as $message) {
        if (is_string($message) && !in_array($message, $errors, true)) {
            $errors[] = $message;
        }
    }
    if (is_int($login_feedback['remaining_attempts'] ?? null)) {
        $remaining_attempts = $login_feedback['remaining_attempts'];
    }
    if (is_int($login_feedback['lockout_deadline'] ?? null)) {
        $lockout_seconds = max(0, $login_feedback['lockout_deadline'] - time());
    }
    if (is_string($login_feedback['username'] ?? null)) {
        $login_username_value = $login_feedback['username'];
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
    <link rel="stylesheet" href="css/redesign.css?v=1">
    <link rel="stylesheet" href="css/login_page.css?v=2">
</head>
<body class="cb-redesign cb-public cb-page-login">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
    <main class="page-container cb-login-main">
        <aside class="cb-login-rail" aria-label="ConsultBook introduction">
            <div class="cb-brandline">
                <span class="cb-brand-mark" aria-hidden="true">CB</span>
                <div><strong>ConsultBook</strong><small>Student Consultation Booking System</small></div>
            </div>

            <div class="cb-login-rail-content">
                <span class="cb-login-kicker">WELCOME TO YOUR CAMPUS HUB</span>
                <h1>Make room for <em>great conversations.</em></h1>
                <p>One secure space to connect with your instructor, find the right time, and stay on top of every consultation.</p>

                <div class="cb-login-feature" aria-label="How ConsultBook works">
                    <div class="cb-login-feature-icon" aria-hidden="true">01</div>
                    <div><strong>Find a time</strong><span>Discover consultation availability.</span></div>
                </div>
                <div class="cb-login-feature">
                    <div class="cb-login-feature-icon" aria-hidden="true">02</div>
                    <div><strong>Book with confidence</strong><span>See your appointments in one place.</span></div>
                </div>
                <div class="cb-login-feature">
                    <div class="cb-login-feature-icon" aria-hidden="true">03</div>
                    <div><strong>Stay connected</strong><span>Keep your academic conversations organized.</span></div>
                </div>
            </div>

            <div class="cb-login-rail-bottom">
                <span class="cb-login-sparkle" aria-hidden="true">✦</span>
                <div><strong>Secure by design</strong><span>Protected sign-in and email verification.</span></div>
            </div>
        </aside>

        <section class="form-section cb-login-form-section" aria-labelledby="cb-login-title">
            <div class="form-container cb-login-card">
                <div class="cb-login-card-top">
                    <span class="cb-auth-eyebrow">YOUR ACCOUNT, YOUR SPACE</span>
                    <span class="cb-login-card-badge">SECURE SIGN IN</span>
                </div>
                <div class="form-header cb-login-heading">
                    <h2 id="cb-login-title">Welcome back<span class="cb-login-period">.</span></h2>
                    <p>Enter your credentials to continue to ConsultBook.</p>
                </div>

                <?php if (!empty($errors)): ?>
                    <div class="form-feedback error cb-login-feedback" role="alert">
                        <?php foreach ($errors as $e): ?>
                            <div>
                                <?= htmlspecialchars((string)$e, ENT_QUOTES, 'UTF-8') ?>
                                <?php if ($remaining_attempts !== null && $e === 'Invalid username or password.'): ?>
                                    <strong><?= (int)$remaining_attempts ?> <?= $remaining_attempts === 1 ? 'attempt' : 'attempts' ?> remaining before the next account lockout.</strong>
                                <?php endif; ?>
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
                    <div class="form-feedback success cb-login-feedback" role="status">
                        <?= htmlspecialchars((string)$_SESSION['register_success'], ENT_QUOTES, 'UTF-8'); unset($_SESSION['register_success']); ?>
                    </div>
                <?php endif; ?>

                <form action="login.php" method="POST" class="cb-login-form">
                    <input type="hidden" name="csrf_token" value="<?= $csrf ?>">
                    <div class="form-group">
                        <label for="login-username">Username<span class="cb-required">*</span></label>
                        <input type="text" id="login-username" name="username" placeholder="Enter your username" autocomplete="username" required value="<?= htmlspecialchars($login_username_value, ENT_QUOTES, 'UTF-8') ?>">
                    </div>
                    <div class="form-group">
                        <label for="password">Password<span class="cb-required">*</span></label>
                        <div class="password-wrapper">
                            <input type="password" name="password" id="password" placeholder="Enter your password" autocomplete="current-password" required>
                            <button type="button" class="password-toggle" id="togglePass" aria-label="Show password">Show</button>
                        </div>
                    </div>
                    <div class="form-group cb-login-captcha-group">
                        <div class="cb-login-captcha-label">
                            <label for="login-captcha">Security verification<span class="cb-required">*</span></label>
                            <span>Click the image to refresh</span>
                        </div>
                        <div class="cb-login-captcha-row">
                            <img src="captcha.php" alt="CAPTCHA challenge" id="loginCaptcha"
                                class="cb-login-captcha-image" role="button" tabindex="0" aria-label="Refresh CAPTCHA">
                            <input type="text" id="login-captcha" name="captcha" placeholder="Enter 5 characters" required maxlength="5" class="cb-login-captcha-input" autocomplete="off">
                        </div>
                    </div>

                    <button type="submit" class="primary-button cb-login-submit" id="loginBtn">Log in securely <span aria-hidden="true">→</span></button>

                    <div class="cb-login-links">
                        <?php if ($show_forgot): ?>
                            <a href="forgot_password.php" class="cb-login-forgot">Forgot Password? Reset Here</a>
                        <?php endif; ?>
                        <a href="register.php" class="cb-login-register">New to ConsultBook? <strong>Create an account</strong></a>
                    </div>
                </form>
                <p class="cb-login-privacy-note"><span aria-hidden="true">◇</span> Your account is protected by email verification.</p>
            </div>
        </section>
    </main>
    <script src="js/login_page.js?v=1" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>