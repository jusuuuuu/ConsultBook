
<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';

require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';
require_once __DIR__ . '/php/mailer.php';

$conn = getDB();
$errors = [];
$message = '';

$MAX_OTP_FAILURES = CB_OTP_MAX_ATTEMPTS;

// Validate temporary login session
$raw_user_id = $_SESSION['temp_login_id'] ?? null;
$temp_username = $_SESSION['temp_username'] ?? null;
$temp_login_time = $_SESSION['temp_login_time'] ?? null;
$temp_otp_failures = $_SESSION['temp_otp_failures'] ?? null;

$user_id = filter_var($raw_user_id, FILTER_VALIDATE_INT);
$now = time();

$invalid_session = (
    $user_id === false ||
    $user_id === null ||
    $user_id <= 0 ||
    !is_string($temp_username) ||
    trim($temp_username) === '' ||
    !is_int($temp_login_time) ||
    $temp_login_time > $now ||
    ($now - $temp_login_time) > CB_PENDING_LOGIN_TIMEOUT_SECONDS ||
    !is_int($temp_otp_failures) ||
    $temp_otp_failures < 0 ||
    $temp_otp_failures > $MAX_OTP_FAILURES
);

if ($invalid_session) {
    unset(
        $_SESSION['temp_login_id'],
        $_SESSION['temp_username'],
        $_SESSION['temp_login_time'],
        $_SESSION['temp_otp_failures']
    );

    header('Location: login.php');
    exit;
}


// Count login OTP failures recorded for this account
// within the last 15 minutes, including other sessions
$account_limit_stmt = $conn->prepare("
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

$account_limit_stmt->bind_param("i", $user_id);
$account_limit_stmt->execute();

$recent_login_otp_failures = (int)$account_limit_stmt
    ->get_result()
    ->fetch_assoc()['failures'];

$account_limit_stmt->close();

// Lock verification and resend if either limit is reached
$otp_locked = (
    $_SESSION['temp_otp_failures'] >= $MAX_OTP_FAILURES ||
    $recent_login_otp_failures >= $MAX_OTP_FAILURES
);


// --------------------------------------------------
// Handle Resend OTP
// --------------------------------------------------

if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    ($_POST['action'] ?? '') === 'resend'
) {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', $temp_username, $user_id, 'Invalid login OTP CSRF token.');
        http_response_code(403);
        exit('CSRF Error');
    }

    if ($otp_locked) {
        $errors[] = "Too many failed OTP attempts. Please sign in again.";
    } else {

        // Check 60-second cooldown
        $last_otp_stmt = $conn->prepare("
            SELECT TIMESTAMPDIFF(
                SECOND,
                created_at,
                NOW()
            ) AS seconds_ago
            FROM otps
            WHERE user_id = ?
              AND purpose = 'login'
            ORDER BY id DESC
            LIMIT 1
        ");

        $last_otp_stmt->bind_param("i", $user_id);
        $last_otp_stmt->execute();

        $last_otp = $last_otp_stmt
            ->get_result()
            ->fetch_assoc();

        $last_otp_stmt->close();

        $time_since_last = $last_otp
            ? (int)$last_otp['seconds_ago']
            : 999;

        if ($time_since_last < CB_OTP_RESEND_COOLDOWN_SECONDS) {

            $remaining = CB_OTP_RESEND_COOLDOWN_SECONDS
                - max(0, $time_since_last);

            $errors[] = "Please wait {$remaining} seconds before requesting a new code.";

        } else {

            // Count only resends within 15 minutes
            $log_stmt = $conn->prepare("
                SELECT COUNT(*) AS cnt
                FROM activity_logs
                WHERE event_type IN ('OTP_SENT', 'OTP_SEND_FAILED')
                AND user_id = ?
                AND details IN ('Login OTP resent.', 'Login OTP resend delivery failed.')
                AND created_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)
            ");

            $resend_window = CB_OTP_RESEND_WINDOW_MINUTES;

            $log_stmt->bind_param(
                "ii",
                $user_id,
                $resend_window
            );
            $log_stmt->execute();

            $resend_count = (int)$log_stmt
                ->get_result()
                ->fetch_assoc()['cnt'];

            $log_stmt->close();

            if ($resend_count >= CB_OTP_MAX_RESENDS) {

                $errors[] = "Maximum resend attempts reached (3 per 15 minutes). Please try again later.";

            } else {

                // Generate a new six-digit OTP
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
                    time() + (CB_OTP_EXPIRY_MINUTES * 60)
                );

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
                    $user_id,
                    $otp_hash,
                    $expires_at
                );

                $otp_stmt->execute();
                $otp_stmt->close();

                // Retrieve user email
                $email_stmt = $conn->prepare("
                    SELECT email
                    FROM users
                    WHERE id = ?
                ");

                $email_stmt->bind_param("i", $user_id);
                $email_stmt->execute();

                $email_row = $email_stmt
                    ->get_result()
                    ->fetch_assoc();

                $email_stmt->close();

                if ($email_row) {

                    if (sendOTPEmail($email_row['email'], $otp_code, 'login')) {
                        logActivity(
                            $conn, 'OTP_SENT', $temp_username, $user_id,
                            'Login OTP resent.'
                        );

                        // Preserve the existing failure counter on resend.
                        $_SESSION['temp_login_time'] = time();
                        header('Location: verify_otp.php?resent=1');
                        exit;
                    }

                    logActivity(
                        $conn, 'OTP_SEND_FAILED', $temp_username, $user_id,
                        'Login OTP resend delivery failed.'
                    );
                    $errors[] = 'The new login code could not be emailed. Please try again later.';
                }

                $errors[] = "Unable to retrieve account information.";
            }
        }
    }
}

if (isset($_GET['resent']) && !$otp_locked) {
    $message = "A new OTP has been sent to your email.";
}

// --------------------------------------------------
// Handle OTP Verification
// --------------------------------------------------

if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    ($_POST['action'] ?? '') === 'verify'
) {
    if (!verifyCSRF($_POST['csrf_token'] ?? '')) {
        logActivity($conn, 'CSRF_REJECTED', $temp_username, $user_id, 'Invalid login OTP CSRF token.');
        http_response_code(403);
        exit('CSRF Error');
    }

    // Accept only a string containing exactly 6 digits
    $raw_otp = $_POST['otp'] ?? '';

    $otp_input = is_string($raw_otp)
        ? trim($raw_otp)
        : '';

    $valid_format = (
        preg_match('/^[0-9]{6}$/D', $otp_input) === 1
    );

    if ($otp_locked) {

        $errors[] = "Too many failed OTP attempts. Please sign in again.";

    } else {

        // Retrieve latest login OTP
        $stmt = $conn->prepare("
            SELECT
                id,
                otp_hash,
                expires_at,
                attempts
            FROM otps
            WHERE user_id = ?
              AND purpose = 'login'
            ORDER BY id DESC
            LIMIT 1
        ");

        $stmt->bind_param("i", $user_id);
        $stmt->execute();

        $otp_row = $stmt
            ->get_result()
            ->fetch_assoc();

        $stmt->close();

        if (!$otp_row) {

            $errors[] = "No active OTP found. Please log in again.";

        } elseif (
            strtotime($otp_row['expires_at']) <= time()
        ) {

            $errors[] = "OTP has expired. Please request a new one or log in again.";

        } elseif ((int)$otp_row['attempts'] >= CB_OTP_MAX_ATTEMPTS) {

            $errors[] = "This OTP has reached its attempt limit. Please sign in again.";

        } elseif (
            $valid_format &&
            password_verify($otp_input, $otp_row['otp_hash'])
        ) {

            // Successful OTP verification

            $u_stmt = $conn->prepare("
                SELECT
                    username,
                    is_admin,
                    role,
                    (
                        lockout_until IS NOT NULL
                        AND lockout_until > NOW()
                    ) AS is_locked
                FROM users
                WHERE id = ?
            ");

            $u_stmt->bind_param("i", $user_id);
            $u_stmt->execute();

            $u = $u_stmt
                ->get_result()
                ->fetch_assoc();

            $u_stmt->close();

            if (!$u) {
                $errors[] = "Account not found. Please sign in again.";
            } elseif ((int)$u['is_locked'] === 1) {
                $errors[] = "This account is temporarily locked. Wait for the lockout to end and sign in again.";
            } else {

                // The password and login OTP are both correct.
                // Reset the shared failure counter only now.

                $reset = $conn->prepare("
                    UPDATE users
                    SET failed_attempts = 0,
                        lockout_until = NULL
                    WHERE id = ?
                ");

                $reset->bind_param("i", $user_id);
                $reset->execute();
                $reset->close();

                // Delete login OTP records
                $del = $conn->prepare("
                    DELETE FROM otps
                    WHERE user_id = ?
                      AND purpose = 'login'
                ");

                $del->bind_param("i", $user_id);
                $del->execute();
                $del->close();

                session_regenerate_id(true);

                $_SESSION['user_id'] = $user_id;
                $_SESSION['username'] = $u['username'];
                $_SESSION['is_admin'] = $u['is_admin'];
                $_SESSION['role'] = $u['role'];
                $_SESSION['last_activity'] = time();

                // Clear all pending-login information
                unset(
                    $_SESSION['temp_login_id'],
                    $_SESSION['temp_username'],
                    $_SESSION['temp_login_time'],
                    $_SESSION['temp_otp_failures']
                );

                logActivity(
                    $conn,
                    'LOGIN_SUCCESS',
                    $u['username'],
                    $user_id,
                    "Session created."
                );

                header('Location: dashboard.php');
                exit;
            }

        } else {

            // Count both incorrect codes and invalid formats
            $att = (int)$otp_row['attempts'] + 1;

            $upd = $conn->prepare("
                UPDATE otps
                SET attempts = ?
                WHERE id = ?
            ");

            $upd->bind_param(
                "ii",
                $att,
                $otp_row['id']
            );

            $upd->execute();
            $upd->close();

            // Count failures across OTP resends
            $_SESSION['temp_otp_failures']++;

            // Account for the failure just recorded in the database
            $recent_login_otp_failures++;

            // Apply both the session and account-wide limits
            $otp_locked = (
                $_SESSION['temp_otp_failures'] >= $MAX_OTP_FAILURES ||
                $recent_login_otp_failures >= $MAX_OTP_FAILURES
            );

            logActivity(
                $conn,
                'OTP_FAILED',
                $temp_username,
                $user_id,
                "Wrong or invalid OTP. Failed attempt " .
                $_SESSION['temp_otp_failures'] .
                " of 3."
            );

            if ($otp_locked) {

                $errors[] = "Too many failed OTP attempts. Please sign in again.";

            } elseif (!$valid_format) {

                $errors[] = "Please enter exactly six numerical digits.";

            } else {

                $errors[] = "Invalid OTP.";
            }
        }
    }
}

// --------------------------------------------------
// Generate CSRF token and calculate resend cooldown
// --------------------------------------------------

$csrf = generateCSRF();

$last_otp_stmt = $conn->prepare("
    SELECT TIMESTAMPDIFF(
        SECOND,
        created_at,
        NOW()
    ) AS seconds_ago
    FROM otps
    WHERE user_id = ?
      AND purpose = 'login'
    ORDER BY id DESC
    LIMIT 1
");

$last_otp_stmt->bind_param("i", $user_id);
$last_otp_stmt->execute();

$last_otp = $last_otp_stmt
    ->get_result()
    ->fetch_assoc();

$last_otp_stmt->close();

$cooldown = 0;

if (
    $last_otp &&
    (int)$last_otp['seconds_ago'] < CB_OTP_RESEND_COOLDOWN_SECONDS
) {
    $cooldown = CB_OTP_RESEND_COOLDOWN_SECONDS - max(
        0,
        (int)$last_otp['seconds_ago']
    );
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verify OTP | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css">
    <link rel="stylesheet" href="css/verify_otp_page.css?v=1">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>
<body class="cb-redesign cb-public cb-page-otp">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
  <div class="cb-public-identity"><span class="cb-brand-mark" aria-hidden="true">CB</span><span>ConsultBook</span></div>
    <main class="page-container">
        <section class="form-section cb-otp-form-section">
            <div class="form-container cb-otp-card">

                <div class="form-header">
                    <h2>Two-Step Verification</h2>
                    <p>We sent a 6-digit code to your email.</p>
                </div>

                <?php if (!empty($errors)): ?>
                    <div class="form-feedback error cb-otp-feedback">
                        <?php foreach ($errors as $e): ?>
                            <div><?= htmlspecialchars($e, ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php if ($message): ?>
                    <div class="form-feedback success cb-otp-feedback">
                        <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

                <?php if ($otp_locked): ?>

                    <p class="form-footer">
                        OTP verification has been locked for
                        this login attempt.
                    </p>

                    <a
                        href="login.php"
                        class="primary-button cb-otp-return-login"
                    >
                        Return to Login
                    </a>

                <?php else: ?>

                    <form action="verify_otp.php" method="POST">

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= htmlspecialchars($csrf) ?>"
                        >

                        <input
                            type="hidden"
                            name="action"
                            value="verify"
                        >

                        <div class="form-group">
                            <label>6-Digit Code*</label>

                            <input
                                type="text"
                                name="otp"
                                maxlength="6"
                                inputmode="numeric"
                                pattern="[0-9]{6}"
                                autocomplete="one-time-code"
                                required
                                class="cb-otp-code"
                             placeholder="Enter the 6-digit code">
                        </div>

                        <button
                            type="submit"
                            class="primary-button"
                        >
                            Verify Code
                        </button>
                    </form>

                    <div
                        class="cb-otp-resend-section"
                    >
                        <form
                            action="verify_otp.php"
                            method="POST"
                            id="resendForm"
                        >
                            <input
                                type="hidden"
                                name="csrf_token"
                                value="<?= htmlspecialchars($csrf) ?>"
                            >

                            <input
                                type="hidden"
                                name="action"
                                value="resend"
                            >
             
                            <button
                                type="submit"
                                id="resendBtn"
                                data-cooldown="<?= (int)$cooldown ?>"
                                class="btn btn-secondary"
                                <?= $cooldown > 0 ? 'disabled' : '' ?>
                            >
                                <?= $cooldown > 0
                                    ? "Resend in {$cooldown}s"
                                    : "Resend OTP"
                                ?>
                            </button>

                        </form>

                        <p class="form-footer cb-otp-back-text">

                            <a
                                href="login.php"
                                class="cb-otp-cancel-link"
                            >
                                Cancel and go back
                            </a>
                        </p>
                    </div>

                <?php endif; ?>

            </div>
        </section>
    </main>
    <script src="js/verify_otp_page.js?v=1" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>
