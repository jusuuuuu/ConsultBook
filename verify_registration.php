<?php
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';
require_once __DIR__ . '/php/mailer.php';

$conn = getDB();

$errors = [];
$message = isset($_GET['resent'])
    ? 'A new verification code has been sent to your email.'
    : '';
if (isset($_GET['delivery_failed'])) {
    $errors[] = 'The verification email could not be delivered. Request a new code after the cooldown.';
}

// =============================================
// 1. CHECK PENDING REGISTRATION SESSION
// =============================================

$user_id = filter_var(
    $_SESSION['temp_reg_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if (
    $user_id === false ||
    !isset($_SESSION['temp_reg_email']) ||
    !is_string($_SESSION['temp_reg_email']) ||
    $_SESSION['temp_reg_email'] === ''
) {
    header('Location: register.php');
    exit;
}

$email = $_SESSION['temp_reg_email'];

// =============================================
// 2. HANDLE FORM SUBMISSIONS
// =============================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';

    if (!is_string($token) || !verifyCSRF($token)) {

        http_response_code(403);

        logActivity(
            $conn,
            'CSRF_REJECTED',
            'Registration OTP',
            $user_id,
            'Invalid verification form token.'
        );

        $errors[] = 'Security verification failed. Refresh the page and try again.';

    } else {

        $action = $_POST['action'] ?? '';

        // =====================================
        // 3. RESEND REGISTRATION OTP
        // =====================================

        if ($action === 'resend') {

            try {
                $conn->begin_transaction();

                // Lock account to prevent concurrent
                // resend requests bypassing limits.

                $user_stmt = $conn->prepare(
                    'SELECT email, is_verified
                     FROM users
                     WHERE id = ?
                     FOR UPDATE'
                );

                $user_stmt->bind_param('i', $user_id);
                $user_stmt->execute();

                $user = $user_stmt->get_result()->fetch_assoc();
                $user_stmt->close();

                if (!$user || (int)$user['is_verified'] === 1) {

                    $conn->rollback();

                    unset(
                        $_SESSION['temp_reg_id'],
                        $_SESSION['temp_reg_email']
                    );

                    header('Location: login.php');
                    exit;
                }

                $email = $user['email'];
                $_SESSION['temp_reg_email'] = $email;

                // Check last OTP creation time.

                $last_stmt = $conn->prepare(
                    "SELECT
                        TIMESTAMPDIFF(
                            SECOND,
                            created_at,
                            NOW()
                        ) AS seconds_ago
                     FROM otps
                     WHERE user_id = ?
                       AND purpose = 'register'
                     ORDER BY id DESC
                     LIMIT 1"
                );

                $last_stmt->bind_param('i', $user_id);
                $last_stmt->execute();

                $last_otp = $last_stmt
                    ->get_result()
                    ->fetch_assoc();

                $last_stmt->close();

                $seconds_ago = $last_otp
                    ? max(0, (int)$last_otp['seconds_ago'])
                    : CB_OTP_RESEND_COOLDOWN_SECONDS;

                // Server-side 60-second cooldown.

                if (
                    $seconds_ago <
                    CB_OTP_RESEND_COOLDOWN_SECONDS
                ) {

                    $wait =
                        CB_OTP_RESEND_COOLDOWN_SECONDS
                        - $seconds_ago;

                    $errors[] =
                        "Please wait {$wait} seconds before requesting a new code.";

                    $conn->rollback();

                } else {

                    // Count ONLY actual registration resends.
                    // The original registration OTP is excluded.

                    $resend_window =
                        CB_OTP_RESEND_WINDOW_MINUTES;

                    $log_stmt = $conn->prepare(
                        "SELECT COUNT(*) AS cnt
                         FROM activity_logs
                         WHERE event_type IN ('OTP_SENT', 'OTP_SEND_FAILED')
                           AND user_id = ?
                           AND details IN (
                               'Registration OTP resent.',
                               'Registration OTP resend delivery failed.'
                           )
                           AND created_at >
                               DATE_SUB(
                                   NOW(),
                                   INTERVAL ? MINUTE
                               )"
                    );

                    $log_stmt->bind_param(
                        'ii',
                        $user_id,
                        $resend_window
                    );

                    $log_stmt->execute();

                    $resend_count = (int)$log_stmt
                        ->get_result()
                        ->fetch_assoc()['cnt'];

                    $log_stmt->close();

                    // Enforce three resends per 15 minutes.

                    if ($resend_count >= CB_OTP_MAX_RESENDS) {

                        $errors[] =
                            'You have reached the limit of '
                            . CB_OTP_MAX_RESENDS
                            . ' resends in '
                            . CB_OTP_RESEND_WINDOW_MINUTES
                            . ' minutes. Please try again later.';

                        $conn->rollback();

                    } else {

                        // Generate secure six-digit OTP.

                        $otp_code = str_pad(
                            (string)random_int(0, 999999),
                            6,
                            '0',
                            STR_PAD_LEFT
                        );

                        $otp_hash = password_hash(
                            $otp_code,
                            PASSWORD_DEFAULT
                        );

                        // Four-minute expiration.

                        $expires_at = date(
                            'Y-m-d H:i:s',
                            time() + (
                                CB_OTP_EXPIRY_MINUTES * 60
                            )
                        );

                        // Cancel every previous registration OTP.

                        $del_stmt = $conn->prepare(
                            "DELETE FROM otps
                             WHERE user_id = ?
                               AND purpose = 'register'"
                        );

                        $del_stmt->bind_param('i', $user_id);
                        $del_stmt->execute();
                        $del_stmt->close();

                        // Store only the hashed replacement OTP.

                        $otp_stmt = $conn->prepare(
                            "INSERT INTO otps
                                (
                                    user_id,
                                    otp_hash,
                                    purpose,
                                    expires_at,
                                    attempts
                                )
                             VALUES (?, ?, 'register', ?, 0)"
                        );

                        $otp_stmt->bind_param(
                            'iss',
                            $user_id,
                            $otp_hash,
                            $expires_at
                        );

                        $otp_stmt->execute();
                        $otp_stmt->close();

                        $conn->commit();

                        if (sendOTPEmail($email, $otp_code, 'register')) {
                            logActivity(
                                $conn, 'OTP_SENT', $email, $user_id,
                                'Registration OTP resent.'
                            );
                            header('Location: verify_registration.php?resent=1');
                            exit;
                        }

                        logActivity(
                            $conn, 'OTP_SEND_FAILED', $email, $user_id,
                            'Registration OTP resend delivery failed.'
                        );
                        $errors[] = 'The verification email could not be delivered. Please try again later.';
                    }
                }

            } catch (Throwable $e) {

                try {
                    $conn->rollback();
                } catch (Throwable $ignored) {
                }

                error_log(
                    'Registration OTP resend error: '
                    . $e->getMessage()
                );

                $errors[] =
                    'Unable to resend the code right now. Please try again.';
            }
        }

        // =====================================
        // 4. VERIFY REGISTRATION OTP
        // =====================================

        elseif ($action === 'verify') {

            $otp_input = $_POST['otp'] ?? '';

            $otp_input = is_string($otp_input)
                ? trim($otp_input)
                : '';

            try {

                $conn->begin_transaction();

                // Lock account while verifying OTP.

                $user_stmt = $conn->prepare(
                    'SELECT email, is_verified
                     FROM users
                     WHERE id = ?
                     FOR UPDATE'
                );

                $user_stmt->bind_param('i', $user_id);
                $user_stmt->execute();

                $user = $user_stmt->get_result()->fetch_assoc();
                $user_stmt->close();

                if (!$user || (int)$user['is_verified'] === 1) {

                    $conn->rollback();

                    unset(
                        $_SESSION['temp_reg_id'],
                        $_SESSION['temp_reg_email']
                    );

                    header('Location: login.php');
                    exit;
                }

                $email = $user['email'];

                // Get latest registration OTP.

                $otp_stmt = $conn->prepare(
                    "SELECT
                        id,
                        otp_hash,
                        expires_at,
                        attempts
                     FROM otps
                     WHERE user_id = ?
                       AND purpose = 'register'
                     ORDER BY id DESC
                     LIMIT 1
                     FOR UPDATE"
                );

                $otp_stmt->bind_param('i', $user_id);
                $otp_stmt->execute();

                $otp_row = $otp_stmt
                    ->get_result()
                    ->fetch_assoc();

                $otp_stmt->close();

                if (!$otp_row) {

                    $errors[] =
                        'No active verification code was found. Request a new code.';

                    $conn->rollback();

                } elseif (
                    strtotime($otp_row['expires_at']) <= time()
                ) {

                    $errors[] =
                        'This verification code has expired. Request a new code.';

                    $conn->rollback();

                    logActivity(
                        $conn,
                        'OTP_FAILED',
                        $email,
                        $user_id,
                        'Expired registration OTP entered.'
                    );

                } elseif (
                    (int)$otp_row['attempts'] >=
                    CB_OTP_MAX_ATTEMPTS
                ) {

                    $errors[] =
                        'This code has been cancelled after three incorrect attempts. Request a new code.';

                    $conn->rollback();

                } elseif (
                    !preg_match('/^[0-9]{6}$/D', $otp_input) ||
                    !password_verify(
                        $otp_input,
                        $otp_row['otp_hash']
                    )
                ) {

                    // Incorrect OTP:
                    // Increment the stored attempt counter.

                    $new_attempts =
                        (int)$otp_row['attempts'] + 1;

                    $otp_id = (int)$otp_row['id'];

                    $update_stmt = $conn->prepare(
                        'UPDATE otps
                         SET attempts = ?
                         WHERE id = ?'
                    );

                    $update_stmt->bind_param(
                        'ii',
                        $new_attempts,
                        $otp_id
                    );

                    $update_stmt->execute();
                    $update_stmt->close();

                    logActivity(
                        $conn,
                        'OTP_FAILED',
                        $email,
                        $user_id,
                        'Wrong registration OTP. Attempt '
                            . $new_attempts
                            . ' of '
                            . CB_OTP_MAX_ATTEMPTS
                            . '.'
                    );

                    $conn->commit();

                    if (
                        $new_attempts >=
                        CB_OTP_MAX_ATTEMPTS
                    ) {

                        $errors[] =
                            'Three incorrect attempts have cancelled this code. Request a new one.';

                    } else {

                        $left =
                            CB_OTP_MAX_ATTEMPTS
                            - $new_attempts;

                        $errors[] =
                            "Incorrect verification code. {$left} attempt(s) remaining.";
                    }

                } else {

                    // Correct, unexpired, unused OTP.

                    $update_stmt = $conn->prepare(
                        'UPDATE users
                         SET is_verified = 1
                         WHERE id = ?
                           AND is_verified = 0'
                    );

                    $update_stmt->bind_param('i', $user_id);
                    $update_stmt->execute();
                    $update_stmt->close();

                    // Delete the used OTP.

                    $del_stmt = $conn->prepare(
                        "DELETE FROM otps
                         WHERE user_id = ?
                           AND purpose = 'register'"
                    );

                    $del_stmt->bind_param('i', $user_id);
                    $del_stmt->execute();
                    $del_stmt->close();

                    logActivity(
                        $conn,
                        'ACCOUNT_VERIFIED',
                        $email,
                        $user_id,
                        'Account verified via OTP.'
                    );

                    $conn->commit();

                    // Clear pending registration session.

                    unset(
                        $_SESSION['temp_reg_id'],
                        $_SESSION['temp_reg_email']
                    );

                    $_SESSION['register_success'] =
                        'Account verified! You can now log in.';

                    header('Location: login.php');
                    exit;
                }

            } catch (Throwable $e) {

                try {
                    $conn->rollback();
                } catch (Throwable $ignored) {
                }

                error_log(
                    'Registration OTP verification error: '
                    . $e->getMessage()
                );

                $errors[] =
                    'Unable to verify the code right now. Please try again.';
            }

        } else {

            $errors[] =
                'Unknown action. Please use the verification form.';
        }
    }
}

// =============================================
// 5. CALCULATE RESEND COOLDOWN
// =============================================

$last_stmt = $conn->prepare(
    "SELECT
        TIMESTAMPDIFF(
            SECOND,
            created_at,
            NOW()
        ) AS seconds_ago
     FROM otps
     WHERE user_id = ?
       AND purpose = 'register'
     ORDER BY id DESC
     LIMIT 1"
);

$last_stmt->bind_param('i', $user_id);
$last_stmt->execute();

$last_otp = $last_stmt
    ->get_result()
    ->fetch_assoc();

$last_stmt->close();

$cooldown = 0;

if ($last_otp) {

    $seconds_ago = max(
        0,
        (int)$last_otp['seconds_ago']
    );

    $cooldown = max(
        0,
        CB_OTP_RESEND_COOLDOWN_SECONDS
            - $seconds_ago
    );
}

// Generate CSRF token.

$csrf = generateCSRF();

?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>Verify Account | ConsultBook</title>

    <link rel="stylesheet" href="css/style.css">
    <link rel="stylesheet" href="css/registration_verification.css?v=1">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>

<body class="cb-redesign cb-public cb-page-otp">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
  <div class="cb-public-identity"><span class="cb-brand-mark" aria-hidden="true">CB</span><span>ConsultBook</span></div>
    <main class="page-container">

        <section class="form-section cb-registration-verify-section">

            <div class="form-container cb-registration-verify-card">

                <div class="form-header">

                    <h2>Verify Your Account</h2>

                    <p>
                        Enter the 6-digit code for

                        <strong>
                            <?= htmlspecialchars(
                                $email,
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>
                        </strong>.
                    </p>

                    <p>
                        This code expires after
                        <?= (int)CB_OTP_EXPIRY_MINUTES ?>
                        minutes.
                    </p>

                </div>

                <?php if (!empty($errors)): ?>

                    <div
                        class="form-feedback error cb-registration-verify-feedback"
                        role="alert"
                    >

                        <?php foreach ($errors as $error): ?>

                            <div>
                                <?= htmlspecialchars(
                                    $error,
                                    ENT_QUOTES,
                                    'UTF-8'
                                ) ?>
                            </div>

                        <?php endforeach; ?>

                    </div>

                <?php endif; ?>

                <?php if ($message): ?>

                    <div
                        class="form-feedback success cb-registration-verify-feedback"
                    >

                        <?= htmlspecialchars(
                            $message,
                            ENT_QUOTES,
                            'UTF-8'
                        ) ?>

                    </div>

                <?php endif; ?>

                <!-- VERIFY OTP FORM -->

                <form
                    action="verify_registration.php"
                    method="POST"
                >

                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?= htmlspecialchars(
                            $csrf,
                            ENT_QUOTES,
                            'UTF-8'
                        ) ?>"
                    >

                    <input
                        type="hidden"
                        name="action"
                        value="verify"
                    >

                    <div class="form-group">

                        <label for="registration-otp">
                            6-Digit Code<span class="cb-required">*</span>
                        </label>

                        <input
                            id="registration-otp"
                            type="text"
                            name="otp"
                            minlength="6"
                            maxlength="6"
                            pattern="[0-9]{6}"
                            inputmode="numeric"
                            autocomplete="one-time-code"
                            required
                            class="cb-registration-verify-code"                         placeholder="Enter the 6-digit code">

                    </div>

                    <button
                        type="submit"
                        class="primary-button"
                    >
                        Verify Account
                    </button>

                </form>

                <!-- RESEND OTP FORM -->

                <div class="cb-registration-verify-resend">

                    <form
                        action="verify_registration.php"
                        method="POST"
                        id="resendForm"
                    >

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= htmlspecialchars(
                                $csrf,
                                ENT_QUOTES,
                                'UTF-8'
                            ) ?>"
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
                                ? 'Resend in ' . (int)$cooldown . 's'
                                : 'Resend OTP'
                            ?>
                        </button>

                    </form>

                </div>

            </div>

        </section>

    </main>

    <!-- RESEND COUNTDOWN -->
    <script src="js/registration_verification.js?v=1" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>
