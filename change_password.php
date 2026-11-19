<?php
// ConsultBook - Phase 3, Step 2B.6A
// Password update after successful reset OTP verification.

require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';
require_once __DIR__ . '/php/security_notifications.php';

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

$now = time();
$user_id = filter_var(
    $_SESSION['reset_user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);
$verified_at = $_SESSION['reset_verified_at'] ?? null;

// An OTP-verified reset grants access only for a limited time.
$valid_reset = (
    ($_SESSION['reset_step'] ?? null) === 3 &&
    $user_id !== false &&
    is_int($verified_at) &&
    $verified_at <= $now &&
    ($now - $verified_at) < CB_RESET_AUTHORIZATION_SECONDS
);

if (!$valid_reset) {
    unset(
        $_SESSION['reset_user_id'],
        $_SESSION['reset_step'],
        $_SESSION['reset_verified_at']
    );
    header('Location: forgot_password.php');
    exit;
}

$conn = getDB();
$password_error = '';
$repassword_error = '';
$form_error = '';

// Shared rules for the live strength meter and server-side enforcement.
function cbPasswordStrength(string $value): string
{
    $classes = 0;
    $classes += (int)(bool)preg_match('/[a-z]/', $value);
    $classes += (int)(bool)preg_match('/[A-Z]/', $value);
    $classes += (int)(bool)preg_match('/[0-9]/', $value);
    $classes += (int)(bool)preg_match('/[^A-Za-z0-9]/', $value);

    if (strlen($value) < CB_PASSWORD_MIN_LENGTH || $classes < 3) {
        return 'Weak';
    }
    if (strlen($value) >= 12 && $classes === 4) {
        return 'Strong';
    }
    return 'Medium';
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $submitted_token = $_POST['csrf_token'] ?? null;

    if (!is_string($submitted_token) || !verifyCSRF($submitted_token)) {
        http_response_code(403);
        $form_error = 'Security verification failed. Refresh the page and try again.';
        logActivity(
            $conn,
            'CSRF_REJECTED',
            'Change Password',
            $user_id,
            'Invalid password-change CSRF token.'
        );
    } else {
        $password = $_POST['password'] ?? null;
        $repassword = $_POST['repassword'] ?? null;

        if (!is_string($password)) {
            $password_error = 'Enter a valid password.';
        } elseif (
            strlen($password) < CB_PASSWORD_MIN_LENGTH ||
            strlen($password) > CB_PASSWORD_MAX_LENGTH
        ) {
            $password_error = 'Password must be between '
                . CB_PASSWORD_MIN_LENGTH . ' and '
                . CB_PASSWORD_MAX_LENGTH . ' characters.';
        } elseif (cbPasswordStrength($password) === 'Weak') {
            $password_error = 'Password is too weak. Include at least three of: '
                . 'lowercase letters, uppercase letters, numbers, and symbols.';
        }

        if (!is_string($repassword) || $password !== $repassword) {
            $repassword_error = 'Mismatch Password.';
        }

        if ($password_error === '' && $repassword_error === '') {
            try {
                $conn->begin_transaction();

                // Serializes password changes for this account.
                $user_stmt = $conn->prepare(
                    'SELECT username, email, password_hash
                     FROM users WHERE id = ? AND is_verified = 1
                     FOR UPDATE'
                );
                $user_stmt->bind_param('i', $user_id);
                $user_stmt->execute();
                $user = $user_stmt->get_result()->fetch_assoc();
                $user_stmt->close();

                if (!$user) {
                    throw new RuntimeException('Recovery account not available.');
                }

                // Never allow the current password to be reused.
                $reused = password_verify($password, $user['password_hash']);

                // Also reject any of the latest three password hashes.
                $history_stmt = $conn->prepare(
                    'SELECT password_hash FROM password_history
                     WHERE user_id = ? ORDER BY id DESC LIMIT 3'
                );
                $history_stmt->bind_param('i', $user_id);
                $history_stmt->execute();
                $history = $history_stmt->get_result();
                while ($row = $history->fetch_assoc()) {
                    if (password_verify($password, $row['password_hash'])) {
                        $reused = true;
                    }
                }
                $history_stmt->close();

                if ($reused) {
                    $conn->rollback();
                    $password_error = 'You cannot reuse a recent password.';
                } else {
                    $new_hash = password_hash($password, PASSWORD_DEFAULT);

                    $update = $conn->prepare(
                        'UPDATE users SET password_hash = ? WHERE id = ?'
                    );
                    $update->bind_param('si', $new_hash, $user_id);
                    $update->execute();
                    $update->close();

                    $insert = $conn->prepare(
                        'INSERT INTO password_history (user_id, password_hash)
                         VALUES (?, ?)'
                    );
                    $insert->bind_param('is', $user_id, $new_hash);
                    $insert->execute();
                    $insert->close();

                    logActivity(
                        $conn,
                        'PASSWORD_CHANGED',
                        $user['username'],
                        $user_id,
                        'Password reset via Forgot Password flow.'
                    );

                    // Commit password + history + activity log together.
                    $conn->commit();

                    // Sending happens AFTER commit. A mail failure must
                    // never undo a successfully changed password.
                    $notificationSent = cbSendPasswordChangeNotification(
                        (string)$user['email'],
                        (string)$user['username']
                    );

                    try {
                        logActivity(
                            $conn,
                            $notificationSent ? 'ALERT_EMAIL_SENT' : 'ALERT_EMAIL_FAILED',
                            $user['username'],
                            $user_id,
                            $notificationSent
                                ? 'Password-change email accepted by SMTP.'
                                : 'Password-change notification email failed.'
                        );
                    } catch (Throwable $auditError) {
                        error_log('Password-change notification audit error.');
                    }

                    // Consume this OTP-verified recovery authorization.
                    unset(
                        $_SESSION['reset_user_id'],
                        $_SESSION['reset_step'],
                        $_SESSION['reset_verified_at'],
                        $_SESSION['reset_question_user_id'],
                        $_SESSION['reset_question_time']
                    );
                    $_SESSION['register_success'] =
                        'Successfully Change Password. Please log in.';

                    header('Location: login.php');
                    exit;
                }
            } catch (Throwable $e) {
                try {
                    $conn->rollback();
                } catch (Throwable $ignored) {
                }
                error_log('Change password error: ' . $e->getMessage());
                $form_error = 'Unable to change the password right now. Please try again.';
            }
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
    <title>Change Password | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css?v=idle-modal-2">
    <link rel="stylesheet" href="css/change_password.css?v=2">
    <script src="js/change_password_strength.js" defer></script>
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>
<body class="cb-redesign cb-public cb-page-recovery">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
  <div class="cb-public-identity"><span class="cb-brand-mark" aria-hidden="true">CB</span><span>ConsultBook</span></div>
    <main class="page-container">
        <section class="form-section cb-change-password-section">
            <div class="form-container cb-change-password-card">
                <div class="form-header">
                    <h2>Create New Password</h2>
                    <p>Use a new password that you have not used in your last three changes.</p>
                </div>

                <?php if ($form_error !== ''): ?>
                    <div class="form-feedback error cb-change-password-feedback" role="alert">                        <?= htmlspecialchars($form_error, ENT_QUOTES, 'UTF-8') ?>
                    </div>
                <?php endif; ?>

                <form action="change_password.php" method="POST" id="cb-change-password-form">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                    <div class="form-group">
                        <label for="cb-new-password">
                            New Password<span class="cb-required">*</span>
                        </label>
                        <input
                            type="password"
                            name="password"
                            id="cb-new-password"
                            minlength="<?= (int)CB_PASSWORD_MIN_LENGTH ?>"
                            maxlength="<?= (int)CB_PASSWORD_MAX_LENGTH ?>"
                            autocomplete="new-password"
                            required
                            aria-describedby="cb-strength-label cb-password-error"
                        >
                        <div class="cb-strength-track" aria-hidden="true">
                            <div class="cb-strength-fill" id="cb-strength-fill" data-level=""></div>
                        </div>
                        <div class="cb-form-help" id="cb-strength-label" role="status">
                            Strength: Weak — use lowercase, uppercase, numbers, and symbols.
                        </div>
                        <div class="cb-field-error" id="cb-password-error" role="alert">
                            <?= htmlspecialchars($password_error, ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    </div>

                    <div class="form-group">
                        <label for="cb-confirm-password">
                            Re-enter Password<span class="cb-required">*</span>
                        </label>
                        <input
                            type="password"
                            name="repassword"
                            id="cb-confirm-password"
                            autocomplete="new-password"
                            required
                            aria-describedby="cb-repassword-error"
                        >
                        <div class="cb-field-error" id="cb-repassword-error" role="alert">
                            <?= htmlspecialchars($repassword_error, ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    </div>
                    <button type="submit" class="primary-button">Change Password</button>
                </form>
            </div>
        </section>
    </main>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>
