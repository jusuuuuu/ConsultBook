<?php
// ConsultBook - Phase 3, Step 2B.5B
require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';
require_once __DIR__ . '/php/mailer.php';

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

// Never allow the OTP page to be opened before the recovery question.
$user_id = filter_var(
    $_SESSION['reset_user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);
if (($_SESSION['reset_step'] ?? null) !== 2 || $user_id === false) {
    header('Location: forgot_password.php');
    exit;
}

$conn = getDB();
$errors = [];
$message = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (!is_string($csrf) || !verifyCSRF($csrf)) {
        http_response_code(403);
        $errors[] = 'Security verification failed. Refresh and try again.';
        logActivity($conn, 'CSRF_REJECTED', 'Reset OTP', $user_id, 'Invalid reset OTP form token.');
    } else {
        $action = $_POST['action'] ?? '';

        if ($action === 'verify') {
            $code = $_POST['otp'] ?? '';
            $code = is_string($code) ? trim($code) : '';

            try {
                $conn->begin_transaction();

                // Lock this user's recovery flow to serialize verify/resend.
                $user_stmt = $conn->prepare(
                    'SELECT username FROM users WHERE id = ? AND is_verified = 1 FOR UPDATE'
                );
                $user_stmt->bind_param('i', $user_id);
                $user_stmt->execute();
                $user = $user_stmt->get_result()->fetch_assoc();
                $user_stmt->close();
                if (!$user) {
                    $conn->rollback();
                    unset($_SESSION['reset_user_id'], $_SESSION['reset_step']);
                    header('Location: forgot_password.php');
                    exit;
                }

                $stmt = $conn->prepare(
                    "SELECT id, otp_hash, attempts, (expires_at <= NOW()) AS expired
                     FROM otps WHERE user_id = ? AND purpose = 'reset'
                     ORDER BY id DESC LIMIT 1 FOR UPDATE"
                );
                $stmt->bind_param('i', $user_id);
                $stmt->execute();
                $otp = $stmt->get_result()->fetch_assoc();
                $stmt->close();

                if (!$otp) {
                    $errors[] = 'No active reset code was found. Request a new code.';
                    $conn->rollback();
                } elseif ((int)$otp['expired'] === 1) {
                    logActivity($conn, 'OTP_FAILED', $user['username'], $user_id, 'Expired password reset OTP.');
                    $conn->commit();
                    $errors[] = 'This reset code has expired. Request a new code.';
                } elseif ((int)$otp['attempts'] >= CB_OTP_MAX_ATTEMPTS) {
                    $conn->rollback();
                    $errors[] = 'This code was cancelled after three wrong attempts. Request a new code.';
                } elseif (!preg_match('/^[0-9]{6}$/D', $code) ||
                          !password_verify($code, $otp['otp_hash'])) {
                    $attempts = (int)$otp['attempts'] + 1;
                    $otp_id = (int)$otp['id'];
                    $update = $conn->prepare('UPDATE otps SET attempts = ? WHERE id = ?');
                    $update->bind_param('ii', $attempts, $otp_id);
                    $update->execute();
                    $update->close();
                    logActivity(
                        $conn, 'OTP_FAILED', $user['username'], $user_id,
                        "Wrong password reset OTP. Attempt {$attempts} of " . CB_OTP_MAX_ATTEMPTS . '.'
                    );
                    $conn->commit();
                    $remaining = CB_OTP_MAX_ATTEMPTS - $attempts;
                    $errors[] = $remaining === 0
                        ? 'Three wrong attempts cancelled this code. Request a new code.'
                        : "Incorrect reset code. {$remaining} attempt(s) remaining.";
                } else {
                    // The OTP is single-use: delete before granting Step 3.
                    $delete = $conn->prepare(
                        "DELETE FROM otps WHERE user_id = ? AND purpose = 'reset'"
                    );
                    $delete->bind_param('i', $user_id);
                    $delete->execute();
                    $delete->close();
                    $conn->commit();

                    $_SESSION['reset_step'] = 3;
                    $_SESSION['reset_verified_at'] = time();
                    header('Location: change_password.php');
                    exit;
                }
            } catch (Throwable $e) {
                try { $conn->rollback(); } catch (Throwable $ignored) {}
                error_log('Reset OTP verification error: ' . $e->getMessage());
                $errors[] = 'Unable to verify the reset code. Please try again.';
            }
        } elseif ($action === 'resend') {
            try {
                $conn->begin_transaction();
                $user_stmt = $conn->prepare(
                    'SELECT email, username FROM users WHERE id = ? AND is_verified = 1 FOR UPDATE'
                );
                $user_stmt->bind_param('i', $user_id);
                $user_stmt->execute();
                $user = $user_stmt->get_result()->fetch_assoc();
                $user_stmt->close();
                if (!$user) {
                    $conn->rollback();
                    unset($_SESSION['reset_user_id'], $_SESSION['reset_step']);
                    header('Location: forgot_password.php');
                    exit;
                }

                // Count time since the last issued reset OTP.
                $last_stmt = $conn->prepare(
                    "SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS seconds_ago
                     FROM otps WHERE user_id = ? AND purpose = 'reset'
                     ORDER BY id DESC LIMIT 1"
                );
                $last_stmt->bind_param('i', $user_id);
                $last_stmt->execute();
                $last = $last_stmt->get_result()->fetch_assoc();
                $last_stmt->close();

                $elapsed = $last ? max(0, (int)$last['seconds_ago']) : CB_OTP_RESEND_COOLDOWN_SECONDS;
                if ($elapsed < CB_OTP_RESEND_COOLDOWN_SECONDS) {
                    $wait = CB_OTP_RESEND_COOLDOWN_SECONDS - $elapsed;
                    $conn->rollback();
                    $errors[] = "Please wait {$wait} seconds before requesting another code.";
                } else {
                    $window = CB_OTP_RESEND_WINDOW_MINUTES;
                    $count_stmt = $conn->prepare(
                        "SELECT COUNT(*) AS cnt FROM activity_logs
                         WHERE user_id = ? AND event_type = 'OTP_SENT'
                           AND details = 'Password reset OTP resent.'
                           AND created_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)"
                    );
                    $count_stmt->bind_param('ii', $user_id, $window);
                    $count_stmt->execute();
                    $resends = (int)$count_stmt->get_result()->fetch_assoc()['cnt'];
                    $count_stmt->close();

                    if ($resends >= CB_OTP_MAX_RESENDS) {
                        $conn->rollback();
                        $errors[] = 'Maximum of three resends in 15 minutes reached. Try again later.';
                    } else {
                        $new_code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                        $hash = password_hash($new_code, PASSWORD_DEFAULT);
                        $expiry_minutes = CB_OTP_EXPIRY_MINUTES;

                        // Replace the old code atomically.
                        $del = $conn->prepare(
                            "DELETE FROM otps WHERE user_id = ? AND purpose = 'reset'"
                        );
                        $del->bind_param('i', $user_id);
                        $del->execute();
                        $del->close();

                        $insert = $conn->prepare(
                            "INSERT INTO otps (user_id, otp_hash, purpose, expires_at, attempts)
                             VALUES (?, ?, 'reset', DATE_ADD(NOW(), INTERVAL ? MINUTE), 0)"
                        );
                        $insert->bind_param('isi', $user_id, $hash, $expiry_minutes);
                        $insert->execute();
                        $new_otp_id = $conn->insert_id;
                        $insert->close();

                        // Log while holding the account lock so simultaneous
                        // requests cannot exceed the resend quota.
                        logActivity(
                            $conn, 'OTP_SENT', $user['username'], $user_id,
                            'Password reset OTP resent.'
                        );
                        $conn->commit();

                        if (sendOTPEmail($user['email'], $new_code, 'reset')) {
                            header('Location: reset_password.php?resent=1');
                            exit;
                        }

                        // If delivery fails, invalidate only the undelivered code.
                        $remove = $conn->prepare(
                            "DELETE FROM otps WHERE id = ? AND user_id = ? AND purpose = 'reset'"
                        );
                        $remove->bind_param('ii', $new_otp_id, $user_id);
                        $remove->execute();
                        $remove->close();
                        $errors[] = 'Unable to deliver the code. Please try again later.';
                    }
                }
            } catch (Throwable $e) {
                try { $conn->rollback(); } catch (Throwable $ignored) {}
                error_log('Reset OTP resend error: ' . $e->getMessage());
                $errors[] = 'Unable to resend the code right now. Please try again.';
            }
        } else {
            $errors[] = 'Unknown action. Please use the reset verification form.';
        }
    }
}

// Read the cooldown for display; the server independently enforces it.
$cooldown_stmt = $conn->prepare(
    "SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS seconds_ago
     FROM otps WHERE user_id = ? AND purpose = 'reset' ORDER BY id DESC LIMIT 1"
);
$cooldown_stmt->bind_param('i', $user_id);
$cooldown_stmt->execute();
$latest = $cooldown_stmt->get_result()->fetch_assoc();
$cooldown_stmt->close();
$cooldown = $latest ? max(0, CB_OTP_RESEND_COOLDOWN_SECONDS - max(0, (int)$latest['seconds_ago'])) : 0;
$csrf = generateCSRF();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Verify Reset Code | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css?v=idle-modal-2">
    <link rel="stylesheet" href="css/reset_password_page.css?v=1">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>
<body class="cb-redesign cb-public cb-page-otp">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
  <div class="cb-public-identity"><span class="cb-brand-mark" aria-hidden="true">CB</span><span>ConsultBook</span></div>
    <main class="page-container">
        <section class="form-section cb-reset-form-section">
            <div class="form-container cb-reset-card">
                <div class="form-header">
                    <h2>Verify Your Reset Code</h2>
                    <p>Enter the six-digit code from your test inbox.</p>
                    <p>The code expires after <?= (int)CB_OTP_EXPIRY_MINUTES ?> minutes.</p>
                </div>

                <?php if (!empty($_GET['resent']) && $_GET['resent'] === '1'): ?>
                    <div class="form-feedback success cb-reset-feedback" role="status">
                        A replacement reset code has been generated.
                    </div>
                <?php endif; ?>

                <?php if ($errors): ?>
                    <div class="form-feedback error cb-reset-feedback" role="alert">
                        <?php foreach ($errors as $error): ?>
                            <div><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <form action="reset_password.php" method="POST">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="action" value="verify">
                    <div class="form-group">
                        <label for="reset-code">
                            6-Digit Code<span class="cb-required">*</span>
                        </label>
                        <input
                            id="reset-code"
                            type="text"
                            name="otp"
                            minlength="6"
                            maxlength="6"
                            pattern="[0-9]{6}"
                            inputmode="numeric"
                            autocomplete="one-time-code"
                            required
                            class="cb-reset-code"
                         placeholder="Enter the 6-digit code">
                    </div>
                    <button type="submit" class="primary-button">Verify Code</button>
                </form>

                <div class="cb-reset-resend">
                    <form action="reset_password.php" method="POST">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="action" value="resend">
                        <button type="submit" class="btn btn-secondary" id="cb-reset-resend"
                                data-cooldown="<?= (int)$cooldown ?>" <?= $cooldown > 0 ? 'disabled' : '' ?>>
                            <?= $cooldown > 0 ? 'Resend in ' . $cooldown . 's' : 'Resend OTP' ?>
                        </button>
                    </form>
                </div>
                <div class="cb-reset-back-row">
                    <a href="forgot_password.php" class="btn btn-secondary">← Back to recovery</a>
                </div>
            </div>
        </section>
    </main>
    <script src="js/reset_otp.js" defer></script>
    <?php cbRenderPublicFooter(); ?>
</body>
</html>
