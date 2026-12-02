<?php
/** Signed-in password change. The existing change_password.php is OTP-reset-only. */
ob_start(); // Shared header authenticates and validates idle session before POST handling.
require_once __DIR__ . '/header.php';
require_once __DIR__ . '/php/registration_password_policy.php';
require_once __DIR__ . '/php/security_notifications.php';

$errors = ['current' => '', 'new' => '', 'confirm' => ''];
$formError = '';
$success = $_SESSION['account_password_success'] ?? '';
unset($_SESSION['account_password_success']);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (!is_string($csrf) || !verifyCSRF($csrf)) {
        http_response_code(403);
        $formError = 'Security verification failed. Refresh the page and try again.';
        logActivity($conn, 'CSRF_REJECTED', $current_username, $current_user_id, 'Invalid signed-in password change CSRF token.');
    } else {
        $current = $_POST['current_password'] ?? null;
        $new = $_POST['new_password'] ?? null;
        $confirm = $_POST['confirm_password'] ?? null;

        if (!is_string($current) || $current === '') {
            $errors['current'] = 'Enter your current password.';
        }
        $passwordErrors = cbRegistrationPasswordErrors($new, $confirm);
        $errors['new'] = $passwordErrors['password'];
        $errors['confirm'] = $passwordErrors['repassword'];

        if (!$formError && !array_filter($errors)) {
            $transactionStarted = false;
            try {
                $conn->begin_transaction();
                $transactionStarted = true;
                $stmt = $conn->prepare('SELECT username, email, password_hash FROM users WHERE id = ? AND is_verified = 1 FOR UPDATE');
                $stmt->bind_param('i', $current_user_id);
                $stmt->execute();
                $account = $stmt->get_result()->fetch_assoc();
                $stmt->close();

                if (!$account || !password_verify($current, $account['password_hash'])) {
                    $errors['current'] = 'Your current password is incorrect.';
                    $conn->rollback();
                    $transactionStarted = false;
                } else {
                    // Reuse the established password-history policy: current + previous three hashes.
                    $reused = password_verify($new, $account['password_hash']);
                    $stmt = $conn->prepare('SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT 3');
                    $stmt->bind_param('i', $current_user_id);
                    $stmt->execute();
                    $history = $stmt->get_result();
                    while ($row = $history->fetch_assoc()) {
                        if (password_verify($new, $row['password_hash'])) $reused = true;
                    }
                    $stmt->close();

                    if ($reused) {
                        $errors['new'] = 'Choose a password you have not used recently.';
                        $conn->rollback();
                        $transactionStarted = false;
                    } else {
                        $hash = password_hash($new, PASSWORD_DEFAULT);
                        $stmt = $conn->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
                        $stmt->bind_param('si', $hash, $current_user_id);
                        $stmt->execute();
                        $stmt->close();

                        $stmt = $conn->prepare('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)');
                        $stmt->bind_param('is', $current_user_id, $hash);
                        $stmt->execute();
                        $stmt->close();

                        logActivity($conn, 'PASSWORD_CHANGED', $current_username, $current_user_id, 'Password changed from signed-in account settings.');
                        $conn->commit();
                        $transactionStarted = false;

                        // An SMTP failure must not undo the completed password update.
                        $mailSent = cbSendPasswordChangeNotification((string)$account['email'], (string)$account['username']);
                        try {
                            logActivity($conn, $mailSent ? 'ALERT_EMAIL_SENT' : 'ALERT_EMAIL_FAILED', $current_username, $current_user_id,
                                $mailSent ? 'Password-change notification accepted by SMTP.' : 'Password-change notification failed.');
                        } catch (Throwable $auditError) {
                            error_log('Password-change notification audit error.');
                        }

                        session_regenerate_id(true);
                        $_SESSION['account_password_success'] = 'Password updated successfully. Your existing account remains signed in.';
                        ob_end_clean();
                        header('Location: account_password.php');
                        exit;
                    }
                }
            } catch (Throwable $e) {
                if ($transactionStarted) {
                    try { $conn->rollback(); } catch (Throwable $ignored) {}
                }
                error_log('Signed-in password change failed: ' . $e->getMessage());
                $formError = 'Unable to change your password right now. Please try again.';
            }
        }
    }
}
$csrfToken = generateCSRF();
$esc = static fn($value): string => htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
?>
<div class="cb-account-password-page">
    <div class="cb-account-password-heading">
        <a href="profile.php" class="cb-inline-back">← My Profile</a>
        <span class="cb-section-eyebrow">ACCOUNT SECURITY</span>
        <h1>Change your password</h1>
        <p class="muted">Protect your ConsultBook account with a new, strong password.</p>
    </div>
    <?php if ($success): ?><div class="form-feedback success" role="status"><?= $esc($success) ?></div><?php endif; ?>
    <?php if ($formError): ?><div class="form-feedback error" role="alert"><?= $esc($formError) ?></div><?php endif; ?>
    <div class="cb-account-password-layout">
        <section class="card cb-account-password-card" aria-labelledby="cb-pass-title">
            <span class="cb-section-eyebrow">SECURE UPDATE</span>
            <h2 id="cb-pass-title">Set a new password</h2>
            <form method="POST" id="accountPasswordForm" novalidate>
                <input type="hidden" name="csrf_token" value="<?= $esc($csrfToken) ?>">
                <div class="form-group">
                    <label for="cb-current-password">Current password <span class="cb-required">*</span></label>
                    <div class="cb-password-input-wrap">
                        <input id="cb-current-password" name="current_password" type="password" autocomplete="current-password" required aria-describedby="cb-current-error" placeholder="Enter your current password">
                        <button type="button" class="cb-password-visibility" data-password-toggle="cb-current-password" aria-pressed="false" aria-label="Show current password">Show</button>
                    </div>
                    <small id="cb-current-error" class="cb-field-error" role="alert"><?= $esc($errors['current']) ?></small>
                </div>
                <div class="form-group">
                    <label for="cb-next-password">New strong password <span class="cb-required">*</span></label>
                    <div class="cb-password-input-wrap">
                        <input id="cb-next-password" name="new_password" type="password" minlength="12" maxlength="64" autocomplete="new-password" required aria-describedby="cb-new-strength cb-new-error" placeholder="Create a strong new password">
                        <button type="button" class="cb-password-visibility" data-password-toggle="cb-next-password" aria-pressed="false" aria-label="Show new password">Show</button>
                    </div>
                    <div class="cb-password-meter" aria-hidden="true"><span id="cb-next-strength-bar"></span></div>
                    <small id="cb-new-strength" class="cb-strength-hint" role="status">Use 12–64 characters with uppercase, lowercase, numbers and symbols.</small>
                    <small id="cb-new-error" class="cb-field-error" role="alert"><?= $esc($errors['new']) ?></small>
                </div>
                <div class="form-group">
                    <label for="cb-confirm-next-password">Confirm new password <span class="cb-required">*</span></label>
                    <div class="cb-password-input-wrap">
                        <input id="cb-confirm-next-password" name="confirm_password" type="password" minlength="12" maxlength="64" autocomplete="new-password" required aria-describedby="cb-confirm-error" placeholder="Confirm your new password">
                        <button type="button" class="cb-password-visibility" data-password-toggle="cb-confirm-next-password" aria-pressed="false" aria-label="Show confirmed password">Show</button>
                    </div>
                    <small id="cb-confirm-error" class="cb-field-error" role="alert"><?= $esc($errors['confirm']) ?></small>
                </div>
                <button class="btn btn-primary cb-password-save" type="submit">Update Password <span aria-hidden="true">→</span></button>
            </form>
        </section>
        <aside class="cb-account-password-aside" aria-label="Password security advice">
            <span class="cb-security-emblem" aria-hidden="true">✦</span>
            <span class="cb-section-eyebrow">A SAFER ACCOUNT</span>
            <h2>Security starts with a strong password.</h2>
            <p>Use a unique password and keep it private. Your current password is required before any changes are saved.</p>
            <div class="cb-security-tip">✓ At least 12 characters</div>
            <div class="cb-security-tip">✓ Uppercase and lowercase letters</div>
            <div class="cb-security-tip">✓ Numbers and symbols</div>
            <div class="cb-security-tip">✓ Cannot reuse recent passwords</div>
        </aside>
    </div>
</div>
<script src="js/account_password.js?v=1" defer></script>
<?php require_once __DIR__ . '/footer.php'; ?>
