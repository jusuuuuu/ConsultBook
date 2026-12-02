<?php
// ConsultBook - Phase 3, Step 2B.7C
// Let users choose one of their three registered recovery questions.
// Existing question assignments remain unchanged until safe re-enrollment.

require_once __DIR__ . '/php/session.php';
require_once __DIR__ . '/php/security_policy.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/functions.php';
require_once __DIR__ . '/php/mailer.php';
require_once __DIR__ . '/php/security_notifications.php';

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

$conn = getDB();
$errors = [];
$step = 1;
$questionIds = [];
$selectedQuestionId = null;

$questions = [
    1 => 'What was the name of your first pet?',
    2 => 'Who was your best friend in elementary school?',
    3 => 'Who was your favorite teacher in high school?',
    4 => "What is your mother's maiden first name?",
    5 => 'What street did you live on in Grade 1?',
    6 => 'What was the first song you learned by heart?',
    7 => 'What was the name of your elementary school?',
    8 => 'What dish did you cook for the first time?'
];

// Display three stable, plausible decoy questions for unknown usernames.
// An unknown account receives no user ID and can never authorize an OTP.
// Decoys are derived privately so an attacker cannot choose the set.
function cbRecoveryDecoyQuestions(string $username): array
{
    $digest = hash_hmac(
        'sha256',
        'consultbook-recovery-questions|' . strtolower($username),
        ENCRYPTION_KEY,
        true
    );
    $ids = range(1, 8);
    for ($i = 0; $i < 3; $i++) {
        $j = $i + (ord($digest[$i]) % (8 - $i));
        [$ids[$i], $ids[$j]] = [$ids[$j], $ids[$i]];
    }
    return array_slice($ids, 0, 3);
}

// Recover the existing account's three registered question IDs.
// Never substitute seeded questions for existing answer hashes.
function cbRecoveryRegisteredQuestions(array $account): array
{
    $ids = [];
    foreach (['q1_id', 'q2_id', 'q3_id'] as $field) {
        $value = filter_var($account[$field] ?? null, FILTER_VALIDATE_INT);
        if ($value === false || $value < 1 || $value > 8) {
            return [];
        }
        $ids[] = $value;
    }
    return count(array_unique($ids)) === 3 ? $ids : [];
}

// A precomputed dummy password hash lets unknown usernames take
// the same password_verify path as real accounts.
function cbRecoveryDummyHash(): string
{
    return '$2y$12$/Fx2La4U9kB5ZjsvuwuIt.CZAXucUu7QmdDxF6JSWP9wSIgC0s5E.';
}

// Apply failed recovery answers to the SAME users.failed_attempts and
// users.lockout_until fields already used by login.php.
// A transaction and row lock prevent simultaneous recovery requests from
// losing increments. Known and unknown accounts receive the same UI error.
function cbRecordFailedRecoveryAnswer(mysqli $conn, string $username, int $userId): void
{
    if ($userId <= 0) {
        logActivity(
            $conn,
            'RESET_FAILED',
            $username,
            null,
            'Recovery security answer not verified.'
        );
        return;
    }

    $conn->begin_transaction();
    try {
        $stmt = $conn->prepare(
            'SELECT id, email, failed_attempts,
                    (lockout_until IS NOT NULL AND lockout_until > NOW()) AS is_locked
             FROM users
             WHERE id = ? AND username = ? AND is_verified = 1
             FOR UPDATE'
        );
        $stmt->bind_param('is', $userId, $username);
        $stmt->execute();
        $row = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        // An ongoing lockout must not be shortened by another attempt.
        // Likewise, an account that disappeared must never be authorized.
        if (!$row || (int)$row['is_locked'] === 1) {
            $conn->rollback();
            return;
        }

        $failures = (int)$row['failed_attempts'] + 1;
        $lockSeconds = 0;
        $lockEvent = null;

        if ($failures === 3) {
            $lockSeconds = CB_LOCKOUT_TIER_1_SECONDS;
            $lockEvent = 'LOCKOUT_TIER_1';
        } elseif ($failures === 6) {
            $lockSeconds = CB_LOCKOUT_TIER_2_SECONDS;
            $lockEvent = 'LOCKOUT_TIER_2';
        } elseif ($failures >= 9) {
            $lockSeconds = CB_LOCKOUT_TIER_3_SECONDS;
            $lockEvent = 'LOCKOUT_TIER_3';
            // Match the existing login.php behavior after tier 3.
            $failures = 0;
        }

        // Use the database clock for the lockout deadline.
        $update = $conn->prepare(
            'UPDATE users
             SET failed_attempts = ?,
                 lockout_until = IF(? > 0, DATE_ADD(NOW(), INTERVAL ? SECOND), NULL)
             WHERE id = ?'
        );
        $update->bind_param('iiii', $failures, $lockSeconds, $lockSeconds, $userId);
        $update->execute();
        $update->close();

        logActivity(
            $conn,
            'RESET_FAILED',
            $username,
            $userId,
            'Recovery security answer not verified.'
        );

        if ($lockEvent !== null) {
            logActivity(
                $conn,
                $lockEvent,
                $username,
                $userId,
                'Failed security answer reached account lockout tier.'
            );
        }

        $conn->commit();

        // Delivery is AFTER commit. A notification failure never cancels the lockout.
        // This call runs only when a new tier is actually reached.
        if ($lockEvent !== null) {
            cbSendLockoutNotification(
                $conn,
                $userId,
                $username,
                (string)$row['email'],
                $lockEvent,
                'password recovery'
            );
        }
    } catch (Throwable $e) {
        try {
            $conn->rollback();
        } catch (Throwable $ignored) {
        }
        throw $e;
    }
}

// The challenge is kept in the session, never in the URL. A successful
// POST redirects to a GET so browser Back cannot replay a security answer.
function cbRecoveryQuestionChallengeValid(array $questions): bool
{
    $challengeTime = $_SESSION['reset_question_time'] ?? null;
    $challengeUsername = $_SESSION['reset_question_username'] ?? null;
    $challengeUserId = $_SESSION['reset_question_user_id'] ?? null;
    $questionIds = $_SESSION['reset_question_ids'] ?? null;
    $now = time();

    if (
        !is_int($challengeTime) || $challengeTime > $now ||
        ($now - $challengeTime) > 300 ||
        !is_string($challengeUsername) || $challengeUsername === '' ||
        !is_int($challengeUserId) ||
        !is_array($questionIds) || count($questionIds) !== 3 ||
        count(array_unique($questionIds)) !== 3
    ) {
        return false;
    }

    foreach ($questionIds as $id) {
        if (!is_int($id) || !isset($questions[$id])) {
            return false;
        }
    }
    return true;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    // One-time feedback, so refreshes and Back remain harmless GET requests.
    $flash = $_SESSION['cb_recovery_flash_errors'] ?? null;
    unset($_SESSION['cb_recovery_flash_errors']);
    if (is_array($flash)) {
        $errors = array_values(array_filter($flash, 'is_string'));
    }

    if (($_GET['step'] ?? null) === 'questions') {
        if (cbRecoveryQuestionChallengeValid($questions)) {
            $step = 2;
            $questionIds = $_SESSION['reset_question_ids'];
        } else {
            // Once the OTP has been issued, the old question challenge is
            // intentionally cleared. Browser Back should return safely to
            // the start instead of showing an expired POST page.
            if (($_SESSION['reset_step'] ?? null) === 2) {
                header('Location: forgot_password.php');
                exit;
            }
            unset(
                $_SESSION['reset_question_user_id'],
                $_SESSION['reset_question_username'],
                $_SESSION['reset_question_time'],
                $_SESSION['reset_question_id'],
                $_SESSION['reset_question_ids']
            );
            $errors[] = 'Recovery verification expired. Start again and complete the CAPTCHA.';
        }
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $csrfToken = $_POST['csrf_token'] ?? null;

    if (!is_string($csrfToken) || !verifyCSRF($csrfToken)) {
        http_response_code(403);
        $errors[] = 'Security verification failed. Refresh the page and try again.';
        logActivity($conn, 'CSRF_REJECTED', 'Forgot Password', null, 'Invalid form token.');
    } else {
        $action = $_POST['action'] ?? '';

        if ($action === 'get_question') {
            // Never reuse authorization from an earlier recovery request.
            unset(
                $_SESSION['reset_question_user_id'],
                $_SESSION['reset_question_username'],
                $_SESSION['reset_question_time'],
                $_SESSION['reset_question_id'],
                $_SESSION['reset_question_ids'],
                $_SESSION['reset_user_id'],
                $_SESSION['reset_step'],
                $_SESSION['reset_verified_at']
            );

            $captcha = $_POST['captcha'] ?? null;
            $expectedCaptcha = $_SESSION['captcha_answer'] ?? null;
            unset($_SESSION['captcha_answer']); // One attempt per image.

            if (
                !is_string($captcha) ||
                !is_string($expectedCaptcha) ||
                !hash_equals(strtolower($expectedCaptcha), strtolower(trim($captcha)))
            ) {
                $errors[] = 'CAPTCHA incorrect. Please try the new image.';
                logActivity($conn, 'CAPTCHA_FAILED', 'Forgot Password', null);
            } else {
                $usernameInput = $_POST['username'] ?? '';
                $username = is_string($usernameInput)
                    ? trim($usernameInput) : '';

                if ($username === '') {
                    $errors[] = 'Please enter your username.';
                } else {
                    $stmt = $conn->prepare(
                        'SELECT id, q1_id, q2_id, q3_id FROM users
                         WHERE username = ? AND is_verified = 1
                         LIMIT 1'
                    );
                    $stmt->bind_param('s', $username);
                    $stmt->execute();
                    $account = $stmt->get_result()->fetch_assoc();
                    $stmt->close();

                    $registered = $account
                        ? cbRecoveryRegisteredQuestions($account)
                        : [];

                    // Invalid/incomplete legacy question records receive a
                    // non-authorizing challenge until they can be repaired.
                    $userId = ($account && count($registered) === 3)
                        ? (int)$account['id'] : 0;
                    $questionIds = $userId > 0
                        ? $registered
                        : cbRecoveryDecoyQuestions($username);

                    // Challenge state lives in the server session only.
                    $_SESSION['reset_question_user_id'] = $userId;
                    $_SESSION['reset_question_username'] = $username;
                    $_SESSION['reset_question_ids'] = $questionIds;
                    $_SESSION['reset_question_time'] = time();
                    $step = 2;
                }
            }
        } elseif ($action === 'answer_question') {
            $challengeUsername = $_SESSION['reset_question_username'] ?? null;
            $challengeUserId = $_SESSION['reset_question_user_id'] ?? null;
            $questionIds = $_SESSION['reset_question_ids'] ?? [];
            $challengeValid = cbRecoveryQuestionChallengeValid($questions);

            if (!$challengeValid) {
                unset(
                    $_SESSION['reset_question_user_id'],
                    $_SESSION['reset_question_username'],
                    $_SESSION['reset_question_time'],
                    $_SESSION['reset_question_id'],
                    $_SESSION['reset_question_ids']
                );
                $errors[] = 'Recovery verification expired. Start again and complete the CAPTCHA.';
                $step = 1;
            } else {
                $step = 2;
                $username = $challengeUsername;
                $userId = $challengeUserId;
                $selectedQuestionId = filter_var(
                    $_POST['question_id'] ?? null,
                    FILTER_VALIDATE_INT
                );
                $answerInput = $_POST['answer'] ?? null;
                $confirmationInput = $_POST['confirm_answer'] ?? null;
                $answer = is_string($answerInput) ? trim($answerInput) : '';
                $confirmation = is_string($confirmationInput)
                    ? trim($confirmationInput) : '';

                // Both entries must match BEFORE checking any stored hash.
                if (
                    !is_string($answerInput) ||
                    !is_string($confirmationInput) ||
                    !hash_equals(strtolower($answer), strtolower($confirmation))
                ) {
                    $errors[] = 'Security answers do not match.';
                } elseif (
                    strlen($answer) < 2 ||
                    strlen($answer) > 50 ||
                    !preg_match('/^[A-Za-z ]+$/D', $answer) ||
                    str_contains($answer, '  ')
                ) {
                    $errors[] =
                        'Your answer must contain 2–50 letters and spaces, with no double spaces.';
                } elseif (
                    $selectedQuestionId === false ||
                    !in_array($selectedQuestionId, $questionIds, true)
                ) {
                    $errors[] = 'Please choose one of your three registered security questions.';
                } else {
                    $account = null;
                    if ($userId > 0) {
                        $stmt = $conn->prepare(
                            'SELECT id, username, email,
                                    q1_id, q1_answer, q2_id, q2_answer,
                                    q3_id, q3_answer
                             FROM users
                             WHERE id = ? AND username = ? AND is_verified = 1
                             LIMIT 1'
                        );
                        $stmt->bind_param('is', $userId, $username);
                        $stmt->execute();
                        $account = $stmt->get_result()->fetch_assoc();
                        $stmt->close();
                    }

                    $answerHash = cbRecoveryDummyHash();
                    $matchesRegisteredQuestion = false;
                    if ($account !== null) {
                        for ($slot = 1; $slot <= 3; $slot++) {
                            if ((int)$account["q{$slot}_id"] === $selectedQuestionId) {
                                $answerHash = (string)$account["q{$slot}_answer"];
                                $matchesRegisteredQuestion = true;
                                break;
                            }
                        }
                    }

                    // Always run password_verify, even for a decoy account.
                    $answerMatches = password_verify(
                        strtolower($answer),
                        $answerHash
                    );
                    $verified = (
                        $account !== null &&
                        $matchesRegisteredQuestion &&
                        $answerMatches
                    );

                    if (!$verified) {
                        $errors[] = 'The answer could not be verified. Please try again.';

                        // Incorrect answers share the login failure counter.
                        // Locked accounts get the same generic response as
                        // unknown accounts to avoid revealing account status.
                        try {
                            cbRecordFailedRecoveryAnswer(
                                $conn,
                                $username,
                                $account ? (int)$account['id'] : 0
                            );
                        } catch (Throwable $e) {
                            error_log('Recovery lockout update failed: ' . $e->getMessage());
                        }
                    } else {
                        // The existing transactional reset-OTP creation is preserved.
                        try {
                            $conn->begin_transaction();
                            $realUserId = (int)$account['id'];

                            $lock = $conn->prepare(
                                'SELECT id,
                                        (lockout_until IS NOT NULL AND lockout_until > NOW()) AS is_locked
                                 FROM users
                                 WHERE id = ? AND is_verified = 1
                                 FOR UPDATE'
                            );
                            $lock->bind_param('i', $realUserId);
                            $lock->execute();
                            $stillValid = $lock->get_result()->fetch_assoc();
                            $lock->close();

                            if (!$stillValid || (int)$stillValid['is_locked'] === 1) {
                                // Same response as an incorrect answer; do not reveal
                                // whether a particular account is currently locked.
                                throw new DomainException(
                                    'The answer could not be verified. Please try again.'
                                );
                            }

                            $lastStmt = $conn->prepare(
                                "SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS seconds_ago
                                 FROM otps WHERE user_id = ? AND purpose = 'reset'
                                 ORDER BY id DESC LIMIT 1"
                            );
                            $lastStmt->bind_param('i', $realUserId);
                            $lastStmt->execute();
                            $previousOtp = $lastStmt->get_result()->fetch_assoc();
                            $lastStmt->close();

                            if (
                                $previousOtp &&
                                (int)$previousOtp['seconds_ago'] < CB_OTP_RESEND_COOLDOWN_SECONDS
                            ) {
                                $wait = CB_OTP_RESEND_COOLDOWN_SECONDS
                                    - max(0, (int)$previousOtp['seconds_ago']);
                                throw new DomainException(
                                    "Please wait {$wait} seconds before requesting another code."
                                );
                            }

                            $resendWindow = CB_OTP_RESEND_WINDOW_MINUTES;
                            $countStmt = $conn->prepare(
                                "SELECT COUNT(*) AS cnt FROM activity_logs
                                 WHERE event_type IN ('OTP_SENT', 'OTP_SEND_FAILED') AND user_id = ?
                                   AND details IN (
                                       'Password reset OTP resent.',
                                       'Password reset OTP resend delivery failed.'
                                   )
                                   AND created_at > DATE_SUB(NOW(), INTERVAL ? MINUTE)"
                            );
                            $countStmt->bind_param('ii', $realUserId, $resendWindow);
                            $countStmt->execute();
                            $recentResends = (int)$countStmt->get_result()->fetch_assoc()['cnt'];
                            $countStmt->close();

                            if ($previousOtp && $recentResends >= CB_OTP_MAX_RESENDS) {
                                throw new DomainException(
                                    'You have reached the reset-code resend limit. Please try again later.'
                                );
                            }

                            $otpCode = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                            $otpHash = password_hash($otpCode, PASSWORD_DEFAULT);
                            $expiryMinutes = CB_OTP_EXPIRY_MINUTES;

                            $delete = $conn->prepare(
                                "DELETE FROM otps WHERE user_id = ? AND purpose = 'reset'"
                            );
                            $delete->bind_param('i', $realUserId);
                            $delete->execute();
                            $delete->close();

                            $insert = $conn->prepare(
                                "INSERT INTO otps (user_id, otp_hash, purpose, expires_at, attempts)
                                 VALUES (?, ?, 'reset', DATE_ADD(NOW(), INTERVAL ? MINUTE), 0)"
                            );
                            $insert->bind_param('isi', $realUserId, $otpHash, $expiryMinutes);
                            $insert->execute();
                            $insert->close();

                            logActivity(
                                $conn,
                                'RESET_REQUESTED',
                                $username,
                                $realUserId,
                                'Security answer verified; reset OTP created.'
                            );

                            $conn->commit();

                            if (sendOTPEmail($account['email'], $otpCode, 'reset')) {
                                logActivity(
                                    $conn, 'OTP_SENT', $username, $realUserId,
                                    $previousOtp ? 'Password reset OTP resent.' : 'Password reset OTP sent.'
                                );

                                unset(
                                    $_SESSION['reset_question_user_id'],
                                    $_SESSION['reset_question_username'],
                                    $_SESSION['reset_question_time'],
                                    $_SESSION['reset_question_id'],
                                    $_SESSION['reset_question_ids']
                                );
                                $_SESSION['reset_user_id'] = $realUserId;
                                $_SESSION['reset_step'] = 2;
                                header('Location: reset_password.php', true, 303);
                                exit;
                            }

                            logActivity(
                                $conn, 'OTP_SEND_FAILED', $username, $realUserId,
                                $previousOtp
                                    ? 'Password reset OTP resend delivery failed.'
                                    : 'Password reset OTP delivery failed.'
                            );
                            $errors[] = 'The reset code could not be delivered. Please try again.';
                        } catch (DomainException $e) {
                            $conn->rollback();
                            $errors[] = $e->getMessage();
                        } catch (Throwable $e) {
                            try { $conn->rollback(); } catch (Throwable $ignored) {}
                            error_log('Password recovery error: ' . $e->getMessage());
                            $errors[] = 'Unable to create a reset code right now. Please try again.';
                        }
                    }
                } // End validated question selection and answer checks.
            }
        } else {
            $errors[] = 'Unknown action. Please use the recovery form.';
        }
    }
    // Post/Redirect/Get for both steps, including validation errors. This
    // prevents ERR_CACHE_MISS and prevents accidental repeated lockout counts
    // when a user refreshes or navigates Back after answering a question.
    if (http_response_code() !== 403) {
        if ($errors) {
            $_SESSION['cb_recovery_flash_errors'] = $errors;
        }
        $location = $step === 2
            ? 'forgot_password.php?step=questions'
            : 'forgot_password.php';
        header('Location: ' . $location, true, 303);
        exit;
    }
}

$csrf = generateCSRF();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forgot Password | ConsultBook</title>
    <link rel="stylesheet" href="css/style.css?v=idle-modal-2">
    <link rel="stylesheet" href="css/forgot_password_page.css?v=2">
    <link rel="stylesheet" href="css/classic_footer.css?v=1">
    <link rel="stylesheet" href="css/redesign.css?v=1">
</head>
<body class="cb-redesign cb-public cb-page-recovery">
    <?php require_once __DIR__ . '/php/public_layout.php'; ?>
  <div class="cb-public-identity"><span class="cb-brand-mark" aria-hidden="true">CB</span><span>ConsultBook</span></div>
    <main class="page-container">
        <section class="form-section cb-recovery-form-section">
            <div class="form-container cb-recovery-card">
                <div class="form-header">
                    <h2>Reset Password</h2>
                    <p><?= $step === 1
                        ? 'Enter your username to begin.'
                        : 'Choose one of your security questions.' ?></p>
                </div>

                <?php if ($errors): ?>
                    <div class="form-feedback error cb-recovery-feedback" role="alert">
                        <?php foreach ($errors as $error): ?>
                            <div><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php if ($step === 1): ?>
                    <form action="forgot_password.php" method="POST">
                        <input type="hidden" name="csrf_token"
                            value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="action" value="get_question">

                        <div class="form-group">
                            <label for="cb-recovery-username">Username<span class="cb-required">*</span></label>
                            <input id="cb-recovery-username" type="text" name="username"
                                required autocomplete="username" placeholder="Enter your username">
                        </div>
                    
                        <div class="form-group">
                            <label for="cb-recovery-captcha">
                                CAPTCHA<span class="cb-required"><span class="cb-required">*</span></span>
                            </label>
                            <div class="cb-recovery-captcha-row">
                                <img
                                    src="captcha.php"
                                    alt="CAPTCHA challenge; activate to refresh"
                                    id="cb-recovery-captcha-image"
                                    class="cb-recovery-captcha-image"
                                    role="button"
                                    tabindex="0"
                                >

                                <input
                                    id="cb-recovery-captcha"
                                    type="text"
                                    name="captcha"
                                    required
                                    class="cb-recovery-captcha-input"
                                 placeholder="Enter the 5-character code">
                            </div>
                        </div>

                        <button type="submit" class="primary-button">Next</button>
                    </form>
                    <nav class="cb-recovery-back-row" aria-label="Recovery navigation">
                        <a href="login.php" class="btn btn-secondary">← Back to login</a>
                    </nav>
                <?php else: ?>
                    <form action="forgot_password.php" method="POST">
                        <input type="hidden" name="csrf_token"
                            value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="action" value="answer_question">

                        <div class="form-group">
                            <label for="cb-recovery-question">Choose the following question<span class="cb-required">*</span></label>
                            <select id="cb-recovery-question" name="question_id" required>
                                <option value="">Select a security question</option>
                                <?php foreach ($questionIds as $id): ?>
                                    <option value="<?= (int)$id ?>"
                                        <?= $selectedQuestionId === $id ? 'selected' : '' ?>>
                                        <?= htmlspecialchars($questions[$id], ENT_QUOTES, 'UTF-8') ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="form-group">
                            <label for="cb-recovery-answer">Your Answer<span class="cb-required">*</span></label>
                            <input id="cb-recovery-answer" type="text" name="answer"
                                minlength="2" maxlength="50" required
                                autocomplete="off" placeholder="Enter your answer">
                        </div>

                        <div class="form-group">
                            <label for="cb-recovery-confirm">Re-enter Answer<span class="cb-required">*</span></label>
                            <input id="cb-recovery-confirm" type="text" name="confirm_answer"
                                minlength="2" maxlength="50" required
                                autocomplete="off" placeholder="Confirm your answer">
                        </div>

                        <button type="submit" class="primary-button">Verify Answer</button>
                    </form>
                    <nav class="cb-recovery-back-row" aria-label="Recovery navigation">
                        <a href="forgot_password.php" class="btn btn-secondary">← Back</a>
                    </nav>
                <?php endif; ?>
            </div>
        </section>
    </main>
    <?php cbRenderPublicFooter(); ?>
    <script src="js/forgot_password_page.js?v=1" defer></script>
</body>
</html>
