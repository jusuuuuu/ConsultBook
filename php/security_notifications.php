<?php
declare(strict_types=1);

/** ConsultBook real email security notifications. */
require_once __DIR__ . '/mailer.php';

/** Keep values from HTTP headers to one line before inserting into mail. */
function cbNoticeClean(string $value, int $maxLength = 250): string
{
    $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);
    return substr(trim($clean ?? ''), 0, $maxLength);
}

/**
 * Send an alert after a successful password change.
 * Failure must never roll back or undo the completed password update.
 */
function cbSendPasswordChangeNotification(string $email, string $username): bool
{
    $datePht = (new \DateTimeImmutable('now', new \DateTimeZone('Asia/Manila')))
        ->format('Y-m-d h:i:s A T');
    $name = cbNoticeClean($username, 100);
    $ip = cbNoticeClean((string)($_SERVER['REMOTE_ADDR'] ?? 'Unknown'), 45);
    $agent = cbNoticeClean((string)($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'), 250);

    $body = "Account username: {$name}\n"
        . "Event: Successful password change\n"
        . "Date/time (Philippine time): {$datePht}\n"
        . "IP address: {$ip}\n"
        . "Browser/device: {$agent}\n\n"
        . "If you did not make this change, open ConsultBook and reset your password immediately.\n"
        . "No password or OTP is included in this notification.\n";

    return cbSendEmail($email, 'ConsultBook - Your password was changed', $body);
}

/**
 * Send a notice only when a NEW progressive lockout tier has been recorded.
 * The lockout remains effective even if Gmail is unavailable.
 */
function cbSendLockoutNotification(
    \mysqli $conn,
    int $userId,
    string $username,
    string $email,
    string $tierEvent,
    string $origin
): bool {
    $tierAttempts = [
        'LOCKOUT_TIER_1' => 3,
        'LOCKOUT_TIER_2' => 6,
        'LOCKOUT_TIER_3' => 9,
    ];
    if ($userId <= 0 || !isset($tierAttempts[$tierEvent])) {
        return false;
    }

    $tier = (int)substr($tierEvent, -1);
    $datePht = (new \DateTimeImmutable('now', new \DateTimeZone('Asia/Manila')))
        ->format('Y-m-d h:i:s A T');
    $name = cbNoticeClean($username, 100);
    $source = cbNoticeClean($origin, 40);
    $ip = cbNoticeClean((string)($_SERVER['REMOTE_ADDR'] ?? 'Unknown'), 45);
    $agent = cbNoticeClean((string)($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'), 250);
    $failures = $tierAttempts[$tierEvent];

    $body = "Account username: {$name}\n"
        . "Event: Account lockout tier {$tier} (trigger: {$source})\n"
        . "Number of consecutive failed attempts: {$failures}\n"
        . "Date/time (Philippine time): {$datePht}\n"
        . "IP address: {$ip}\n"
        . "Browser/device: {$agent}\n\n"
        . "If these attempts were not yours, open ConsultBook and reset your password.\n"
        . "No password or OTP is included in this notification.\n";

    $success = cbSendEmail(
        $email,
        'ConsultBook - Failed sign-in attempts on your account',
        $body
    );

    try {
        logActivity(
            $conn,
            $success ? 'ALERT_EMAIL_SENT' : 'ALERT_EMAIL_FAILED',
            $username,
            $userId,
            $success
                ? "Lockout email accepted by SMTP ({$tierEvent}; {$source})."
                : "Lockout email delivery failed ({$tierEvent}; {$source})."
        );
    } catch (\Throwable $e) {
        error_log('ConsultBook lockout email audit log failed.');
    }

    return $success;
}
