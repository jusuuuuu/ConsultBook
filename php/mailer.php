<?php
declare(strict_types=1);

/**
 * ConsultBook Gmail SMTP mailer.
 * OTPs are no longer written to local files or included in error logs.
 */
require_once __DIR__ . '/security_policy.php';
require_once 'C:/xampp/secrets/config.php';

/** Send a plain-text message and report whether the SMTP server accepted it. */
function cbSendEmail(string $recipient, string $subject, string $body): bool
{
    if (!filter_var($recipient, FILTER_VALIDATE_EMAIL)) {
        error_log('ConsultBook email rejected: invalid recipient.');
        return false;
    }

    foreach (['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS'] as $setting) {
        if (!defined($setting) || trim((string)constant($setting)) === '') {
            error_log('ConsultBook SMTP setting missing: ' . $setting);
            return false;
        }
    }

    $autoload = dirname(__DIR__) . '/vendor/autoload.php';
    if (!is_file($autoload)) {
        error_log('ConsultBook PHPMailer autoloader is unavailable.');
        return false;
    }
    require_once $autoload;

    try {
        $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
        $mail->isSMTP();
        $mail->SMTPDebug = \PHPMailer\PHPMailer\SMTP::DEBUG_OFF;
        $mail->Host = (string)SMTP_HOST;
        $mail->SMTPAuth = true;
        $mail->Username = (string)SMTP_USER;
        $mail->Password = (string)SMTP_PASS;
        $mail->SMTPSecure = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port = 587;
        $mail->Timeout = 20;
        $mail->CharSet = 'UTF-8';
        $mail->setFrom((string)SMTP_USER, 'ConsultBook');
        $mail->addAddress($recipient);
        $mail->isHTML(false);
        $mail->Subject = $subject;
        $mail->Body = $body;
        return $mail->send();
    } catch (\Throwable $e) {
        // Do not log OTPs, SMTP credentials, or the message body.
        error_log('ConsultBook SMTP delivery failed.');
        return false;
    }
}

/**
 * Preserve the application's existing three-purpose OTP mail interface.
 * Only a confirmed SMTP acceptance returns true.
 */
function sendOTPEmail($to_email, $otp_code, $purpose): bool
{
    $subjects = [
        'login' => 'ConsultBook - Log-in Code',
        'register' => 'ConsultBook - Verify your account',
        'reset' => 'ConsultBook - Password reset code',
    ];

    if (
        !is_string($purpose) || !isset($subjects[$purpose]) ||
        !is_string($otp_code) || preg_match('/^[0-9]{6}$/D', $otp_code) !== 1 ||
        !is_string($to_email)
    ) {
        error_log('ConsultBook OTP email rejected: invalid email request.');
        return false;
    }

    $body = "Your ConsultBook verification code is: {$otp_code}\n\n";
    $body .= 'This code expires in ' . CB_OTP_EXPIRY_MINUTES . " minutes.\n\n";
    $body .= "If you did not request this code, ignore this message.\n";
    return cbSendEmail($to_email, $subjects[$purpose], $body);
}
