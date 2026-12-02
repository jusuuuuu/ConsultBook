<?php
/**
 * ConsultBook registration-password rules.
 * Registration accepts only passwords rated Strong by the meter.
 */

require_once __DIR__ . '/security_policy.php';

function cbRegistrationPasswordStrength(string $password): string
{
    $classes = 0;

    $classes += (int)(bool)preg_match('/[a-z]/', $password);
    $classes += (int)(bool)preg_match('/[A-Z]/', $password);
    $classes += (int)(bool)preg_match('/[0-9]/', $password);
    $classes += (int)(bool)preg_match('/[^A-Za-z0-9]/', $password);

    if (
        strlen($password) < CB_PASSWORD_MIN_LENGTH ||
        $classes < 3
    ) {
        return 'Weak';
    }

    if (strlen($password) >= 12 && $classes === 4) {
        return 'Strong';
    }

    return 'Medium';
}

/**
 * Validate untrusted form inputs.
 * Returns a specific message for each password field.
 */
function cbRegistrationPasswordErrors(
    $password,
    $confirmation
): array {

    $errors = [
        'password' => '',
        'repassword' => ''
    ];

    if (!is_string($password) || $password === '') {

        $errors['password'] = 'Password is required.';

    } elseif (
        strlen($password) < CB_PASSWORD_MIN_LENGTH ||
        strlen($password) > CB_PASSWORD_MAX_LENGTH
    ) {

        $errors['password'] = sprintf(
            'Password must be between %d and %d characters.',
            CB_PASSWORD_MIN_LENGTH,
            CB_PASSWORD_MAX_LENGTH
        );

    } elseif (cbRegistrationPasswordStrength($password) !== 'Strong') {

        $errors['password'] =
            'A Strong password is required: use at least 12 characters with ' .
            'uppercase letters, lowercase letters, numbers, and symbols.';
    }

    if (!is_string($confirmation) || $confirmation === '') {

        $errors['repassword'] = 'Please re-enter your password.';

    } elseif (
        !is_string($password) ||
        $password !== $confirmation
    ) {

        $errors['repassword'] = 'Passwords do not match.';
    }

    return $errors;
}