<?php
/**
 * ConsultBook — field-specific registration feedback.
 * Maps existing registration-validation messages to the matching input.
 * It does not replace validation or the form's general error summary.
 */

if (!function_exists('cbRegistrationErrorField')) {
    function cbRegistrationErrorField(string $message): ?string
    {
        if (preg_match('/^Answer ([1-3])\b/i', $message, $matches)) {
            return 'q' . $matches[1] . '_ans';
        }
        if (preg_match('/^Question ([1-3])\b/i', $message, $matches)) {
            return 'q' . $matches[1] . '_id';
        }

        // These must be checked before broader "Name" or "Password" matches.
        if (stripos($message, 'Name Extension must') !== false) {
            return 'name_ext_other';
        }
        if (stripos($message, 'name extension') !== false) {
            return 'name_ext';
        }
        if (stripos($message, 'Passwords do not match') !== false
            || stripos($message, 're-enter your password') !== false) {
            return 'repassword';
        }

        $patterns = [
            'student_id'  => '/\b(?:ID Number|Student ID)\b/i',
            'first_name'  => '/\bFirst Name\b/i',
            'middle_name' => '/\bMiddle Name\b/i',
            'last_name'   => '/\b(?:Family Name|Last Name)\b/i',
            'birthdate'   => '/\b(?:birthdate|18 years old|age requirement)\b/i',
            'department'  => '/\bdepartment\b/i',
            'contact'     => '/\bcontact(?: number)?\b/i',
            'mode'        => '/\bconsultation mode\b/i',
            'email'       => '/\bemail\b/i',
            'username'    => '/\busername\b/i',
            'password'    => '/\bpassword\b/i',
            'captcha'     => '/\bcaptcha\b/i',
            'privacy'     => '/\b(?:privacy|consent)\b/i',
        ];

        foreach ($patterns as $field => $pattern) {
            if (preg_match($pattern, $message)) {
                return $field;
            }
        }
        return null; // Unclassified errors remain in the summary.
    }
}

if (!function_exists('cbRegistrationGroupFieldErrors')) {
    function cbRegistrationGroupFieldErrors(array $messages): array
    {
        $grouped = [];
        foreach ($messages as $message) {
            if (!is_string($message)) {
                continue;
            }
            $field = cbRegistrationErrorField($message);
            if ($field !== null && !isset($grouped[$field])) {
                $grouped[$field] = $message;
            }
        }
        return $grouped;
    }
}

if (!function_exists('cbRegistrationShowFieldError')) {
    function cbRegistrationShowFieldError(array $errorsByField, string $field): void
    {
        $message = $errorsByField[$field] ?? '';
        if ($message === '') {
            return;
        }

        $safeField = htmlspecialchars($field, ENT_QUOTES, 'UTF-8');
        $safeMessage = htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
        echo '<small class="error-text" id="reg-error-' . $safeField
            . '" role="alert">' . $safeMessage . '</small>';
    }
}
