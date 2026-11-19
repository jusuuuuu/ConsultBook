<?php

/**
 * ConsultBook Registration Validators
 *
 * IT 107 Final Laboratory Project
 */

require_once __DIR__ . '/security_policy.php';

/**
 * Validate a required personal name.
 *
 * Returns an empty string when valid.
 * Otherwise returns a specific error message.
 */
function validateName(
    string $name,
    string $fieldName
): string {

    // 1. Required field
    if ($name === '') {
        return "{$fieldName} is required.";
    }

    // 2. Personalized length requirements
    if (
        strlen($name) < CB_NAME_MIN_LENGTH ||
        strlen($name) > CB_NAME_MAX_LENGTH
    ) {
        return "{$fieldName} must be between "
            . CB_NAME_MIN_LENGTH
            . " and "
            . CB_NAME_MAX_LENGTH
            . " characters.";
    }

    // 3. Reject numbers
    if (preg_match('/[0-9]/', $name)) {
        return "Numbers are not allowed in {$fieldName}.";
    }

    // 4. Reject special characters
    if (preg_match('/[^A-Za-z ]/', $name)) {
        return "Special characters are not allowed in {$fieldName}.";
    }

    // 5. Reject double spaces
    if (str_contains($name, '  ')) {
        return "Double space is not allowed in {$fieldName}.";
    }

    // 6. Reject three identical consecutive letters
    // Case-insensitive: Juaaan and JuAaan are rejected.
    if (preg_match('/([A-Za-z])\1{2}/i', $name)) {
        return "Three consecutive identical letters "
            . "are not allowed in {$fieldName}.";
    }

    // 7. Reject ALL CAPITAL LETTERS
    if (strtoupper($name) === $name) {
        return "Do not use all capital letters in {$fieldName}.";
    }

    // 8. First character must be uppercase
    if (!preg_match('/^[A-Z]/', $name)) {
        return "First letter of {$fieldName} must be capital.";
    }

    // 9. Title Case:
    // Juan Carlo = valid
    // Juan carlo = invalid
    // JuAn = invalid
    if (
        !preg_match(
            '/^[A-Z][a-z]*(?: [A-Z][a-z]*)*$/D',
            $name
        )
    ) {
        return "First letter of each word in {$fieldName} "
            . "must be capital, the rest lowercase.";
    }

    return '';
}
