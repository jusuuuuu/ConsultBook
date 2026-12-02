<?php
declare(strict_types=1);

/**
 * ConsultBook Security Policy
 * Centralized settings for the IT 107 system.
 */

// Registration
const CB_USERNAME_MIN_LENGTH = 6;
const CB_USERNAME_MAX_LENGTH = 20;
const CB_PASSWORD_MIN_LENGTH = 8;
const CB_PASSWORD_MAX_LENGTH = 64;
const CB_NAME_MIN_LENGTH = 2;
const CB_NAME_MAX_LENGTH = 50;

// Login and progressive account lockout
const CB_FORGOT_LINK_FAILURES = 2;
const CB_LOCKOUT_TIER_1_SECONDS = 15;
const CB_LOCKOUT_TIER_2_SECONDS = 30;
const CB_LOCKOUT_TIER_3_SECONDS = 60;

// IP blocking (failures across accounts)
const CB_IP_BLOCK_THRESHOLD = 10;
const CB_IP_BLOCK_WINDOW_MINUTES = 10;
const CB_IP_BLOCK_DURATION_MINUTES = 10;

// OTP security
const CB_OTP_EXPIRY_MINUTES = 5;
const CB_OTP_MAX_ATTEMPTS = 3;
const CB_OTP_RESEND_COOLDOWN_SECONDS = 60;
const CB_OTP_MAX_RESENDS = 3;
const CB_OTP_RESEND_WINDOW_MINUTES = 15;

// Keep the pending login session open long enough to request a replacement
// after a five-minute code expires. This is not the logged-in idle timeout.
const CB_PENDING_LOGIN_TIMEOUT_SECONDS = 600;

// Logged-in sessions
const CB_IDLE_TIMEOUT_MINUTES = 15;
const CB_IDLE_TIMEOUT_SECONDS = CB_IDLE_TIMEOUT_MINUTES * 60;
const CB_IDLE_WARNING_SECONDS = 60;

// DEMO SWITCH: false = normal 15-minute inactivity timeout; true = fixed 10-second demo.
// For demo testing, log out and sign in again after changing this setting.
const CB_SESSION_DEMO_MODE = false;
const CB_DEMO_SESSION_SECONDS = 10;
const CB_DEMO_WARNING_SECONDS = 5;

/**
 * The authoritative remaining lifetime for an authenticated session.
 * Demo time is anchored once when the protected workspace first opens;
 * clicks, requests, and navigation must NOT extend it.
 */
function cbSessionRemainingSeconds(array $session, int $now): int
{
    $lastActivity = $session['last_activity'] ?? null;
    if (!is_int($lastActivity) || $lastActivity > $now) {
        return 0;
    }

    $start = CB_SESSION_DEMO_MODE
        ? ($session['cb_demo_started_at'] ?? null)
        : $lastActivity;
    $timeout = CB_SESSION_DEMO_MODE
        ? CB_DEMO_SESSION_SECONDS
        : CB_IDLE_TIMEOUT_SECONDS;

    if (!is_int($start) || $start > $now) {
        return 0;
    }

    return max(0, $timeout - ($now - $start));
}

// Password reset authorization
const CB_RESET_AUTHORIZATION_SECONDS = 600;
