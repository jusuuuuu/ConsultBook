<?php
declare(strict_types=1);

/**
 * ConsultBook Security Policy
 *
 * IT 107 Final Laboratory Project
 *
 * Centralized security settings derived
 * from the personalized student seed.
 *
 * D1 = 1
 * D2 = 4
 *
 * This file contains no passwords,
 * encryption keys, or other secrets.
 */

// =========================================
// 1. PERSONALIZED SEED
// =========================================

const CB_SEED_D1 = 1;
const CB_SEED_D2 = 4;


// =========================================
// 2. REGISTRATION REQUIREMENTS
// =========================================

// Username length
const CB_USERNAME_MIN_LENGTH =
    6 + (CB_SEED_D1 % 3);

const CB_USERNAME_MAX_LENGTH =
    16 + (CB_SEED_D2 % 5);

// Password length
const CB_PASSWORD_MIN_LENGTH =
    8 + (CB_SEED_D2 % 4);

const CB_PASSWORD_MAX_LENGTH = 64;

// Name length
const CB_NAME_MIN_LENGTH = 2;

const CB_NAME_MAX_LENGTH =
    20 + CB_SEED_D2;


// =========================================
// 3. AUTHENTICATION QUESTIONS
// =========================================

const CB_AUTH_QUESTION_A =
    (CB_SEED_D2 % 8) + 1;

const CB_AUTH_QUESTION_B =
    ((CB_SEED_D2 + 3) % 8) + 1;

const CB_AUTH_QUESTION_C =
    ((CB_SEED_D2 + 5) % 8) + 1;


// =========================================
// 4. LOGIN SECURITY
// =========================================

// Consecutive failures before showing
// the Forgot Password link
const CB_FORGOT_LINK_FAILURES =
    2 + (CB_SEED_D1 % 2);

// Progressive account lockouts
const CB_LOCKOUT_TIER_1_SECONDS =
    15 + CB_SEED_D1;

const CB_LOCKOUT_TIER_2_SECONDS =
    30 + (2 * CB_SEED_D1);

const CB_LOCKOUT_TIER_3_SECONDS =
    60 + (4 * CB_SEED_D1);


// =========================================
// 5. IP-BLOCKING SECURITY
// =========================================

// Failed attempts from one IP
// across any accounts
const CB_IP_BLOCK_THRESHOLD =
    8 + CB_SEED_D2;

// Sliding failure-count window
const CB_IP_BLOCK_WINDOW_MINUTES = 10;

// Existing temporary block duration
const CB_IP_BLOCK_DURATION_MINUTES = 10;


// =========================================
// 6. OTP SECURITY
// =========================================

// Personalized OTP expiry
const CB_OTP_EXPIRY_MINUTES =
    3 + (CB_SEED_D2 % 3);

// Maximum incorrect attempts per OTP
const CB_OTP_MAX_ATTEMPTS = 3;

// Resend cooldown
const CB_OTP_RESEND_COOLDOWN_SECONDS = 60;

// Resend limit
const CB_OTP_MAX_RESENDS = 3;

// Resend counting window
const CB_OTP_RESEND_WINDOW_MINUTES = 15;
// Pending login session timeout (5 minutes)
// Separate from the 4-minute OTP validity period.
// Allows users to request a replacement after an OTP expires.
const CB_PENDING_LOGIN_TIMEOUT_SECONDS = 300;


// =========================================
// 7. SESSION SECURITY
// =========================================

// Personalized idle timeout in minutes
const CB_IDLE_TIMEOUT_MINUTES =
    5 + (CB_SEED_D1 % 5);

// Convert to seconds
const CB_IDLE_TIMEOUT_SECONDS =
    CB_IDLE_TIMEOUT_MINUTES * 60;

// Show warning 60 seconds before expiry
const CB_IDLE_WARNING_SECONDS = 60;

// =========================================
// PASSWORD RESET AUTHORIZATION
// =========================================

// Maximum time allowed to change a password
// after successful reset OTP verification.
const CB_RESET_AUTHORIZATION_SECONDS = 600;