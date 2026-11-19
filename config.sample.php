<?php
/**
 * ConsultBook - Configuration Template
 *
 * IT 107 Final Laboratory Project
 *
 * This file contains FAKE values only.
 * Never store real passwords or encryption keys here.
 *
 * The actual configuration is stored at:
 * C:\xampp\secrets\config.php
 */

// ======================================
// DATABASE CONFIGURATION
// ======================================

define('DB_HOST', '127.0.0.1');

define('DB_USER', 'YOUR_DATABASE_USERNAME');

define('DB_PASS', 'YOUR_DATABASE_PASSWORD');

define('DB_NAME', 'consultation_db');


// ======================================
// ENCRYPTION CONFIGURATION
// ======================================

// Replace this placeholder with a securely generated
// base64-encoded 32-byte key in the PRIVATE config.php.

define(
    'ENCRYPTION_KEY',
    'REPLACE_WITH_BASE64_ENCODED_32_BYTE_KEY'
);


// ======================================
// EMAIL CONFIGURATION
// ======================================

// These are placeholders for the final
// Gmail SMTP integration.

define('SMTP_HOST', 'smtp.gmail.com');

define('SMTP_USER', 'YOUR_GMAIL_ADDRESS');

define('SMTP_PASS', 'YOUR_GMAIL_APP_PASSWORD');
