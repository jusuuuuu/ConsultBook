<?php
// Protection 12: Security Headers
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");

// Protection 13: AES-256 Encryption
function encryptData($data) {
    $cipher = "aes-256-cbc";
    $ivlen = openssl_cipher_iv_length($cipher);
    $iv = openssl_random_pseudo_bytes($ivlen);
    $ciphertext_raw = openssl_encrypt($data, $cipher, base64_decode(ENCRYPTION_KEY), $options=0, $iv);
    return base64_encode($iv . $ciphertext_raw);
}

function decryptData($ciphertext) {
    $cipher = "aes-256-cbc";
    $c = base64_decode($ciphertext);
    $ivlen = openssl_cipher_iv_length($cipher);
    $iv = substr($c, 0, $ivlen);
    $ciphertext_raw = substr($c, $ivlen);
    return openssl_decrypt($ciphertext_raw, $cipher, base64_decode(ENCRYPTION_KEY), $options=0, $iv);
}

// Activity Logger
function logActivity($conn, $event, $username_typed = null, $user_id = null, $details = null) {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? 'UNKNOWN';
    $stmt = $conn->prepare("INSERT INTO activity_logs (event_type, username_typed, user_id, ip_address, user_agent, details) VALUES (?, ?, ?, ?, ?, ?)");
    $stmt->bind_param("ssisss", $event, $username_typed, $user_id, $ip, $ua, $details);
    $stmt->execute();
    $stmt->close();
}

// Generate CSRF Token (Protection 3)
function generateCSRF() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCSRF($token) {
    if (!isset($_SESSION['csrf_token']) || $token !== $_SESSION['csrf_token']) {
        return false;
    }
    return true;
}
?>