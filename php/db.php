<?php
// Load config from outside the web root
require_once 'C:/xampp/secrets/config.php';

function getDB() {
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    if ($conn->connect_error) {
        // Protection 10: Do not show errors to users
        error_log("DB Connection Error: " . $conn->connect_error);
        die("A system error occurred. Please try again later.");
    }
    $conn->set_charset("utf8mb4");
    return $conn;
}
?>