<?php
session_start();
header('Content-type: image/png');

$width = 130;
$height = 40;
$image = imagecreatetruecolor($width, $height);

// Colors
$bg_color = imagecolorallocate($image, 35, 78, 112); // Dark Blue
$text_color = imagecolorallocate($image, 255, 255, 255); // White
$line_color = imagecolorallocate($image, 100, 130, 160);

imagefill($image, 0, 0, $bg_color);

// Generate 5 random characters (Letters and Numbers)
$chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // Removed confusing chars like I, 1, O, 0
$captcha_text = '';
for ($i = 0; $i < 5; $i++) {
    $captcha_text .= $chars[rand(0, strlen($chars) - 1)];
}

// Store in session (lowercase for easy comparison)
$_SESSION['captcha_answer'] = strtolower($captcha_text);

// Add noise lines
for($i=0; $i<10; $i++) {
    imageline($image, rand(0,$width), rand(0,$height), rand(0,$width), rand(0,$height), $line_color);
}

// Add dots (pixel noise)
for($i=0; $i<100; $i++) {
    imagesetpixel($image, rand(0,$width), rand(0,$height), $text_color);
}

// Add Text with slight vertical distortion
for ($i = 0; $i < 5; $i++) {
    $y = rand(5, 15); // random Y position
    imagestring($image, 5, 15 + ($i * 20), $y, $captcha_text[$i], $text_color);
}

imagepng($image);
imagedestroy($image);
// Note: No closing ?> tag to prevent accidental whitespace output