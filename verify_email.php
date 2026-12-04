<?php
date_default_timezone_set('Asia/Manila');

require_once __DIR__ . "/db.php";
$message = "";
$status = "error";

if (!isset($_GET['token']) || empty($_GET['token'])) {
    $message = "Invalid verification link.";
} else {
    $token = $_GET['token'];
    $tokenHash = hash('sha256', $token);

    $stmt = $conn->prepare("
        SELECT id FROM users
        WHERE email_verification_token = ?
        AND email_verification_expires > NOW()
        AND email_verified = 0
        LIMIT 1
    ");

    $stmt->bind_param("s", $tokenHash);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($user = $result->fetch_assoc()) {
        $update = $conn->prepare("
            UPDATE users
            SET email_verified = 1,
                email_verification_token = NULL,
                email_verification_expires = NULL
            WHERE id = ?
        ");

        $update->bind_param("i", $user['id']);

        if ($update->execute()) {
            $message = "Your email has been successfully verified!";
            $status = "success";
        }

        $update->close();
    } else {
        $message = "Invalid or expired verification link.";
    }

    $stmt->close();
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Email Verification - SECU1</title>
</head>
<body>
    <h2>Email Verification</h2>
    <p style="color: <?= $status === 'success' ? 'green' : 'red' ?>">
        <?= htmlspecialchars($message) ?>
    </p>
    <a href="login.php">Go to Login</a>
</body>
</html>
