<?php
session_start();
date_default_timezone_set('Asia/Manila');

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/mail.php';

if (
    empty($_SESSION['password_reset_user_id']) ||
    empty($_SESSION['password_reset_email']) ||
    ($_SESSION['password_reset_stage'] ?? '') !== 'otp_pending' ||
    empty($_SESSION['password_reset_verified_at'])
) {
    header('Location: forgot_password.php');
    exit;
}

// Security-question verification must have happened recently.
if (time() - (int)$_SESSION['password_reset_verified_at'] > 600) {
    unset(
        $_SESSION['password_reset_user_id'],
        $_SESSION['password_reset_email'],
        $_SESSION['password_reset_stage'],
        $_SESSION['password_reset_verified_at'],
        $_SESSION['password_reset_otp_id']
    );
    header('Location: forgot_password.php');
    exit;
}

$userId = (int)$_SESSION['password_reset_user_id'];
$email = (string)$_SESSION['password_reset_email'];
$message = '';
$messageType = 'error';

// If an OTP was already sent in this session, do not silently send another on refresh.
if (
    ($_SESSION['password_reset_stage'] ?? '') === 'otp_sent' &&
    !empty($_SESSION['password_reset_otp_id'])
) {
    header('Location: verify_reset_otp.php');
    exit;
}

// Confirm that this is still the verified email attached to this account.
$userStmt = $conn->prepare(
    'SELECT email, email_verified FROM users WHERE id = ? LIMIT 1'
);

if (!$userStmt) {
    http_response_code(500);
    exit('Unable to prepare password recovery. Please try again later.');
}

$userStmt->bind_param('i', $userId);
$userStmt->execute();
$userResult = $userStmt->get_result();
$user = ($userResult && $userResult->num_rows === 1) ? $userResult->fetch_assoc() : null;
$userStmt->close();

if (
    !$user ||
    (int)$user['email_verified'] !== 1 ||
    !hash_equals((string)$user['email'], $email)
) {
    unset(
        $_SESSION['password_reset_user_id'],
        $_SESSION['password_reset_email'],
        $_SESSION['password_reset_stage'],
        $_SESSION['password_reset_verified_at']
    );
    header('Location: forgot_password.php');
    exit;
}

// Invalidate any older unused password-reset OTPs for this account.
$invalidateStmt = $conn->prepare(
    "UPDATE email_otps
     SET used_at = NOW()
     WHERE user_id = ? AND purpose = 'password_reset' AND used_at IS NULL"
);

if (!$invalidateStmt) {
    http_response_code(500);
    exit('Unable to prepare the verification code. Please try again later.');
}

$invalidateStmt->bind_param('i', $userId);
if (!$invalidateStmt->execute()) {
    $invalidateStmt->close();
    http_response_code(500);
    exit('Unable to prepare the verification code. Please try again later.');
}
$invalidateStmt->close();

// Generate a cryptographically secure six-digit code and store only its hash.
$otp = (string)random_int(100000, 999999);
$otpHash = password_hash($otp, PASSWORD_DEFAULT);
$expiresAt = date('Y-m-d H:i:s', time() + 300);
$purpose = 'password_reset';

$insertStmt = $conn->prepare(
    'INSERT INTO email_otps (user_id, email, otp_hash, purpose, expires_at, attempts)
     VALUES (?, ?, ?, ?, ?, 0)'
);

if (!$insertStmt) {
    http_response_code(500);
    exit('Unable to create a verification code. Please try again later.');
}

$insertStmt->bind_param('issss', $userId, $email, $otpHash, $purpose, $expiresAt);

if (!$insertStmt->execute()) {
    $insertStmt->close();
    http_response_code(500);
    exit('Unable to create a verification code. Please try again later.');
}

$otpId = (int)$insertStmt->insert_id;
$insertStmt->close();

$safeOtp = htmlspecialchars($otp, ENT_QUOTES, 'UTF-8');
$htmlBody = '
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;color:#203027">
        <div style="background:#153D2E;padding:22px 26px;border-radius:12px 12px 0 0;color:#fff">
            <h2 style="margin:0">Pennywise</h2>
            <p style="margin:6px 0 0;color:#D5E5D8;font-size:12px">PERSONAL EXPENSES TRACKER</p>
        </div>
        <div style="border:1px solid #DDE6DE;border-top:0;padding:26px;border-radius:0 0 12px 12px">
            <h2 style="color:#153D2E;margin-top:0">Password reset verification</h2>
            <p>Use this one-time password to continue resetting your Pennywise password:</p>
            <div style="font-size:30px;letter-spacing:8px;font-weight:800;color:#153D2E;background:#E9F3EB;padding:18px;text-align:center;border-radius:10px">'
                . $safeOtp .
            '</div>
            <p>This code expires in <strong>5 minutes</strong> and can only be used once.</p>
            <p style="font-size:12px;color:#77847B">If you did not request a password reset, you can ignore this email. Do not share this code with anyone.</p>
        </div>
    </div>';

$sent = false;
try {
    $sent = sendSECU1Email(
        $email,
        'Pennywise User',
        'Your Pennywise password reset code',
        $htmlBody,
        'Your Pennywise password reset code is ' . $otp . '. It expires in 5 minutes.'
    );
} catch (Throwable $e) {
    error_log('Password reset OTP send error: ' . $e->getMessage());
    $sent = false;
}

if (!$sent) {
    // Do not leave a usable code behind if the email could not be delivered.
    $failedStmt = $conn->prepare('UPDATE email_otps SET used_at = NOW() WHERE id = ? AND user_id = ?');
    if ($failedStmt) {
        $failedStmt->bind_param('ii', $otpId, $userId);
        $failedStmt->execute();
        $failedStmt->close();
    }

    $message = 'We could not send the verification email. Please try again later or contact support.';
} else {
    $_SESSION['password_reset_otp_id'] = $otpId;
    $_SESSION['password_reset_stage'] = 'otp_sent';
    $_SESSION['password_reset_otp_sent_at'] = time();
    $messageType = 'success';
    $message = 'A 6-digit verification code has been sent to your registered email address.';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Password Reset Code | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;margin:0;padding:0;font-family:"Segoe UI",Arial,sans-serif}
body{min-height:100vh;background:var(--cream);color:var(--text);display:flex;align-items:center;justify-content:center;padding:24px}
.card{width:100%;max-width:490px;background:var(--white);border:1px solid var(--border);border-radius:18px;padding:36px;box-shadow:0 16px 45px rgba(21,61,46,.08)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:30px}
.brand-icon{width:46px;height:46px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}
.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted);margin-top:3px}
.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800;margin-bottom:10px}
h1{font-size:27px;color:var(--green);margin-bottom:10px}
p{font-size:13px;line-height:1.7;color:var(--muted)}
.notice{border-radius:10px;padding:14px 15px;font-size:12px;line-height:1.6;margin:22px 0}
.notice.success{background:var(--mint);color:#365B40;border:1px solid #D5E8D8}
.notice.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC}
button{width:100%;height:48px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer;margin-top:8px}
button:hover{background:var(--green-light)}
a{display:block;text-align:center;margin-top:18px;color:var(--green-light);font-size:12px;font-weight:800;text-decoration:none}
a:hover{text-decoration:underline}
</style>
</head>
<body>
<main class="card">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div>
    </div>
    <div class="eyebrow">Account recovery · Step 3</div>
    <h1>Email verification</h1>
    <p>We are sending a one-time verification code to the verified email address on your account.</p>

    <div class="notice <?= $messageType === 'success' ? 'success' : 'error' ?>">
        <?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?>
    </div>

    <?php if ($messageType === 'success'): ?>
        <form action="verify_reset_otp.php" method="GET">
            <button type="submit">Continue to OTP verification</button>
        </form>
    <?php else: ?>
        <a href="forgot_password.php">Restart password recovery</a>
    <?php endif; ?>
    <a href="login.php">Return to sign in</a>
</main>
</body>
</html>
