<?php
session_start();
date_default_timezone_set('Asia/Manila');
require_once __DIR__ . '/db.php';

if (
    empty($_SESSION['password_reset_user_id']) ||
    empty($_SESSION['password_reset_otp_id']) ||
    ($_SESSION['password_reset_stage'] ?? '') !== 'otp_sent'
) {
    header('Location: forgot_password.php');
    exit;
}

$userId = (int)$_SESSION['password_reset_user_id'];
$otpId = (int)$_SESSION['password_reset_otp_id'];
$email = (string)($_SESSION['password_reset_email'] ?? '');
$error = '';

if (empty($_SESSION['verify_reset_otp_csrf'])) {
    $_SESSION['verify_reset_otp_csrf'] = bin2hex(random_bytes(32));
}

// Load only this user's password-reset OTP.
$stmt = $conn->prepare(
    "SELECT id, otp_hash, expires_at, attempts, used_at
     FROM email_otps
     WHERE id = ? AND user_id = ? AND purpose = 'password_reset'
     LIMIT 1"
);

if (!$stmt) {
    http_response_code(500);
    exit('Unable to verify the code right now. Please try again later.');
}

$stmt->bind_param('ii', $otpId, $userId);
$stmt->execute();
$result = $stmt->get_result();
$otpRecord = ($result && $result->num_rows === 1) ? $result->fetch_assoc() : null;
$stmt->close();

if (
    !$otpRecord ||
    !empty($otpRecord['used_at']) ||
    strtotime($otpRecord['expires_at']) <= time()
) {
    $error = 'This verification code is invalid or has expired. Please restart password recovery.';
}

if ((int)($otpRecord['attempts'] ?? 0) >= 3) {
    $error = 'You have reached the maximum number of OTP attempts. Please restart password recovery.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $error === '') {
    $csrf = $_POST['csrf_token'] ?? '';
    $otpInput = trim($_POST['otp'] ?? '');

    if (!is_string($csrf) || !hash_equals($_SESSION['verify_reset_otp_csrf'], $csrf)) {
        $error = 'Your session token is invalid. Please refresh the page and try again.';
    } elseif (!preg_match('/^\d{6}$/', $otpInput)) {
        $error = 'Please enter the 6-digit verification code.';
    } else {
        // Increment the attempt counter atomically before checking the hash.
        $attemptStmt = $conn->prepare(
            "UPDATE email_otps
             SET attempts = attempts + 1
             WHERE id = ? AND user_id = ? AND purpose = 'password_reset'
               AND used_at IS NULL AND expires_at > NOW() AND attempts < 3"
        );

        if (!$attemptStmt) {
            $error = 'Unable to verify the code right now. Please try again later.';
        } else {
            $attemptStmt->bind_param('ii', $otpId, $userId);
            $attemptStmt->execute();
            $attemptUpdated = $attemptStmt->affected_rows;
            $attemptStmt->close();

            if ($attemptUpdated !== 1) {
                $error = 'This verification code is no longer valid. Please restart password recovery.';
            } elseif (password_verify($otpInput, $otpRecord['otp_hash'])) {
                $conn->begin_transaction();

                try {
                    // Mark the OTP as consumed; it cannot be reused.
                    $consumeStmt = $conn->prepare(
                        "UPDATE email_otps
                         SET used_at = NOW()
                         WHERE id = ? AND user_id = ? AND used_at IS NULL
                           AND expires_at > NOW()"
                    );

                    if (!$consumeStmt) {
                        throw new RuntimeException('Could not prepare OTP consumption.');
                    }

                    $consumeStmt->bind_param('ii', $otpId, $userId);
                    if (!$consumeStmt->execute() || $consumeStmt->affected_rows !== 1) {
                        throw new RuntimeException('The OTP could not be consumed.');
                    }
                    $consumeStmt->close();

                    // Create a separate short-lived, single-use password reset token.
                    $resetToken = bin2hex(random_bytes(32));
                    $resetTokenHash = hash('sha256', $resetToken);
                    $resetExpires = date('Y-m-d H:i:s', time() + 600);

                    $resetStmt = $conn->prepare(
                        'INSERT INTO password_resets (user_id, token_hash, expires_at)
                         VALUES (?, ?, ?)'
                    );

                    if (!$resetStmt) {
                        throw new RuntimeException('Could not prepare password reset authorization.');
                    }

                    $resetStmt->bind_param('iss', $userId, $resetTokenHash, $resetExpires);
                    if (!$resetStmt->execute()) {
                        throw new RuntimeException('Could not create password reset authorization.');
                    }

                    $resetId = (int)$resetStmt->insert_id;
                    $resetStmt->close();

                    $conn->commit();

                    $_SESSION['password_reset_id'] = $resetId;
                    $_SESSION['password_reset_token'] = $resetToken;
                    $_SESSION['password_reset_stage'] = 'verified';
                    $_SESSION['password_reset_authorized_at'] = time();

                    unset(
                        $_SESSION['password_reset_otp_id'],
                        $_SESSION['password_reset_otp_sent_at'],
                        $_SESSION['verify_reset_otp_csrf']
                    );

                    header('Location: reset_password.php');
                    exit;
                } catch (Throwable $e) {
                    $conn->rollback();
                    error_log('Password reset OTP verification error: ' . $e->getMessage());
                    $error = 'Unable to complete verification. Please try again.';
                }
            } else {
                // Refresh the counter after the failed attempt.
                $refreshStmt = $conn->prepare(
                    "SELECT attempts FROM email_otps
                     WHERE id = ? AND user_id = ? AND purpose = 'password_reset'
                     LIMIT 1"
                );

                $attemptsNow = 3;
                if ($refreshStmt) {
                    $refreshStmt->bind_param('ii', $otpId, $userId);
                    $refreshStmt->execute();
                    $refreshResult = $refreshStmt->get_result();
                    if ($refreshResult && ($attemptRow = $refreshResult->fetch_assoc())) {
                        $attemptsNow = (int)$attemptRow['attempts'];
                    }
                    $refreshStmt->close();
                }

                $remaining = max(0, 3 - $attemptsNow);
                $error = $remaining > 0
                    ? 'Incorrect verification code. Attempts remaining: ' . $remaining . '.'
                    : 'You have reached the maximum number of OTP attempts. Please restart password recovery.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Verify OTP | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;margin:0;padding:0;font-family:"Segoe UI",Arial,sans-serif}
body{min-height:100vh;background:var(--cream);color:var(--text);display:flex;align-items:center;justify-content:center;padding:24px}
.card{width:100%;max-width:470px;background:var(--white);border:1px solid var(--border);border-radius:18px;padding:36px;box-shadow:0 16px 45px rgba(21,61,46,.08)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:30px}
.brand-icon{width:46px;height:46px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}
.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted);margin-top:3px}
.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800;margin-bottom:10px}
h1{font-size:28px;color:var(--green);margin-bottom:9px}
.intro{font-size:13px;line-height:1.7;color:var(--muted);margin-bottom:22px}
.notice{background:var(--mint);color:#365B40;border-radius:10px;padding:13px 15px;font-size:12px;line-height:1.6;margin-bottom:20px}
.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC;border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.6;margin-bottom:18px}
label{display:block;font-size:12px;font-weight:800;color:#35453A;margin-bottom:8px}
input{width:100%;height:49px;border:1px solid var(--border);border-radius:9px;background:#fff;padding:0 14px;font-size:20px;letter-spacing:8px;text-align:center;color:var(--text);outline:none;margin-bottom:16px}
input:focus{border-color:var(--green-light);box-shadow:0 0 0 3px rgba(52,118,83,.12)}
button{width:100%;height:49px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer}
button:hover{background:var(--green-light)}
.back{text-align:center;margin-top:20px;font-size:12px}
a{color:var(--green-light);font-weight:800;text-decoration:none}
a:hover{text-decoration:underline}
@media(max-width:520px){.card{padding:26px 20px}h1{font-size:24px}}
</style>
</head>
<body>
<main class="card">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div>
    </div>
    <div class="eyebrow">Account recovery · Step 4</div>
    <h1>Enter your verification code</h1>
    <p class="intro">Enter the 6-digit code sent to your registered email address. The code is valid for 10 minutes.</p>
    <div class="notice">You have up to three attempts to enter the correct code.</div>

    <?php if ($error !== ''): ?>
        <div class="error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>

    <?php if (
        $otpRecord &&
        empty($otpRecord['used_at']) &&
        strtotime($otpRecord['expires_at']) > time() &&
        (int)$otpRecord['attempts'] < 3
    ): ?>
    <form method="POST" action="verify_reset_otp.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['verify_reset_otp_csrf'], ENT_QUOTES, 'UTF-8') ?>">
        <label for="otp">6-digit OTP</label>
        <input type="text" id="otp" name="otp" inputmode="numeric" pattern="[0-9]{6}" minlength="6" maxlength="6" autocomplete="one-time-code" placeholder="000000" required>
        <button type="submit">Verify OTP</button>
    </form>
    <?php endif; ?>

    <p class="back"><a href="login.php">Return to sign in</a></p>
</main>
</body>
</html>
