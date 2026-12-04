<?php
session_start();
date_default_timezone_set('Asia/Manila');
require_once __DIR__ . '/db.php';

if (
    empty($_SESSION['password_reset_user_id']) ||
    empty($_SESSION['password_reset_id']) ||
    empty($_SESSION['password_reset_token']) ||
    ($_SESSION['password_reset_stage'] ?? '') !== 'verified' ||
    empty($_SESSION['password_reset_authorized_at'])
) {
    header('Location: forgot_password.php');
    exit;
}

// The reset authorization is short-lived even if the browser session remains open.
if (time() - (int)$_SESSION['password_reset_authorized_at'] > 600) {
    unset(
        $_SESSION['password_reset_user_id'],
        $_SESSION['password_reset_email'],
        $_SESSION['password_reset_id'],
        $_SESSION['password_reset_token'],
        $_SESSION['password_reset_stage'],
        $_SESSION['password_reset_authorized_at']
    );
    header('Location: forgot_password.php');
    exit;
}

$userId = (int)$_SESSION['password_reset_user_id'];
$resetId = (int)$_SESSION['password_reset_id'];
$sessionToken = (string)$_SESSION['password_reset_token'];
$tokenHash = hash('sha256', $sessionToken);
$error = '';
$success = '';

if (empty($_SESSION['reset_password_csrf'])) {
    $_SESSION['reset_password_csrf'] = bin2hex(random_bytes(32));
}

// Confirm that the reset token belongs to this account and is still unused and valid.
$checkStmt = $conn->prepare(
    'SELECT id
     FROM password_resets
     WHERE id = ? AND user_id = ? AND token_hash = ?
       AND used_at IS NULL AND expires_at > NOW()
     LIMIT 1'
);

if (!$checkStmt) {
    http_response_code(500);
    exit('Unable to verify password reset authorization. Please try again later.');
}

$checkStmt->bind_param('iis', $resetId, $userId, $tokenHash);
$checkStmt->execute();
$checkResult = $checkStmt->get_result();
$validReset = $checkResult && $checkResult->num_rows === 1;
$checkStmt->close();

if (!$validReset) {
    unset(
        $_SESSION['password_reset_user_id'],
        $_SESSION['password_reset_email'],
        $_SESSION['password_reset_id'],
        $_SESSION['password_reset_token'],
        $_SESSION['password_reset_stage'],
        $_SESSION['password_reset_authorized_at']
    );
    $error = 'Your password reset session is invalid or has expired. Please restart password recovery.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $validReset) {
    $csrf = $_POST['csrf_token'] ?? '';
    $password = $_POST['new_password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    if (!is_string($csrf) || !hash_equals($_SESSION['reset_password_csrf'], $csrf)) {
        $error = 'Your session token is invalid. Please refresh the page and try again.';
    } elseif (!is_string($password) || !is_string($confirmPassword)) {
        $error = 'Please enter a valid password.';
    } elseif (strlen($password) < 8) {
        $error = 'Your new password must contain at least 8 characters.';
    } elseif (strlen($password) > 72) {
        $error = 'Your password is too long.';
    } elseif ($password !== $confirmPassword) {
        $error = 'The password confirmation does not match.';
    } else {
        $newPasswordHash = password_hash($password, PASSWORD_DEFAULT);

        if ($newPasswordHash === false) {
            $error = 'Unable to secure your new password. Please try again.';
        } else {
            $conn->begin_transaction();

            try {
                // Consume the reset token atomically before changing the password.
                $consumeStmt = $conn->prepare(
                    'UPDATE password_resets
                     SET used_at = NOW()
                     WHERE id = ? AND user_id = ? AND token_hash = ?
                       AND used_at IS NULL AND expires_at > NOW()'
                );

                if (!$consumeStmt) {
                    throw new RuntimeException('Could not prepare reset-token validation.');
                }

                $consumeStmt->bind_param('iis', $resetId, $userId, $tokenHash);
                if (!$consumeStmt->execute() || $consumeStmt->affected_rows !== 1) {
                    throw new RuntimeException('The password reset authorization is no longer valid.');
                }
                $consumeStmt->close();

                $updateStmt = $conn->prepare(
                    'UPDATE users
                     SET password = ?, failed_attempts = 0, locked_until = NULL
                     WHERE id = ?'
                );

                if (!$updateStmt) {
                    throw new RuntimeException('Could not prepare password update.');
                }

                $updateStmt->bind_param('si', $newPasswordHash, $userId);
                if (!$updateStmt->execute() || $updateStmt->affected_rows > 1) {
                    throw new RuntimeException('Could not update the account password.');
                }
                $updateStmt->close();

                // Invalidate any other outstanding reset tokens for this account.
                $invalidateStmt = $conn->prepare(
                    'UPDATE password_resets
                     SET used_at = NOW()
                     WHERE user_id = ? AND used_at IS NULL'
                );

                if ($invalidateStmt) {
                    $invalidateStmt->bind_param('i', $userId);
                    $invalidateStmt->execute();
                    $invalidateStmt->close();
                }

                $conn->commit();

                // End the recovery session and require a normal login with the new password.
                unset(
                    $_SESSION['password_reset_user_id'],
                    $_SESSION['password_reset_email'],
                    $_SESSION['password_reset_id'],
                    $_SESSION['password_reset_token'],
                    $_SESSION['password_reset_stage'],
                    $_SESSION['password_reset_authorized_at'],
                    $_SESSION['password_reset_verified_at'],
                    $_SESSION['password_reset_otp_id'],
                    $_SESSION['password_reset_otp_sent_at'],
                    $_SESSION['security_verify_attempts'],
                    $_SESSION['verify_security_csrf'],
                    $_SESSION['verify_reset_otp_csrf'],
                    $_SESSION['reset_password_csrf']
                );

                session_regenerate_id(true);
                $success = 'Your password has been changed successfully. You can now sign in using your new password.';
                $validReset = false;
            } catch (Throwable $e) {
                $conn->rollback();
                error_log('Password reset update error: ' . $e->getMessage());
                $error = 'Unable to update your password. Please try again.';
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
<title>Reset Password | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;margin:0;padding:0;font-family:"Segoe UI",Arial,sans-serif}
body{min-height:100vh;background:var(--cream);color:var(--text);display:flex;align-items:center;justify-content:center;padding:24px}
.card{width:100%;max-width:490px;background:var(--white);border:1px solid var(--border);border-radius:18px;padding:36px;box-shadow:0 16px 45px rgba(21,61,46,.08)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:30px}
.brand-icon{width:46px;height:46px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}
.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted);margin-top:3px}
.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800;margin-bottom:10px}
h1{font-size:28px;color:var(--green);margin-bottom:9px}
.intro{font-size:13px;line-height:1.7;color:var(--muted);margin-bottom:22px}
label{display:block;font-size:12px;font-weight:800;color:#35453A;margin-bottom:8px}
input{width:100%;height:48px;border:1px solid var(--border);border-radius:9px;background:#fff;padding:0 13px;font-size:13px;color:var(--text);outline:none;margin-bottom:17px}
input:focus{border-color:var(--green-light);box-shadow:0 0 0 3px rgba(52,118,83,.12)}
button{width:100%;height:49px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer;margin-top:3px}
button:hover{background:var(--green-light)}
.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC;border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.6;margin-bottom:18px}
.success{background:var(--mint);color:#365B40;border:1px solid #D5E8D8;border-radius:10px;padding:14px;font-size:12px;line-height:1.6;margin-bottom:18px}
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

    <?php if ($success !== ''): ?>
        <div class="eyebrow">Account recovery · Complete</div>
        <h1>Password updated</h1>
        <div class="success"><?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?></div>
        <a href="login.php">Return to sign in</a>
    <?php else: ?>
        <div class="eyebrow">Account recovery · Step 5</div>
        <h1>Create a new password</h1>
        <p class="intro">Choose a new password with at least 8 characters, then enter it again to confirm.</p>

        <?php if ($error !== ''): ?>
            <div class="error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <?php if ($validReset): ?>
        <form method="POST" action="reset_password.php">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['reset_password_csrf'], ENT_QUOTES, 'UTF-8') ?>">
            <label for="new_password">New password</label>
            <input type="password" id="new_password" name="new_password" minlength="8" maxlength="4096" autocomplete="new-password" required>
            <label for="confirm_password">Confirm new password</label>
            <input type="password" id="confirm_password" name="confirm_password" minlength="8" maxlength="4096" autocomplete="new-password" required>
            <button type="submit">Update Password</button>
        </form>
        <?php endif; ?>
        <p class="back"><a href="login.php">Return to sign in</a></p>
    <?php endif; ?>
</main>
</body>
</html>
