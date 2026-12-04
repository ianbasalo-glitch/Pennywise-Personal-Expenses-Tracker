<?php
session_start();
date_default_timezone_set('Asia/Manila');
require_once __DIR__ . '/db.php';

$error = '';
$success = '';

if (empty($_SESSION['forgot_password_csrf'])) {
    $_SESSION['forgot_password_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? '';
    $email = trim($_POST['email'] ?? '');

    if (!is_string($csrf) || !hash_equals($_SESSION['forgot_password_csrf'], $csrf)) {
        $error = 'Your session token is invalid. Please refresh the page and try again.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Please enter a valid email address.';
    } else {
        $stmt = $conn->prepare(
            'SELECT id, email, email_verified FROM users WHERE email = ? LIMIT 1'
        );

        if (!$stmt) {
            $error = 'Unable to process your request right now.';
        } else {
            $stmt->bind_param('s', $email);
            $stmt->execute();
            $result = $stmt->get_result();
            $user = ($result && $result->num_rows === 1) ? $result->fetch_assoc() : null;
            $stmt->close();

            // Use the same response for unknown and unverified accounts to reduce account enumeration.
            if ($user && (int)$user['email_verified'] === 1) {
                $_SESSION['password_reset_user_id'] = (int)$user['id'];
                $_SESSION['password_reset_email'] = $user['email'];
                $_SESSION['password_reset_stage'] = 'security_questions';
                unset($_SESSION['password_reset_otp_id'], $_SESSION['password_reset_token']);
                header('Location: verify_security_questions.php');
                exit;
            }

            $success = 'If that email belongs to a verified account, you can continue with the recovery process.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Forgot Password | Pennywise</title>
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
.intro{font-size:13px;line-height:1.7;color:var(--muted);margin-bottom:24px}
label{display:block;font-size:12px;font-weight:800;color:#35453A;margin-bottom:8px}
input{width:100%;height:48px;border:1px solid var(--border);border-radius:9px;background:#fff;padding:0 13px;font-size:13px;color:var(--text);outline:none;margin-bottom:16px}
input:focus{border-color:var(--green-light);box-shadow:0 0 0 3px rgba(52,118,83,.12)}
button{width:100%;height:49px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer}
button:hover{background:var(--green-light)}
.error,.success{border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.6;margin-bottom:18px}
.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC}
.success{background:var(--mint);color:#365B40}
.back{text-align:center;margin-top:22px;font-size:12px;color:var(--muted)}
a{color:var(--green-light);font-weight:800;text-decoration:none}a:hover{text-decoration:underline}
@media(max-width:520px){.card{padding:26px 20px}h1{font-size:24px}}
</style>
</head>
<body>
<main class="card">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div>
    </div>
    <div class="eyebrow">Account recovery</div>
    <h1>Forgot your password?</h1>
    <p class="intro">Enter the email address registered to your Pennywise account. We will guide you through security-question and email verification before allowing a password reset.</p>

    <?php if ($error !== ''): ?>
        <div class="error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>
    <?php if ($success !== ''): ?>
        <div class="success"><?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>

    <form method="POST" action="forgot_password.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['forgot_password_csrf'], ENT_QUOTES, 'UTF-8') ?>">
        <label for="email">Registered email address</label>
        <input type="email" id="email" name="email" placeholder="you@example.com" autocomplete="email" required value="<?= htmlspecialchars($_POST['email'] ?? '', ENT_QUOTES, 'UTF-8') ?>">
        <button type="submit">Continue to verification</button>
    </form>
    <p class="back"><a href="login.php">Back to sign in</a></p>
</main>
</body>
</html>
