<?php
session_start();
date_default_timezone_set('Asia/Manila');
require_once __DIR__ . '/db.php';

if (
    empty($_SESSION['password_reset_user_id']) ||
    empty($_SESSION['password_reset_email']) ||
    ($_SESSION['password_reset_stage'] ?? '') !== 'security_questions'
) {
    header('Location: forgot_password.php');
    exit;
}

$userId = (int) $_SESSION['password_reset_user_id'];
$email = (string) $_SESSION['password_reset_email'];
$error = '';
$questions = [];

if (!isset($_SESSION['security_verify_attempts'])) {
    $_SESSION['security_verify_attempts'] = 0;
}
if (empty($_SESSION['verify_security_csrf'])) {
    $_SESSION['verify_security_csrf'] = bin2hex(random_bytes(32));
}

if ((int) $_SESSION['security_verify_attempts'] >= 3) {
    $error = 'For your security, verification is temporarily unavailable. Please restart the password recovery process later.';
} else {
    $stmt = $conn->prepare(
        'SELECT id, question_text, answer_hash
         FROM user_security_questions
         WHERE user_id = ?
         ORDER BY question_number ASC
         LIMIT 3'
    );

    if (!$stmt) {
        http_response_code(500);
        exit('Unable to load your security questions. Please try again later.');
    }

    $stmt->bind_param('i', $userId);
    $stmt->execute();
    $result = $stmt->get_result();

    while ($row = $result->fetch_assoc()) {
        $questions[] = $row;
    }
    $stmt->close();

    if (count($questions) !== 3) {
        unset(
            $_SESSION['password_reset_user_id'],
            $_SESSION['password_reset_email'],
            $_SESSION['password_reset_stage']
        );
        http_response_code(400);
        exit('Security questions are not configured for this account. Please contact support.');
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $error === '') {
    $csrf = $_POST['csrf_token'] ?? '';
    $answers = $_POST['answer'] ?? [];

    if (!is_string($csrf) || !hash_equals($_SESSION['verify_security_csrf'], $csrf)) {
        $error = 'Your session token is invalid. Please refresh the page and try again.';
    } elseif (!is_array($answers) || count($answers) !== 3) {
        $error = 'Please answer all three security questions.';
    } else {
        $allCorrect = true;

        foreach ($questions as $index => $question) {
            $answer = $answers[$index] ?? '';
            if (!is_string($answer) || trim($answer) === '' || strlen($answer) > 255) {
                $allCorrect = false;
                break;
            }

            // Match the normalization used when the answers were first saved.
            $normalizedAnswer = strtolower(trim($answer));
            if (!password_verify($normalizedAnswer, $question['answer_hash'])) {
                $allCorrect = false;
                break;
            }
        }

        if ($allCorrect) {
            $_SESSION['password_reset_stage'] = 'otp_pending';
            $_SESSION['password_reset_verified_at'] = time();
            unset($_SESSION['security_verify_attempts'], $_SESSION['verify_security_csrf']);

            header('Location: send_reset_otp.php');
            exit;
        }

        $_SESSION['security_verify_attempts']++;
        $remaining = 3 - (int) $_SESSION['security_verify_attempts'];

        if ($remaining <= 0) {
            $error = 'Your answers could not be verified. For your security, please restart the password recovery process later.';
        } else {
            $error = 'One or more answers are incorrect. Please try again. Attempts remaining: ' . $remaining . '.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Verify Security Questions | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;margin:0;padding:0;font-family:"Segoe UI",Arial,sans-serif}
body{min-height:100vh;background:var(--cream);color:var(--text);display:flex;align-items:center;justify-content:center;padding:26px}
.card{width:100%;max-width:650px;background:var(--white);border:1px solid var(--border);border-radius:18px;padding:36px;box-shadow:0 16px 45px rgba(21,61,46,.08)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:28px}
.brand-icon{width:46px;height:46px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}
.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted);margin-top:3px}
.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800;margin-bottom:10px}
h1{font-size:28px;color:var(--green);margin-bottom:9px}
.intro{font-size:13px;line-height:1.7;color:var(--muted);margin-bottom:22px}
.notice{background:var(--mint);color:#365B40;border-radius:10px;padding:13px 15px;font-size:12px;line-height:1.6;margin-bottom:20px}
.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC;border-radius:10px;padding:12px 14px;font-size:12px;line-height:1.6;margin-bottom:18px}
.question{padding:17px 0;border-top:1px solid var(--border)}
.question label{display:block;font-size:12px;font-weight:800;color:#35453A;margin-bottom:9px}
.question input{width:100%;height:46px;border:1px solid var(--border);border-radius:9px;background:#fff;padding:0 12px;font-size:13px;color:var(--text);outline:none}
.question input:focus{border-color:var(--green-light);box-shadow:0 0 0 3px rgba(52,118,83,.12)}
button{width:100%;height:49px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer;margin-top:18px}
button:hover{background:var(--green-light)}
.back{text-align:center;margin-top:18px;font-size:12px;color:var(--muted)}
a{color:var(--green-light);font-weight:800;text-decoration:none}
a:hover{text-decoration:underline}
@media(max-width:560px){body{padding:14px}.card{padding:24px 19px}h1{font-size:24px}}
</style>
</head>
<body>
<main class="card">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div>
    </div>

    <div class="eyebrow">Account recovery · Step 2</div>
    <h1>Verify your security questions</h1>
    <p class="intro">Answer the three questions you selected when setting up your account security. Your answers are checked securely and are not displayed back to you.</p>
    <div class="notice">For your protection, you have a maximum of three attempts in this recovery session.</div>

    <?php if ($error !== ''): ?>
        <div class="error"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>

    <?php if (count($questions) === 3 && (int)($_SESSION['security_verify_attempts'] ?? 0) < 3): ?>
    <form method="POST" action="verify_security_questions.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['verify_security_csrf'], ENT_QUOTES, 'UTF-8') ?>">
        <?php foreach ($questions as $index => $question): ?>
            <section class="question">
                <label for="answer<?= $index ?>">Security question <?= $index + 1 ?>: <?= htmlspecialchars($question['question_text'], ENT_QUOTES, 'UTF-8') ?></label>
                <input
                    type="text"
                    id="answer<?= $index ?>"
                    name="answer[]"
                    maxlength="255"
                    autocomplete="off"
                    required
                    placeholder="Enter your answer"
                >
            </section>
        <?php endforeach; ?>
        <button type="submit">Verify Answers</button>
    </form>
    <?php endif; ?>

    <p class="back"><a href="login.php">Return to sign in</a></p>
</main>
</body>
</html>
