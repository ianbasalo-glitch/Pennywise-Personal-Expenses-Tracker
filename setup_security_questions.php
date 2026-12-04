<?php
session_start();
require_once __DIR__ . "/security_config.php";
sec_apply_idle_timeout();
date_default_timezone_set('Asia/Manila');
require_once __DIR__ . '/db.php';

if (empty($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['user_id'];
$message = '';
$messageType = 'error';

$questions = [
    1 => 'What was the name of your first school?',
    2 => 'What city were you born in?',
    3 => 'What was the name of your childhood best friend?',
    4 => 'What is the first name of your oldest cousin?',
    5 => 'What was the name of your first pet?',
    6 => 'What is the name of the street where you grew up?'
];

// If three questions are already configured, this initial setup page is complete.
$countStmt = $conn->prepare('SELECT COUNT(*) AS total FROM user_security_questions WHERE user_id = ?');
if (!$countStmt) {
    http_response_code(500);
    exit('Unable to check security-question setup.');
}
$countStmt->bind_param('i', $userId);
$countStmt->execute();
$countResult = $countStmt->get_result()->fetch_assoc();
$countStmt->close();

if ((int)($countResult['total'] ?? 0) >= 3) {
    header('Location: dashboard.php');
    exit;
}

if (empty($_SESSION['security_questions_csrf'])) {
    $_SESSION['security_questions_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? '';
    $selected = $_POST['question'] ?? [];
    $answers = $_POST['answer'] ?? [];

    if (!is_string($csrf) || !hash_equals($_SESSION['security_questions_csrf'], $csrf)) {
        $message = 'Your session token is invalid. Please refresh the page and try again.';
    } elseif (!is_array($selected) || !is_array($answers) || count($selected) !== 3 || count($answers) !== 3) {
        $message = 'Please complete all three security questions.';
    } else {
        $normalized = [];
        $valid = true;

        for ($i = 0; $i < 3; $i++) {
            $questionId = filter_var($selected[$i] ?? null, FILTER_VALIDATE_INT);
            $answer = trim((string)($answers[$i] ?? ''));

            if (!$questionId || !isset($questions[$questionId]) || $answer === '' || strlen($answer) > 255) {
                $valid = false;
                break;
            }

            $normalized[] = [
                'number' => (int)$questionId,
                'text' => $questions[$questionId],
                'answer_hash' => password_hash(strtolower($answer), PASSWORD_DEFAULT)
            ];
        }

        $questionNumbers = array_column($normalized, 'number');
        if (!$valid || count(array_unique($questionNumbers)) !== 3) {
            $message = 'Choose three different questions and provide an answer for each.';
        } else {
            $conn->begin_transaction();
            try {
                // Replace any incomplete setup records for this account.
                $deleteStmt = $conn->prepare('DELETE FROM user_security_questions WHERE user_id = ?');
                if (!$deleteStmt) {
                    throw new RuntimeException('Could not prepare security-question update.');
                }
                $deleteStmt->bind_param('i', $userId);
                if (!$deleteStmt->execute()) {
                    throw new RuntimeException('Could not update security questions.');
                }
                $deleteStmt->close();

                $insertStmt = $conn->prepare(
                    'INSERT INTO user_security_questions (user_id, question_number, question_text, answer_hash) VALUES (?, ?, ?, ?)'
                );
                if (!$insertStmt) {
                    throw new RuntimeException('Could not prepare security-question save.');
                }

                foreach ($normalized as $item) {
                    $insertStmt->bind_param('iiss', $userId, $item['number'], $item['text'], $item['answer_hash']);
                    if (!$insertStmt->execute()) {
                        throw new RuntimeException('Could not save a security question.');
                    }
                }
                $insertStmt->close();
                $conn->commit();

                unset($_SESSION['security_questions_csrf']);
                header('Location: dashboard.php?security_setup=complete');
                exit;
            } catch (Throwable $e) {
                $conn->rollback();
                error_log('Security question setup error: ' . $e->getMessage());
                $message = 'Unable to save your security questions. Please try again.';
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
<title>Security Questions | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;margin:0;padding:0;font-family:"Segoe UI",Arial,sans-serif}
body{min-height:100vh;background:var(--cream);color:var(--text);display:flex;align-items:center;justify-content:center;padding:28px}
.card{width:100%;max-width:680px;background:var(--white);border:1px solid var(--border);border-radius:18px;padding:36px;box-shadow:0 16px 45px rgba(21,61,46,.08)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:28px}
.brand-icon{width:46px;height:46px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}
.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted);margin-top:3px}
.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800;margin-bottom:10px}
h1{font-size:28px;color:var(--green);margin-bottom:9px}.intro{font-size:13px;line-height:1.7;color:var(--muted);margin-bottom:22px}
.notice{background:var(--mint);color:#365B40;border-radius:10px;padding:13px 15px;font-size:12px;line-height:1.6;margin-bottom:20px}
.error{background:#FFF0EF;color:#A63732;border:1px solid #F2CFCC;border-radius:10px;padding:12px 14px;font-size:12px;margin-bottom:18px}
.question{padding:17px 0;border-top:1px solid var(--border)}.question label{display:block;font-size:12px;font-weight:800;color:#35453A;margin-bottom:8px}
select,input{width:100%;height:46px;border:1px solid var(--border);border-radius:9px;background:#fff;padding:0 12px;font-size:13px;color:var(--text);outline:none;margin-bottom:12px}
select:focus,input:focus{border-color:var(--green-light);box-shadow:0 0 0 3px rgba(52,118,83,.12)}
button{width:100%;height:49px;border:0;border-radius:10px;background:var(--green);color:#fff;font-size:13px;font-weight:800;cursor:pointer;margin-top:12px}button:hover{background:var(--green-light)}
.small{font-size:11px;color:var(--muted);line-height:1.6;margin-top:15px;text-align:center}
@media(max-width:560px){body{padding:14px}.card{padding:24px 19px}h1{font-size:24px}}
</style>
</head>
<body>
<main class="card">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div>
    </div>
    <div class="eyebrow">Account security</div>
    <h1>Set up your security questions</h1>
    <p class="intro">Choose three different questions and provide answers you can remember. These may be used to help verify your identity during account recovery.</p>
    <div class="notice">Your answers will be securely hashed before they are saved. Use consistent spelling and avoid sharing your answers with anyone.</div>
    <?php if ($message !== ''): ?>
        <div class="error"><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>
    <form method="POST" action="setup_security_questions.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['security_questions_csrf'], ENT_QUOTES, 'UTF-8') ?>">
        <?php for ($i = 0; $i < 3; $i++): ?>
            <section class="question">
                <label for="question<?= $i ?>">Security question <?= $i + 1 ?></label>
                <select id="question<?= $i ?>" name="question[]" required>
                    <option value="">Select a question</option>
                    <?php foreach ($questions as $number => $questionText): ?>
                        <option value="<?= $number ?>" <?= (isset($_POST['question'][$i]) && (string)$_POST['question'][$i] === (string)$number) ? 'selected' : '' ?>><?= htmlspecialchars($questionText, ENT_QUOTES, 'UTF-8') ?></option>
                    <?php endforeach; ?>
                </select>
                <label for="answer<?= $i ?>">Your answer</label>
                <input id="answer<?= $i ?>" type="text" name="answer[]" maxlength="255" autocomplete="off" required placeholder="Enter your answer">
            </section>
        <?php endfor; ?>
        <button type="submit">Save Security Questions</button>
    </form>
    <p class="small">You only need to complete this setup once. Keep your answers private.</p>
</main>
</body>
</html>
