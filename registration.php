<?php
/**
 * Pennywise - secure three-step registration.
 * Uses the existing secu1.users and secu1.user_security_questions tables.
 * Existing email verification link flow is preserved.
 */
date_default_timezone_set('Asia/Manila');
if (session_status() !== PHP_SESSION_ACTIVE) {
    ini_set('session.use_strict_mode', '1');
    ini_set('session.cookie_httponly', '1');
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        ini_set('session.cookie_secure', '1');
    }
    session_start();
}
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/security_config.php';

// Mail configuration is outside the web root. Keep registration usable if it
// is temporarily unavailable, but never pretend that an email was sent.
$mailReady = false;
$mailLoadError = '';
try {
    require_once __DIR__ . '/mail.php';
    $mailReady = function_exists('sendSECU1Email');
} catch (Throwable $e) {
    $mailLoadError = $e->getMessage();
    error_log('Pennywise mail setup unavailable: ' . $mailLoadError);
}

if (!empty($_SESSION['user_id'])) {
    header('Location: dashboard.php');
    exit;
}

$questionBank = [
    1 => 'What was the name of your first school?',
    2 => 'What city were you born in?',
    3 => 'What was the name of your childhood best friend?',
    4 => 'What is the first name of your oldest cousin?',
    5 => 'What was the name of your first pet?',
    6 => 'What is the name of the street where you grew up?'
];

$message = '';
$messageType = 'error';
$fullname = '';
$username = '';
$email = '';
$errors = [];
$step = 1;

if (empty($_SESSION['registration_csrf'])) {
    $_SESSION['registration_csrf'] = bin2hex(random_bytes(32));
}

function reg_h($value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
function reg_old(string $key, string $default = ''): string {
    return reg_h($_POST[$key] ?? $default);
}
function reg_error(string $key, array $errors): string {
    if (empty($errors[$key])) return '';
    return '<small class="field-error">' . reg_h($errors[$key]) . '</small>';
}
function reg_normalize_answer(string $answer): string {
    return strtolower(trim($answer));
}
function reg_make_captcha(): void {
    $a = random_int(2, 9);
    $b = random_int(1, 9);
    $_SESSION['registration_captcha_answer'] = (string)($a + $b);
    $_SESSION['registration_captcha_question'] = $a . ' + ' . $b . ' = ?';
}

if (isset($_GET['refresh_captcha'])) {
    reg_make_captcha();
    header('Location: registration.php#captcha');
    exit;
}
if (empty($_SESSION['registration_captcha_answer']) || empty($_SESSION['registration_captcha_question'])) {
    reg_make_captcha();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedToken = $_POST['csrf_token'] ?? '';
    if (!is_string($postedToken) || !hash_equals($_SESSION['registration_csrf'], $postedToken)) {
        $errors['form'] = 'Your form session expired. Please refresh the page and try again.';
    } elseif (!empty($_POST['website'])) {
        // Honeypot: silently reject automated submissions.
        error_log('Pennywise registration honeypot triggered from ' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
        header('Location: registration.php');
        exit;
    } else {
        $fullname = trim((string)($_POST['fullname'] ?? ''));
        $username = trim((string)($_POST['username'] ?? ''));
        $email = strtolower(trim((string)($_POST['email'] ?? '')));
        $password = (string)($_POST['password'] ?? '');
        $confirmPassword = (string)($_POST['confirm-password'] ?? '');
        $captcha = trim((string)($_POST['captcha_answer'] ?? ''));

        // Step 1: personal details.
        if ($fullname === '') {
            $errors['fullname'] = 'Please enter your full name.';
        } elseif (strlen($fullname) > SEC_NAME_MAX) {
            $errors['fullname'] = 'Full name must not exceed ' . SEC_NAME_MAX . ' characters.';
        } elseif (!preg_match("/^[\p{L}\p{M}][\p{L}\p{M} .'-]*$/u", $fullname)) {
            $errors['fullname'] = 'Use letters, spaces, apostrophes, periods, or hyphens only.';
        }

        // Step 2: account credentials.
        if ($username === '') {
            $errors['username'] = 'Please choose a username.';
        } elseif (strlen($username) < SEC_USERNAME_MIN || strlen($username) > SEC_USERNAME_MAX) {
            $errors['username'] = 'Username must be ' . SEC_USERNAME_MIN . ' to ' . SEC_USERNAME_MAX . ' characters.';
        } elseif (!preg_match('/^[A-Za-z][A-Za-z0-9_]*$/', $username)) {
            $errors['username'] = 'Username must start with a letter and contain only letters, numbers, or underscores.';
        }
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 100) {
            $errors['email'] = 'Please enter a valid email address (maximum 100 characters).';
        }
        if ($password === '') {
            $errors['password'] = 'Please create a password.';
        } elseif (strlen($password) < SEC_PASSWORD_MIN || strlen($password) > 72) {
            $errors['password'] = 'Password must be at least ' . SEC_PASSWORD_MIN . ' characters and no more than 72 bytes.';
        }
        if ($confirmPassword === '') {
            $errors['confirm-password'] = 'Please confirm your password.';
        } elseif (!hash_equals($password, $confirmPassword)) {
            $errors['confirm-password'] = 'Passwords do not match.';
        }

        // Step 3: select three distinct recovery questions and matching answers.
        $selectedQuestions = $_POST['question'] ?? [];
        $answers = $_POST['answer'] ?? [];
        $answerConfirms = $_POST['answer_confirm'] ?? [];
        $normalizedQuestions = [];
        if (!is_array($selectedQuestions) || !is_array($answers) || !is_array($answerConfirms) || count($selectedQuestions) !== 3 || count($answers) !== 3 || count($answerConfirms) !== 3) {
            $errors['questions'] = 'Please complete all three security questions.';
        } else {
            for ($i = 0; $i < 3; $i++) {
                $qid = filter_var($selectedQuestions[$i] ?? null, FILTER_VALIDATE_INT);
                $answer = trim((string)($answers[$i] ?? ''));
                $answerConfirm = trim((string)($answerConfirms[$i] ?? ''));
                if (!$qid || !isset($questionBank[$qid])) {
                    $errors['question_' . $i] = 'Please choose a valid question.';
                } elseif ($answer === '' || strlen($answer) > 255) {
                    $errors['answer_' . $i] = 'Answer is required and must not exceed 255 characters.';
                } elseif ($answerConfirm === '') {
                    $errors['answer_confirm_' . $i] = 'Please re-enter your answer.';
                } elseif (!hash_equals(reg_normalize_answer($answer), reg_normalize_answer($answerConfirm))) {
                    $errors['answer_confirm_' . $i] = 'Answers do not match.';
                }
                $normalizedQuestions[] = ['id' => (int)$qid, 'answer' => reg_normalize_answer($answer)];
            }
            $ids = array_column($normalizedQuestions, 'id');
            if (count(array_unique($ids)) !== 3) {
                $errors['questions'] = 'Choose three different security questions.';
            }
        }
        if (empty($_POST['privacy_consent'])) {
            $errors['privacy_consent'] = 'You must agree to the Privacy Notice to register.';
        }
        if (!hash_equals((string)$_SESSION['registration_captcha_answer'], $captcha)) {
            $errors['captcha_answer'] = 'Incorrect CAPTCHA answer. Please try again.';
        }

        // Check duplicates using the real columns and unique indexes in secu1.users.
        if (!$errors) {
            $check = $conn->prepare('SELECT username, email FROM users WHERE username = ? OR email = ? LIMIT 2');
            if (!$check) {
                $errors['form'] = 'Unable to validate your account right now. Please try again.';
            } else {
                $check->bind_param('ss', $username, $email);
                $check->execute();
                $result = $check->get_result();
                while ($existing = $result->fetch_assoc()) {
                    if (strcasecmp($existing['username'], $username) === 0) $errors['username'] = 'This username is already taken.';
                    if (strcasecmp($existing['email'], $email) === 0) $errors['email'] = 'This email is already registered.';
                }
                $check->close();
            }
        }

        if (!$errors) {
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            $rawToken = bin2hex(random_bytes(32));
            $tokenHash = hash('sha256', $rawToken);
            $expiresAt = date('Y-m-d H:i:s', time() + 1800);
            $emailVerified = 0;
            $userId = 0;
            $conn->begin_transaction();
            try {
                $insert = $conn->prepare('INSERT INTO users (full_name, username, email, password, email_verified, email_verification_token, email_verification_expires) VALUES (?, ?, ?, ?, ?, ?, ?)');
                if (!$insert) throw new RuntimeException('Could not prepare account creation.');
                $insert->bind_param('ssssiss', $fullname, $username, $email, $passwordHash, $emailVerified, $tokenHash, $expiresAt);
                if (!$insert->execute()) throw new RuntimeException('Could not create the account.');
                $userId = (int)$conn->insert_id;
                $insert->close();

                $questionInsert = $conn->prepare('INSERT INTO user_security_questions (user_id, question_number, question_text, answer_hash) VALUES (?, ?, ?, ?)');
                if (!$questionInsert) throw new RuntimeException('Could not prepare recovery-question storage.');
                foreach ($normalizedQuestions as $item) {
                    $questionNumber = (int)$item['id'];
                    $questionText = $questionBank[$questionNumber];
                    $answerHash = password_hash($item['answer'], PASSWORD_DEFAULT);
                    $questionInsert->bind_param('iiss', $userId, $questionNumber, $questionText, $answerHash);
                    if (!$questionInsert->execute()) throw new RuntimeException('Could not save recovery questions.');
                }
                $questionInsert->close();

                // The existing security_alert_logs table is used as the consent/security audit trail.
                $eventType = 'REGISTRATION_CONSENT';
                $description = 'User accepted the Pennywise Privacy Notice during registration.';
                $ipAddress = substr((string)($_SERVER['REMOTE_ADDR'] ?? ''), 0, 45);
                $audit = $conn->prepare('INSERT INTO security_alert_logs (user_id, email, event_type, description, ip_address) VALUES (?, ?, ?, ?, ?)');
                if ($audit) {
                    $audit->bind_param('issss', $userId, $email, $eventType, $description, $ipAddress);
                    $audit->execute();
                    $audit->close();
                }
                $conn->commit();
            } catch (Throwable $e) {
                $conn->rollback();
                error_log('Pennywise registration transaction failed: ' . $e->getMessage());
                $errors['form'] = 'We could not create your account. Please check your details and try again.';
            }

            if (!$errors) {
                $verificationUrl = 'http://localhost/secu1/verify_email.php?token=' . urlencode($rawToken);
                $safeName = reg_h($fullname);
                $safeUrl = reg_h($verificationUrl);
                $subject = 'Verify Your Pennywise Account';
                $htmlBody = "<div style='font-family:Arial,sans-serif;max-width:550px;margin:auto;padding:26px;border:1px solid #DDE6DE;border-radius:14px;color:#203027'>
                    <h2 style='color:#153D2E'>Welcome to Pennywise!</h2>
                    <p>Hello {$safeName},</p>
                    <p>Thank you for creating your Personal Expenses Tracker account. Verify your email address to activate your account.</p>
                    <p style='margin:28px 0'><a href='{$safeUrl}' style='background:#153D2E;color:#fff;padding:14px 22px;text-decoration:none;border-radius:8px;display:inline-block'>Verify My Email</a></p>
                    <p>This verification link expires in 30 minutes.</p><p>If you did not create this account, you can ignore this email.</p>
                    <hr style='border:0;border-top:1px solid #DDE6DE'><small>Pennywise · Personal Expenses Tracker</small></div>";

                $emailSent = false;
                if ($mailReady) {
                    try {
                        $emailSent = sendSECU1Email($email, $fullname, $subject, $htmlBody);
                    } catch (Throwable $e) {
                        error_log('Pennywise verification email failed: ' . $e->getMessage());
                    }
                }
                unset($_SESSION['registration_captcha_answer'], $_SESSION['registration_captcha_question']);
                $_SESSION['registration_csrf'] = bin2hex(random_bytes(32));
                if ($emailSent) {
                    $message = 'Registration successful! We sent a verification link to your email. The link expires in 30 minutes. Please verify before logging in.';
                    $messageType = 'success';
                    $fullname = $username = $email = '';
                    $_POST = [];
                } else {
                    $message = 'Your account and security questions were saved, but the verification email could not be sent. Please ask the administrator to check the private email configuration and resend or issue a new verification link.';
                    $messageType = 'error';
                }
                reg_make_captcha();
            }
        }
    }

    // Re-open the step that contains the first validation problem.
    if (!empty($errors['fullname'])) $step = 1;
    elseif (!empty($errors['username']) || !empty($errors['email']) || !empty($errors['password']) || !empty($errors['confirm-password'])) $step = 2;
    elseif ($errors) $step = 3;
    if ($errors) reg_make_captcha();
}

$captchaQuestion = (string)($_SESSION['registration_captcha_question'] ?? '');
$privacyUrl = 'privacy.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Create Your Account | Pennywise</title>
<style>
:root{--lime:#67f34b;--lime2:#24c943;--mint:#b8ffd0;--white:#f5fff8;--muted:#c3d9d0;--line:rgba(194,255,218,.34);--glass:rgba(4,48,43,.76);--deep:#032b2b;--danger:#ffb9b9}
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,"Segoe UI",Arial,sans-serif}
html{min-height:100%;background:#032b2b}
body{min-height:100vh;color:var(--white);display:grid;grid-template-columns:minmax(270px,.78fr) minmax(520px,1.22fr);gap:clamp(18px,3vw,52px);align-items:start;padding:28px clamp(20px,4vw,62px);position:relative;isolation:isolate;background:linear-gradient(90deg,rgba(0,25,31,.68),rgba(0,28,31,.44) 48%,rgba(0,24,30,.62)),url('pennywise-auth-bg.png') center/cover fixed no-repeat}
body:before{content:"";position:fixed;inset:0;background:linear-gradient(180deg,rgba(0,14,22,.14),rgba(0,20,22,.32));z-index:-1;pointer-events:none}
.left-panel{width:auto;min-height:calc(100vh - 56px);padding:10px 0;display:flex;flex-direction:column;justify-content:space-between;background:transparent;color:#fff;position:sticky;top:22px;overflow:visible}.brand{display:flex;align-items:center;gap:12px;position:relative;z-index:1}.brand-icon{width:52px;height:52px;display:grid;place-items:center;background:linear-gradient(145deg,#c8ffdc,#e9fff0);color:#064a32;border:1px solid rgba(255,255,255,.75);border-radius:17px;font-size:28px;font-weight:900;box-shadow:0 0 25px rgba(93,255,135,.45)}.brand-name{font-size:21px;font-weight:900;letter-spacing:-.5px}.brand-subtitle{font-size:9px;letter-spacing:1.8px;color:#d5f6df;margin-top:4px}.hero{max-width:420px;position:relative;z-index:1;padding:38px 0 28px}.hero-label{color:#baffb9;font-size:10px;letter-spacing:2px;text-transform:uppercase;font-weight:800;margin-bottom:15px}.hero h1{font-size:clamp(36px,4vw,58px);line-height:1.04;letter-spacing:-2px;margin-bottom:17px;text-shadow:0 3px 22px rgba(0,0,0,.25)}.hero h1 span{display:block;color:#79ff59}.hero p{color:#e2f5ec;font-size:13px;line-height:1.8;max-width:360px;text-shadow:0 2px 8px rgba(0,0,0,.5)}.benefits{margin-top:25px;display:grid;gap:13px}.benefit{display:flex;align-items:center;gap:12px;font-size:12px;color:#f0fff4;text-shadow:0 2px 8px rgba(0,0,0,.55)}.benefit-icon{width:35px;height:35px;border-radius:11px;background:linear-gradient(145deg,rgba(91,255,117,.28),rgba(0,65,51,.72));border:1px solid rgba(133,255,157,.42);display:grid;place-items:center;color:#9cff78;font-size:16px;box-shadow:0 0 16px rgba(75,255,105,.17)}.left-footer{color:#d0f1dc;font-size:10px;position:relative;z-index:1;text-shadow:0 2px 8px #001b1a}
.right-panel{min-height:calc(100vh - 56px);display:flex;justify-content:center;align-items:flex-start;padding:4px 0 22px;background:transparent}.form-card{width:100%;max-width:760px;padding:27px 30px 24px;border-radius:27px;background:linear-gradient(145deg,rgba(180,255,218,.21),rgba(1,45,43,.82) 22%,rgba(0,37,36,.88));border:1px solid rgba(174,255,207,.76);box-shadow:0 0 0 1px rgba(255,255,255,.08) inset,0 22px 65px rgba(0,0,0,.42),0 0 36px rgba(64,255,124,.2);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);position:relative;overflow:hidden}.form-card:before{content:"";position:absolute;left:12%;right:12%;top:0;height:1px;background:linear-gradient(90deg,transparent,#d7ffe3,transparent)}.mobile-brand{display:none}.eyebrow{color:#a5ff8d;text-transform:uppercase;font-size:10px;font-weight:900;letter-spacing:2px;margin-bottom:8px;text-align:center}h2{font-size:clamp(25px,2.5vw,34px);letter-spacing:-.8px;color:#f5fff8;margin-bottom:6px;text-align:center}.subtitle{color:#c5ded2;font-size:11px;line-height:1.65;margin-bottom:15px;text-align:center}.message{padding:11px 13px;border-radius:11px;font-size:11px;line-height:1.55;margin-bottom:13px}.message.error{background:rgba(128,20,24,.38);color:#ffe2e2;border:1px solid rgba(255,155,155,.48)}.message.success{background:rgba(22,120,58,.3);color:#d9ffe2;border:1px solid rgba(140,255,167,.45)}
.progress{display:grid;grid-template-columns:repeat(3,1fr);gap:9px;margin:15px 0 15px}.progress-item{display:flex;align-items:center;gap:8px;padding:9px 10px;border:1px solid rgba(194,255,218,.25);border-radius:13px;background:rgba(221,255,235,.07);color:#c5d9cf;font-size:10px;font-weight:750}.progress-item .num{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;background:rgba(225,255,236,.15);color:#eaffef;flex:none}.progress-item.active{border-color:#8eff83;background:rgba(105,255,121,.14);color:#dffff0;box-shadow:0 0 17px rgba(93,255,113,.12)}.progress-item.active .num,.progress-item.done .num{background:linear-gradient(180deg,#8aff62,#35d34b);color:#06331f}.progress-item.done{color:#baffc1}
.step-panel{display:none;background:rgba(1,34,34,.36);border:1px solid rgba(185,255,210,.22);border-radius:18px;padding:18px 19px}.step-panel.active{display:block}.step-head{display:flex;justify-content:space-between;gap:12px;align-items:start;margin-bottom:14px}.step-head h3{color:#f2fff5;font-size:16px;margin-bottom:3px}.step-head p{font-size:10px;color:#c2dbcf;line-height:1.5}.step-count{font-size:9px;color:#0c351e;background:linear-gradient(180deg,#b5ff8d,#60ed48);font-weight:950;white-space:nowrap;padding:6px 9px;border-radius:20px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 13px}.input-wrap{margin-bottom:11px;min-width:0}.input-wrap.full{grid-column:1/-1}label{display:block;font-size:10px;font-weight:800;margin-bottom:6px;color:#edfff3}.required{color:#ff9b89;margin-left:3px}input,select{width:100%;height:41px;padding:0 12px;border:1px solid rgba(193,255,216,.3);border-radius:12px;outline:none;background:rgba(213,255,233,.10);color:#fff;font-size:11px}select option{background:#073b32;color:#fff}input:focus,select:focus{border-color:#85ff77;box-shadow:0 0 0 3px rgba(99,255,111,.13),0 0 17px rgba(71,255,110,.1);background:rgba(219,255,235,.15)}input::placeholder{color:#b3cfc1}.password-wrap{position:relative}.password-wrap input{padding-right:62px}.toggle-password{position:absolute;right:10px;top:50%;transform:translateY(-50%);border:0;background:transparent;color:#9aff78;font-size:9px;font-weight:900;cursor:pointer}.field-hint{font-size:9px;color:#c3dacf;line-height:1.45;margin-top:4px}.field-error{display:block;color:#ffb9b9;font-size:10px;margin-top:4px}.strength{margin-top:7px}.strength-track{height:5px;background:rgba(230,255,238,.16);border-radius:9px;overflow:hidden}.strength-fill{height:100%;width:0;background:linear-gradient(90deg,#ff7777,#d7f45b,#60ff70);transition:width .2s}.strength-label{display:block;font-size:9px;color:#c5ded2;margin-top:4px}.question-card{padding:12px;border:1px solid rgba(193,255,216,.22);border-radius:13px;margin-bottom:10px;background:rgba(220,255,235,.06)}.question-card h4{font-size:10px;color:#9cff85;margin-bottom:9px;letter-spacing:.7px}.question-card .input-wrap:last-child{margin-bottom:0}.question-note{font-size:10px;line-height:1.5;color:#c5ded2;margin-bottom:11px}.consent{display:flex;align-items:flex-start;gap:9px;padding:11px;background:rgba(220,255,235,.07);border:1px solid rgba(193,255,216,.2);border-radius:11px;margin:12px 0}.consent input{width:15px;height:15px;margin-top:2px;flex:none;accent-color:#64ef51}.consent label{font-size:9px;line-height:1.55;font-weight:500;margin:0}.consent a{color:#9cff7e;font-weight:850}.captcha-box{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.captcha-question{min-width:95px;padding:10px 13px;background:rgba(104,255,132,.13);border:1px dashed rgba(151,255,168,.6);border-radius:10px;color:#c9ffc7;font-weight:950;text-align:center;letter-spacing:1px}.captcha-box input{max-width:150px}.captcha-refresh{border:0;background:transparent;color:#9cff7e;font-size:10px;font-weight:850;cursor:pointer;text-decoration:underline}.form-actions{display:flex;justify-content:space-between;gap:10px;margin-top:13px}.action-btn{min-height:43px;padding:0 20px;border:1px solid rgba(206,255,198,.65);border-radius:14px;background:linear-gradient(180deg,#8aff62,#35d34b 58%,#16b83e);color:#052c1d;font-size:11px;font-weight:950;cursor:pointer;box-shadow:0 7px 20px rgba(42,255,79,.2)}.action-btn:hover{filter:brightness(1.08);transform:translateY(-1px)}.action-btn.secondary{background:rgba(220,255,235,.12);color:#e8fff0;border-color:rgba(220,255,235,.25);box-shadow:none}.action-btn:disabled{opacity:.6;cursor:not-allowed}.login-prompt{text-align:center;color:#d0e5d9;font-size:10px;margin-top:14px}.login-prompt a{color:#9cff7a;font-weight:900;text-decoration:none}.privacy-note{text-align:center;color:#c0d9cc;font-size:9px;line-height:1.5;margin-top:10px}.honeypot{position:absolute!important;left:-10000px!important;width:1px!important;height:1px!important;overflow:hidden!important}
@media(max-width:1050px){body{grid-template-columns:minmax(220px,.65fr) minmax(480px,1.35fr);gap:22px;padding:22px}.form-card{padding:22px 20px}.progress-item{font-size:9px;padding:8px}.left-panel{min-height:calc(100vh - 44px)}}
@media(max-width:780px){body{display:block;padding:18px 14px;background-attachment:scroll}.left-panel{position:relative;top:auto;min-height:auto;gap:12px}.hero{padding:20px 0 12px}.hero h1{font-size:39px}.left-footer{display:none}.right-panel{min-height:auto;padding:8px 0 20px}.form-card{max-width:720px;margin:auto}.mobile-brand{display:none}}
@media(max-width:520px){.form-card{padding:21px 14px;border-radius:20px}.progress{gap:5px}.progress-item{display:block;text-align:center;padding:7px 3px}.progress-item .num{margin:0 auto 5px}.progress-item span:last-child{display:block;font-size:8px}.step-panel{padding:15px 12px}.form-grid{grid-template-columns:1fr}.input-wrap.full{grid-column:auto}.captcha-box input{max-width:none;flex:1;min-width:100px}.step-head h3{font-size:14px}.form-actions .action-btn{flex:1;padding:0 10px}}
</style>
</head>
<body>
<section class="left-panel">
    <div class="brand"><div class="brand-icon">₱</div><div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div></div>
    <div class="hero"><div class="hero-label">A better money routine</div><h1>Build habits that <span>add up.</span></h1><p>Create your account and start building a clearer picture of your everyday spending.</p>
        <div class="benefits"><div class="benefit"><div class="benefit-icon">✓</div><span>Keep your personal expenses organized</span></div><div class="benefit"><div class="benefit-icon">◎</div><span>Prepare for smarter budgeting</span></div><div class="benefit"><div class="benefit-icon">₱</div><span>Protect your account and make every peso count</span></div></div>
    </div><div class="left-footer">Your personal finances, one step at a time.</div>
</section>
<main class="right-panel"><div class="form-card">
    <div class="mobile-brand"><div class="brand-icon">₱</div><div><div class="brand-name" style="color:#153D2E">Pennywise</div><div class="brand-subtitle" style="color:#77847B">PERSONAL EXPENSES TRACKER</div></div></div>
    <div class="eyebrow">Get started · Secure registration</div><h2>Create your account</h2><p class="subtitle">Complete these three short steps to create your Pennywise account.</p>
    <?php if ($message !== ''): ?><div class="message <?= reg_h($messageType) ?>" role="status"><?= reg_h($message) ?></div><?php endif; ?>
    <?php if (!empty($errors['form'])): ?><div class="message error" role="alert"><?= reg_h($errors['form']) ?></div><?php endif; ?>
    <div class="progress" aria-label="Registration progress"><div class="progress-item <?= $step===1?'active':'' ?> <?= $step>1?'done':'' ?>" data-progress="1"><span class="num">1</span><span>Personal Info</span></div><div class="progress-item <?= $step===2?'active':'' ?> <?= $step>2?'done':'' ?>" data-progress="2"><span class="num">2</span><span>Account Info</span></div><div class="progress-item <?= $step===3?'active':'' ?>" data-progress="3"><span class="num">3</span><span>Security &amp; Privacy</span></div></div>
    <form action="registration.php" method="POST" id="registrationForm" novalidate>
        <input type="hidden" name="csrf_token" value="<?= reg_h($_SESSION['registration_csrf']) ?>">
        <div class="honeypot" aria-hidden="true"><label for="website">Leave this field empty</label><input type="text" id="website" name="website" tabindex="-1" autocomplete="off"></div>
        <section class="step-panel <?= $step===1?'active':'' ?>" data-step="1"><div class="step-head"><div><h3>Personal Information</h3><p>Let's start with your basic details.</p></div><span class="step-count">STEP 1 OF 3</span></div>
            <div class="form-grid"><div class="input-wrap full"><label for="fullname">Full Name<span class="required">*</span></label><input type="text" id="fullname" name="fullname" value="<?= reg_old('fullname', $fullname) ?>" placeholder="Enter your full name" autocomplete="name" maxlength="<?= SEC_NAME_MAX ?>" required><?= reg_error('fullname',$errors) ?></div></div>
        </section>
        <section class="step-panel <?= $step===2?'active':'' ?>" data-step="2"><div class="step-head"><div><h3>Account Information</h3><p>Create the login details you will use to access Pennywise.</p></div><span class="step-count">STEP 2 OF 3</span></div>
            <div class="form-grid"><div class="input-wrap full"><label for="email">Email Address<span class="required">*</span></label><input type="email" id="email" name="email" value="<?= reg_old('email', $email) ?>" placeholder="you@example.com" autocomplete="email" maxlength="100" required><?= reg_error('email',$errors) ?><p class="field-hint">A verification link will be sent to this email. It expires after 30 minutes.</p></div>
            <div class="input-wrap full"><label for="username">Username<span class="required">*</span></label><input type="text" id="username" name="username" value="<?= reg_old('username', $username) ?>" placeholder="Choose a username" autocomplete="username" minlength="<?= SEC_USERNAME_MIN ?>" maxlength="<?= SEC_USERNAME_MAX ?>" required><?= reg_error('username',$errors) ?><p class="field-hint"><?= SEC_USERNAME_MIN ?>–<?= SEC_USERNAME_MAX ?> characters. Start with a letter; use letters, numbers, or underscores.</p></div>
            <div class="input-wrap"><label for="password">Password<span class="required">*</span></label><div class="password-wrap"><input type="password" id="password" name="password" placeholder="At least <?= SEC_PASSWORD_MIN ?> characters" minlength="<?= SEC_PASSWORD_MIN ?>" maxlength="72" autocomplete="new-password" required><button class="toggle-password" type="button" data-toggle="password">SHOW</button></div><div class="strength"><div class="strength-track"><div class="strength-fill" id="strengthFill"></div></div><span class="strength-label" id="strengthLabel">Password strength</span></div><?= reg_error('password',$errors) ?></div>
            <div class="input-wrap"><label for="confirm-password">Confirm Password<span class="required">*</span></label><div class="password-wrap"><input type="password" id="confirm-password" name="confirm-password" placeholder="Re-enter password" minlength="<?= SEC_PASSWORD_MIN ?>" maxlength="72" autocomplete="new-password" required><button class="toggle-password" type="button" data-toggle="confirm-password">SHOW</button></div><?= reg_error('confirm-password',$errors) ?></div></div>
        </section>
        <section class="step-panel <?= $step===3?'active':'' ?>" data-step="3"><div class="step-head"><div><h3>Security &amp; Privacy</h3><p>Set up recovery questions and protect your account.</p></div><span class="step-count">STEP 3 OF 3</span></div>
            <p class="question-note">Choose three different questions. Your answers are normalized and securely hashed before being saved. Remember the spelling you use.</p>
            <?php for ($i=0; $i<3; $i++): ?><div class="question-card"><h4>SECURITY QUESTION <?= $i+1 ?></h4><div class="input-wrap"><label for="question<?= $i ?>">Choose a question<span class="required">*</span></label><select id="question<?= $i ?>" name="question[]" required><option value="">Select a question</option><?php foreach($questionBank as $qid=>$questionText): ?><option value="<?= $qid ?>" <?= (isset($_POST['question'][$i]) && (string)$_POST['question'][$i]===(string)$qid)?'selected':'' ?>><?= reg_h($questionText) ?></option><?php endforeach; ?></select></div><div class="input-wrap"><label for="answer<?= $i ?>">Your Answer<span class="required">*</span></label><input type="text" id="answer<?= $i ?>" name="answer[]" maxlength="255" autocomplete="off" placeholder="Enter your answer" required></div><div class="input-wrap"><label for="answerConfirm<?= $i ?>">Re-enter Answer<span class="required">*</span></label><input type="text" id="answerConfirm<?= $i ?>" name="answer_confirm[]" maxlength="255" autocomplete="off" placeholder="Confirm your answer" required><?= reg_error('answer_confirm_' . $i,$errors) ?></div></div><?php endfor; ?>
            <?php if (!empty($errors['questions'])): ?><small class="field-error"><?= reg_h($errors['questions']) ?></small><?php endif; ?>
            <div class="consent"><input type="checkbox" id="privacy_consent" name="privacy_consent" value="1" <?= !empty($_POST['privacy_consent'])?'checked':'' ?> required><label for="privacy_consent">I have read and agree to the collection and processing of my personal information for the operation and security of Pennywise, in accordance with the Data Privacy Act of 2012 (RA 10173).<span class="required">*</span> Read the <a href="<?= reg_h($privacyUrl) ?>" target="_blank" rel="noopener">Privacy Notice</a>.</label></div><?= reg_error('privacy_consent',$errors) ?>
            <div class="input-wrap" id="captcha"><label for="captcha_answer">CAPTCHA · Solve this simple math question<span class="required">*</span></label><div class="captcha-box"><div class="captcha-question" aria-label="CAPTCHA question"><?= reg_h($captchaQuestion) ?></div><input type="text" inputmode="numeric" pattern="[0-9]*" id="captcha_answer" name="captcha_answer" maxlength="2" placeholder="Your answer" required><button type="button" class="captcha-refresh" onclick="window.location.href='registration.php?refresh_captcha=1#captcha'">New question</button></div><?= reg_error('captcha_answer',$errors) ?><p class="field-hint">This helps prevent automated registration attempts.</p></div>
        </section>
        <div class="form-actions"><button type="button" class="action-btn secondary" id="backBtn" <?= $step===1?'hidden':'' ?>>← Back</button><button type="button" class="action-btn" id="nextBtn" <?= $step===3?'hidden':'' ?>>Continue →</button><button type="submit" class="action-btn" id="submitBtn" <?= $step!==3?'hidden':'' ?>>Create Account →</button></div>
    </form>
    <p class="login-prompt">Already have an account? <a href="login.php">Sign in</a></p><div class="privacy-note">🔒 Passwords and security answers are stored using one-way password hashing.</div>
</div></main>
<script>
(() => {
    const form = document.getElementById('registrationForm');
    const panels = [...document.querySelectorAll('.step-panel')];
    const progress = [...document.querySelectorAll('[data-progress]')];
    const back = document.getElementById('backBtn');
    const next = document.getElementById('nextBtn');
    const submit = document.getElementById('submitBtn');
    let current = <?= (int)$step ?>;
    function showStep(n) {
        current = Math.max(1, Math.min(3, n));
        panels.forEach(p => p.classList.toggle('active', Number(p.dataset.step) === current));
        progress.forEach(p => {
            const n = Number(p.dataset.progress);
            p.classList.toggle('active', n === current);
            p.classList.toggle('done', n < current);
            p.querySelector('.num').textContent = n < current ? '✓' : String(n);
        });
        back.hidden = current === 1;
        next.hidden = current === 3;
        submit.hidden = current !== 3;
        const active = panels.find(p => Number(p.dataset.step) === current);
        const first = active?.querySelector('input:not([type=hidden]),select');
        if (first) first.focus({preventScroll:true});
    }
    function validateCurrent() {
        const active = panels.find(p => Number(p.dataset.step) === current);
        const fields = [...active.querySelectorAll('input,select')].filter(el => el.type !== 'hidden' && el.name !== 'website');
        for (const field of fields) {
            if (!field.checkValidity()) {
                field.reportValidity();
                field.focus();
                return false;
            }
        }
        if (current === 2) {
            const pw = document.getElementById('password').value;
            const confirm = document.getElementById('confirm-password').value;
            if (pw !== confirm) { document.getElementById('confirm-password').setCustomValidity('Passwords do not match.'); document.getElementById('confirm-password').reportValidity(); return false; }
        }
        if (current === 3) {
            const ids = [...document.querySelectorAll('select[name="question[]"]')].map(x => x.value);
            if (ids.some(x => !x) || new Set(ids).size !== 3) { alert('Please choose three different security questions.'); return false; }
            const answers = [...document.querySelectorAll('input[name="answer[]"]')].map(x => x.value.trim().toLowerCase());
            const confirms = [...document.querySelectorAll('input[name="answer_confirm[]"]')].map(x => x.value.trim().toLowerCase());
            if (answers.some((x, i) => !x || x !== confirms[i])) { alert('Please enter and confirm each security answer.'); return false; }
        }
        return true;
    }
    next.addEventListener('click', () => { if (validateCurrent()) showStep(current + 1); });
    back.addEventListener('click', () => showStep(current - 1));
    document.querySelectorAll('[data-toggle]').forEach(button => button.addEventListener('click', () => {
        const input = document.getElementById(button.dataset.toggle);
        input.type = input.type === 'password' ? 'text' : 'password';
        button.textContent = input.type === 'password' ? 'SHOW' : 'HIDE';
    }));
    const password = document.getElementById('password');
    const confirm = document.getElementById('confirm-password');
    function updateStrength() {
        const value = password.value;
        let score = 0;
        if (value.length >= 8) score++;
        if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score++;
        if (/\d/.test(value)) score++;
        if (/[^A-Za-z0-9]/.test(value)) score++;
        const labels = ['Password strength','Weak','Fair','Good','Strong'];
        document.getElementById('strengthFill').style.width = (score * 25) + '%';
        document.getElementById('strengthLabel').textContent = labels[score];
    }
    password.addEventListener('input', () => { updateStrength(); confirm.setCustomValidity(''); });
    confirm.addEventListener('input', () => confirm.setCustomValidity(confirm.value && confirm.value !== password.value ? 'Passwords do not match.' : ''));
    form.addEventListener('submit', event => {
        showStep(3);
        if (!validateCurrent()) { event.preventDefault(); return; }
        submit.disabled = true;
        submit.textContent = 'Creating account…';
    });
    showStep(current);
    updateStrength();
})();
</script>
</body>
</html>
