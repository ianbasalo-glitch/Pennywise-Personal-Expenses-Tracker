<?php
session_start();
require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";
$error = "";
$ipBlocked = sec_ip_is_blocked($conn);

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $email = trim($_POST["email"] ?? "");
    $password = $_POST["password"] ?? "";
    if ($ipBlocked) {
        $error = "Too many failed login attempts from this IP address. Please try again after 10 minutes.";
    } elseif ($email === "" || $password === "") {
        sec_record_login_attempt($conn, null, $email, false);
        $_SESSION['login_failures_for_forgot']=(int)($_SESSION['login_failures_for_forgot']??0)+1;
        $error = "Please enter your email and password.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        sec_record_login_attempt($conn, null, $email, false);
        $_SESSION['login_failures_for_forgot']=(int)($_SESSION['login_failures_for_forgot']??0)+1;
        $error = "Please enter a valid email address.";
    } else {
        $stmt = $conn->prepare("SELECT id,full_name,username,email,password,email_verified,failed_attempts,locked_until,role FROM users WHERE email=? LIMIT 1");
        if (!$stmt) { $error = "Unable to process your request."; }
        else {
            $stmt->bind_param("s", $email); $stmt->execute(); $result=$stmt->get_result();
            $user=($result && $result->num_rows===1)?$result->fetch_assoc():null; $stmt->close();
            if (!$user) {
                sec_record_login_attempt($conn, null, $email, false);
                $_SESSION['login_failures_for_forgot']=(int)($_SESSION['login_failures_for_forgot']??0)+1;
                $error = "Invalid email or password.";
            } else {
                $uid=(int)$user['id']; $lockedUntil=!empty($user['locked_until'])?strtotime($user['locked_until']):false;
                if ($lockedUntil && $lockedUntil > time()) {
                    sec_record_login_attempt($conn,$uid,$email,false);
                    $error="Account temporarily locked. Please try again in ".($lockedUntil-time())." seconds.";
                } elseif ((int)$user['email_verified'] !== 1) {
                    sec_record_login_attempt($conn,$uid,$email,false);
                    $error="Please verify your email before logging in.";
                } elseif (password_verify($password,$user['password'])) {
                    $reset=$conn->prepare("UPDATE users SET failed_attempts=0,locked_until=NULL WHERE id=?");
                    if($reset){$reset->bind_param('i',$uid);$reset->execute();$reset->close();}
                    sec_record_login_attempt($conn,$uid,$email,true);
                    session_regenerate_id(true);
                    $_SESSION['user_id']=$uid; $_SESSION['full_name']=$user['full_name']; $_SESSION['username']=$user['username']; $_SESSION['email']=$user['email']; $_SESSION['role'] = $user['role'];
                    $_SESSION['last_activity']=time(); unset($_SESSION['login_failures_for_forgot']);
                    if ($user['role'] === 'admin') {
                        header('Location: admin_dashboard.php');
                    } else {
                        header('Location: dashboard.php');
                    }
                    exit;
                    
                } else {
                    $attempts=(int)$user['failed_attempts']+1;
                    $duration=0;
                    if ($attempts >= 9) $duration=60; elseif ($attempts === 6) $duration=30; elseif ($attempts === 3) $duration=15;
                    $until=$duration ? date('Y-m-d H:i:s',time()+$duration) : null;
                    $update=$conn->prepare('UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?');
                    if($update){$update->bind_param('isi',$attempts,$until,$uid);$update->execute();$update->close();}
                    sec_record_login_attempt($conn,$uid,$email,false);
                    $_SESSION['login_failures_for_forgot']=(int)($_SESSION['login_failures_for_forgot']??0)+1;
                    if($duration) $error="Too many failed attempts. Your account is locked for {$duration} seconds.";
                    else $error="Invalid email or password. ".(3-$attempts)." attempt(s) remaining before the first lockout.";
                }
            }
        }
    }
}
$showForgot = (int)($_SESSION['login_failures_for_forgot'] ?? 0) >= SEC_FORGOT_AFTER_FAILURES;
?>
    
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Welcome Back | Pennywise</title>

<style>
:root{--lime:#67f34b;--lime2:#24c943;--mint:#b8ffd0;--white:#f5fff8;--muted:#c3d9d0;--line:rgba(194,255,218,.34);--glass:rgba(4,48,43,.72);--deep:#032b2b}
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,"Segoe UI",Arial,sans-serif}
html{min-height:100%;background:#032b2b}
body{min-height:100vh;color:var(--white);display:grid;grid-template-columns:minmax(0,1fr) minmax(390px, .92fr);gap:clamp(22px,4vw,70px);align-items:center;padding:34px clamp(24px,5vw,76px);position:relative;isolation:isolate;background:linear-gradient(90deg,rgba(0,25,31,.72),rgba(0,28,31,.38) 48%,rgba(0,24,30,.58)),url('pennywise-auth-bg.png') center/cover fixed no-repeat}
body:before{content:"";position:fixed;inset:0;background:linear-gradient(180deg,rgba(0,14,22,.12),rgba(0,20,22,.28));z-index:-1;pointer-events:none}
.left-panel{width:auto;min-height:calc(100vh - 68px);padding:10px 0;display:flex;flex-direction:column;justify-content:space-between;background:transparent;color:#fff;position:relative;overflow:visible}
.brand{display:flex;align-items:center;gap:12px;position:relative;z-index:1}.brand-icon{width:54px;height:54px;display:grid;place-items:center;background:linear-gradient(145deg,#c8ffdc,#e9fff0);color:#064a32;border:1px solid rgba(255,255,255,.75);border-radius:17px;font-size:29px;font-weight:900;box-shadow:0 0 25px rgba(93,255,135,.45)}.brand-name{font-size:22px;font-weight:900;letter-spacing:-.5px}.brand-subtitle{font-size:9px;letter-spacing:2px;color:#d5f6df;margin-top:4px}
.hero{max-width:520px;position:relative;z-index:1;padding:48px 0 32px}.hero-label{color:#baffb9;font-size:11px;letter-spacing:2.4px;text-transform:uppercase;font-weight:800;margin-bottom:17px}.hero h1{font-size:clamp(42px,5.1vw,72px);line-height:1.02;letter-spacing:-2.8px;margin-bottom:18px;text-shadow:0 3px 22px rgba(0,0,0,.25)}.hero h1 span{display:block;color:#79ff59}.hero p{color:#e2f5ec;font-size:15px;line-height:1.8;max-width:390px;text-shadow:0 2px 8px rgba(0,0,0,.5)}
.feature{margin-top:17px;display:flex;align-items:center;gap:13px;font-size:13px;color:#f0fff4;text-shadow:0 2px 8px rgba(0,0,0,.55)}.feature-icon{width:39px;height:39px;border-radius:12px;background:linear-gradient(145deg,rgba(91,255,117,.28),rgba(0,65,51,.72));border:1px solid rgba(133,255,157,.42);display:grid;place-items:center;color:#9cff78;font-size:17px;box-shadow:0 0 16px rgba(75,255,105,.17)}.left-footer{color:#d0f1dc;font-size:11px;position:relative;z-index:1;text-shadow:0 2px 8px #001b1a}
.right-panel{min-height:calc(100vh - 68px);display:flex;align-items:center;justify-content:center;padding:16px 0;background:transparent}.login-card{width:100%;max-width:470px;padding:34px 34px 29px;border-radius:28px;background:linear-gradient(145deg,rgba(180,255,218,.22),rgba(1,45,43,.78) 24%,rgba(0,37,36,.83));border:1px solid rgba(174,255,207,.78);box-shadow:0 0 0 1px rgba(255,255,255,.08) inset,0 22px 65px rgba(0,0,0,.42),0 0 36px rgba(64,255,124,.22);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);position:relative;overflow:hidden}.login-card:before{content:"";position:absolute;left:12%;right:12%;top:0;height:1px;background:linear-gradient(90deg,transparent,#d7ffe3,transparent)}.mobile-brand{display:none}.eyebrow{color:#a5ff8d;text-transform:uppercase;font-size:10px;font-weight:900;letter-spacing:2.1px;margin-bottom:10px;text-align:center}h2{font-size:clamp(27px,3vw,36px);letter-spacing:-1px;color:#f5fff8;margin-bottom:7px;text-align:center} .subtitle{color:#c5ded2;font-size:12px;line-height:1.7;margin-bottom:25px;text-align:center}
.error{background:rgba(128,20,24,.38);color:#ffe2e2;border:1px solid rgba(255,155,155,.48);padding:12px 14px;border-radius:12px;font-size:12px;margin-bottom:17px;line-height:1.5}label{display:block;font-size:12px;font-weight:750;margin-bottom:8px;color:#edfff3}.input-wrap{margin-bottom:17px}input{width:100%;height:51px;padding:0 16px;border:1px solid rgba(193,255,216,.3);border-radius:15px;outline:none;background:rgba(213,255,233,.10);color:#fff;font-size:13px;transition:.2s}input:focus{border-color:#85ff77;box-shadow:0 0 0 3px rgba(99,255,111,.14),0 0 20px rgba(71,255,110,.12);background:rgba(219,255,235,.15)}input::placeholder{color:#b3cfc1}.password-wrap{position:relative}.password-wrap input{padding-right:70px}.toggle-password{position:absolute;right:14px;top:50%;transform:translateY(-50%);border:0;background:transparent;color:#9aff78;font-size:11px;font-weight:900;cursor:pointer}.submit-btn{width:100%;height:52px;border:1px solid rgba(206,255,198,.75);border-radius:16px;background:linear-gradient(180deg,#8aff62,#35d34b 58%,#16b83e);color:#052c1d;font-size:14px;font-weight:950;cursor:pointer;margin-top:7px;box-shadow:0 8px 24px rgba(42,255,79,.27),inset 0 1px rgba(255,255,255,.65);transition:transform .2s,filter .2s}.submit-btn:hover{transform:translateY(-2px);filter:brightness(1.08)}.forgot-password{display:block;text-align:right;margin:-5px 0 17px;font-size:12px;color:#9cff75;font-weight:800;text-decoration:none}.forgot-password:hover,.register-prompt a:hover{text-decoration:underline}.register-prompt{text-align:center;color:#d0e5d9;font-size:12px;margin-top:23px}.register-prompt a{color:#8eff6d;font-weight:900;text-decoration:none}.security-note{margin-top:19px;padding:12px;background:rgba(190,255,214,.09);border:1px solid rgba(190,255,214,.15);color:#d2eddd;border-radius:13px;font-size:10px;line-height:1.6;text-align:center}
@media(max-width:900px){body{grid-template-columns:1fr;gap:10px;padding:25px 20px}.left-panel{min-height:auto;gap:20px}.hero{padding:25px 0 5px}.hero h1{font-size:46px}.left-footer{display:none}.right-panel{min-height:auto;padding:5px 0 28px}.login-card{max-width:520px}}
@media(max-width:560px){body{padding:18px 14px;background-attachment:scroll}.left-panel{min-height:auto}.brand-icon{width:45px;height:45px;font-size:24px}.brand-name{font-size:19px}.hero{padding:23px 0 8px}.hero-label{font-size:9px}.hero h1{font-size:39px;letter-spacing:-1.7px}.hero p{font-size:13px}.feature{font-size:11px;margin-top:11px}.feature-icon{width:32px;height:32px}.right-panel{padding-bottom:12px}.login-card{padding:27px 20px 23px;border-radius:22px}h2{font-size:27px}.subtitle{margin-bottom:20px}}
</style>
</head>

<body>

<section class="left-panel">
    <div class="brand">
        <div class="brand-icon">₱</div>
        <div>
            <div class="brand-name">Pennywise</div>
            <div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div>
        </div>
    </div>

    <div class="hero">
        <div class="hero-label">Your money, your goals</div>
        <h1>Make every peso <span>count.</span></h1>
        <p>
            Keep track of your spending, stay mindful of your budget,
            and build better financial habits one day at a time.
        </p>

        <div class="feature">
            <div class="feature-icon">✓</div>
            <span>A clearer view of your everyday spending</span>
        </div>

        <div class="feature">
            <div class="feature-icon">₱</div>
            <span>Designed for your personal finances</span>
        </div>
    </div>

    <div class="left-footer">
        Small steps today. Better money habits tomorrow.
    </div>
</section>

<main class="right-panel">
    <div class="login-card">

        <div class="mobile-brand">
            <div class="brand-icon">₱</div>
            <div>
                <div class="brand-name" style="color:#153D2E">Pennywise</div>
                <div class="brand-subtitle" style="color:#77847B">
                    PERSONAL EXPENSES TRACKER
                </div>
            </div>
        </div>

        <div class="eyebrow">Welcome back</div>
        <h2>Sign in to your account</h2>
        <p class="subtitle">
            Enter your details to continue managing your personal expenses.
        </p>

        <?php if ($error !== ""): ?>
            <div class="error">
                <?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?>
            </div>
        <?php endif; ?>

        <form action="login.php" method="POST">
            <div class="input-wrap">
                <label for="email">Email address</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    placeholder="you@example.com"
                    autocomplete="off"
                    value="<?= htmlspecialchars($_POST["email"] ?? "", ENT_QUOTES, "UTF-8") ?>"
                    required
                >
            </div>

            <div class="input-wrap">
                <label for="password">Password</label>
                <div class="password-wrap">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Enter your password"
                        autocomplete="off"
                        required
                    >
                    <button
                        class="toggle-password"
                        type="button"
                        onclick="togglePassword()"
                    >SHOW</button>
                </div>
            </div>

            <?php if ($showForgot): ?><a class="forgot-password" href="forgot_password.php">Forgot Password?</a><?php endif; ?>

            <button class="submit-btn" type="submit">
                Sign In &rarr;
            </button>
        </form>

        <p class="register-prompt">
            Don't have an account?
            <a href="registration.php">Create one</a>
        </p>

        <div class="security-note">
            🔒 Your account is personal. Keep your password private.
        </div>

    </div>
</main>

<script>
function togglePassword() {
    const password = document.getElementById("password");
    const button = document.querySelector(".toggle-password");

    if (password.type === "password") {
        password.type = "text";
        button.textContent = "HIDE";
    } else {
        password.type = "password";
        button.textContent = "SHOW";
    }
}
</script>

</body>
</html>
```