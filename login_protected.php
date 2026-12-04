<?php

session_start();

require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";
sec_apply_idle_timeout();

$error = "";

$max_attempts = 9;
$lockout_seconds = 60;


/*
|--------------------------------------------------------------------------
| RECORD LOGIN
|--------------------------------------------------------------------------
*/
function recordLogin($conn, $user_id, $email, $status)
{
    // Match the existing secu1.login_attempts table:
    // user_id, email, ip_address, success, attempted_at.
    $ip_address = $_SERVER["REMOTE_ADDR"] ?? null;
    $success = ($status === "SUCCESS") ? 1 : 0;

    $stmt = $conn->prepare(
        "INSERT INTO login_attempts (user_id, email, ip_address, success)
         VALUES (?, ?, ?, ?)"
    );

    if ($stmt) {
        $stmt->bind_param("issi", $user_id, $email, $ip_address, $success);

        if (!$stmt->execute()) {
            error_log("Protected login attempt logging failed: " . $stmt->error);
        }

        $stmt->close();
    } else {
        error_log("Protected login attempt logging prepare failed: " . $conn->error);
    }
}


/*
|--------------------------------------------------------------------------
| LOGIN
|--------------------------------------------------------------------------
*/
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (sec_ip_is_blocked($conn)) {
        $error = "Too many failed login attempts from this IP address. Please try again after 10 minutes.";
    } else {

    $email = trim($_POST["email"] ?? "");
    $password = $_POST["password"] ?? "";

    if ($email === "" || $password === "") {

        $error = "Please enter your email and password.";

    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

        $error = "Please enter a valid email address.";

    } else {

        $sql = "
            SELECT
                id,
                full_name,
                username,
                email,
                password,
                failed_attempts,
                locked_until
            FROM users
            WHERE email = ?
            LIMIT 1
        ";

        $stmt = $conn->prepare($sql);

        if (!$stmt) {

            $error = "Database error: " . $conn->error;

        } else {

            $stmt->bind_param("s", $email);
            $stmt->execute();

            $result = $stmt->get_result();

            if ($result && $result->num_rows === 1) {

                $user = $result->fetch_assoc();

                $user_id = $user["id"];
                $storedPassword = (string)$user["password"];

                $failed_attempts = (int)$user["failed_attempts"];
                $locked_until = $user["locked_until"];


                /*
                |--------------------------------------------------------------------------
                | CHECK IF LOCKED
                |--------------------------------------------------------------------------
                */

                if (!empty($locked_until)) {

                    $lockTime = strtotime($locked_until);

                    if ($lockTime !== false && time() < $lockTime) {

                        $remaining = $lockTime - time();

                        $error =
                            "Account temporarily locked. " .
                            "Please try again in " .
                            $remaining .
                            " seconds.";

                    } else {

                        /*
                        | Lockout expired
                        */

                        // Keep the cumulative failure tier after the timer expires.
                        $clearLock = $conn->prepare(
                            "UPDATE users SET locked_until = NULL WHERE id = ?"
                        );
                        if ($clearLock) {
                            $clearLock->bind_param("i", $user_id);
                            $clearLock->execute();
                            $clearLock->close();
                        }
                        $locked_until = null;
                    }
                }


                /*
                |--------------------------------------------------------------------------
                | CONTINUE LOGIN IF NOT LOCKED
                |--------------------------------------------------------------------------
                */

                if ($error === "") {

                    if (password_verify($password, $storedPassword)) {

                        /*
                        |--------------------------------------------------------------------------
                        | SUCCESS
                        |--------------------------------------------------------------------------
                        */

                        $reset = $conn->prepare(
                            "UPDATE users
                             SET failed_attempts = 0,
                                 locked_until = NULL
                             WHERE id = ?"
                        );

                        if ($reset) {

                            $reset->bind_param("i", $user_id);
                            $reset->execute();
                            $reset->close();

                        }

                        recordLogin(
                            $conn,
                            $user_id,
                            $user["email"],
                            "SUCCESS"
                        );

                        session_regenerate_id(true);

                        $_SESSION["user_id"] = $user["id"];
                        $_SESSION["full_name"] = $user["full_name"];
                        $_SESSION["username"] = $user["username"];
                        $_SESSION["email"] = $user["email"];

                        $stmt->close();

                        header("Location: dashboard.php");
                        exit();

                    } else {

                        /*
                        |--------------------------------------------------------------------------
                        | FAILED LOGIN
                        |--------------------------------------------------------------------------
                        */

                        $failed_attempts++;

                        $lockout_seconds = ($failed_attempts >= 9) ? 60 : (($failed_attempts === 6) ? 30 : (($failed_attempts === 3) ? 15 : 0));
                        if ($lockout_seconds > 0) {

                            $lockUntil = date(
                                "Y-m-d H:i:s",
                                time() + $lockout_seconds
                            );

                            $update = $conn->prepare(
                                "UPDATE users
                                 SET failed_attempts = ?,
                                     locked_until = ?
                                 WHERE id = ?"
                            );

                            if ($update) {

                                $update->bind_param(
                                    "isi",
                                    $failed_attempts,
                                    $lockUntil,
                                    $user_id
                                );

                                $update->execute();
                                $update->close();
                            }

                            recordLogin(
                                $conn,
                                $user_id,
                                $user["email"],
                                "FAILED"
                            );

                            $error =
                                "Too many failed attempts. " .
                                "Your account is locked for " . $lockout_seconds . " seconds.";

                        } else {

                            $update = $conn->prepare(
                                "UPDATE users
                                 SET failed_attempts = ?
                                 WHERE id = ?"
                            );

                            if ($update) {

                                $update->bind_param(
                                    "ii",
                                    $failed_attempts,
                                    $user_id
                                );

                                $update->execute();
                                $update->close();
                            }

                            recordLogin(
                                $conn,
                                $user_id,
                                $user["email"],
                                "FAILED"
                            );

                            $remainingAttempts =
                                $max_attempts - $failed_attempts;

                            $error =
                                "Invalid email or password. " .
                                $remainingAttempts .
                                " attempt(s) remaining.";
                        }
                    }
                }

            } else {

                $error = "Invalid email or password.";
            }

            $stmt->close();
        }
    }
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
>

<title>Protected Login</title>

<style>

/* RESET */

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
    font-family: Arial, sans-serif;
}


/* BODY */

body {

    min-height: 100vh;

    display: flex;

    justify-content: center;

    align-items: center;

    padding: 20px;

    background:
        linear-gradient(
            135deg,
            #667eea 0%,
            #764ba2 100%
        );
}


/* LOGIN CARD */

.login-container {

    width: 380px;

    background: rgba(255, 255, 255, 0.97);

    padding: 35px;

    border-radius: 12px;

    box-shadow:
        0 10px 30px rgba(0, 0, 0, 0.12);
}


/* TITLE */

h2 {

    text-align: center;

    color: #222;

    margin-bottom: 8px;

    font-size: 28px;
}


/* SUBTITLE */

.subtitle {

    text-align: center;

    color: #777;

    margin-bottom: 25px;
}


/* ERROR */

.error {

    background: #ffe5e5;

    color: #b30000;

    border: 1px solid #ffb3b3;

    padding: 11px;

    border-radius: 6px;

    margin-bottom: 18px;

    text-align: center;

    font-size: 13px;
}


/* LABEL */

label {

    display: block;

    margin-top: 15px;

    margin-bottom: 7px;

    font-size: 14px;

    font-weight: bold;

    color: #333;
}


/* INPUT */

input {

    width: 100%;

    padding: 12px;

    border: 1px solid #ccc;

    border-radius: 6px;

    font-size: 14px;
}


input:focus {

    outline: none;

    border-color: #764ba2;

    box-shadow:
        0 0 0 2px rgba(118, 75, 162, 0.10);
}


/* BUTTON */

button {

    width: 100%;

    margin-top: 25px;

    padding: 12px;

    border: none;

    border-radius: 6px;

    background: #222;

    color: white;

    font-size: 16px;

    font-weight: bold;

    cursor: pointer;
}


button:hover {

    background: #444;
}


/* REGISTER LINK */

.register-link {

    text-align: center;

    margin-top: 20px;

    color: #666;

    font-size: 14px;
}


.register-link a {

    color: #222;

    font-weight: bold;

    text-decoration: none;
}


.register-link a:hover {

    text-decoration: underline;
}


/* SECURITY NOTE */

.security-note {

    margin-top: 15px;

    padding: 10px;

    background: #f5f7fa;

    border-radius: 6px;

    text-align: center;

    font-size: 12px;

    color: #666;
}

</style>

</head>


<body>


<div class="login-container">

    <h2>Login</h2>

    <p class="subtitle">
        Sign in to your account
    </p>


    <?php if (!empty($error)): ?>

        <div class="error">

            <?= htmlspecialchars($error) ?>

        </div>

    <?php endif; ?>


    <form
        action="login_protected.php"
        method="POST"
    >

        <label for="email">
            Email Address
        </label>

        <input
            type="email"
            id="email"
            name="email"
            placeholder="Enter your email"
            autocomplete="email"
            required
        >


        <label for="password">
            Password
        </label>

        <input
            type="password"
            id="password"
            name="password"
            placeholder="Enter your password"
            autocomplete="current-password"
            required
        >


        <button type="submit">
            Login
        </button>

    </form>


    <p class="register-link">

        Don't have an account?

        <a href="registration.php">
            Register here
        </a>

    </p>


    <div class="security-note">

        Your password is protected and hidden while typing.

    </div>

</div>


</body>

</html>