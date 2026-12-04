<?php
/** Pennywise security settings required by the instructor (2026-11-26). */
const SEC_USERNAME_MIN = 6;
const SEC_USERNAME_MAX = 20;
const SEC_PASSWORD_MIN = 8;
const SEC_NAME_MAX = 50;
const SEC_FORGOT_AFTER_FAILURES = 2;
const SEC_LOCKOUT_THRESHOLDS = [3 => 15, 6 => 30, 9 => 60];
const SEC_OTP_TTL_SECONDS = 300;
const SEC_IDLE_TIMEOUT_SECONDS = 900;
const SEC_IP_FAILURE_LIMIT = 10;
const SEC_IP_WINDOW_SECONDS = 600;

function sec_record_login_attempt(mysqli $conn, ?int $userId, string $email, bool $success): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if ($userId === null) {
        $stmt = $conn->prepare('INSERT INTO login_attempts (user_id,email,ip_address,success) VALUES (NULL,?,?,?)');
        if ($stmt) { $ok = $success ? 1 : 0; $stmt->bind_param('ssi', $email, $ip, $ok); $stmt->execute(); $stmt->close(); }
    } else {
        $stmt = $conn->prepare('INSERT INTO login_attempts (user_id,email,ip_address,success) VALUES (?,?,?,?)');
        if ($stmt) { $ok = $success ? 1 : 0; $stmt->bind_param('issi', $userId, $email, $ip, $ok); $stmt->execute(); $stmt->close(); }
    }
}

function sec_ip_is_blocked(mysqli $conn): bool {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if ($ip === '') return false;
    $stmt = $conn->prepare('SELECT COUNT(*) AS failures FROM login_attempts WHERE ip_address = ? AND success = 0 AND attempted_at >= (NOW() - INTERVAL 10 MINUTE)');
    if (!$stmt) return false; // Do not silently block legitimate users on a DB query error.
    $stmt->bind_param('s', $ip); $stmt->execute(); $row = $stmt->get_result()->fetch_assoc(); $stmt->close();
    return (int)($row['failures'] ?? 0) >= SEC_IP_FAILURE_LIMIT;
}

function sec_apply_idle_timeout(): void {
    if (session_status() !== PHP_SESSION_ACTIVE || empty($_SESSION['user_id'])) return;
    $now = time();
    $last = (int)($_SESSION['last_activity'] ?? $now);
    if ($now - $last >= SEC_IDLE_TIMEOUT_SECONDS) {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', $now - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
        header('Location: login.php?timeout=1');
        exit;
    }
    $_SESSION['last_activity'] = $now;
}
