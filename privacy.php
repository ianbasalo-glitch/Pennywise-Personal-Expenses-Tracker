<?php
// Pennywise privacy notice linked from the registration consent checkbox.
function privacy_h(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Privacy Notice | Pennywise</title>
<style>
:root{--green:#153D2E;--green-light:#347653;--mint:#E9F3EB;--cream:#F6F8F4;--text:#203027;--muted:#77847B;--border:#DDE6DE;--white:#fff}
*{box-sizing:border-box;font-family:"Segoe UI",Arial,sans-serif}body{margin:0;background:var(--cream);color:var(--text);padding:28px;line-height:1.7}.card{max-width:820px;margin:20px auto;background:#fff;border:1px solid var(--border);border-radius:18px;padding:38px;box-shadow:0 16px 45px rgba(21,61,46,.07)}.brand{display:flex;align-items:center;gap:12px;margin-bottom:26px}.brand-icon{width:45px;height:45px;display:grid;place-items:center;background:var(--mint);color:var(--green);border-radius:14px;font-size:24px;font-weight:900}.brand-name{font-weight:800;color:var(--green);font-size:18px}.brand-subtitle{font-size:10px;letter-spacing:1.3px;color:var(--muted)}.eyebrow{font-size:11px;letter-spacing:1.6px;text-transform:uppercase;color:var(--green-light);font-weight:800}h1{font-size:30px;color:var(--green);margin:8px 0}h2{font-size:17px;color:var(--green);margin:25px 0 8px}p,li{font-size:13px;color:#536258}.updated{font-size:11px;color:var(--muted);margin-bottom:22px}.callout{background:#F1F7F2;border-left:4px solid var(--green-light);padding:13px 16px;border-radius:8px;font-size:12px;color:#365B40;margin:20px 0}.back{display:inline-block;margin-top:25px;background:var(--green);color:#fff;text-decoration:none;padding:12px 19px;border-radius:9px;font-size:12px;font-weight:800}@media(max-width:560px){body{padding:12px}.card{padding:24px 18px}h1{font-size:25px}}
</style>
</head>
<body><main class="card">
<div class="brand"><div class="brand-icon">₱</div><div><div class="brand-name">Pennywise</div><div class="brand-subtitle">PERSONAL EXPENSES TRACKER</div></div></div>
<div class="eyebrow">Data protection</div><h1>Privacy Notice</h1><p class="updated">For Pennywise Personal Expenses Tracker · Last updated: November 26, 2026</p>
<div class="callout">This notice explains the information collected when you create and use a Pennywise account. Please read it before checking the consent box on the registration form.</div>
<h2>1. Information we collect</h2><ul><li>Account details: full name, username, and email address.</li><li>Authentication information: password hash, email-verification status and token data, and hashed security-question answers.</li><li>Security records: login attempts, IP address where available, password-reset records, and security-alert events.</li><li>Financial tracker information that you enter after registration, such as expenses, categories, dates, and budgets.</li></ul>
<h2>2. Why information is used</h2><p>Information is used to create and manage your account, verify your email address, authenticate you, support account recovery, protect the service against unauthorized access, and provide expense tracking and budgeting features.</p>
<h2>3. How information is protected</h2><p>Passwords and security-question answers are stored as one-way password hashes. Database operations use prepared statements for user-submitted values. Security logs may record relevant account events and IP addresses. No online system can guarantee absolute security, so keep your password, verification links, and recovery answers private.</p>
<h2>4. Sharing and disclosure</h2><p>Information should only be accessed by authorized persons who need it to operate, maintain, or secure the system, or when disclosure is required by applicable law. Do not enter information that is not necessary for the use of the tracker.</p>
<h2>5. Retention and account concerns</h2><p>Information is retained for as long as needed to operate the account, maintain financial records, support recovery, and preserve relevant security records, subject to applicable requirements and administrator procedures. For questions, correction requests, or account concerns, contact the system administrator.</p>
<h2>6. Your consent</h2><p>By selecting the consent checkbox during registration, you confirm that you have read this notice and agree to the collection and processing of the information described above for the operation and security of Pennywise, in accordance with the Data Privacy Act of 2012 (Republic Act No. 10173).</p>
<a class="back" href="registration.php">Back to Registration</a>
</main></body></html>
