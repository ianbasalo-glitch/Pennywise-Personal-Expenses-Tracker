# Pennywise Security Settings Update

Updated to match the instructor's common settings announcement dated 2026-11-26.

## Applied in source

- Username validation: 6–20 characters (registration server-side and HTML constraints).
- Password minimum: 8 characters (registration and password reset validation).
- Full name maximum: 50 characters (the current schema has one `full_name` field, not separate name columns).
- Forgot Password link: displayed after at least 2 failed login attempts in the same browser session.
- Cumulative account lockout tiers: 3 failures = 15 seconds; 6 = 30 seconds; 9 or more = 60 seconds. Successful login resets the counter. Expired lockout timers do not erase the cumulative tier.
- Password-reset OTP: expires after 5 minutes; email copy updated accordingly.
- Idle authenticated session timeout: 15 minutes on dashboard, budget, expenses, reports, and security-question setup pages.
- IP blocking: failed attempts from the same IP are counted across accounts in a rolling 10-minute window; the next login is blocked once 10 failures have been recorded.
- Security questions: setup requires exactly 3 selected questions and rejects duplicate question IDs. The database also has a unique `(user_id, question_number)` key.

## Database

The supplied `secu1` schema already contains the fields needed for these changes (`users.failed_attempts`, `users.locked_until`, `login_attempts.ip_address`, `login_attempts.success`, `login_attempts.attempted_at`, `email_otps.expires_at`, and `user_security_questions`). No schema migration is required for this patch.

## Important testing notes

- The application must be tested locally against the supplied `secu1` database before submission.
- Confirm PHP timezone and MariaDB server timezone are aligned for OTP expiry comparisons.
- The 2-failure Forgot Password visibility is session/browser-specific; clearing the browser session clears that display counter.
- The `full_name` column is one field in the provided schema. It is capped at 50 characters as a whole; the supplied schema does not define separate first/middle/last-name columns.
- IP blocking is based on `REMOTE_ADDR`. If deployed behind a trusted reverse proxy, configure trusted proxy handling before relying on client IP values.
