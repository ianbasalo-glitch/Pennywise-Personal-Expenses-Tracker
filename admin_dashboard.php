
<?php
session_start();

require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";

// ADMIN ACCESS PROTECTION
if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header("Location: login.php");
    exit;
}

$adminName = $_SESSION['full_name'] ?? 'Administrator';

// SAFE DEFAULT VALUES
$totalUsers = 0;
$totalExpenses = 0;
$expenseAmount = 0;
$totalBudgets = 0;
$budgetAmount = 0;
$failedLogins = 0;

$recentExpenses = [];
$recentUsers = [];
$recentAlerts = [];

// DATABASE STATISTICS
$result = $conn->query(
    "SELECT COUNT(*) AS total
     FROM users
     WHERE role = 'user'"
);
if ($result) {
    $totalUsers = (int)$result->fetch_assoc()['total'];
}

$result = $conn->query(
    "SELECT COUNT(*) AS total,
            COALESCE(SUM(amount), 0) AS total_amount
     FROM expenses"
);
if ($result) {
    $row = $result->fetch_assoc();
    $totalExpenses = (int)$row['total'];
    $expenseAmount = (float)$row['total_amount'];
}

$result = $conn->query(
    "SELECT COUNT(*) AS total,
            COALESCE(SUM(budget_amount), 0) AS total_amount
     FROM budgets"
);
if ($result) {
    $row = $result->fetch_assoc();
    $totalBudgets = (int)$row['total'];
    $budgetAmount = (float)$row['total_amount'];
}

$result = $conn->query(
    "SELECT COUNT(*) AS total
     FROM login_attempts
     WHERE success = 0
     AND attempted_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)"
);
if ($result) {
    $failedLogins = (int)$result->fetch_assoc()['total'];
}

// RECENT EXPENSES
$result = $conn->query(
    "SELECT e.id, e.description, e.amount,
            e.category, e.expense_date,
            u.full_name, u.username
     FROM expenses e
     LEFT JOIN users u ON e.user_id = u.id
     ORDER BY e.expense_date DESC, e.id DESC
     LIMIT 8"
);
if ($result) {
    while ($row = $result->fetch_assoc()) {
        $recentExpenses[] = $row;
    }
}

// RECENT REGISTERED USERS
$result = $conn->query(
    "SELECT id, full_name, username, email,
            role, email_verified, created_at
     FROM users
     ORDER BY id DESC
     LIMIT 6"
);
if ($result) {
    while ($row = $result->fetch_assoc()) {
        $recentUsers[] = $row;
    }
}

// RECENT SECURITY ALERTS
$result = $conn->query(
    "SELECT email, event_type, description,
            ip_address, created_at
     FROM security_alert_logs
     ORDER BY created_at DESC
     LIMIT 6"
);
if ($result) {
    while ($row = $result->fetch_assoc()) {
        $recentAlerts[] = $row;
    }
}

function h($value) {
    return htmlspecialchars(
        (string)($value ?? ''),
        ENT_QUOTES,
        'UTF-8'
    );
}

function peso($amount) {
    return '₱' . number_format((float)$amount, 2);
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Admin Dashboard | Pennywise</title>

<style>
* {
    box-sizing: border-box;
}

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f4f8f5;
    color: #173f32;
}

.sidebar {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    width: 245px;
    padding: 28px 20px;
    background: #164735;
    color: white;
}

.brand {
    font-size: 25px;
    font-weight: bold;
    margin-bottom: 45px;
}

.sidebar a {
    display: block;
    color: white;
    text-decoration: none;
    padding: 14px;
    margin-bottom: 8px;
    border-radius: 8px;
}

.sidebar a:hover,
.sidebar a.active {
    background: #28644d;
}

main {
    margin-left: 245px;
    padding: 35px;
}

.topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 15px;
    margin-bottom: 30px;
}

.topbar h1 {
    margin: 0 0 10px;
}

.topbar p {
    color: #718078;
    margin: 0;
}

.admin-label {
    background: #e3f1e7;
    padding: 12px 18px;
    border-radius: 9px;
    font-weight: bold;
}

.cards {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 18px;
    margin-bottom: 25px;
}

.card {
    background: white;
    border: 1px solid #e0ebe3;
    border-radius: 14px;
    padding: 23px;
    box-shadow: 0 4px 14px #173f3210;
}

.card p {
    color: #718078;
    margin: 0 0 12px;
    font-size: 14px;
}

.card h2 {
    font-size: 25px;
    margin: 0;
    overflow-wrap: anywhere;
}

.card small {
    display: block;
    color: #718078;
    margin-top: 10px;
}

.panel {
    background: white;
    border: 1px solid #e0ebe3;
    border-radius: 14px;
    padding: 22px;
    margin-bottom: 24px;
    box-shadow: 0 4px 14px #173f3210;
    min-width: 0;
}

.panel h2 {
    margin: 0 0 20px;
    font-size: 19px;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 650px;
}

th, td {
    text-align: left;
    padding: 13px 12px;
    border-bottom: 1px solid #edf1ed;
    font-size: 13px;
}

th {
    color: #718078;
    background: #f7faf7;
}

tr:last-child td {
    border-bottom: none;
}

.status {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 20px;
    background: #e3f1e7;
    color: #176344;
    font-size: 12px;
    font-weight: bold;
}

.warning {
    background: #fff1db;
    color: #96600b;
}

.alert {
    padding: 13px;
    border-bottom: 1px solid #edf1ed;
}

.alert:last-child {
    border-bottom: none;
}

.alert strong {
    display: block;
    margin-bottom: 5px;
}

.alert p {
    margin: 5px 0;
    font-size: 13px;
    color: #718078;
}

.empty {
    padding: 20px;
    text-align: center;
    color: #718078;
}

.section-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
}

.logout {
    margin-top: 30px;
}

@media(max-width:1100px) {
    .cards {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media(max-width:750px) {
    .sidebar {
        position: static;
        width: 100%;
    }

    main {
        margin-left: 0;
        padding: 20px;
    }

    .section-grid {
        grid-template-columns: 1fr;
    }
}

@media(max-width:480px) {
    .cards {
        grid-template-columns: 1fr;
    }
}
</style>
</head>

<body>

<aside class="sidebar">

    <div class="brand">₱ Pennywise</div>

    <a href="admin_dashboard.php" class="active">
        Dashboard
    </a>

    <a href="admin_expenses.php">
     Expense Monitoring
    </a>

    <a href="admin_users.php">
        User Management
    </a>

    <a href="#security">
        Security Monitoring
    </a>

    <a href="reports.php">
        Reports
    </a>

    <a href="logout.php" class="logout">
        Logout
    </a>

</aside>

<main>

    <div class="topbar">
        <div>
            <h1>Admin Dashboard</h1>
            <p>
                Welcome back,
                <?= h($adminName) ?>!
                Here's your system overview.
            </p>
        </div>

        <div class="admin-label">
            Administrator
        </div>
    </div>

    <!-- STATISTICS -->

    <section class="cards">

        <div class="card">
            <p>Total Registered Users</p>
            <h2><?= number_format($totalUsers) ?></h2>
            <small>Ordinary user accounts</small>
        </div>

        <div class="card">
            <p>Total Expenses</p>
            <h2><?= number_format($totalExpenses) ?></h2>
            <small><?= peso($expenseAmount) ?> recorded</small>
        </div>

        <div class="card">
            <p>Total Budgets</p>
            <h2><?= number_format($totalBudgets) ?></h2>
            <small><?= peso($budgetAmount) ?> allocated</small>
        </div>

        <div class="card">
            <p>Failed Login Attempts</p>
            <h2><?= number_format($failedLogins) ?></h2>
            <small>During the last 24 hours</small>
        </div>

    </section>

    <!-- EXPENSE MONITORING -->

    <section class="panel" id="expenses">

        <h2>Recent Expenses</h2>

        <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>User</th>
                    <th>Description</th>
                    <th>Category</th>
                    <th>Amount</th>
                    <th>Date</th>
                </tr>
            </thead>

            <tbody>
            <?php if (empty($recentExpenses)): ?>

                <tr>
                    <td colspan="5" class="empty">
                        No expense records found.
                    </td>
                </tr>

            <?php else: ?>

                <?php foreach ($recentExpenses as $expense): ?>
                <tr>
                    <td>
                        <?= h($expense['full_name'] ?: $expense['username'] ?: 'Unknown') ?>
                    </td>

                    <td><?= h($expense['description']) ?></td>

                    <td><?= h($expense['category']) ?></td>

                    <td><?= peso($expense['amount']) ?></td>

                    <td><?= h($expense['expense_date']) ?></td>
                </tr>
                <?php endforeach; ?>

            <?php endif; ?>
            </tbody>
        </table>
        </div>

    </section>

    <!-- USERS AND SECURITY -->

    <div class="section-grid">

        <section class="panel" id="users">

            <h2>Recent Registered Users</h2>

            <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Username</th>
                        <th>Role</th>
                        <th>Email</th>
                    </tr>
                </thead>

                <tbody>
                <?php if (empty($recentUsers)): ?>

                    <tr>
                        <td colspan="4" class="empty">
                            No users found.
                        </td>
                    </tr>

                <?php else: ?>

                    <?php foreach ($recentUsers as $user): ?>
                    <tr>
                        <td><?= h($user['full_name']) ?></td>
                        <td><?= h($user['username']) ?></td>
                        <td>
                            <span class="status">
                                <?= h($user['role']) ?>
                            </span>
                        </td>
                        <td><?= h($user['email']) ?></td>
                    </tr>
                    <?php endforeach; ?>

                <?php endif; ?>
                </tbody>
            </table>
            </div>

        </section>

        <section class="panel" id="security">

            <h2>Recent Security Alerts</h2>

            <?php if (empty($recentAlerts)): ?>

                <div class="empty">
                    No security alerts recorded.
                </div>

            <?php else: ?>

                <?php foreach ($recentAlerts as $alert): ?>

                    <div class="alert">

                        <strong>
                            <?= h($alert['event_type']) ?>
                        </strong>

                        <p><?= h($alert['description']) ?></p>

                        <p>
                            <?= h($alert['email']) ?>
                            · <?= h($alert['ip_address'] ?: 'IP unavailable') ?>
                        </p>

                        <small>
                            <?= h($alert['created_at']) ?>
                        </small>

                    </div>

                <?php endforeach; ?>

            <?php endif; ?>

        </section>

    </div>

    <p style="text-align:center;color:#718078;font-size:12px;">
        Pennywise Personal Expenses Tracker
        &copy; <?= date('Y') ?>
    </p>

</main>

</body>
</html>
