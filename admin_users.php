
<?php
session_start();

require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";

// ADMIN-ONLY ACCESS
if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header("Location: login.php");
    exit;
}

function h($value) {
    return htmlspecialchars((string)($value ?? ''), ENT_QUOTES, 'UTF-8');
}

function peso($amount) {
    return '₱' . number_format((float)$amount, 2);
}

$adminName = $_SESSION['full_name'] ?? 'Administrator';
$search = trim($_GET['q'] ?? '');
$pattern = '%' . $search . '%';

$sql = "
    SELECT
        u.id,
        u.full_name,
        u.username,
        u.email,
        u.role,
        u.email_verified,
        u.created_at,
        COALESCE(e.expense_count, 0) AS expense_count,
        COALESCE(e.expense_total, 0) AS expense_total,
        COALESCE(b.budget_count, 0) AS budget_count,
        COALESCE(b.budget_total, 0) AS budget_total
    FROM users u
    LEFT JOIN (
        SELECT user_id, COUNT(*) AS expense_count,
               SUM(amount) AS expense_total
        FROM expenses
        GROUP BY user_id
    ) e ON e.user_id = u.id
    LEFT JOIN (
        SELECT user_id, COUNT(*) AS budget_count,
               SUM(budget_amount) AS budget_total
        FROM budgets
        GROUP BY user_id
    ) b ON b.user_id = u.id
    WHERE u.full_name LIKE ?
       OR u.username LIKE ?
       OR u.email LIKE ?
    ORDER BY u.id DESC
";

$stmt = $conn->prepare($sql);
if (!$stmt) {
    die("Unable to load user records.");
}

$stmt->bind_param("sss", $pattern, $pattern, $pattern);
$stmt->execute();
$result = $stmt->get_result();

$users = [];
while ($row = $result->fetch_assoc()) {
    $users[] = $row;
}
$stmt->close();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>User Management | Pennywise</title>

<style>
* { box-sizing: border-box; }

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f4f8f5;
    color: #173f32;
}

.sidebar {
    position: fixed;
    inset: 0 auto 0 0;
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

header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 15px;
    margin-bottom: 25px;
}

header h1 { margin: 0 0 8px; }
header p { color: #718078; margin: 0; }

.panel {
    background: white;
    padding: 24px;
    border-radius: 14px;
    border: 1px solid #e0ebe3;
    box-shadow: 0 4px 14px #173f3210;
}

.search-form {
    display: flex;
    gap: 10px;
    margin-bottom: 22px;
}

.search-form input {
    flex: 1;
    min-width: 0;
    padding: 12px 14px;
    border: 1px solid #dce7df;
    border-radius: 8px;
    font-size: 14px;
}

.search-form button {
    padding: 12px 20px;
    border: 0;
    border-radius: 8px;
    background: #164735;
    color: white;
    font-weight: bold;
    cursor: pointer;
}

.table-wrap { overflow-x: auto; }

table {
    width: 100%;
    min-width: 1050px;
    border-collapse: collapse;
}

th, td {
    text-align: left;
    padding: 14px 12px;
    border-bottom: 1px solid #edf1ed;
    font-size: 13px;
}

th {
    background: #f7faf7;
    color: #718078;
}

.badge {
    display: inline-block;
    padding: 5px 10px;
    border-radius: 20px;
    background: #e3f1e7;
    color: #176344;
    font-size: 12px;
    font-weight: bold;
}

.admin-badge {
    background: #fff1db;
    color: #96600b;
}

.empty {
    padding: 25px;
    text-align: center;
    color: #718078;
}

.notice {
    margin-top: 20px;
    background: #e6f2e9;
    border-radius: 10px;
    padding: 16px;
    color: #285c43;
    font-size: 13px;
}

.back {
    display: inline-block;
    margin-bottom: 18px;
    color: #176344;
    text-decoration: none;
    font-weight: bold;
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
}
</style>
</head>

<body>

<aside class="sidebar">
    <div class="brand">₱ Pennywise</div>
    <a href="admin_dashboard.php">Dashboard</a>
    <a href="admin_users.php" class="active">User Management</a>
    <a href="admin_dashboard.php#expenses">Expense Monitoring</a>
    <a href="admin_dashboard.php#security">Security Monitoring</a>
    <a href="logout.php">Logout</a>
</aside>

<main>

<header>
    <div>
        <h1>User Management</h1>
        <p>Welcome, <?= h($adminName) ?>. View registered accounts and their financial summaries.</p>
    </div>
    <strong>Administrator</strong>
</header>

<a class="back" href="admin_dashboard.php">← Back to Dashboard</a>

<section class="panel">

    <h2>Registered Users</h2>

    <form method="GET" class="search-form">
        <input
            type="search"
            name="q"
            placeholder="Search name, username, or email..."
            value="<?= h($search) ?>"
        >
        <button type="submit">Search</button>
    </form>

    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>User ID</th>
                <th>Full Name</th>
                <th>Username</th>
                <th>Email</th>
                <th>Role</th>
                <th>Expenses</th>
                <th>Total Spent</th>
                <th>Budgets</th>
                <th>Total Budget</th>
                <th>Email Status</th>
            </tr>
        </thead>

        <tbody>
        <?php if (empty($users)): ?>
            <tr>
                <td colspan="10" class="empty">
                    No matching users found.
                </td>
            </tr>
        <?php else: ?>

            <?php foreach ($users as $user): ?>
            <tr>
                <td><?= (int)$user['id'] ?></td>
                <td><?= h($user['full_name']) ?></td>
                <td><?= h($user['username']) ?></td>
                <td><?= h($user['email']) ?></td>

                <td>
                    <span class="badge <?= $user['role'] === 'admin' ? 'admin-badge' : '' ?>">
                        <?= h($user['role']) ?>
                    </span>
                </td>

                <td><?= (int)$user['expense_count'] ?></td>
                <td><?= peso($user['expense_total']) ?></td>
                <td><?= (int)$user['budget_count'] ?></td>
                <td><?= peso($user['budget_total']) ?></td>

                <td>
                    <?php if ((int)$user['email_verified'] === 1): ?>
                        <span class="badge">Verified</span>
                    <?php else: ?>
                        <span class="badge admin-badge">Unverified</span>
                    <?php endif; ?>
                </td>
            </tr>
            <?php endforeach; ?>

        <?php endif; ?>
        </tbody>
    </table>
    </div>

    <div class="notice">
        <strong>Privacy protection:</strong>
        This page is read-only. Administrators can view users'
        financial summaries but cannot edit or delete their expenses
        or budgets here.
    </div>

</section>

</main>
</body>
</html>
