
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
    return htmlspecialchars(
        (string)($value ?? ''),
        ENT_QUOTES,
        'UTF-8'
    );
}

function peso($amount) {
    return '₱' . number_format((float)$amount, 2);
}

$adminName = $_SESSION['full_name'] ?? 'Administrator';

$search = trim($_GET['q'] ?? '');
$category = trim($_GET['category'] ?? '');
$dateFrom = trim($_GET['date_from'] ?? '');
$dateTo = trim($_GET['date_to'] ?? '');

$pattern = '%' . $search . '%';

// GET AVAILABLE CATEGORIES
$categories = [];

$categoryResult = $conn->query(
    "SELECT DISTINCT category
     FROM expenses
     WHERE category <> ''
     ORDER BY category ASC"
);

if ($categoryResult) {
    while ($row = $categoryResult->fetch_assoc()) {
        $categories[] = $row['category'];
    }
}

// EXPENSE FILTERS
$where = "
    WHERE (
        u.full_name LIKE ?
        OR u.username LIKE ?
        OR u.email LIKE ?
        OR e.description LIKE ?
        OR e.category LIKE ?
    )
    AND (? = '' OR e.category = ?)
    AND (? = '' OR e.expense_date >= ?)
    AND (? = '' OR e.expense_date <= ?)
";

$sql = "
    SELECT
        e.id,
        e.user_id,
        e.description,
        e.amount,
        e.category,
        e.expense_date,
        e.created_at,
        u.full_name,
        u.username,
        u.email
    FROM expenses e
    LEFT JOIN users u ON e.user_id = u.id
    $where
    ORDER BY e.expense_date DESC, e.id DESC
    LIMIT 200
";

$stmt = $conn->prepare($sql);

if (!$stmt) {
    die("Unable to load expense records.");
}

$stmt->bind_param(
    "sssssssssss",
    $pattern,
    $pattern,
    $pattern,
    $pattern,
    $pattern,
    $category,
    $category,
    $dateFrom,
    $dateFrom,
    $dateTo,
    $dateTo
);

$stmt->execute();
$result = $stmt->get_result();

$expenses = [];
while ($row = $result->fetch_assoc()) {
    $expenses[] = $row;
}
$stmt->close();

// FILTERED TOTALS
$summarySql = "
    SELECT
        COUNT(*) AS total_count,
        COALESCE(SUM(e.amount), 0) AS total_amount
    FROM expenses e
    LEFT JOIN users u ON e.user_id = u.id
    $where
";

$summaryStmt = $conn->prepare($summarySql);

if (!$summaryStmt) {
    die("Unable to calculate expense summary.");
}

$summaryStmt->bind_param(
    "sssssssssss",
    $pattern,
    $pattern,
    $pattern,
    $pattern,
    $pattern,
    $category,
    $category,
    $dateFrom,
    $dateFrom,
    $dateTo,
    $dateTo
);

$summaryStmt->execute();
$summary = $summaryStmt->get_result()->fetch_assoc();
$summaryStmt->close();

$totalCount = (int)$summary['total_count'];
$totalAmount = (float)$summary['total_amount'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Expense Monitoring | Pennywise</title>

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

header h1 {
    margin: 0 0 8px;
}

header p {
    color: #718078;
    margin: 0;
}

.back {
    display: inline-block;
    margin-bottom: 18px;
    color: #176344;
    text-decoration: none;
    font-weight: bold;
}

.stats {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px;
    margin-bottom: 22px;
}

.stat-card,
.panel {
    background: white;
    border: 1px solid #e0ebe3;
    border-radius: 14px;
    padding: 23px;
    box-shadow: 0 4px 14px #173f3210;
}

.stat-card p {
    margin: 0 0 10px;
    color: #718078;
    font-size: 14px;
}

.stat-card h2 {
    margin: 0;
    font-size: 26px;
}

.filters {
    display: grid;
    grid-template-columns: 2fr 1fr 1fr 1fr auto auto;
    gap: 10px;
    margin-bottom: 22px;
}

.filters input,
.filters select {
    width: 100%;
    min-width: 0;
    padding: 12px;
    border: 1px solid #dce7df;
    border-radius: 8px;
    background: white;
}

.filters button,
.reset {
    padding: 12px 17px;
    border: 0;
    border-radius: 8px;
    background: #164735;
    color: white;
    font-weight: bold;
    cursor: pointer;
    text-decoration: none;
    text-align: center;
}

.reset {
    background: #e7efe9;
    color: #164735;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    min-width: 850px;
    border-collapse: collapse;
}

th, td {
    text-align: left;
    padding: 14px 12px;
    border-bottom: 1px solid #edf1ed;
    font-size: 13px;
}

th {
    color: #718078;
    background: #f7faf7;
}

.empty {
    text-align: center;
    padding: 25px;
    color: #718078;
}

.notice {
    margin-top: 20px;
    padding: 16px;
    border-radius: 10px;
    background: #e6f2e9;
    color: #285c43;
    font-size: 13px;
}

@media(max-width:1100px) {
    .filters {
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

    .stats {
        grid-template-columns: 1fr;
    }
}
</style>
</head>

<body>

<aside class="sidebar">

    <div class="brand">₱ Pennywise</div>

    <a href="admin_dashboard.php">Dashboard</a>

    <a href="admin_users.php">User Management</a>

    <a href="admin_expenses.php" class="active">
        Expense Monitoring
    </a>

    <a href="admin_dashboard.php#security">
        Security Monitoring
    </a>

    <a href="logout.php">Logout</a>

</aside>

<main>

<header>
    <div>
        <h1>Expense Monitoring</h1>
        <p>
            Welcome, <?= h($adminName) ?>.
            Monitor recorded user expenses.
        </p>
    </div>

    <strong>Administrator</strong>
</header>

<a href="admin_dashboard.php" class="back">
    ← Back to Dashboard
</a>

<section class="stats">

    <div class="stat-card">
        <p>Total Matching Expenses</p>
        <h2><?= number_format($totalCount) ?></h2>
    </div>

    <div class="stat-card">
        <p>Total Amount</p>
        <h2><?= peso($totalAmount) ?></h2>
    </div>

</section>

<section class="panel">

    <h2>All User Expenses</h2>

    <form method="GET" class="filters">

        <input
            type="search"
            name="q"
            placeholder="Search user or expense..."
            value="<?= h($search) ?>"
        >

        <select name="category">
            <option value="">All Categories</option>

            <?php foreach ($categories as $item): ?>
                <option
                    value="<?= h($item) ?>"
                    <?= $category === $item ? 'selected' : '' ?>
                >
                    <?= h($item) ?>
                </option>
            <?php endforeach; ?>
        </select>

        <input
            type="date"
            name="date_from"
            value="<?= h($dateFrom) ?>"
            title="From date"
        >

        <input
            type="date"
            name="date_to"
            value="<?= h($dateTo) ?>"
            title="To date"
        >

        <button type="submit">Filter</button>

        <a href="admin_expenses.php" class="reset">Reset</a>

    </form>

    <div class="table-wrap">

    <table>

        <thead>
            <tr>
                <th>Expense ID</th>
                <th>User</th>
                <th>Email</th>
                <th>Description</th>
                <th>Category</th>
                <th>Amount</th>
                <th>Expense Date</th>
            </tr>
        </thead>

        <tbody>

        <?php if (empty($expenses)): ?>

            <tr>
                <td colspan="7" class="empty">
                    No matching expense records found.
                </td>
            </tr>

        <?php else: ?>

            <?php foreach ($expenses as $expense): ?>

            <tr>

                <td><?= (int)$expense['id'] ?></td>

                <td>
                    <?= h(
                        $expense['full_name']
                        ?: $expense['username']
                        ?: 'Unknown User'
                    ) ?>
                </td>

                <td><?= h($expense['email'] ?: 'Unavailable') ?></td>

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

    <?php if ($totalCount > 200): ?>
        <p style="color:#718078;font-size:13px;">
            Showing the latest 200 matching records out of
            <?= number_format($totalCount) ?>.
            Narrow your filters to find older records.
        </p>
    <?php endif; ?>

    <div class="notice">
        <strong>Privacy protection:</strong>
        This page is read-only. Administrators can monitor
        expense records but cannot modify or delete users'
        personal financial information.
    </div>

</section>

</main>
</body>
</html>
