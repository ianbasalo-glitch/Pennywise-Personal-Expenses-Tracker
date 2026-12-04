
<?php
session_start();

require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";

// Require an authenticated admin account
if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header("Location: login.php");
    exit;
}

$adminName = $_SESSION['full_name'] ?? 'Administrator';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Dashboard | Pennywise</title>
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
        .brand { font-size: 24px; font-weight: bold; margin-bottom: 45px; }
        .sidebar a {
            display: block;
            color: white;
            text-decoration: none;
            padding: 14px;
            margin-bottom: 8px;
            border-radius: 8px;
        }
        .sidebar a:hover { background: #28644d; }
        main { margin-left: 245px; padding: 35px; }
        .topbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 30px;
        }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
            gap: 20px;
        }
        .card {
            background: white;
            border: 1px solid #e0ebe3;
            border-radius: 14px;
            padding: 24px;
            box-shadow: 0 4px 14px #173f3210;
        }
        .card p { color: #718078; margin-bottom: 8px; }
        .card h2 { margin: 0; font-size: 30px; }
        .notice {
            margin-top: 25px;
            padding: 22px;
            border-radius: 12px;
            background: #e6f2e9;
        }
        @media(max-width:700px) {
            .sidebar { position: static; width: 100%; }
            main { margin-left: 0; padding: 20px; }
        }
    </style>
</head>
<body>
    <aside class="sidebar">
        <div class="brand">₱ Pennywise</div>
        <a href="admin_dashboard.php">Dashboard</a>
        <a href="logout.php">Logout</a>
    </aside>

    <main>
        <div class="topbar">
            <div>
                <h1>Admin Dashboard</h1>
                <p>Welcome back, <?= htmlspecialchars($adminName, ENT_QUOTES, 'UTF-8') ?>!</p>
            </div>
            <strong>Administrator</strong>
        </div>

        <section class="cards">
            <div class="card">
                <p>Admin Access</p>
                <h2>Active</h2>
            </div>
            <div class="card">
                <p>System</p>
                <h2>Pennywise</h2>
            </div>
        </section>

        <div class="notice">
            <h3>Welcome to Pennywise Administration</h3>
            <p>Your administrator dashboard is now ready for the next features.</p>
        </div>
    </main>
</body>
</html>
