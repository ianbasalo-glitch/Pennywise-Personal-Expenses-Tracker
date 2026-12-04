
<?php
session_start();
require_once __DIR__ . "/security_config.php";
sec_apply_idle_timeout();
require_once __DIR__ . "/db.php";

if (!isset($_SESSION["user_id"])) {
    header("Location: login.php");
    exit();
}

// Require each signed-in user to complete the initial security-question setup.
$userIdForSecurityCheck = (int) $_SESSION["user_id"];
$securityCheck = $conn->prepare(
    "SELECT COUNT(*) AS total
     FROM user_security_questions
     WHERE user_id = ?"
);

if (!$securityCheck) {
    http_response_code(500);
    exit("Unable to verify your account security setup. Please try again later.");
}

$securityCheck->bind_param("i", $userIdForSecurityCheck);
if (!$securityCheck->execute()) {
    $securityCheck->close();
    http_response_code(500);
    exit("Unable to verify your account security setup. Please try again later.");
}

$securityResult = $securityCheck->get_result()->fetch_assoc();
$securityCheck->close();

if ((int) ($securityResult["total"] ?? 0) < 3) {
    header("Location: setup_security_questions.php");
    exit();
}

$fullName = htmlspecialchars(
    $_SESSION["full_name"] ?? "User",
    ENT_QUOTES,
    "UTF-8"
);

$email = htmlspecialchars(
    $_SESSION["email"] ?? "",
    ENT_QUOTES,
    "UTF-8"
);

$initial = strtoupper(
    substr($_SESSION["full_name"] ?? "U", 0, 1)
);
$userId = (string) $_SESSION["user_id"];
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Dashboard | Personal Expenses Tracker</title>

<style>
:root {
    --emerald-950: #031b19;
    --emerald-900: #062b25;
    --emerald-800: #084536;
    --emerald-600: #13a85d;
    --neon: #65ff75;
    --mint: #c9ffe0;
    --gold: #f5c76b;
    --white: #f4fff8;
    --muted: #c1d9ce;
    --glass: rgba(3, 34, 29, .76);
    --glass-soft: rgba(7, 48, 40, .66);
    --line: rgba(171, 255, 207, .22);
    --shadow: 0 22px 60px rgba(0, 0, 0, .34);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
[hidden] { display: none !important; }
html { min-height: 100%; scroll-behavior: smooth; }
body {
    min-height: 100vh;
    color: var(--white);
    font-family: Inter, "Segoe UI", Arial, sans-serif;
    background: var(--emerald-950) url("pennywise-auth-bg.png") center center / cover fixed no-repeat;
    position: relative;
}
body::before {
    content: ""; position: fixed; inset: 0; z-index: -1;
    background: linear-gradient(115deg, rgba(0,18,20,.88), rgba(0,31,27,.64) 48%, rgba(0,18,18,.78)),
                radial-gradient(ellipse at 18% 18%, rgba(28,255,123,.15), transparent 38%);
}
a { color: inherit; text-decoration: none; }
.layout { min-height: 100vh; display: flex; gap: 20px; padding: 20px; }
.sidebar {
    width: 250px; flex: 0 0 250px; min-height: calc(100vh - 40px);
    padding: 24px 17px; display: flex; flex-direction: column;
    border: 1px solid var(--line); border-radius: 24px;
    background: rgba(2, 31, 27, .83); backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
    box-shadow: var(--shadow);
}
.brand { display: flex; align-items: center; gap: 12px; padding: 3px 7px 31px; }
.brand-icon { width: 45px; height: 45px; border-radius: 15px; display: grid; place-items: center; font-size: 24px; font-weight: 900; color: #063b2b; background: linear-gradient(145deg,#e5fff0,#9ae9bb); box-shadow: 0 0 24px rgba(94,255,139,.22); }
.brand-title { font-size: 17px; font-weight: 850; letter-spacing: -.4px; }
.brand-sub { font-size: 9px; letter-spacing: 1.15px; color: #b9dccc; margin-top: 4px; }
.nav-label { font-size: 10px; letter-spacing: 2px; text-transform: uppercase; color: #8ebca6; padding: 0 12px 12px; }
.nav-item { display: flex; align-items: center; gap: 12px; padding: 13px 14px; border: 1px solid transparent; border-radius: 14px; margin-bottom: 7px; color: #d7eee2; font-size: 13px; transition: .2s ease; }
.nav-item.active, .nav-item:hover { background: linear-gradient(110deg,rgba(34,220,111,.24),rgba(12,103,68,.28)); border-color: rgba(109,255,157,.28); color: #fff; box-shadow: inset 0 0 18px rgba(74,255,128,.07); }
.nav-icon { width: 23px; text-align: center; font-size: 17px; color: var(--neon); }
.sidebar-note { margin-top: auto; border: 1px solid var(--line); background: rgba(17,92,62,.27); border-radius: 16px; padding: 15px; color: #c8e9d7; font-size: 11px; line-height: 1.7; }
.sidebar-note strong { display: block; color: white; margin-bottom: 4px; font-size: 12px; }
.main { flex: 1; min-width: 0; padding: 10px clamp(4px, 1.5vw, 20px) 20px; }
.topbar { display: flex; justify-content: space-between; align-items: center; gap: 20px; margin-bottom: 25px; }
.eyebrow { font-size: 10px; text-transform: uppercase; letter-spacing: 2.2px; color: var(--neon); font-weight: 850; margin-bottom: 8px; }
h1 { font-size: clamp(27px, 3vw, 37px); letter-spacing: -.9px; color: #f4fff8; text-shadow: 0 3px 20px rgba(0,0,0,.25); }
.subheading { color: #c1d9ce; font-size: 13px; margin-top: 8px; }
.profile { display: flex; align-items: center; gap: 11px; background: rgba(2,31,27,.76); border: 1px solid var(--line); border-radius: 17px; padding: 9px 12px; backdrop-filter: blur(14px); }
.avatar { width: 39px; height: 39px; border-radius: 13px; background: linear-gradient(145deg,#dcffe9,#8ce9ad); color: #073b2b; display: grid; place-items: center; font-weight: 900; }
.profile-name { font-size: 12px; font-weight: 800; }
.profile-email { font-size: 10px; color: #b6d3c5; margin-top: 3px; }
.logout { font-size: 11px; font-weight: 800; color: #ffb5a7; padding: 8px; border-radius: 9px; white-space: nowrap; }
.logout:hover { background: rgba(255,100,85,.13); }
.welcome { position: relative; overflow: hidden; background: linear-gradient(110deg,rgba(1,36,29,.88),rgba(10,105,63,.69)), url("pennywise-auth-bg.png") center 55% / cover; border: 1px solid rgba(136,255,177,.38); border-radius: 23px; padding: 29px 30px; color: white; display: flex; align-items: center; justify-content: space-between; gap: 20px; margin-bottom: 25px; box-shadow: var(--shadow), inset 0 0 35px rgba(72,255,137,.08); }
.welcome::after { content: "₱"; position: absolute; right: 10%; bottom: -68px; font-size: 190px; font-weight: 900; color: rgba(192,255,214,.055); pointer-events: none; }
.welcome-copy { max-width: 620px; position: relative; z-index: 1; }
.welcome h2 { font-size: 22px; margin-bottom: 9px; }
.welcome p { font-size: 13px; line-height: 1.8; color: #d7f3e3; }
.welcome-tag { position: relative; z-index: 1; background: rgba(226,255,238,.1); border: 1px solid rgba(217,255,231,.25); padding: 12px 15px; border-radius: 13px; font-size: 11px; white-space: nowrap; }
.section-head { display: flex; align-items: end; justify-content: space-between; gap: 15px; margin: 26px 0 14px; }
.section-head h2 { font-size: 17px; color: #f3fff7; }
.section-head p { font-size: 11px; color: #b7d2c4; margin-top: 5px; }
.cards { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 15px; }
.card { background: linear-gradient(145deg,rgba(5,47,39,.88),rgba(3,31,28,.83)); border: 1px solid var(--line); border-radius: 19px; padding: 20px; min-width: 0; backdrop-filter: blur(15px); box-shadow: 0 12px 32px rgba(0,0,0,.19), inset 0 1px 0 rgba(255,255,255,.045); }
.card-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 17px; }
.card-icon { width: 41px; height: 41px; border-radius: 13px; background: rgba(88,255,139,.12); border: 1px solid rgba(108,255,157,.2); color: var(--neon); display: grid; place-items: center; font-size: 19px; }
.card-label { font-size: 11px; color: #c2dbce; font-weight: 650; }
.card-value { font-size: clamp(20px,2vw,25px); font-weight: 900; color: #f1fff6; margin-bottom: 7px; overflow-wrap: anywhere; }
.card-help { font-size: 10px; color: #a9c9b8; line-height: 1.6; }
.content-grid { display: grid; grid-template-columns: 1.15fr .85fr; gap: 15px; }
.panel { background: linear-gradient(145deg,rgba(4,43,36,.89),rgba(2,29,27,.86)); border: 1px solid var(--line); border-radius: 19px; padding: 21px; backdrop-filter: blur(15px); box-shadow: 0 12px 32px rgba(0,0,0,.2); min-width: 0; }
.panel h3 { font-size: 14px; color: #f4fff8; }
.panel-desc { font-size: 11px; color: #b4d0c1; margin-top: 6px; line-height: 1.6; }
.empty-state { margin-top: 18px; padding: 23px 17px; border: 1px dashed rgba(177,238,200,.27); border-radius: 14px; text-align: center; background: rgba(216,255,230,.035); }
.empty-icon { width: 46px; height: 46px; border-radius: 15px; background: rgba(88,255,139,.12); border: 1px solid rgba(108,255,157,.2); display: grid; place-items: center; margin: 0 auto 11px; font-size: 21px; }
.empty-state strong { display: block; font-size: 12px; color: #f0fff5; margin-bottom: 7px; }
.empty-state p { font-size: 11px; color: #b4d0c1; line-height: 1.7; }
.recent-list { display: grid; gap: 9px; margin-top: 17px; }
.recent-item { display: flex; align-items: center; justify-content: space-between; gap: 14px; padding: 12px 13px; border: 1px solid rgba(171,255,207,.16); border-radius: 12px; background: rgba(222,255,235,.045); }
.recent-item-main { min-width: 0; }
.recent-item-title { display: block; color: #f1fff6; font-size: 11px; font-weight: 800; overflow-wrap: anywhere; }
.recent-item-meta { display: block; margin-top: 4px; color: #a9c9b8; font-size: 10px; }
.recent-item-amount { flex-shrink: 0; color: var(--neon); font-size: 11px; font-weight: 850; }
.steps { margin-top: 18px; display: grid; gap: 13px; }
.step { display: flex; align-items: flex-start; gap: 11px; }
.step-num { width: 28px; height: 28px; border-radius: 10px; background: rgba(88,255,139,.13); border: 1px solid rgba(108,255,157,.2); color: var(--neon); font-weight: 850; font-size: 11px; display: grid; place-items: center; flex-shrink: 0; }
.step strong { font-size: 11px; color: #f1fff6; display: block; margin: 2px 0 4px; }
.step span { font-size: 10px; color: #b4d0c1; line-height: 1.6; }
.footer { padding: 23px 0 5px; text-align: center; color: #a4c2b2; font-size: 10px; }
@media(max-width:1050px) { .sidebar { width: 220px; flex-basis: 220px; } .cards { grid-template-columns: repeat(2,minmax(0,1fr)); } .content-grid { grid-template-columns: 1fr; } }
@media(max-width:700px) { .layout { display: block; padding: 10px; } .sidebar { width: 100%; min-height: auto; padding: 15px; margin-bottom: 14px; } .brand { padding: 0 4px 13px; } .nav-label,.sidebar-note { display: none; } .nav-item { display: inline-flex; margin: 0 3px 4px 0; padding: 10px 11px; font-size: 11px; } .main { padding: 5px 3px 18px; } .topbar { align-items: flex-start; flex-direction: column; margin-bottom: 18px; } .profile { width: 100%; flex-wrap: wrap; } .welcome { padding: 22px; align-items: flex-start; flex-direction: column; } .cards { grid-template-columns: 1fr; } }
@media(prefers-reduced-motion:no-preference) { .nav-item,.card,.panel { transition: transform .2s ease,border-color .2s ease,box-shadow .2s ease; } .card:hover,.panel:hover { border-color: rgba(111,255,159,.38); box-shadow: 0 16px 38px rgba(0,0,0,.25),0 0 22px rgba(65,255,128,.06); } }
</style>
</head>

<body>
<div class="layout">

    <aside class="sidebar">

        <div class="brand">
            <div class="brand-icon">₱</div>
            <div>
                <div class="brand-title">Pennywise</div>
                <div class="brand-sub">PERSONAL EXPENSES TRACKER</div>
            </div>
        </div>

        <div class="nav-label">Workspace</div>

        <a class="nav-item active" href="dashboard.php">
            <span class="nav-icon">▦</span>
            Dashboard
        </a>

        <a class="nav-item" href="expenses.php">
            <span class="nav-icon">↗</span>
            Expenses
        </a>

        <a class="nav-item" href="budget.php">
            <span class="nav-icon">◷</span>
            Budgets
        </a>

        <a class="nav-item" href="reports.php">
            <span class="nav-icon">▤</span>
            Reports
        </a>

        <div class="sidebar-note">
            <strong>Small steps, better habits.</strong>
            Track your spending, understand your habits,
            and make more confident money decisions.
        </div>

    </aside>

    <main class="main">

        <header class="topbar">

            <div>
                <div class="eyebrow">Your money overview</div>
                <h1>Dashboard</h1>
                <p class="subheading">
                    A clearer picture of your personal finances starts here.
                </p>
            </div>

            <div class="profile">

                <div class="avatar">
                    <?= htmlspecialchars($initial, ENT_QUOTES, "UTF-8") ?>
                </div>

                <div>
                    <div class="profile-name"><?= $fullName ?></div>
                    <div class="profile-email"><?= $email ?></div>
                </div>

                <a class="logout" href="logout.php">Log out ↗</a>

            </div>

        </header>

        <section class="welcome">

            <div class="welcome-copy">
                <h2>Welcome back, <?= $fullName ?>!</h2>

                <p>
                    Organize your expenses, keep an eye on your budget,
                    and build healthier spending habits.
                </p>
            </div>

            <div class="welcome-tag">
                ✦ Your personal finance space
            </div>

        </section>

        <div class="section-head">
            <div>
                <h2>At a glance</h2>
                <p>Your tracker overview</p>
            </div>
        </div>

        <section class="cards">

            <article class="card">
                <div class="card-top">
                    <span class="card-label">Total expenses</span>
                    <span class="card-icon">↗</span>
                </div>

                <div class="card-value" id="dashboardTotalExpenses">₱0.00</div>

                <div class="card-help" id="dashboardTotalHelp">
                    All recorded expenses.
                </div>
            </article>

            <article class="card">
                <div class="card-top">
                    <span class="card-label">Monthly budget</span>
                    <span class="card-icon">◎</span>
                </div>

                <div class="card-value" id="dashboardMonthlyBudget">Not set</div>

                <div class="card-help" id="dashboardBudgetHelp">
                    Set a budget to help manage your spending.
                </div>
            </article>

            <article class="card">
                <div class="card-top">
                    <span class="card-label">Expense entries</span>
                    <span class="card-icon">▤</span>
                </div>

                <div class="card-value" id="dashboardExpenseEntries">0</div>

                <div class="card-help" id="dashboardEntriesHelp">
                    Your recorded transactions will appear here.
                </div>
            </article>

        </section>

        <div class="section-head">
            <div>
                <h2>Get started</h2>
                <p>Build your tracking routine one step at a time.</p>
            </div>
        </div>

        <section class="content-grid">

            <article class="panel">

                <h3>Recent activity</h3>

                <p class="panel-desc">
                    Your latest expense transactions will appear here.
                </p>

                <div class="empty-state" id="dashboardRecentEmpty">
                    <div class="empty-icon">🧾</div>

                    <strong>No expenses recorded yet</strong>

                    <p>
                        Start recording your expenses to understand
                        where your money goes.
                    </p>
                </div>

                <div class="recent-list" id="dashboardRecentList" hidden></div>

            </article>

            <article class="panel">

                <h3>Your next steps</h3>

                <p class="panel-desc">
                    Organize your finances with these features.
                </p>

                <div class="steps">

                    <div class="step">
                        <div class="step-num">1</div>
                        <div>
                            <strong>Record an expense</strong>
                            <span>Add amount, category, date, and description.</span>
                        </div>
                    </div>

                    <div class="step">
                        <div class="step-num">2</div>
                        <div>
                            <strong>Set a monthly budget</strong>
                            <span>Choose a spending limit that suits your needs.</span>
                        </div>
                    </div>

                    <div class="step">
                        <div class="step-num">3</div>
                        <div>
                            <strong>Review spending reports</strong>
                            <span>See where your money goes over time.</span>
                        </div>
                    </div>

                </div>

            </article>

        </section>

        <footer class="footer">
            Pennywise · Personal Expenses Tracker · Spend mindfully, one day at a time.
        </footer>

    </main>

</div>

<script>
"use strict";

// Match the per-user browser storage keys used by expenses.php and budget.php.
const USER_ID = <?= json_encode($userId, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;
const EXPENSES_KEY = "pennywise_expenses_user_" + USER_ID;
const BUDGETS_KEY = "pennywise_budgets_user_" + USER_ID;

const totalExpensesElement = document.getElementById("dashboardTotalExpenses");
const totalHelpElement = document.getElementById("dashboardTotalHelp");
const monthlyBudgetElement = document.getElementById("dashboardMonthlyBudget");
const budgetHelpElement = document.getElementById("dashboardBudgetHelp");
const expenseEntriesElement = document.getElementById("dashboardExpenseEntries");
const entriesHelpElement = document.getElementById("dashboardEntriesHelp");
const recentEmptyElement = document.getElementById("dashboardRecentEmpty");
const recentListElement = document.getElementById("dashboardRecentList");

function dashboardLocalDateString() {
    const now = new Date();
    const localDate = new Date(now.getTime() - now.getTimezoneOffset() * 60000);
    return localDate.toISOString().slice(0, 10);
}

function dashboardPeso(value) {
    return Number(value || 0).toLocaleString("en-PH", {
        style: "currency",
        currency: "PHP",
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
    });
}

function dashboardLoadJSON(key, fallback) {
    try {
        const raw = localStorage.getItem(key);
        if (!raw) return fallback;
        const parsed = JSON.parse(raw);
        return parsed ?? fallback;
    } catch (error) {
        console.error("Unable to read Pennywise dashboard data:", error);
        return fallback;
    }
}

function dashboardLoadExpenses() {
    const data = dashboardLoadJSON(EXPENSES_KEY, []);
    if (!Array.isArray(data)) return [];

    return data.filter(item =>
        item &&
        typeof item.date === "string" &&
        typeof item.category === "string" &&
        Number.isFinite(Number(item.amount)) &&
        Number(item.amount) > 0
    ).map(item => ({
        id: String(item.id ?? ""),
        description: String(item.description ?? ""),
        category: String(item.category || "Others"),
        amount: Number(item.amount),
        date: String(item.date)
    }));
}

function dashboardLoadBudgets() {
    const data = dashboardLoadJSON(BUDGETS_KEY, {});
    return data && typeof data === "object" && !Array.isArray(data) ? data : {};
}

function renderRecentActivity(expenses) {
    recentListElement.replaceChildren();

    const recentExpenses = [...expenses].sort((a, b) =>
        b.date.localeCompare(a.date) || b.id.localeCompare(a.id)
    ).slice(0, 5);

    const hasExpenses = recentExpenses.length > 0;
    recentEmptyElement.hidden = hasExpenses;
    recentListElement.hidden = !hasExpenses;

    if (!hasExpenses) return;

    recentExpenses.forEach(expense => {
        const row = document.createElement("div");
        row.className = "recent-item";

        const main = document.createElement("div");
        main.className = "recent-item-main";

        const title = document.createElement("span");
        title.className = "recent-item-title";
        title.textContent = expense.description || expense.category;

        const meta = document.createElement("span");
        meta.className = "recent-item-meta";
        meta.textContent = `${expense.category} · ${expense.date}`;

        const amount = document.createElement("span");
        amount.className = "recent-item-amount";
        amount.textContent = dashboardPeso(expense.amount);

        main.append(title, meta);
        row.append(main, amount);
        recentListElement.appendChild(row);
    });
}

function updateDashboard() {
    const expenses = dashboardLoadExpenses();
    const budgets = dashboardLoadBudgets();
    const total = expenses.reduce((sum, item) => sum + item.amount, 0);
    const month = dashboardLocalDateString().slice(0, 7);
    const monthlyBudget = Number(budgets[month]);
    const hasBudget = Number.isFinite(monthlyBudget) && monthlyBudget > 0;

    totalExpensesElement.textContent = dashboardPeso(total);
    totalHelpElement.textContent = expenses.length === 1
        ? "1 saved expense record."
        : `${expenses.length} saved expense records.`;

    monthlyBudgetElement.textContent = hasBudget ? dashboardPeso(monthlyBudget) : "Not set";
    budgetHelpElement.textContent = hasBudget
        ? `Your spending limit for ${month}.`
        : "Set a budget to help manage your spending.";

    expenseEntriesElement.textContent = String(expenses.length);
    entriesHelpElement.textContent = expenses.length === 1
        ? "1 recorded transaction."
        : "Your recorded transactions will appear here.";

    renderRecentActivity(expenses);
}

// Initial load, plus updates if the same storage is changed from another browser tab.
updateDashboard();
window.addEventListener("storage", event => {
    if (event.key === EXPENSES_KEY || event.key === BUDGETS_KEY || event.key === null) {
        updateDashboard();
    }
});
window.addEventListener("pageshow", updateDashboard);
</script>
</body>
</html>
