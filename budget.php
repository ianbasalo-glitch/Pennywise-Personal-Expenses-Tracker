<?php
session_start();
require_once __DIR__ . "/security_config.php";
sec_apply_idle_timeout();

if (!isset($_SESSION["user_id"])) {
    header("Location: login.php");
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

$initial = strtoupper(substr($_SESSION["full_name"] ?? "U", 0, 1));

$userId = (string) $_SESSION["user_id"];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Budgets | Personal Expenses Tracker</title>

<style>
:root {
    --green: #12372A;
    --green-light: #2E7D5B;
    --mint: #E8F3EC;
    --background: #F5F7F4;
    --text: #17231D;
    --muted: #718078;
    --border: #E3EAE5;
    --white: #FFFFFF;
    --red: #B74740;
    --orange: #B76B20;
}

* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

body {
    font-family: "Segoe UI", Arial, sans-serif;
    background: var(--background);
    color: var(--text);
}

a {
    color: inherit;
    text-decoration: none;
}

.layout {
    display: flex;
    min-height: 100vh;
}

.sidebar {
    width: 250px;
    background: var(--green);
    color: white;
    padding: 28px 18px;
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
}

.brand {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 0 10px 34px;
}

.brand-icon {
    width: 42px;
    height: 42px;
    border-radius: 14px;
    background: #D9EBDD;
    color: var(--green);
    display: grid;
    place-items: center;
    font-size: 22px;
    font-weight: 900;
}

.brand-title {
    font-size: 16px;
    font-weight: 800;
}

.brand-sub {
    font-size: 9px;
    color: #B9D1C1;
    margin-top: 4px;
}

.nav-label {
    font-size: 10px;
    letter-spacing: 1.7px;
    color: #9CB9A6;
    padding: 0 12px 12px;
}

.nav-item {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 13px 14px;
    border-radius: 12px;
    margin-bottom: 6px;
    color: #D6E5DA;
    font-size: 13px;
}

.nav-item.active,
.nav-item:hover {
    background: #285943;
    color: white;
}

.nav-item.active {
    font-weight: 700;
}

.nav-icon {
    width: 22px;
    text-align: center;
    font-size: 17px;
}

.sidebar-note {
    margin-top: auto;
    border: 1px solid #426653;
    background: #1A4433;
    border-radius: 15px;
    padding: 16px;
    color: #D5E6D9;
    font-size: 12px;
    line-height: 1.7;
}

.sidebar-note strong {
    display: block;
    color: white;
    margin-bottom: 4px;
}

.main {
    flex: 1;
    min-width: 0;
    padding: 30px clamp(18px, 4vw, 48px);
}

.topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    margin-bottom: 28px;
}

.eyebrow {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1.6px;
    color: var(--green-light);
    font-weight: 800;
    margin-bottom: 8px;
}

h1 {
    font-size: clamp(25px, 3vw, 34px);
    color: var(--green);
}

.subtitle {
    color: var(--muted);
    font-size: 13px;
    margin-top: 9px;
    line-height: 1.7;
}

.profile {
    display: flex;
    align-items: center;
    gap: 10px;
    background: white;
    border: 1px solid var(--border);
    border-radius: 15px;
    padding: 9px 12px;
}

.avatar {
    width: 38px;
    height: 38px;
    border-radius: 13px;
    background: var(--mint);
    color: var(--green);
    display: grid;
    place-items: center;
    font-weight: 800;
}

.profile-name {
    font-size: 12px;
    font-weight: 800;
}

.profile-email {
    font-size: 11px;
    color: var(--muted);
    margin-top: 3px;
}

.logout {
    font-size: 12px;
    font-weight: 700;
    color: var(--red);
    padding: 8px;
}

.panel {
    background: white;
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 24px;
    margin-bottom: 20px;
}

.panel-heading {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    margin-bottom: 20px;
}

.panel-heading h2 {
    color: var(--green);
    font-size: 17px;
}

.panel-heading p {
    font-size: 12px;
    color: var(--muted);
    margin-top: 6px;
    line-height: 1.6;
}

.form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 17px;
}

.field {
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.field label {
    font-size: 12px;
    font-weight: 700;
    color: #405449;
}

.field input,
.field select {
    width: 100%;
    min-height: 44px;
    padding: 11px 13px;
    border: 1px solid #DCE5DE;
    border-radius: 10px;
    background: #FCFDFC;
    color: var(--text);
    font: inherit;
    font-size: 13px;
    outline: none;
}

.field input:focus,
.field select:focus {
    border-color: var(--green-light);
    box-shadow: 0 0 0 3px rgba(46,125,91,.10);
}

.form-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 19px;
}

.btn {
    border: none;
    border-radius: 10px;
    padding: 12px 17px;
    cursor: pointer;
    font-weight: 700;
    font-size: 12px;
    transition: .2s;
}

.btn-primary {
    background: var(--green);
    color: white;
}

.btn-primary:hover {
    background: #245A3D;
}

.btn-light {
    background: #EDF3EF;
    color: var(--green);
}

.btn-light:hover {
    background: #DFEAE2;
}

.summary-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 16px;
    margin-bottom: 20px;
}

.summary-card {
    background: white;
    border: 1px solid var(--border);
    border-radius: 17px;
    padding: 21px;
    min-width: 0;
}

.summary-label {
    color: var(--muted);
    font-size: 12px;
    margin-bottom: 14px;
}

.summary-value {
    font-size: clamp(19px, 2.2vw, 25px);
    font-weight: 800;
    color: var(--green);
    overflow-wrap: anywhere;
}

.summary-foot {
    color: var(--muted);
    font-size: 11px;
    margin-top: 8px;
    line-height: 1.6;
}

.progress-track {
    height: 13px;
    background: #EAF0EB;
    border-radius: 20px;
    overflow: hidden;
    margin: 15px 0 12px;
}

.progress-fill {
    height: 100%;
    width: 0%;
    border-radius: 20px;
    background: var(--green-light);
    transition: width .3s ease;
}

.progress-fill.warning {
    background: #D68A2C;
}

.progress-fill.danger {
    background: #C64D45;
}

.progress-details {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    color: var(--muted);
    font-size: 12px;
}

.status {
    display: inline-block;
    border-radius: 20px;
    padding: 7px 11px;
    background: var(--mint);
    color: #285943;
    font-size: 11px;
    font-weight: 800;
}

.status.warning {
    background: #FFF2DF;
    color: #965A13;
}

.status.danger {
    background: #FFF0EE;
    color: #A13C36;
}

.notice {
    display: none;
    padding: 12px 14px;
    border-radius: 10px;
    font-size: 12px;
    margin-bottom: 15px;
}

.notice.success {
    display: block;
    background: #E7F5EB;
    color: #245A3D;
}

.notice.error {
    display: block;
    background: #FFF0EE;
    color: #A13C36;
}

.category-list {
    display: grid;
    gap: 18px;
}

.category-row {
    display: grid;
    grid-template-columns: minmax(100px, .8fr) 2fr auto;
    align-items: center;
    gap: 15px;
}

.category-name {
    font-size: 12px;
    font-weight: 700;
}

.category-track {
    height: 8px;
    border-radius: 20px;
    background: #EDF2EE;
    overflow: hidden;
}

.category-fill {
    height: 100%;
    border-radius: 20px;
    background: #5C9A73;
}

.category-amount {
    font-size: 12px;
    font-weight: 800;
    white-space: nowrap;
    color: var(--green);
}

.empty-state {
    padding: 25px 15px;
    text-align: center;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.7;
}

.footer {
    padding: 8px 0 20px;
    text-align: center;
    color: #91A097;
    font-size: 11px;
}

@media (max-width: 1000px) {
    .sidebar {
        width: 215px;
    }

    .summary-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media (max-width: 680px) {
    .layout {
        display: block;
    }

    .sidebar {
        width: 100%;
        padding: 16px;
        display: block;
    }

    .brand {
        padding: 0 4px 14px;
    }

    .nav-label,
    .sidebar-note {
        display: none;
    }

    .nav-item {
        display: inline-flex;
        padding: 10px;
        margin-right: 3px;
    }

    .main {
        padding: 22px 15px;
    }

    .topbar {
        align-items: flex-start;
        flex-direction: column;
    }

    .profile {
        width: 100%;
        flex-wrap: wrap;
    }

    .summary-grid {
        grid-template-columns: 1fr;
    }

    .form-grid {
        grid-template-columns: 1fr;
    }

    .category-row {
        grid-template-columns: 1fr auto;
        gap: 8px;
    }

    .category-track {
        grid-column: 1 / -1;
        grid-row: 2;
    }

    .panel {
        padding: 17px;
    }
}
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

        <a class="nav-item" href="dashboard.php">
            <span class="nav-icon">▦</span> Dashboard
        </a>

        <a class="nav-item" href="expenses.php">
            <span class="nav-icon">↗</span> Expenses
        </a>

        <a class="nav-item active" href="budget.php">
            <span class="nav-icon">◷</span> Budgets
        </a>

        <a class="nav-item" href="reports.php">
            <span class="nav-icon">▤</span> Reports
        </a>

        <div class="sidebar-note">
            <strong>Small steps, better habits.</strong>
            Plan your spending and keep your monthly expenses under control.
        </div>
    </aside>

    <main class="main">

        <header class="topbar">
            <div>
                <div class="eyebrow">Plan your money</div>
                <h1>Budgets</h1>
                <p class="subtitle">
                    Set a monthly spending limit and track your progress.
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

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Set your monthly budget</h2>
                    <p>Choose the month and the maximum amount you plan to spend.</p>
                </div>
            </div>

            <div id="notice" class="notice" role="status" aria-live="polite"></div>

            <form id="budgetForm">
                <div class="form-grid">

                    <div class="field">
                        <label for="budgetMonth">Budget month</label>
                        <input type="month" id="budgetMonth" required>
                    </div>

                    <div class="field">
                        <label for="budgetAmount">Budget amount (₱)</label>
                        <input
                            type="number"
                            id="budgetAmount"
                            min="0.01"
                            max="999999999"
                            step="0.01"
                            placeholder="e.g. 5000.00"
                            required
                        >
                    </div>

                </div>

                <div class="form-actions">
                    <button class="btn btn-primary" type="submit">
                        Save monthly budget
                    </button>

                    <button class="btn btn-light" type="button" id="clearBudget">
                        Clear this month's budget
                    </button>
                </div>
            </form>
        </section>

        <section class="summary-grid">

            <article class="summary-card">
                <div class="summary-label">Monthly budget</div>
                <div class="summary-value" id="budgetTotal">₱0.00</div>
                <div class="summary-foot">Your spending limit for the selected month</div>
            </article>

            <article class="summary-card">
                <div class="summary-label">Total spent</div>
                <div class="summary-value" id="spentTotal">₱0.00</div>
                <div class="summary-foot">Based on your saved expense records</div>
            </article>

            <article class="summary-card">
                <div class="summary-label" id="remainingLabel">Budget remaining</div>
                <div class="summary-value" id="remainingTotal">₱0.00</div>
                <div class="summary-foot" id="remainingFoot">Set a budget to track your balance</div>
            </article>

        </section>

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Budget progress</h2>
                    <p id="progressSubtitle">Your spending compared with your monthly limit.</p>
                </div>

                <span class="status" id="budgetStatus">Not set</span>
            </div>

            <div class="progress-track">
                <div class="progress-fill" id="progressFill"></div>
            </div>

            <div class="progress-details">
                <span id="progressPercent">0% used</span>
                <span id="progressAmounts">₱0.00 spent of ₱0.00</span>
            </div>
        </section>

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Spending by category</h2>
                    <p>See which categories account for your expenses in the selected month.</p>
                </div>
            </div>

            <div id="categoryList" class="category-list"></div>

            <div id="categoryEmpty" class="empty-state">
                No expenses recorded for this month yet.
            </div>
        </section>

        <footer class="footer">
            Pennywise · Personal Expenses Tracker
        </footer>

    </main>
</div>

<script>
"use strict";

const USER_ID = <?= json_encode(
    $userId,
    JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
) ?>;

/*
 * These keys must match expenses.php.
 */
const EXPENSES_KEY = "pennywise_expenses_user_" + USER_ID;
const BUDGETS_KEY = "pennywise_budgets_user_" + USER_ID;

const budgetForm = document.getElementById("budgetForm");
const budgetMonth = document.getElementById("budgetMonth");
const budgetAmount = document.getElementById("budgetAmount");
const notice = document.getElementById("notice");

function currentMonthString() {
    const now = new Date();
    const localDate = new Date(
        now.getTime() - now.getTimezoneOffset() * 60000
    );
    return localDate.toISOString().slice(0, 7);
}

function peso(amount) {
    return Number(amount).toLocaleString("en-PH", {
        style: "currency",
        currency: "PHP",
        minimumFractionDigits: 2,
        maximumFractionDigits: 2
    });
}

function loadJSON(key, fallback) {
    try {
        const raw = localStorage.getItem(key);
        if (!raw) return fallback;

        const parsed = JSON.parse(raw);
        return parsed ?? fallback;
    } catch (error) {
        return fallback;
    }
}

function loadExpenses() {
    const data = loadJSON(EXPENSES_KEY, []);

    if (!Array.isArray(data)) return [];

    return data.filter(item =>
        item &&
        typeof item.date === "string" &&
        typeof item.category === "string" &&
        Number.isFinite(Number(item.amount)) &&
        Number(item.amount) >= 0
    );
}

function loadBudgets() {
    const data = loadJSON(BUDGETS_KEY, {});
    return data && typeof data === "object" && !Array.isArray(data)
        ? data
        : {};
}

let expenses = loadExpenses();
let budgets = loadBudgets();

function showNotice(message, type = "success") {
    notice.textContent = message;
    notice.className = "notice " + type;

    window.clearTimeout(showNotice.timer);

    showNotice.timer = window.setTimeout(() => {
        notice.className = "notice";
        notice.textContent = "";
    }, 3500);
}

function getSelectedMonth() {
    return budgetMonth.value || currentMonthString();
}

function getMonthExpenses(month) {
    return expenses.filter(expense => expense.date.slice(0, 7) === month);
}

function getBudget(month) {
    const value = Number(budgets[month]);
    return Number.isFinite(value) && value > 0 ? value : 0;
}

function renderCategories(monthExpenses) {
    const categoryList = document.getElementById("categoryList");
    const categoryEmpty = document.getElementById("categoryEmpty");

    const totals = {};

    monthExpenses.forEach(expense => {
        const category = String(expense.category || "Others");
        totals[category] = (totals[category] || 0) + Number(expense.amount);
    });

    const categories = Object.entries(totals)
        .sort((a, b) => b[1] - a[1]);

    categoryList.innerHTML = "";

    if (categories.length === 0) {
        categoryEmpty.style.display = "block";
        return;
    }

    categoryEmpty.style.display = "none";

    const largest = Math.max(...categories.map(([, amount]) => amount), 1);
    categoryList.innerHTML = categories.map(([category, amount]) => {
        const percent = Math.max(2, Math.min(100, (amount / largest) * 100));
        return `
            <div class="category-row">
                <div class="category-name">${escapeHTML(category)}</div>
                <div class="category-track"><div class="category-fill" style="width:${percent.toFixed(1)}%"></div></div>
                <div class="category-amount">${peso(amount)}</div>
            </div>`;
    }).join("");
}

function updateBudgetView() {
    const month = getSelectedMonth();
    const monthExpenses = getMonthExpenses(month);
    const budget = getBudget(month);
    const spent = monthExpenses.reduce((sum, expense) => sum + Number(expense.amount), 0);
    const remaining = budget - spent;
    const percent = budget > 0 ? (spent / budget) * 100 : 0;
    const clampedPercent = Math.max(0, Math.min(100, percent));

    document.getElementById("budgetTotal").textContent = peso(budget);
    document.getElementById("spentTotal").textContent = peso(spent);
    document.getElementById("remainingTotal").textContent = peso(Math.abs(remaining));
    document.getElementById("remainingLabel").textContent = remaining < 0 ? "Budget exceeded" : "Budget remaining";
    document.getElementById("remainingFoot").textContent = budget > 0
        ? (remaining < 0 ? "Amount spent beyond your monthly budget" : "Amount available for the rest of the month")
        : "Set a budget to track your balance";
    document.getElementById("progressSubtitle").textContent = `Your spending compared with your ${month} monthly limit.`;
    document.getElementById("progressPercent").textContent = `${Math.round(percent)}% used`;
    document.getElementById("progressAmounts").textContent = `${peso(spent)} spent of ${peso(budget)}`;

    const fill = document.getElementById("progressFill");
    fill.style.width = `${clampedPercent}%`;
    fill.className = "progress-fill" + (percent >= 100 ? " danger" : percent >= 80 ? " warning" : "");

    const status = document.getElementById("budgetStatus");
    status.className = "status";
    if (budget <= 0) {
        status.textContent = "Not set";
    
    } else if (percent > 100) {
    status.textContent = "Over budget";
    status.classList.add("danger");
    } else if (percent === 100) {
    status.textContent = "Budget limit reached";
    status.classList.add("warning");
    } else if (percent >= 80) {
    status.textContent = "Near limit";
    status.classList.add("warning");
        status.textContent = "Near limit";
        status.classList.add("warning");
    } else {
        status.textContent = "On track";
    }

    renderCategories(monthExpenses);
    if (budgetMonth.value !== month) budgetMonth.value = month;
    budgetAmount.value = budget > 0 ? String(budget) : "";
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
    })[char]);
}

function saveBudgets() {
    localStorage.setItem(BUDGETS_KEY, JSON.stringify(budgets));
}

budgetForm.addEventListener("submit", event => {
    event.preventDefault();
    const month = getSelectedMonth();
    const amount = Number(budgetAmount.value);
    if (!/^\d{4}-\d{2}$/.test(month) || !Number.isFinite(amount) || amount <= 0) {
        showNotice("Please enter a valid month and budget amount.", "error");
        return;
    }
    budgets[month] = amount;
    saveBudgets();
    updateBudgetView();
    showNotice("Monthly budget saved successfully.");
});

budgetMonth.addEventListener("change", () => {
    budgetAmount.value = getBudget(getSelectedMonth()) || "";
    updateBudgetView();
});

document.getElementById("clearBudget").addEventListener("click", () => {
    const month = getSelectedMonth();
    if (!getBudget(month)) {
        showNotice("There is no budget set for this month.", "error");
        return;
    }
    if (!window.confirm(`Clear the budget for ${month}?`)) return;
    delete budgets[month];
    saveBudgets();
    updateBudgetView();
    showNotice("Monthly budget cleared.");
});

window.addEventListener("storage", event => {
    if (event.key === EXPENSES_KEY) expenses = loadExpenses();
    if (event.key === BUDGETS_KEY) budgets = loadBudgets();
    if (event.key === EXPENSES_KEY || event.key === BUDGETS_KEY) updateBudgetView();
});

budgetMonth.value = currentMonthString();
updateBudgetView();
</script>
</body>
</html>
