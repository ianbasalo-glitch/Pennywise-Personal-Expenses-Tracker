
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
<title>Reports | Personal Expenses Tracker</title>

<style>
:root {
    --green: #12372A;
    --green-light: #2E7D5B;
    --mint: #E8F3EC;
    --background: #F5F7F4;
    --text: #17231D;
    --muted: #718078;
    --border: #E3EAE5;
    --red: #B74740;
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

/* SIDEBAR */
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

/* MAIN */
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

/* FILTER */
.panel {
    background: white;
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 23px;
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

.filter-row {
    display: flex;
    align-items: end;
    flex-wrap: wrap;
    gap: 14px;
}

.field {
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex: 1;
    min-width: 180px;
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

.btn {
    border: none;
    border-radius: 10px;
    padding: 12px 16px;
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

/* SUMMARY */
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

/* CHART */
.chart {
    display: flex;
    align-items: end;
    gap: 12px;
    height: 235px;
    padding: 15px 5px 0;
    overflow-x: auto;
}

.bar-item {
    min-width: 44px;
    flex: 1;
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: end;
    gap: 8px;
}

.bar-value {
    font-size: 10px;
    color: var(--muted);
    text-align: center;
    overflow-wrap: anywhere;
    max-width: 75px;
}

.bar-track {
    height: 155px;
    width: min(42px, 100%);
    display: flex;
    align-items: end;
    background: #F0F4F0;
    border-radius: 9px 9px 4px 4px;
    overflow: hidden;
}

.bar-fill {
    width: 100%;
    min-height: 0;
    background: #4B8C64;
    border-radius: 8px 8px 4px 4px;
    transition: height .3s ease;
}

.bar-label {
    font-size: 10px;
    color: #596B60;
    white-space: nowrap;
}

.chart-empty {
    text-align: center;
    color: var(--muted);
    font-size: 12px;
    padding: 35px 10px;
}

/* CATEGORY */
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
    height: 9px;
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
    padding: 28px 15px;
    text-align: center;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.7;
}

.empty-state strong {
    display: block;
    color: var(--green);
    margin-bottom: 6px;
    font-size: 13px;
}

/* TABLE */
.table-wrap {
    width: 100%;
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 570px;
}

thead {
    background: #F5F8F5;
}

th {
    font-size: 11px;
    color: #617168;
    text-align: left;
    font-weight: 800;
    padding: 14px 12px;
    white-space: nowrap;
}

td {
    font-size: 12px;
    padding: 15px 12px;
    border-bottom: 1px solid #EDF1EE;
    vertical-align: middle;
}

.amount {
    font-weight: 800;
    color: var(--green);
    white-space: nowrap;
}

.category-tag {
    display: inline-block;
    background: var(--mint);
    color: #285943;
    padding: 6px 9px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: 700;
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

    .filter-row {
        align-items: stretch;
        flex-direction: column;
    }

    .field {
        min-width: 0;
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

/* PRINT LAYOUT */
@page { size: A4 portrait; margin: 9mm; }
@media print {
 html, body { width:100%; min-height:auto; background:#fff !important; color:#17231D !important; print-color-adjust:exact; -webkit-print-color-adjust:exact; }
 .layout { display:block !important; min-height:0 !important; width:100% !important; }
 .sidebar { display:none !important; }
 .main { display:block !important; width:100% !important; min-width:0 !important; padding:0 !important; margin:0 !important; }
 .topbar { margin-bottom:10px !important; gap:10px !important; }
 .topbar h1 { font-size:23px !important; }
 .eyebrow { font-size:8px !important; margin-bottom:3px !important; }
 .subtitle { font-size:9px !important; margin-top:3px !important; }
 .profile { padding:5px 7px !important; gap:6px !important; }
 .avatar { width:27px !important; height:27px !important; }
 .profile-name, .profile-email, .logout { font-size:8px !important; }
 .filter-row { display:block !important; } .filter-row .field { min-width:0 !important; }
 .field label { font-size:9px !important; }
 .field input { min-height:25px !important; padding:4px 7px !important; font-size:9px !important; border:0 !important; background:transparent !important; }
 #exportButton, #printButton { display:none !important; }
 .panel { padding:11px !important; margin-bottom:9px !important; border-radius:10px !important; break-inside:avoid !important; page-break-inside:avoid !important; box-shadow:none !important; }
 .panel-heading { margin-bottom:7px !important; } .panel-heading h2 { font-size:12px !important; } .panel-heading p { font-size:8px !important; margin-top:2px !important; }
 .summary-grid { grid-template-columns:repeat(3,minmax(0,1fr)) !important; gap:8px !important; margin-bottom:9px !important; break-inside:avoid !important; }
 .summary-card { padding:10px !important; border-radius:10px !important; break-inside:avoid !important; }
 .summary-label, .summary-foot { font-size:8px !important; margin-bottom:5px !important; } .summary-value { font-size:15px !important; }
 .chart { display:flex !important; height:125px !important; max-height:125px !important; padding:5px 2px 0 !important; gap:8px !important; overflow:visible !important; overflow-x:visible !important; overflow-y:visible !important; break-inside:avoid !important; }
 .bar-item { min-width:0 !important; flex:1 1 0 !important; height:100% !important; gap:3px !important; }
 .bar-track { height:75px !important; max-height:75px !important; width:24px !important; } .bar-value, .bar-label { font-size:7px !important; }
 .category-list { gap:8px !important; } .category-row { grid-template-columns:minmax(75px,.8fr) 2fr auto !important; gap:8px !important; }
 .category-name, .category-amount { font-size:9px !important; } .category-track { height:6px !important; }
 .table-wrap { overflow:visible !important; width:100% !important; } table { width:100% !important; min-width:0 !important; table-layout:fixed !important; }
 th, td { padding:6px 7px !important; font-size:8px !important; overflow-wrap:anywhere !important; } .category-tag { padding:3px 6px !important; font-size:7px !important; }
 .empty-state, .chart-empty { padding:10px !important; font-size:8px !important; } .footer { padding:3px 0 0 !important; font-size:8px !important; }
 .main > *:last-child { margin-bottom:0 !important; }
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

        <a class="nav-item" href="budget.php">
            <span class="nav-icon">◷</span> Budgets
        </a>

        <a class="nav-item active" href="reports.php">
            <span class="nav-icon">▤</span> Reports
        </a>

        <div class="sidebar-note">
            <strong>Small steps, better habits.</strong>
            Understand your spending and make better financial decisions.
        </div>
    </aside>

    <main class="main">

        <header class="topbar">
            <div>
                <div class="eyebrow">Understand your spending</div>
                <h1>Reports</h1>
                <p class="subtitle">
                    Review your expenses by month, category, and transaction.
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
                    <h2>Report filters</h2>
                    <p>Select the month you want to review.</p>
                </div>
            </div>

            <div class="filter-row">
                <div class="field">
                    <label for="reportMonth">Report month</label>
                    <input type="month" id="reportMonth">
                </div>

                <button type="button" class="btn btn-primary" id="exportButton">
                    ↓ Export CSV
                </button>

                <button type="button" class="btn btn-light" id="printButton">
                    Print report
                </button>
            </div>
        </section>

        <section class="summary-grid">
            <article class="summary-card">
                <div class="summary-label">Total expenses</div>
                <div class="summary-value" id="totalExpenses">₱0.00</div>
                <div class="summary-foot">Total amount for selected month</div>
            </article>

            <article class="summary-card">
                <div class="summary-label">Transactions</div>
                <div class="summary-value" id="transactionCount">0</div>
                <div class="summary-foot">Number of expense entries</div>
            </article>

            <article class="summary-card">
                <div class="summary-label">Average expense</div>
                <div class="summary-value" id="averageExpense">₱0.00</div>
                <div class="summary-foot">Average amount per transaction</div>
            </article>
        </section>

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Monthly spending</h2>
                    <p id="chartSubtitle">Daily expense totals for the selected month.</p>
                </div>
            </div>

            <div class="chart" id="dailyChart"></div>
            <div class="chart-empty" id="chartEmpty">
                No expenses recorded for this month yet.
            </div>
        </section>

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Category breakdown</h2>
                    <p>Compare spending across your expense categories.</p>
                </div>
            </div>

            <div class="category-list" id="categoryList"></div>

            <div class="empty-state" id="categoryEmpty">
                <strong>No category data available</strong>
                Add expenses to generate your category report.
            </div>
        </section>

        <section class="panel">
            <div class="panel-heading">
                <div>
                    <h2>Transaction details</h2>
                    <p id="tableSubtitle">Expense records for the selected month.</p>
                </div>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Date</th>
                            <th>Description</th>
                            <th>Category</th>
                            <th>Amount</th>
                        </tr>
                    </thead>
                    <tbody id="transactionTableBody"></tbody>
                </table>
            </div>
            <div class="empty-state" id="transactionEmpty" hidden>
                No transactions recorded for the selected month.
            </div>
        </section>

        <footer class="footer">Pennywise · Personal Expenses Tracker</footer>
    </main>
</div>

<script>
"use strict";

const USER_ID = <?= json_encode($userId, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;
const EXPENSES_KEY = "pennywise_expenses_user_" + USER_ID;

const reportMonth = document.getElementById("reportMonth");
const tableBody = document.getElementById("transactionTableBody");
const transactionEmpty = document.getElementById("transactionEmpty");

function localMonthString() {
    const now = new Date();
    const local = new Date(now.getTime() - now.getTimezoneOffset() * 60000);
    return local.toISOString().slice(0, 7);
}

function peso(value) {
    return Number(value || 0).toLocaleString("en-PH", {
        style: "currency", currency: "PHP", minimumFractionDigits: 2, maximumFractionDigits: 2
    });
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
    })[char]);
}

function loadExpenses() {
    try {
        const data = JSON.parse(localStorage.getItem(EXPENSES_KEY) || "[]");
        if (!Array.isArray(data)) return [];
        return data.filter(item => item && typeof item.date === "string" &&
            typeof item.category === "string" && Number.isFinite(Number(item.amount)) && Number(item.amount) > 0)
            .map(item => ({
                id: String(item.id ?? ""),
                description: String(item.description ?? ""),
                category: String(item.category || "Others"),
                amount: Number(item.amount),
                date: String(item.date)
            }));
    } catch (error) {
        return [];
    }
}

let expenses = loadExpenses();

function getMonthExpenses() {
    const month = reportMonth.value || localMonthString();
    return expenses.filter(item => item.date.slice(0, 7) === month)
        .sort((a, b) => a.date.localeCompare(b.date));
}

function renderSummary(monthExpenses) {
    const total = monthExpenses.reduce((sum, item) => sum + item.amount, 0);
    const count = monthExpenses.length;
    document.getElementById("totalExpenses").textContent = peso(total);
    document.getElementById("transactionCount").textContent = String(count);
    document.getElementById("averageExpense").textContent = peso(count ? total / count : 0);
    document.getElementById("tableSubtitle").textContent = `Expense records for ${reportMonth.value}.`;
    document.getElementById("chartSubtitle").textContent = `Daily expense totals for ${reportMonth.value}.`;
}

function renderDailyChart(monthExpenses) {
    const chart = document.getElementById("dailyChart");
    const empty = document.getElementById("chartEmpty");
    const totals = {};
    monthExpenses.forEach(item => {
        const day = Number(item.date.slice(8, 10));
        totals[day] = (totals[day] || 0) + item.amount;
    });
    const entries = Object.entries(totals).sort((a, b) => Number(a[0]) - Number(b[0]));
    chart.innerHTML = "";
    empty.style.display = entries.length ? "none" : "block";
    if (!entries.length) return;
    const max = Math.max(...entries.map(([, amount]) => amount), 1);
    chart.innerHTML = entries.map(([day, amount]) => {
        const height = Math.max(3, (amount / max) * 100);
        return `<div class="bar-item" title="${escapeHTML(reportMonth.value)}-${String(day).padStart(2, "0")}: ${peso(amount)}">
            <div class="bar-value">${peso(amount)}</div>
            <div class="bar-track"><div class="bar-fill" style="height:${height.toFixed(1)}%"></div></div>
            <div class="bar-label">${String(day).padStart(2, "0")}</div>
        </div>`;
    }).join("");
}

function renderCategoryBreakdown(monthExpenses) {
    const list = document.getElementById("categoryList");
    const empty = document.getElementById("categoryEmpty");
    const totals = {};
    monthExpenses.forEach(item => {
        totals[item.category] = (totals[item.category] || 0) + item.amount;
    });
    const entries = Object.entries(totals).sort((a, b) => b[1] - a[1]);
    list.innerHTML = "";
    empty.style.display = entries.length ? "none" : "block";
    if (!entries.length) return;
    const max = Math.max(...entries.map(([, amount]) => amount), 1);
    list.innerHTML = entries.map(([category, amount]) => {
        const width = (amount / max) * 100;
        return `<div class="category-row">
            <div class="category-name">${escapeHTML(category)}</div>
            <div class="category-track"><div class="category-fill" style="width:${width.toFixed(1)}%"></div></div>
            <div class="category-amount">${peso(amount)}</div>
        </div>`;
    }).join("");
}

function renderTransactions(monthExpenses) {
    tableBody.innerHTML = monthExpenses.map(item => `
        <tr>
            <td>${escapeHTML(item.date)}</td>
            <td>${escapeHTML(item.description)}</td>
            <td><span class="category-tag">${escapeHTML(item.category)}</span></td>
            <td class="amount">${peso(item.amount)}</td>
        </tr>`).join("");
    transactionEmpty.hidden = monthExpenses.length !== 0;
}

function renderReport() {
    const monthExpenses = getMonthExpenses();
    renderSummary(monthExpenses);
    renderDailyChart(monthExpenses);
    renderCategoryBreakdown(monthExpenses);
    renderTransactions(monthExpenses);
}

function exportCSV() {
    const monthExpenses = getMonthExpenses();
    if (!monthExpenses.length) {
        window.alert("There are no expense records to export for this month.");
        return;
    }
    const rows = [["Date", "Description", "Category", "Amount (PHP)"], ...monthExpenses.map(item => [
        item.date, item.description, item.category, item.amount.toFixed(2)
    ])];
    const csv = "\uFEFF" + rows.map(row => row.map(value => `"${String(value).replace(/"/g, '""')}"`).join(",")).join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `pennywise-report-${reportMonth.value}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
}

reportMonth.addEventListener("change", renderReport);
document.getElementById("exportButton").addEventListener("click", exportCSV);
document.getElementById("printButton").addEventListener("click", () => window.print());
window.addEventListener("storage", event => {
    if (event.key === EXPENSES_KEY) {
        expenses = loadExpenses();
        renderReport();
    }
});

reportMonth.value = localMonthString();
renderReport();
</script>
</body>
</html>
