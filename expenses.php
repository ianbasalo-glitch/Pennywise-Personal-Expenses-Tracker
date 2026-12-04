<?php
session_start();
require_once __DIR__ . "/db.php";
require_once __DIR__ . "/security_config.php";
sec_apply_idle_timeout();

if (!isset($_SESSION["user_id"])) {
    if ($_SERVER["REQUEST_METHOD"] === "POST" ||
        (isset($_GET["api"]) && $_GET["api"] === "1")) {
        http_response_code(401);
        header("Content-Type: application/json; charset=utf-8");
        echo json_encode(["ok" => false, "message" => "Your session has expired. Please log in again."]);
        exit();
    }
    header("Location: login.php");
    exit();
}

$userIdInt = (int) $_SESSION["user_id"];

/*
 * Expense records are stored in MySQL so the administrator's
 * read-only monitoring page can see the same records.
 * Every query is scoped to the currently authenticated user.
 */
if ((isset($_GET["api"]) && $_GET["api"] === "1") ||
    $_SERVER["REQUEST_METHOD"] === "POST") {
    header("Content-Type: application/json; charset=utf-8");
    header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");

    if (!isset($conn) || !($conn instanceof mysqli)) {
        http_response_code(500);
        echo json_encode(["ok" => false, "message" => "Database connection is unavailable."]);
        exit();
    }

    $sendJson = static function (array $payload, int $status = 200): void {
        http_response_code($status);
        echo json_encode($payload);
        exit();
    };

    if ($_SERVER["REQUEST_METHOD"] === "GET") {
        $stmt = $conn->prepare(
            "SELECT id, description, amount, category, expense_date
             FROM expenses
             WHERE user_id = ?
             ORDER BY expense_date DESC, id DESC"
        );
        if (!$stmt) {
            $sendJson(["ok" => false, "message" => "Unable to load expenses."], 500);
        }
        $stmt->bind_param("i", $userIdInt);
        $stmt->execute();
        $result = $stmt->get_result();
        $items = [];
        while ($row = $result->fetch_assoc()) {
            $items[] = [
                "id" => (string) $row["id"],
                "description" => (string) $row["description"],
                "amount" => (float) $row["amount"],
                "category" => (string) $row["category"],
                "date" => (string) $row["expense_date"]
            ];
        }
        $stmt->close();
        $sendJson(["ok" => true, "expenses" => $items]);
    }

    if ($_SERVER["REQUEST_METHOD"] !== "POST") {
        $sendJson(["ok" => false, "message" => "Unsupported request."], 405);
    }

    $csrf = $_SERVER["HTTP_X_CSRF_TOKEN"] ?? "";
    if (empty($_SESSION["expense_csrf"]) ||
        !is_string($csrf) ||
        !hash_equals($_SESSION["expense_csrf"], $csrf)) {
        $sendJson(["ok" => false, "message" => "Security check failed. Refresh the page and try again."], 403);
    }

    $input = json_decode(file_get_contents("php://input"), true);
    if (!is_array($input)) {
        $sendJson(["ok" => false, "message" => "Invalid request data."], 400);
    }

    $action = (string) ($input["action"] ?? "");
    if ($action === "save") {
        $id = filter_var($input["id"] ?? "", FILTER_VALIDATE_INT);
        $description = trim((string) ($input["description"] ?? ""));
        $amountRaw = $input["amount"] ?? null;
        $category = trim((string) ($input["category"] ?? ""));
        $date = (string) ($input["date"] ?? "");

        $allowedCategories = [
            "Food", "Transportation", "Bills", "Shopping", "Education",
            "Health", "Entertainment", "Groceries", "Others"
        ];
        $dateObject = DateTime::createFromFormat("!Y-m-d", $date);
        $validDate = $dateObject && $dateObject->format("Y-m-d") === $date;
        $amount = is_numeric($amountRaw) ? (float) $amountRaw : 0;

        if ($description === "" || mb_strlen($description) > 100 ||
            !is_numeric($amountRaw) || !is_finite($amount) || $amount <= 0 ||
            $amount > 999999999 ||
            !in_array($category, $allowedCategories, true) || !$validDate) {
            $sendJson(["ok" => false, "message" => "Please enter valid expense details."], 422);
        }

        if ($id) {
            $stmt = $conn->prepare(
                "UPDATE expenses
                 SET description = ?, amount = ?, category = ?, expense_date = ?
                 WHERE id = ? AND user_id = ?"
            );
            if (!$stmt) {
                $sendJson(["ok" => false, "message" => "Unable to update this expense."], 500);
            }
            $stmt->bind_param("sdssii", $description, $amount, $category, $date, $id, $userIdInt);
            $stmt->execute();
            $affected = $stmt->affected_rows;
            $stmt->close();

            // affected_rows may be zero when values were unchanged; confirm ownership/existence.
            $check = $conn->prepare("SELECT id FROM expenses WHERE id = ? AND user_id = ? LIMIT 1");
            if (!$check) {
                $sendJson(["ok" => false, "message" => "Unable to verify the expense."], 500);
            }
            $check->bind_param("ii", $id, $userIdInt);
            $check->execute();
            $exists = $check->get_result()->num_rows === 1;
            $check->close();
            if (!$exists) {
                $sendJson(["ok" => false, "message" => "Expense not found."], 404);
            }
            $sendJson(["ok" => true, "message" => "Expense updated successfully."]);
        }

        $stmt = $conn->prepare(
            "INSERT INTO expenses (user_id, description, amount, category, expense_date)
             VALUES (?, ?, ?, ?, ?)"
        );
        if (!$stmt) {
            $sendJson(["ok" => false, "message" => "Unable to save this expense."], 500);
        }
        $stmt->bind_param("isdss", $userIdInt, $description, $amount, $category, $date);
        if (!$stmt->execute()) {
            $stmt->close();
            $sendJson(["ok" => false, "message" => "Unable to save this expense."], 500);
        }
        $newId = (string) $stmt->insert_id;
        $stmt->close();
        $sendJson(["ok" => true, "message" => "Expense saved successfully.", "id" => $newId]);
    }

    if ($action === "delete") {
        $id = filter_var($input["id"] ?? "", FILTER_VALIDATE_INT);
        if (!$id || $id < 1) {
            $sendJson(["ok" => false, "message" => "Invalid expense record."], 422);
        }
        $stmt = $conn->prepare("DELETE FROM expenses WHERE id = ? AND user_id = ?");
        if (!$stmt) {
            $sendJson(["ok" => false, "message" => "Unable to delete this expense."], 500);
        }
        $stmt->bind_param("ii", $id, $userIdInt);
        $stmt->execute();
        $deleted = $stmt->affected_rows;
        $stmt->close();
        if ($deleted !== 1) {
            $sendJson(["ok" => false, "message" => "Expense not found."], 404);
        }
        $sendJson(["ok" => true, "message" => "Expense deleted."]);
    }

    $sendJson(["ok" => false, "message" => "Unknown action."], 400);
}

if (empty($_SESSION["expense_csrf"])) {
    $_SESSION["expense_csrf"] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION["expense_csrf"];

$fullName = htmlspecialchars($_SESSION["full_name"] ?? "User", ENT_QUOTES, "UTF-8");
$email = htmlspecialchars($_SESSION["email"] ?? "", ENT_QUOTES, "UTF-8");
$initial = strtoupper(substr($_SESSION["full_name"] ?? "U", 0, 1));
$userId = (string) $_SESSION["user_id"];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Expenses | Pennywise</title>

<style>
:root {
    --green: #12372A;
    --green-light: #2E7D5B;
    --mint: #E8F3EC;
    --bg: #F5F7F4;
    --text: #17231D;
    --muted: #718078;
    --border: #E3EAE5;
    --red: #B74740;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    font-family: "Segoe UI", Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
}
a { text-decoration: none; color: inherit; }
.layout { display: flex; min-height: 100vh; }

/* Sidebar */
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
.brand-title { font-size: 16px; font-weight: 800; }
.brand-sub { font-size: 9px; color: #B9D1C1; margin-top: 4px; }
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
.nav-item.active, .nav-item:hover {
    background: #285943;
    color: white;
}
.nav-item.active { font-weight: 700; }
.nav-icon { width: 22px; text-align: center; font-size: 17px; }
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
.sidebar-note strong { display: block; color: white; margin-bottom: 4px; }

/* Main content */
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
h1 { font-size: clamp(25px, 3vw, 34px); color: var(--green); }
.subtitle { color: var(--muted); font-size: 13px; margin-top: 9px; line-height: 1.6; }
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
.profile-name { font-size: 12px; font-weight: 800; }
.profile-email { font-size: 11px; color: var(--muted); margin-top: 3px; }
.logout { font-size: 12px; font-weight: 700; color: var(--red); padding: 8px; }

.summary {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 16px;
    margin-bottom: 25px;
}
.summary-card, .panel {
    background: white;
    border: 1px solid var(--border);
    border-radius: 18px;
}
.summary-card { padding: 21px; min-width: 0; }
.summary-label { font-size: 12px; color: var(--muted); margin-bottom: 13px; }
.summary-value {
    font-size: 24px;
    font-weight: 800;
    color: var(--green);
    overflow-wrap: anywhere;
}
.summary-foot { font-size: 11px; color: var(--muted); margin-top: 8px; }

.panel { padding: 23px; margin-bottom: 20px; }
.panel-heading { margin-bottom: 20px; }
.panel-heading h2 { color: var(--green); font-size: 17px; }
.panel-heading p { font-size: 12px; color: var(--muted); margin-top: 6px; line-height: 1.6; }

.form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 17px;
}
.field { display: flex; flex-direction: column; gap: 8px; }
.field label { font-size: 12px; font-weight: 700; color: #405449; }
.field input, .field select, .toolbar input, .toolbar select {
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
.field input:focus, .field select:focus,
.toolbar input:focus, .toolbar select:focus {
    border-color: var(--green-light);
    box-shadow: 0 0 0 3px rgba(46,125,91,.10);
}
.form-actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 19px; }
.btn {
    border: none;
    border-radius: 10px;
    padding: 12px 17px;
    cursor: pointer;
    font-weight: 700;
    font-size: 12px;
    transition: .2s;
}
.btn-primary { background: var(--green); color: white; }
.btn-primary:hover { background: #245A3D; }
.btn-light { background: #EDF3EF; color: var(--green); }
.btn-light:hover { background: #DFEAE2; }
.btn-danger { background: #FFF0EE; color: var(--red); }
.btn-small { padding: 8px 10px; font-size: 11px; }

.toolbar { display: flex; gap: 12px; margin-bottom: 17px; }
.toolbar input { flex: 1; min-width: 0; }
.toolbar select { width: 190px; }
.table-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; min-width: 680px; }
thead { background: #F5F8F5; }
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
tbody tr:hover { background: #FBFCFB; }
.amount { font-weight: 800; color: var(--green); white-space: nowrap; }
.category {
    display: inline-block;
    background: var(--mint);
    color: #285943;
    padding: 6px 9px;
    border-radius: 20px;
    font-size: 10px;
    font-weight: 700;
}
.actions { display: flex; gap: 6px; }
.empty-state { text-align: center; padding: 42px 15px; color: var(--muted); }
.empty-icon {
    width: 50px;
    height: 50px;
    border-radius: 16px;
    display: grid;
    place-items: center;
    background: var(--mint);
    font-size: 23px;
    margin: 0 auto 13px;
}
.empty-state strong { display: block; color: var(--green); font-size: 14px; margin-bottom: 7px; }
.empty-state p { font-size: 12px; line-height: 1.7; }
.notice { display: none; padding: 12px 14px; border-radius: 10px; font-size: 12px; margin-bottom: 15px; }
.notice.success { display: block; background: #E7F5EB; color: #245A3D; }
.notice.error { display: block; background: #FFF0EE; color: #A13C36; }
.footer { padding: 8px 0 20px; text-align: center; color: #91A097; font-size: 11px; }

@media (max-width: 1000px) {
    .sidebar { width: 215px; }
    .summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 680px) {
    .layout { display: block; }
    .sidebar { width: 100%; padding: 16px; display: block; }
    .brand { padding: 0 4px 14px; }
    .nav-label, .sidebar-note { display: none; }
    .nav-item { display: inline-flex; padding: 10px; margin-right: 3px; }
    .main { padding: 22px 15px; }
    .topbar { align-items: flex-start; flex-direction: column; }
    .profile { width: 100%; flex-wrap: wrap; }
    .summary { grid-template-columns: 1fr; }
    .form-grid { grid-template-columns: 1fr; }
    .toolbar { flex-direction: column; }
    .toolbar select { width: 100%; }
    .panel { padding: 17px; }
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
        <a class="nav-item active" href="expenses.php">
            <span class="nav-icon">↗</span> Expenses
        </a>
        <a class="nav-item" href="budget.php">
            <span class="nav-icon">◷</span> Budgets
        </a>
        <a class="nav-item" href="reports.php">
            <span class="nav-icon">▤</span> Reports
        </a>

        <div class="sidebar-note">
            <strong>Small steps, better habits.</strong>
            Track every expense and make smarter money decisions.
        </div>
    </aside>

    <main class="main">

        <header class="topbar">
            <div>
                <div class="eyebrow">Manage your spending</div>
                <h1>Expenses</h1>
                <p class="subtitle">Record, organize, and review your personal expenses.</p>
            </div>

            <div class="profile">
                <div class="avatar"><?= htmlspecialchars($initial, ENT_QUOTES, "UTF-8") ?></div>
                <div>
                    <div class="profile-name"><?= $fullName ?></div>
                    <div class="profile-email"><?= $email ?></div>
                </div>
                <a class="logout" href="logout.php">Log out ↗</a>
            </div>
        </header>

        <section class="summary">
            <article class="summary-card">
                <div class="summary-label">Total expenses</div>
                <div class="summary-value" id="totalAmount">₱0.00</div>
                <div class="summary-foot">All recorded expenses</div>
            </article>
            <article class="summary-card">
                <div class="summary-label">This month</div>
                <div class="summary-value" id="monthAmount">₱0.00</div>
                <div class="summary-foot">Expenses for the current month</div>
            </article>
            <article class="summary-card">
                <div class="summary-label">Expense entries</div>
                <div class="summary-value" id="entryCount">0</div>
                <div class="summary-foot">Saved expense records</div>
            </article>
        </section>

        <section class="panel" id="expenseFormPanel">
            <div class="panel-heading">
                <h2 id="formTitle">Add a new expense</h2>
                <p>Enter the details of your transaction below.</p>
            </div>

            <div id="notice" class="notice" role="status" aria-live="polite"></div>

            <form id="expenseForm">
                <input type="hidden" id="expenseId">

                <div class="form-grid">
                    <div class="field">
                        <label for="description">Description *</label>
                        <input type="text" id="description" maxlength="100"
                               placeholder="e.g. Lunch, groceries, fare" required>
                    </div>

                    <div class="field">
                        <label for="amount">Amount (₱) *</label>
                        <input type="number" id="amount" min="0.01"
                               max="999999999" step="0.01"
                               placeholder="0.00" required>
                    </div>

                    <div class="field">
                        <label for="category">Category *</label>
                        <select id="category" required>
                            <option value="">Select category</option>
                            <option>Food</option>
                            <option>Transportation</option>
                            <option>Bills</option>
                            <option>Shopping</option>
                            <option>Education</option>
                            <option>Health</option>
                            <option>Entertainment</option>
                            <option>Groceries</option>
                            <option>Others</option>
                        </select>
                    </div>

                    <div class="field">
                        <label for="expenseDate">Date *</label>
                        <input type="date" id="expenseDate" required>
                    </div>
                </div>

                <div class="form-actions">
                    <button class="btn btn-primary" type="submit" id="saveButton">
                        + Save expense
                    </button>
                    <button class="btn btn-light" type="button" id="cancelButton" hidden>
                        Cancel edit
                    </button>
                    <button class="btn btn-light" type="reset" id="clearButton">
                        Clear form
                    </button>
                </div>
            </form>
        </section>

        <section class="panel">
            <div class="panel-heading">
                <h2>Expense records</h2>
                <p>Search, filter, and manage your saved transactions.</p>
            </div>

            <div class="toolbar">
                <input type="search" id="searchInput"
                       placeholder="Search description or category..."
                       aria-label="Search expenses">

                <select id="filterCategory" aria-label="Filter by category">
                    <option value="">All categories</option>
                    <option>Food</option>
                    <option>Transportation</option>
                    <option>Bills</option>
                    <option>Shopping</option>
                    <option>Education</option>
                    <option>Health</option>
                    <option>Entertainment</option>
                    <option>Groceries</option>
                    <option>Others</option>
                </select>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Date</th>
                            <th>Description</th>
                            <th>Category</th>
                            <th>Amount</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="expenseTableBody"></tbody>
                </table>
            </div>

            <div class="empty-state" id="expenseEmpty" hidden>
                <div class="empty-icon">₱</div>
                <strong>No expenses found</strong>
                <p>Add an expense or adjust your search and category filter.</p>
            </div>
        </section>

        <footer class="footer">Pennywise · Personal Expenses Tracker</footer>
    </main>
</div>

<script>
"use strict";

const CSRF_TOKEN = <?= json_encode($csrfToken, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>;

const expenseForm = document.getElementById("expenseForm");
const expenseId = document.getElementById("expenseId");
const descriptionInput = document.getElementById("description");
const amountInput = document.getElementById("amount");
const categoryInput = document.getElementById("category");
const dateInput = document.getElementById("expenseDate");
const notice = document.getElementById("notice");
const tableBody = document.getElementById("expenseTableBody");
const emptyState = document.getElementById("expenseEmpty");
const searchInput = document.getElementById("searchInput");
const filterCategory = document.getElementById("filterCategory");
const saveButton = document.getElementById("saveButton");
const cancelButton = document.getElementById("cancelButton");
const formTitle = document.getElementById("formTitle");

let expenses = [];

function localDateString() {
    const now = new Date();
    const local = new Date(now.getTime() - now.getTimezoneOffset() * 60000);
    return local.toISOString().slice(0, 10);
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

async function apiRequest(method, payload = null) {
    const options = {
        method,
        headers: { "Accept": "application/json" },
        cache: "no-store"
    };
    if (payload) {
        options.headers["Content-Type"] = "application/json";
        options.headers["X-CSRF-Token"] = CSRF_TOKEN;
        options.body = JSON.stringify(payload);
    }
    const response = await fetch("expenses.php?api=1", options);
    let data;
    try {
        data = await response.json();
    } catch (error) {
        throw new Error("The server returned an invalid response. Check the PHP error log.");
    }
    if (!response.ok || !data.ok) {
        throw new Error(data.message || "The request could not be completed.");
    }
    return data;
}

function showNotice(message, type = "success") {
    notice.textContent = message;
    notice.className = "notice " + type;
    window.clearTimeout(showNotice.timer);
    showNotice.timer = window.setTimeout(() => {
        notice.className = "notice";
        notice.textContent = "";
    }, 4000);
}

function updateSummary() {
    const total = expenses.reduce((sum, item) => sum + Number(item.amount), 0);
    const month = localDateString().slice(0, 7);
    const monthTotal = expenses.filter(item => item.date.slice(0, 7) === month)
        .reduce((sum, item) => sum + Number(item.amount), 0);
    document.getElementById("totalAmount").textContent = peso(total);
    document.getElementById("monthAmount").textContent = peso(monthTotal);
    document.getElementById("entryCount").textContent = String(expenses.length);
}

function renderExpenses() {
    const query = searchInput.value.trim().toLowerCase();
    const category = filterCategory.value;
    const filtered = expenses.filter(item => {
        const matchesQuery = !query ||
            item.description.toLowerCase().includes(query) ||
            item.category.toLowerCase().includes(query);
        const matchesCategory = !category || item.category === category;
        return matchesQuery && matchesCategory;
    }).sort((a, b) => b.date.localeCompare(a.date) || Number(b.id) - Number(a.id));

    tableBody.innerHTML = filtered.map(item => `
        <tr>
            <td>${escapeHTML(item.date)}</td>
            <td>${escapeHTML(item.description)}</td>
            <td><span class="category">${escapeHTML(item.category)}</span></td>
            <td class="amount">${peso(item.amount)}</td>
            <td>
                <div class="actions">
                    <button class="btn btn-light btn-small" type="button" data-action="edit" data-id="${escapeHTML(item.id)}">Edit</button>
                    <button class="btn btn-danger btn-small" type="button" data-action="delete" data-id="${escapeHTML(item.id)}">Delete</button>
                </div>
            </td>
        </tr>`).join("");
    emptyState.hidden = filtered.length !== 0;
    updateSummary();
}

async function loadExpenses() {
    tableBody.innerHTML = '<tr><td colspan="5" class="empty-state">Loading expenses...</td></tr>';
    try {
        const data = await apiRequest("GET");
        expenses = Array.isArray(data.expenses) ? data.expenses : [];
        renderExpenses();
    } catch (error) {
        tableBody.innerHTML = "";
        emptyState.hidden = false;
        showNotice(error.message, "error");
        updateSummary();
    }
}

function resetForm() {
    expenseForm.reset();
    expenseId.value = "";
    dateInput.value = localDateString();
    formTitle.textContent = "Add a new expense";
    saveButton.textContent = "+ Save expense";
    cancelButton.hidden = true;
}

expenseForm.addEventListener("submit", async event => {
    event.preventDefault();
    const description = descriptionInput.value.trim();
    const amount = Number(amountInput.value);
    const category = categoryInput.value;
    const date = dateInput.value;

    if (!description || description.length > 100 || !category || !date ||
        !Number.isFinite(amount) || amount <= 0 || amount > 999999999) {
        showNotice("Please complete all fields with valid expense details.", "error");
        return;
    }

    saveButton.disabled = true;
    try {
        const result = await apiRequest("POST", {
            action: "save",
            id: expenseId.value || null,
            description,
            amount,
            category,
            date
        });
        resetForm();
        await loadExpenses();
        showNotice(result.message || "Expense saved successfully.");
    } catch (error) {
        showNotice(error.message, "error");
    } finally {
        saveButton.disabled = false;
    }
});

tableBody.addEventListener("click", async event => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const item = expenses.find(entry => String(entry.id) === button.dataset.id);
    if (!item) return;

    if (button.dataset.action === "edit") {
        expenseId.value = item.id;
        descriptionInput.value = item.description;
        amountInput.value = item.amount;
        categoryInput.value = item.category;
        dateInput.value = item.date;
        formTitle.textContent = "Edit expense";
        saveButton.textContent = "Save changes";
        cancelButton.hidden = false;
        document.getElementById("expenseFormPanel").scrollIntoView({ behavior: "smooth", block: "start" });
    } else if (button.dataset.action === "delete") {
        if (!window.confirm("Delete this expense record? This action cannot be undone.")) return;
        button.disabled = true;
        try {
            const result = await apiRequest("POST", { action: "delete", id: item.id });
            if (expenseId.value === String(item.id)) resetForm();
            await loadExpenses();
            showNotice(result.message || "Expense deleted.");
        } catch (error) {
            showNotice(error.message, "error");
            button.disabled = false;
        }
    }
});

cancelButton.addEventListener("click", resetForm);
expenseForm.addEventListener("reset", () => {
    window.setTimeout(() => {
        if (!expenseId.value) dateInput.value = localDateString();
    }, 0);
});
searchInput.addEventListener("input", renderExpenses);
filterCategory.addEventListener("change", renderExpenses);

resetForm();
loadExpenses();
</script>
</body>
</html>
