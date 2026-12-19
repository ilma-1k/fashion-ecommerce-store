
const encoder = new TextEncoder();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;

// -------------------- SECURITY --------------------

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(value)
  );

  return base64url(new Uint8Array(signature));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return difference === 0;
}

async function createSession(secret) {
  const payload = base64url(
    encoder.encode(JSON.stringify({
      exp: Date.now() + 8 * 60 * 60 * 1000
    }))
  );

  return `${payload}.${await sign(payload, secret)}`;
}

async function verifySession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return false;

  try {
    const parts = match[1].split(".");
    if (parts.length !== 2) return false;

    const [payload, signature] = parts;

    if (!payload || !signature) return false;

    if (!constantTimeEqual(signature, await sign(payload, secret))) {
      return false;
    }

    const data = JSON.parse(
      new TextDecoder().decode(fromBase64url(payload))
    );

    return Number.isFinite(data.exp) && data.exp > Date.now();
  } catch {
    return false;
  }
}

function isSameOrigin(request, url) {
  return request.headers.get("Origin") === url.origin;
}

function getClientIp(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

async function isLoginBlocked(env, ip) {
  const result = await env.DB.prepare(
    "SELECT attempts, window_started_at FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).first();

  return !!result &&
    result.attempts >= MAX_LOGIN_ATTEMPTS &&
    Date.now() - result.window_started_at < LOCKOUT_DURATION;
}

async function recordFailedLogin(env, ip) {
  const now = Date.now();

  await env.DB.prepare(`
    INSERT INTO admin_login_attempts
      (ip_address, attempts, window_started_at)
    VALUES (?, 1, ?)
    ON CONFLICT(ip_address) DO UPDATE SET
      attempts = CASE
        WHEN ? - window_started_at >= ? THEN 1
        ELSE attempts + 1
      END,
      window_started_at = CASE
        WHEN ? - window_started_at >= ? THEN ?
        ELSE window_started_at
      END
  `).bind(
    ip, now, now, LOCKOUT_DURATION,
    now, LOCKOUT_DURATION, now
  ).run();
}

async function clearLoginAttempts(env, ip) {
  await env.DB.prepare(
    "DELETE FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).run();
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

function money(value) {
  return new Intl.NumberFormat("en-LK", {
    style: "currency",
    currency: "LKR",
    maximumFractionDigits: 0
  }).format(value || 0);
}

// -------------------- LOGIN PAGE --------------------

const loginPage = `
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fashion Store Admin</title>
<style>
body {
  margin: 0;
  background: #faf9f6;
  font-family: Arial, sans-serif;
  display: grid;
  place-items: center;
  min-height: 100vh;
  color: #24221f;
}
.login-box {
  background: white;
  padding: 35px;
  border-radius: 12px;
  width: min(340px, 85%);
  border: 1px solid #e9e5df;
}
h1 { font-size: 23px; }
label { display: block; margin: 20px 0 8px; }
input {
  width: 100%;
  padding: 12px;
  border: 1px solid #d6c5ae;
  border-radius: 6px;
  box-sizing: border-box;
}
button {
  width: 100%;
  margin-top: 20px;
  padding: 12px;
  background: #24221f;
  color: white;
  border: 0;
  border-radius: 6px;
  cursor: pointer;
}
</style>
</head>
<body>
<div class="login-box">
<h1>FASHION STORE</h1>
<p>Administrator Login</p>
<form method="POST" action="/api/admin/login">
<label>Admin Password</label>
<input type="password" name="password" required maxlength="256">
<button type="submit">Login</button>
</form>
</div>
</body>
</html>`;

// -------------------- DASHBOARD --------------------

function dashboardPage(data) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fashion Store | Dashboard</title>
<style>
:root {
  --ivory: #faf9f6;
  --beige: #e9dfd1;
  --black: #24221f;
  --muted: #858078;
  --border: #e9e5df;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: Arial, sans-serif;
  background: var(--ivory);
  color: var(--black);
}
.layout { display: flex; min-height: 100vh; }
.sidebar {
  width: 245px;
  background: var(--black);
  color: white;
  padding: 30px 20px;
  flex-shrink: 0;
}
.brand { font-size: 21px; letter-spacing: 2px; }
.brand-sub { color: #c9bca9; font-size: 11px; letter-spacing: 3px; }
.nav-title { color: #a9a39a; font-size: 10px; margin: 42px 12px 15px; letter-spacing: 2px; }
.nav a {
  display: block;
  color: #d8d4ce;
  text-decoration: none;
  padding: 13px 12px;
  margin: 5px 0;
  border-radius: 7px;
  font-size: 14px;
}
.nav a.active, .nav a:hover { background: #49443d; color: white; }
.main { flex: 1; min-width: 0; padding: 35px 4%; }
h1 { font-size: 27px; }
.welcome {
  background: var(--beige);
  border-radius: 12px;
  padding: 27px 30px;
  margin-bottom: 28px;
}
.welcome p { color: #665f55; font-size: 14px; }
.cards {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
}
.card {
  background: white;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 21px;
}
.card-label { color: var(--muted); font-size: 12px; }
.card-value { font-size: 25px; font-weight: 600; margin: 17px 0 7px; }
.card-note { color: var(--muted); font-size: 11px; }
.logout button {
  background: #49443d;
  color: white;
  border: 0;
  padding: 11px 18px;
  border-radius: 6px;
  cursor: pointer;
}
@media(max-width: 950px) {
  .cards { grid-template-columns: repeat(2, 1fr); }
}
@media(max-width: 650px) {
  .layout { display: block; }
  .sidebar { width: 100%; padding: 20px; }
  .nav { display: flex; overflow-x: auto; gap: 5px; }
  .nav a { white-space: nowrap; }
  .main { padding: 24px 18px; }
  .cards { grid-template-columns: 1fr 1fr; gap: 10px; }
}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
  <div class="brand">FASHION STORE</div>
  <div class="brand-sub">ADMINISTRATION</div>
  <div class="nav-title">MAIN MENU</div>
  <nav class="nav">
    <a class="active" href="/admin">Overview</a>
    <a href="/admin/products">Products</a>
    <a href="/admin#inventory">Inventory</a>
    <a href="/admin#orders">Orders</a>
    <a href="/admin#customers">Customers</a>
    <a href="/admin#reports">Reports</a>
    <a href="/admin#settings">Settings</a>
  </nav>
  <div class="nav-title">ACCOUNT</div>
  <form class="logout" method="POST" action="/api/admin/logout">
    <button type="submit">Logout</button>
  </form>
</aside>

<main class="main">
  <p>FASHION STORE / ADMINISTRATION</p>
  <h1>Dashboard Overview</h1>

  <section class="welcome">
    <h2>Welcome to your store.</h2>
    <p>Manage your products, stock and orders from one place.</p>
  </section>

  <h2>Business Overview</h2>
  <section class="cards">
    <div class="card">
      <div class="card-label">TOTAL PRODUCTS</div>
      <div class="card-value">${data.products}</div>
      <div class="card-note">Active products</div>
    </div>
    <div class="card">
      <div class="card-label">PRODUCT VARIANTS</div>
      <div class="card-value">${data.variants}</div>
      <div class="card-note">Sizes and colours</div>
    </div>
    <div class="card">
      <div class="card-label">TOTAL ORDERS</div>
      <div class="card-value">${data.orders}</div>
      <div class="card-note">Recorded orders</div>
    </div>
    <div class="card">
      <div class="card-label">ORDER VALUE</div>
      <div class="card-value">${money(data.orderValue)}</div>
      <div class="card-note">Recorded order totals</div>
    </div>
  </section>
</main>
</div>
</body>
</html>`;
}

// -------------------- PRODUCTS PAGE --------------------

function productsPage(products) {
  const productRows = products.map(product => `
    <tr>
      <td>${escapeHtml(product.product_name)}</td>
      <td>${escapeHtml(product.category)}</td>
      <td>${escapeHtml(product.brand || "-")}</td>
      <td>${product.variant_count}</td>
      <td>${product.is_active ? "Active" : "Inactive"}</td>
    </tr>
  `).join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Products | Fashion Store</title>
<style>
:root {
  --ivory: #faf9f6;
  --beige: #e9dfd1;
  --black: #24221f;
  --muted: #858078;
  --border: #e9e5df;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--ivory);
  color: var(--black);
  font-family: Arial, sans-serif;
}
.layout { display: flex; min-height: 100vh; }
.sidebar {
  width: 235px;
  background: var(--black);
  color: white;
  padding: 28px 18px;
  flex-shrink: 0;
}
.brand { font-size: 20px; letter-spacing: 2px; }
.brand-sub { color: #c9bca9; font-size: 10px; letter-spacing: 3px; }
.nav-title { color: #a9a39a; font-size: 10px; margin: 40px 12px 12px; }
.nav a {
  display: block;
  color: #d8d4ce;
  text-decoration: none;
  padding: 13px 12px;
  border-radius: 7px;
  font-size: 14px;
}
.nav a.active, .nav a:hover { background: #49443d; color: white; }
.main { flex: 1; min-width: 0; padding: 30px 4%; }
h1 { margin-bottom: 8px; }
.subtitle { color: var(--muted); font-size: 14px; }
.panel {
  background: white;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 22px;
  margin-top: 25px;
}
input, select, textarea {
  width: 100%;
  padding: 11px;
  border: 1px solid #d6c5ae;
  border-radius: 6px;
  margin-top: 7px;
  font: inherit;
}
label { display: block; font-size: 13px; margin-bottom: 15px; }
textarea { min-height: 75px; resize: vertical; }
.grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 15px;
}
.variant {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 15px;
  margin: 15px 0;
}
.variant h3 { margin-top: 0; font-size: 15px; }
button {
  background: var(--black);
  color: white;
  border: 0;
  border-radius: 6px;
  padding: 12px 17px;
  cursor: pointer;
}
.secondary { background: var(--beige); color: var(--black); }
.remove { background: #8b3434; padding: 8px 12px; }
table { width: 100%; border-collapse: collapse; margin-top: 15px; }
th, td {
  text-align: left;
  padding: 12px 8px;
  border-bottom: 1px solid var(--border);
  font-size: 13px;
}
th { color: var(--muted); }
.table-wrap { overflow-x: auto; }
#message { margin-top: 15px; font-size: 14px; }
@media(max-width: 700px) {
  .layout { display: block; }
  .sidebar { width: 100%; padding: 20px; }
  .nav { display: flex; overflow-x: auto; }
  .nav a { white-space: nowrap; }
  .grid { grid-template-columns: 1fr; }
  .main { padding: 22px 15px; }
}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
  <div class="brand">FASHION STORE</div>
  <div class="brand-sub">ADMINISTRATION</div>
  <div class="nav-title">MAIN MENU</div>
  <nav class="nav">
    <a href="/admin">Overview</a>
    <a class="active" href="/admin/products">Products</a>
    <a href="/admin#inventory">Inventory</a>
    <a href="/admin#orders">Orders</a>
    <a href="/admin#customers">Customers</a>
    <a href="/admin#reports">Reports</a>
    <a href="/admin#settings">Settings</a>
  </nav>
</aside>

<main class="main">
  <h1>Products</h1>
  <p class="subtitle">Add and manage your clothing collection.</p>

  <section class="panel">
    <h2>Add a New Product</h2>

    <form id="productForm">
      <div class="grid">
        <label>Product Name *
          <input name="product_name" required maxlength="150">
        </label>

        <label>Category *
          <select name="category" required>
            <option value="">Select category</option>
            <option>Men</option>
            <option>Women</option>
            <option>Kids</option>
            <option>Accessories</option>
            <option>Other</option>
          </select>
        </label>

        <label>Brand
          <input name="brand" maxlength="100">
        </label>

        <label>Image URL
          <input name="image_url" type="url" maxlength="1000"
            placeholder="https://example.com/image.jpg">
        </label>
      </div>

      <label>Description
        <textarea name="description" maxlength="2000"></textarea>
      </label>

      <h2>Product Variants</h2>
      <p class="subtitle">Add each available size and colour combination.</p>

      <div id="variants"></div>

      <button type="button" class="secondary" id="addVariant">
        + Add Another Variant
      </button>

      <p>
        <button type="submit" id="saveButton">Save Product</button>
      </p>
      <div id="message" role="status"></div>
    </form>
  </section>

  <section class="panel">
    <h2>Saved Products</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Product</th>
            <th>Category</th>
            <th>Brand</th>
            <th>Variants</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${productRows || '<tr><td colspan="5">No products added yet.</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>
</main>
</div>

<script>
const variantsContainer = document.getElementById("variants");
const form = document.getElementById("productForm");
const message = document.getElementById("message");
const saveButton = document.getElementById("saveButton");

function addVariant() {
  const number = variantsContainer.children.length + 1;

  const box = document.createElement("div");
  box.className = "variant";

  box.innerHTML = \`
    <h3>Variant \${number}</h3>
    <div class="grid">
      <label>Size *
        <input class="size" required maxlength="40"
          placeholder="e.g. M, L, XL or Free Size">
      </label>
      <label>Colour *
        <input class="colour" required maxlength="50"
          placeholder="e.g. Black">
      </label>
      <label>Selling Price (LKR) *
        <input class="selling" type="number" min="1" step="1" required>
      </label>
      <label>Cost Price (LKR)
        <input class="cost" type="number" min="0" step="1">
      </label>
    </div>
    <button type="button" class="remove">Remove Variant</button>
  \`;

  box.querySelector(".remove").addEventListener("click", () => {
    if (variantsContainer.children.length === 1) {
      message.textContent = "At least one variant is required.";
      return;
    }
    box.remove();
    renumberVariants();
  });

  variantsContainer.appendChild(box);
  renumberVariants();
}

function renumberVariants() {
  [...variantsContainer.children].forEach((box, index) => {
    box.querySelector("h3").textContent = "Variant " + (index + 1);
  });
}

document.getElementById("addVariant").addEventListener("click", addVariant);

addVariant();

form.addEventListener("submit", async event => {
  event.preventDefault();
  message.textContent = "";
  saveButton.disabled = true;
  saveButton.textContent = "Saving...";

  const variants = [...variantsContainer.children].map(box => ({
    size: box.querySelector(".size").value.trim(),
    colour: box.querySelector(".colour").value.trim(),
    selling_price_lkr: Number(box.querySelector(".selling").value),
    cost_price_lkr: box.querySelector(".cost").value === ""
      ? null
      : Number(box.querySelector(".cost").value)
  }));

  const data = {
    product_name: form.elements.product_name.value.trim(),
    category: form.elements.category.value,
    brand: form.elements.brand.value.trim(),
    image_url: form.elements.image_url.value.trim(),
    description: form.elements.description.value.trim(),
    variants
  };

  try {
    const response = await fetch("/api/admin/products", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data)
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Unable to save product.");
    }

    message.textContent =
      "Product saved successfully! Product ID: " + result.product_id +
      ". SKUs: " + result.skus.join(", ");

    form.reset();
    variantsContainer.innerHTML = "";
    addVariant();

    setTimeout(() => window.location.reload(), 1800);
  } catch (error) {
    message.textContent = error.message;
  } finally {
    saveButton.disabled = false;
    saveButton.textContent = "Save Product";
  }
});
</script>
</body>
</html>`;
}

// -------------------- PRODUCT VALIDATION --------------------

function validateProduct(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return "Invalid product information.";
  }

  if (
    typeof data.product_name !== "string" ||
    !data.product_name.trim() ||
    data.product_name.length > 150
  ) {
    return "Enter a valid product name.";
  }

  if (
    typeof data.category !== "string" ||
    !data.category.trim() ||
    data.category.length > 100
  ) {
    return "Select a valid category.";
  }

  if (
    typeof data.brand !== "string" ||
    data.brand.length > 100
  ) {
    return "Brand must be 100 characters or fewer.";
  }

  if (
    typeof data.description !== "string" ||
    data.description.length > 2000
  ) {
    return "Description must be 2000 characters or fewer.";
  }

  if (
    typeof data.image_url !== "string" ||
    data.image_url.length > 1000
  ) {
    return "Invalid image URL.";
  }

  if (data.image_url) {
    try {
      const imageUrl = new URL(data.image_url);
      if (imageUrl.protocol !== "https:") {
        return "Image URLs must use HTTPS.";
      }
    } catch {
      return "Enter a valid image URL.";
    }
  }

  if (
    !Array.isArray(data.variants) ||
    data.variants.length < 1 ||
    data.variants.length > 50
  ) {
    return "Add between 1 and 50 product variants.";
  }

  const combinations = new Set();

  for (const variant of data.variants) {
    if (
      !variant ||
      typeof variant.size !== "string" ||
      !variant.size.trim() ||
      variant.size.length > 40
    ) {
      return "Every variant needs a valid size.";
    }

    if (
      typeof variant.colour !== "string" ||
      !variant.colour.trim() ||
      variant.colour.length > 50
    ) {
      return "Every variant needs a valid colour.";
    }

    if (
      !Number.isSafeInteger(variant.selling_price_lkr) ||
      variant.selling_price_lkr <= 0
    ) {
      return "Selling prices must be positive whole numbers.";
    }

    if (
      variant.cost_price_lkr !== null &&
      (!Number.isSafeInteger(variant.cost_price_lkr) ||
       variant.cost_price_lkr < 0)
    ) {
      return "Cost prices must be zero or positive whole numbers.";
    }

    const combination =
      variant.size.trim().toLowerCase() + "|" +
      variant.colour.trim().toLowerCase();

    if (combinations.has(combination)) {
      return "You have entered the same size and colour combination twice.";
    }

    combinations.add(combination);
  }

  return null;
}

// -------------------- MAIN WORKER --------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET || !env.DB) {
      return new Response("Server configuration error", { status: 500 });
    }

    // Database connection test
    if (url.pathname === "/api/test-db") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return new Response("Unauthorized", { status: 401 });
      }

      const result = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
      ).all();

      return Response.json({
        success: true,
        message: "D1 database connected successfully!",
        tables: result.results
      });
    }

    // Login page
    if (url.pathname === "/admin/login" && request.method === "GET") {
      return new Response(loginPage, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    // Login
    if (url.pathname === "/api/admin/login" && request.method === "POST") {
      if (!isSameOrigin(request, url)) {
        return new Response("Invalid request origin", { status: 403 });
      }

      const ip = getClientIp(request);

      await env.DB.prepare(
        "DELETE FROM admin_login_attempts WHERE window_started_at < ?"
      ).bind(Date.now() - 24 * 60 * 60 * 1000).run();

      if (await isLoginBlocked(env, ip)) {
        return new Response(
          "Too many failed login attempts. Please try again after 15 minutes.",
          { status: 429 }
        );
      }

      let form;

      try {
        form = await request.formData();
      } catch {
        return new Response("Invalid form submission", { status: 400 });
      }

      const password = form.get("password");

      if (
        typeof password !== "string" ||
        password.length > 256 ||
        password !== env.ADMIN_PASSWORD
      ) {
        await recordFailedLogin(env, ip);
        return new Response("Incorrect password", { status: 401 });
      }

      await clearLoginAttempts(env, ip);

      const session = await createSession(env.SESSION_SECRET);

      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/admin",
          "Cache-Control": "no-store",
          "Set-Cookie":
            `admin_session=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
        }
      });
    }

    // Logout
    if (url.pathname === "/api/admin/logout" && request.method === "POST") {
      if (!isSameOrigin(request, url)) {
        return new Response("Invalid request origin", { status: 403 });
      }

      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/admin/login",
          "Cache-Control": "no-store",
          "Set-Cookie":
            "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
        }
      });
    }

    // Products API: create product and its variants
    if (
      url.pathname === "/api/admin/products" &&
      request.method === "POST"
    ) {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.json({ error: "Unauthorized." }, { status: 401 });
      }

      if (!isSameOrigin(request, url)) {
        return Response.json({ error: "Invalid request origin." }, { status: 403 });
      }

      let data;

      try {
        data = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON data." }, { status: 400 });
      }

      const validationError = validateProduct(data);

      if (validationError) {
        return Response.json({ error: validationError }, { status: 400 });
      }

      try {
        // Save the main product first.
        const productResult = await env.DB.prepare(`
          INSERT INTO products
            (product_name, description, category, brand, image_url, is_active)
          VALUES (?, ?, ?, ?, ?, 1)
        `).bind(
          data.product_name.trim(),
          data.description.trim(),
          data.category.trim(),
          data.brand.trim(),
          data.image_url.trim()
        ).run();

        const productId = productResult.meta.last_row_id;

        if (!productId) {
          throw new Error("Could not retrieve the new product ID.");
        }

        const skus = [];

        // Save each variant with a temporary unique SKU, then replace it
        // with the permanent IK product/variant code.
        for (const variant of data.variants) {
          const temporarySku = "TEMP-" + crypto.randomUUID();

          const variantResult = await env.DB.prepare(`
            INSERT INTO product_variants
              (product_id, sku, size, colour, selling_price_lkr,
               cost_price_lkr, is_active)
            VALUES (?, ?, ?, ?, ?, ?, 1)
          `).bind(
            productId,
            temporarySku,
            variant.size.trim(),
            variant.colour.trim(),
            variant.selling_price_lkr,
            variant.cost_price_lkr
          ).run();

          const variantId = variantResult.meta.last_row_id;

          if (!variantId) {
            throw new Error("Could not retrieve a variant ID.");
          }

          const sku =
            "IK-" +
            String(productId).padStart(4, "0") +
            "-" +
            String(variantId).padStart(3, "0");

          await env.DB.prepare(`
            UPDATE product_variants
            SET sku = ?
            WHERE variant_id = ? AND product_id = ?
          `).bind(sku, variantId, productId).run();

          skus.push(sku);
        }

        return Response.json({
          success: true,
          message: "Product saved successfully.",
          product_id: productId,
          skus
        });

      } catch (error) {
        return Response.json({
          error: "The product could not be fully saved. Please check your database and try again."
        }, { status: 500 });
      }
    }

    // Products page
    if (url.pathname === "/admin/products" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const result = await env.DB.prepare(`
          SELECT
            p.product_id,
            p.product_name,
            p.category,
            p.brand,
            p.is_active,
            COUNT(v.variant_id) AS variant_count
          FROM products p
          LEFT JOIN product_variants v
            ON p.product_id = v.product_id
          GROUP BY
            p.product_id,
            p.product_name,
            p.category,
            p.brand,
            p.is_active
          ORDER BY p.product_id DESC
        `).all();

        return new Response(productsPage(result.results), {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store"
          }
        });
      } catch {
        return new Response(
          "Unable to load products. Please check the database.",
          { status: 500 }
        );
      }
    }

    // Dashboard
    if (url.pathname === "/admin" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const [products, variants, orders, orderValue] = await Promise.all([
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM products WHERE is_active = 1"
          ).first(),

          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM product_variants WHERE is_active = 1"
          ).first(),

          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM orders"
          ).first(),

          env.DB.prepare(
            "SELECT COALESCE(SUM(total_lkr), 0) AS total FROM orders"
          ).first()
        ]);

        const html = dashboardPage({
          products: products.total,
          variants: variants.total,
          orders: orders.total,
          orderValue: orderValue.total
        });

        return new Response(html, {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store"
          }
        });
      } catch {
        return new Response(
          "Unable to load dashboard data. Please check the database.",
          { status: 500 }
        );
      }
    }

    return env.ASSETS.fetch(request);
  }
};
