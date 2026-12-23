
const encoder = new TextEncoder();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;
const SESSION_DURATION = 8 * 60 * 60 * 1000;
const MAX_ORDER_ITEMS = 30;
const MAX_ORDER_QUANTITY = 100;
const DELIVERY_FEE_LKR = 0;

const BANK_DETAILS = {
  bank: "Bank of Ceylon",
  holder: "A M F ILMAA",
  account: "0081245262",
  branch: "Galle"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64url(value) {
  const normal = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normal + "=".repeat((4 - normal.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

async function createSession(secret) {
  const payload = base64url(encoder.encode(JSON.stringify({
    admin: true,
    expires: Date.now() + SESSION_DURATION
  })));
  const signature = base64url(await sign(payload, secret));
  return payload + "." + signature;
}

async function verifySession(token, secret) {
  if (!token || !secret) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  try {
    const expected = await sign(parts[0], secret);
    const supplied = fromBase64url(parts[1]);

    if (expected.length !== supplied.length) return false;

    let difference = 0;
    for (let i = 0; i < expected.length; i++) {
      difference |= expected[i] ^ supplied[i];
    }
    if (difference !== 0) return false;

    const payload = JSON.parse(new TextDecoder().decode(fromBase64url(parts[0])));
    return payload.admin === true && payload.expires > Date.now();
  } catch {
    return false;
  }
}

function cookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const match = header.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return match ? match[1] : "";
}

function sessionCookie(token) {
  return `admin_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION / 1000}`;
}

function clearSessionCookie() {
  return "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
}

function safeNumber(value, min = 0, max = 100000000) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) return null;
  return number;
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function corsHeaders() {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  };
}

async function requireAdmin(request, env) {
  const token = cookie(request, "admin_session");
  return await verifySession(token, env.SESSION_SECRET);
}

async function loginAdmin(request, env) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return json({ error: "Admin secrets are not configured." }, 500);
  }

  const body = await readJSON(request);
  if (!body || typeof body.password !== "string") {
    return json({ error: "Enter your password." }, 400);
  }

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const now = Date.now();

  const record = await env.DB.prepare(
    "SELECT attempts, window_started_at FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).first();

  if (record && record.attempts >= MAX_LOGIN_ATTEMPTS &&
      now - record.window_started_at < LOCKOUT_DURATION) {
    return json({ error: "Too many attempts. Try again in 15 minutes." }, 429);
  }

  const passwordBytes = encoder.encode(body.password);
  const expectedBytes = encoder.encode(env.ADMIN_PASSWORD);
  let mismatch = passwordBytes.length ^ expectedBytes.length;

  const maxLength = Math.max(passwordBytes.length, expectedBytes.length);
  for (let i = 0; i < maxLength; i++) {
    mismatch |= (passwordBytes[i] || 0) ^ (expectedBytes[i] || 0);
  }

  if (mismatch !== 0) {
    if (!record || now - record.window_started_at >= LOCKOUT_DURATION) {
      await env.DB.prepare(
        `INSERT INTO admin_login_attempts (ip_address, attempts, window_started_at)
         VALUES (?, 1, ?)
         ON CONFLICT(ip_address) DO UPDATE SET attempts = 1, window_started_at = excluded.window_started_at`
      ).bind(ip, now).run();
    } else {
      await env.DB.prepare(
        "UPDATE admin_login_attempts SET attempts = attempts + 1 WHERE ip_address = ?"
      ).bind(ip).run();
    }

    return json({ error: "Incorrect password." }, 401);
  }

  await env.DB.prepare(
    "DELETE FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).run();

  const token = await createSession(env.SESSION_SECRET);

  return new Response(JSON.stringify({ success: true }), {
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": sessionCookie(token),
      ...corsHeaders()
    }
  });
}

async function getProducts(env, includeInactive = false) {
  const result = await env.DB.prepare(`
    SELECT
      p.product_id,
      p.product_name,
      p.description,
      p.category,
      p.brand,
      p.image_url,
      p.is_active,
      p.created_at,
      v.variant_id,
      v.sku,
      v.size,
      v.colour,
      v.selling_price_lkr,
      v.cost_price_lkr,
      v.is_active AS variant_active,
      COALESCE((
        SELECT SUM(m.good_change)
        FROM inventory_movements m
        WHERE m.variant_id = v.variant_id
      ), 0) AS good_stock,
      COALESCE((
        SELECT SUM(m.damaged_change)
        FROM inventory_movements m
        WHERE m.variant_id = v.variant_id
      ), 0) AS damaged_stock
    FROM products p
    LEFT JOIN product_variants v ON v.product_id = p.product_id
    ${includeInactive ? "" : "WHERE p.is_active = 1 AND (v.is_active = 1 OR v.variant_id IS NULL)"}
    ORDER BY p.product_id DESC, v.variant_id
  `).all();

  const grouped = new Map();

  for (const row of result.results || []) {
    if (!grouped.has(row.product_id)) {
      grouped.set(row.product_id, {
        product_id: row.product_id,
        product_name: row.product_name,
        description: row.description,
        category: row.category,
        brand: row.brand,
        image_url: row.image_url,
        is_active: row.is_active,
        created_at: row.created_at,
        variants: []
      });
    }

    if (row.variant_id) {
      grouped.get(row.product_id).variants.push({
        variant_id: row.variant_id,
        sku: row.sku,
        size: row.size,
        colour: row.colour,
        selling_price_lkr: row.selling_price_lkr,
        cost_price_lkr: row.cost_price_lkr,
        is_active: row.variant_active,
        good_stock: row.good_stock,
        damaged_stock: row.damaged_stock
      });
    }
  }

  return Array.from(grouped.values());
}

async function getDashboard(env) {
  const products = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM products WHERE is_active = 1"
  ).first();

  const variants = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM product_variants WHERE is_active = 1"
  ).first();

  const orders = await env.DB.prepare(`
    SELECT
      COUNT(*) AS total,
      SUM(CASE WHEN order_status = 'pending' THEN 1 ELSE 0 END) AS pending,
      SUM(CASE WHEN order_status = 'completed' THEN 1 ELSE 0 END) AS completed,
      SUM(CASE WHEN order_status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled,
      SUM(CASE WHEN order_status != 'cancelled' THEN total_lkr ELSE 0 END) AS order_value
    FROM orders
  `).first();

  return {
    products: products.total || 0,
    variants: variants.total || 0,
    totalOrders: orders.total || 0,
    pendingOrders: orders.pending || 0,
    completedOrders: orders.completed || 0,
    cancelledOrders: orders.cancelled || 0,
    orderValue: orders.order_value || 0
  };
}

async function createProduct(request, env) {
  const body = await readJSON(request);
  if (!body || !body.product_name || !body.category) {
    return json({ error: "Product name and category are required." }, 400);
  }

  if (!Array.isArray(body.variants) || body.variants.length === 0) {
    return json({ error: "Add at least one product variant." }, 400);
  }

  if (body.variants.length > 100) {
    return json({ error: "Too many variants." }, 400);
  }

  const statements = [
    env.DB.prepare(`
      INSERT INTO products
      (product_name, description, category, brand, image_url)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      String(body.product_name).trim(),
      body.description || "",
      body.category,
      body.brand || "",
      body.image_url || ""
    )
  ];

  const inserted = await env.DB.batch(statements);
  const productId = inserted[0]?.meta?.last_row_id;

  if (!productId) return json({ error: "Could not create product." }, 500);

  const variantStatements = [];

  for (const variant of body.variants) {
    const price = safeNumber(variant.selling_price_lkr, 1);
    const cost = variant.cost_price_lkr === "" || variant.cost_price_lkr == null
      ? null : safeNumber(variant.cost_price_lkr);

    if (!price || (cost !== null && cost === null)) {
      return json({ error: "Check the variant prices." }, 400);
    }

    const sku = String(variant.sku || `IK-${productId}-${crypto.randomUUID().slice(0, 8)}`).trim();

    variantStatements.push(env.DB.prepare(`
      INSERT INTO product_variants
      (product_id, sku, size, colour, selling_price_lkr, cost_price_lkr)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      productId,
      sku,
      variant.size || "",
      variant.colour || "",
      price,
      cost
    ));
  }

  await env.DB.batch(variantStatements);
  return json({ success: true, product_id: productId });
}

async function updateProduct(request, env) {
  const body = await readJSON(request);
  if (!body || !safeNumber(body.product_id, 1) || !body.product_name || !body.category) {
    return json({ error: "Invalid product details." }, 400);
  }

  await env.DB.prepare(`
    UPDATE products
    SET product_name = ?, description = ?, category = ?, brand = ?, image_url = ?
    WHERE product_id = ?
  `).bind(
    body.product_name,
    body.description || "",
    body.category,
    body.brand || "",
    body.image_url || "",
    body.product_id
  ).run();

  return json({ success: true });
}

async function setProductStatus(request, env) {
  const body = await readJSON(request);
  if (!body || !safeNumber(body.product_id, 1)) {
    return json({ error: "Invalid product." }, 400);
  }

  const active = body.is_active ? 1 : 0;

  await env.DB.prepare(
    "UPDATE products SET is_active = ? WHERE product_id = ?"
  ).bind(active, body.product_id).run();

  return json({ success: true });
}

async function addVariant(request, env) {
  const body = await readJSON(request);
  if (!body || !safeNumber(body.product_id, 1) || !body.sku) {
    return json({ error: "Product and SKU are required." }, 400);
  }

  const price = safeNumber(body.selling_price_lkr, 1);
  if (!price) return json({ error: "Invalid selling price." }, 400);

  const cost = body.cost_price_lkr === "" || body.cost_price_lkr == null
    ? null : safeNumber(body.cost_price_lkr);

  if (body.cost_price_lkr !== "" && body.cost_price_lkr != null && cost === null) {
    return json({ error: "Invalid cost price." }, 400);
  }

  const result = await env.DB.prepare(`
    INSERT INTO product_variants
    (product_id, sku, size, colour, selling_price_lkr, cost_price_lkr)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(
    body.product_id,
    body.sku,
    body.size || "",
    body.colour || "",
    price,
    cost
  ).run();

  return json({ success: true, variant_id: result.meta.last_row_id });
}

async function setVariantStatus(request, env) {
  const body = await readJSON(request);
  if (!body || !safeNumber(body.variant_id, 1)) {
    return json({ error: "Invalid variant." }, 400);
  }

  await env.DB.prepare(
    "UPDATE product_variants SET is_active = ? WHERE variant_id = ?"
  ).bind(body.is_active ? 1 : 0, body.variant_id).run();

  return json({ success: true });
}

function calculateMovement(type, quantity) {
  if (type === "stock_received") {
    return { good: quantity, damaged: 0 };
  }
  if (type === "mark_damaged") {
    return { good: -quantity, damaged: quantity };
  }
  if (type === "damaged_writeoff") {
    return { good: 0, damaged: -quantity };
  }
  if (type === "opening_stock") {
    return { good: quantity, damaged: 0 };
  }
  return null;
}

async function addInventoryMovement(request, env) {
  const body = await readJSON(request);
  const quantity = safeNumber(body?.quantity, 1, 100000);
  const variantId = safeNumber(body?.variant_id, 1);
  const type = body?.movement_type;

  const allowed = ["opening_stock", "stock_received", "mark_damaged", "damaged_writeoff"];

  if (!quantity || !variantId || !allowed.includes(type)) {
    return json({ error: "Invalid stock movement." }, 400);
  }

  const changes = calculateMovement(type, quantity);
  if (!changes) return json({ error: "Invalid movement." }, 400);

  const current = await env.DB.prepare(`
    SELECT
      COALESCE(SUM(good_change), 0) AS good_stock,
      COALESCE(SUM(damaged_change), 0) AS damaged_stock
    FROM inventory_movements
    WHERE variant_id = ?
  `).bind(variantId).first();

  if (changes.good < 0 && current.good_stock < Math.abs(changes.good)) {
    return json({ error: "Not enough good stock." }, 400);
  }

  if (changes.damaged < 0 && current.damaged_stock < Math.abs(changes.damaged)) {
    return json({ error: "Not enough damaged stock." }, 400);
  }

  await env.DB.prepare(`
    INSERT INTO inventory_movements
    (variant_id, movement_type, good_change, damaged_change, reference_note)
    VALUES (?, ?, ?, ?, ?)
  `).bind(
    variantId,
    type,
    changes.good,
    changes.damaged,
    body.reference_note || ""
  ).run();

  return json({ success: true });
}

async function getOrders(env) {
  const result = await env.DB.prepare(`
    SELECT * FROM orders ORDER BY order_id DESC
  `).all();

  return result.results || [];
}

async function updateOrder(request, env) {
  const body = await readJSON(request);
  if (!body || !safeNumber(body.order_id, 1)) {
    return json({ error: "Invalid order." }, 400);
  }

  const statuses = ["pending", "processing", "completed", "cancelled"];
  const paymentStatuses = ["pending", "paid", "failed"];

  if (body.order_status && !statuses.includes(body.order_status)) {
    return json({ error: "Invalid order status." }, 400);
  }

  if (body.payment_status && !paymentStatuses.includes(body.payment_status)) {
    return json({ error: "Invalid payment status." }, 400);
  }

  const order = await env.DB.prepare(
    "SELECT * FROM orders WHERE order_id = ?"
  ).bind(body.order_id).first();

  if (!order) return json({ error: "Order not found." }, 404);

  if (body.order_status === "cancelled" && order.order_status !== "cancelled") {
    const items = await env.DB.prepare(
      "SELECT variant_id, quantity FROM order_items WHERE order_id = ?"
    ).bind(body.order_id).all();

    const statements = [];

    for (const item of items.results || []) {
      statements.push(env.DB.prepare(`
        INSERT INTO inventory_movements
        (variant_id, movement_type, good_change, damaged_change, reference_note)
        VALUES (?, 'cancellation', ?, 0, ?)
      `).bind(item.variant_id, item.quantity, `Order #${body.order_id} cancellation`));
    }

    if (statements.length) await env.DB.batch(statements);
  }

  await env.DB.prepare(`
    UPDATE orders
    SET order_status = COALESCE(?, order_status),
        payment_status = COALESCE(?, payment_status)
    WHERE order_id = ?
  `).bind(
    body.order_status || null,
    body.payment_status || null,
    body.order_id
  ).run();

  return json({ success: true });
}

async function createOrder(request, env) {
  const body = await readJSON(request);

  if (!body || !body.customer_name || !body.phone ||
      !body.delivery_address || !Array.isArray(body.items)) {
    return json({ error: "Complete all customer and order details." }, 400);
  }

  if (body.items.length === 0 || body.items.length > MAX_ORDER_ITEMS) {
    return json({ error: "Your cart is empty or contains too many items." }, 400);
  }

  if (!["cash_on_delivery", "bank_transfer"].includes(body.payment_method)) {
    return json({ error: "Select a valid payment method." }, 400);
  }

  const quantities = new Map();

  for (const item of body.items) {
    const id = safeNumber(item.variant_id, 1);
    const quantity = safeNumber(item.quantity, 1, MAX_ORDER_QUANTITY);

    if (!id || !quantity) return json({ error: "Invalid cart item." }, 400);
    quantities.set(id, (quantities.get(id) || 0) + quantity);
  }

  if ([...quantities.values()].some(q => q > MAX_ORDER_QUANTITY)) {
    return json({ error: "Maximum quantity per variant is 100." }, 400);
  }

  const items = [];
  let subtotal = 0;

  for (const [variantId, quantity] of quantities) {
    const variant = await env.DB.prepare(`
      SELECT
        v.variant_id, v.sku, v.size, v.colour, v.selling_price_lkr,
        p.product_name,
        COALESCE((
          SELECT SUM(m.good_change)
          FROM inventory_movements m
          WHERE m.variant_id = v.variant_id
        ), 0) AS good_stock
      FROM product_variants v
      JOIN products p ON p.product_id = v.product_id
      WHERE v.variant_id = ? AND v.is_active = 1 AND p.is_active = 1
    `).bind(variantId).first();

    if (!variant) return json({ error: "A product in your cart is unavailable." }, 400);
    if (variant.good_stock < quantity) {
      return json({ error: `Not enough stock for ${variant.product_name}.` }, 400);
    }

    const lineTotal = variant.selling_price_lkr * quantity;
    subtotal += lineTotal;

    items.push({
      variant_id: variant.variant_id,
      product_name: variant.product_name,
      sku: variant.sku,
      size: variant.size,
      colour: variant.colour,
      quantity,
      unit_price_lkr: variant.selling_price_lkr,
      line_total_lkr: lineTotal
    });
  }

  const total = subtotal + DELIVERY_FEE_LKR;

  const insertOrder = await env.DB.prepare(`
    INSERT INTO orders
    (customer_name, phone, delivery_address, payment_method,
     payment_status, order_status, subtotal_lkr, delivery_fee_lkr, total_lkr)
    VALUES (?, ?, ?, ?, 'pending', 'pending', ?, ?, ?)
  `).bind(
    String(body.customer_name).trim(),
    String(body.phone).trim(),
    String(body.delivery_address).trim(),
    body.payment_method,
    subtotal,
    DELIVERY_FEE_LKR,
    total
  ).run();

  const orderId = insertOrder.meta.last_row_id;
  const statements = [];

  for (const item of items) {
    statements.push(env.DB.prepare(`
      INSERT INTO order_items
      (order_id, variant_id, product_name, sku, size, colour,
       quantity, unit_price_lkr, line_total_lkr)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      orderId,
      item.variant_id,
      item.product_name,
      item.sku,
      item.size,
      item.colour,
      item.quantity,
      item.unit_price_lkr,
      item.line_total_lkr
    ));

    statements.push(env.DB.prepare(`
      INSERT INTO inventory_movements
      (variant_id, movement_type, good_change, damaged_change, reference_note)
      VALUES (?, 'sale', ?, 0, ?)
    `).bind(item.variant_id, -item.quantity, `Order #${orderId}`));
  }

  await env.DB.batch(statements);

  return json({
    success: true,
    order_id: orderId,
    subtotal_lkr: subtotal,
    delivery_fee_lkr: DELIVERY_FEE_LKR,
    total_lkr: total,
    payment_method: body.payment_method
  });
}

const styles = `
:root{--ivory:#faf8f2;--beige:#e8dfd0;--black:#171717;--muted:#777}
*{box-sizing:border-box}
body{margin:0;background:var(--ivory);color:var(--black);font-family:Arial,sans-serif}
header{background:var(--black);color:white;padding:22px 5%;display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}
header h2{margin:0;letter-spacing:3px}
nav{display:flex;gap:18px;flex-wrap:wrap}
nav a{color:white;text-decoration:none}
main{max-width:1200px;margin:30px auto;padding:0 20px}
h1,h2{font-weight:500}
button,.button{background:var(--black);color:white;border:0;padding:12px 18px;cursor:pointer;border-radius:3px}
button:hover{opacity:.85}
input,select,textarea{width:100%;padding:12px;margin:7px 0 15px;border:1px solid #ccc;background:white;border-radius:3px}
label{font-size:14px}
.card{background:white;padding:20px;border:1px solid #e8e2d8;border-radius:5px;margin-bottom:18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:20px}
.product img{width:100%;height:250px;object-fit:cover;background:var(--beige)}
.product h3{margin-bottom:5px}
.muted{color:var(--muted)}
.price{font-weight:bold}
table{width:100%;border-collapse:collapse;background:white}
th,td{text-align:left;padding:12px;border-bottom:1px solid #eee}
.small{font-size:13px}
.stat{font-size:25px;font-weight:bold}
footer{text-align:center;padding:30px;background:var(--beige);margin-top:50px}
@media(max-width:600px){header{align-items:flex-start}table{font-size:12px}th,td{padding:7px}}
`;

function shopPage() {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IK Fashion | Galle</title><style>${styles}</style></head><body>
<header><h2>IK FASHION</h2><nav><a href="/">Home</a><a href="#products">Shop</a><a href="#cart">Cart (<span id="cartCount">0</span>)</a></nav></header>
<main>
<section class="card"><h1>Style that speaks.</h1><p>Discover your everyday style.</p><p class="muted">Galle, Sri Lanka</p></section>
<h2 id="products">Our Collection</h2><div class="grid" id="productGrid">Loading products...</div>
<section id="cart" class="card"><h2>Your Shopping Bag</h2><div id="cartItems">Your cart is empty.</div><h3>Total: LKR <span id="cartTotal">0</span></h3>
<h2>Checkout</h2>
<form id="checkoutForm">
<label>Full name</label><input name="customer_name" required maxlength="100">
<label>Phone number</label><input name="phone" required maxlength="30">
<label>Delivery address</label><textarea name="delivery_address" required maxlength="500"></textarea>
<label><input type="radio" name="payment_method" value="cash_on_delivery" checked style="width:auto"> Cash on delivery</label><br>
<label><input type="radio" name="payment_method" value="bank_transfer" style="width:auto"> Bank transfer</label>
<div class="card"><h3>Bank Transfer Details</h3>
<p>Bank: ${BANK_DETAILS.bank}</p><p>Account holder: ${BANK_DETAILS.holder}</p>
<p>Account number: ${BANK_DETAILS.account}</p><p>Branch: ${BANK_DETAILS.branch}</p>
<p class="small muted">Your bank transfer will be checked manually. Your order remains pending until payment is verified.</p></div>
<button type="submit">Place Order</button></form><p id="checkoutMessage"></p>
</section></main><footer>IK FASHION · Galle, Sri Lanka</footer>
<script>
let products=[],cart=JSON.parse(localStorage.getItem("ik_cart")||"{}");
const money=n=>Number(n).toLocaleString("en-LK");
function save(){localStorage.setItem("ik_cart",JSON.stringify(cart));renderCart()}
async function loadProducts(){
 const r=await fetch("/api/shop/products");const data=await r.json();products=data.products||[];
 const grid=document.getElementById("productGrid");grid.innerHTML="";
 products.forEach(p=>{
  (p.variants||[]).forEach(v=>{
   const card=document.createElement("div");card.className="card product";
   const img=document.createElement("img");img.src=p.image_url||"";img.alt=p.product_name;
   const title=document.createElement("h3");title.textContent=p.product_name;
   const desc=document.createElement("p");desc.textContent=p.description||"";
   const price=document.createElement("p");price.className="price";price.textContent="LKR "+money(v.selling_price_lkr);
   const variant=document.createElement("p");variant.className="small";variant.textContent=[v.size,v.colour].filter(Boolean).join(" · ");
   const stock=document.createElement("p");stock.className="small muted";stock.textContent=v.good_stock>0?"In stock":"Out of stock";
   const btn=document.createElement("button");btn.textContent="Add to bag";btn.disabled=v.good_stock<=0;
   btn.onclick=()=>{cart[v.variant_id]=(cart[v.variant_id]||0)+1;if(cart[v.variant_id]>v.good_stock)cart[v.variant_id]=v.good_stock;save()};
   card.append(img,title,desc,price,variant,stock,btn);grid.append(card);
  });
 });
 if(!grid.children.length)grid.textContent="New collection coming soon.";
}
function renderCart(){
 const area=document.getElementById("cartItems");area.innerHTML="";
 let total=0,count=0;
 Object.entries(cart).forEach(([id,qty])=>{
  const p=products.find(x=>(x.variants||[]).some(v=>String(v.variant_id)===id));
  const v=p?.variants.find(x=>String(x.variant_id)===id);if(!v){delete cart[id];return}
  const line=v.selling_price_lkr*qty;total+=line;count+=qty;
  const row=document.createElement("p");
  row.textContent=p.product_name+" ("+[v.size,v.colour].filter(Boolean).join(", ")+") × "+qty+" — LKR "+money(line)+" ";
  const remove=document.createElement("button");remove.textContent="Remove";remove.onclick=()=>{delete cart[id];save()};
  row.append(remove);area.append(row);
 });
 if(!count)area.textContent="Your cart is empty.";
 document.getElementById("cartTotal").textContent=money(total);
 document.getElementById("cartCount").textContent=count;
 localStorage.setItem("ik_cart",JSON.stringify(cart));
}
document.getElementById("checkoutForm").onsubmit=async e=>{
 e.preventDefault();
 if(!Object.keys(cart).length){document.getElementById("checkoutMessage").textContent="Your cart is empty.";return}
 const form=e.target,fd=new FormData(form);
 const body={customer_name:fd.get("customer_name"),phone:fd.get("phone"),delivery_address:fd.get("delivery_address"),payment_method:fd.get("payment_method"),items:Object.entries(cart).map(([variant_id,quantity])=>({variant_id:Number(variant_id),quantity}))};
 const msg=document.getElementById("checkoutMessage");msg.textContent="Placing your order...";
 try{
  const r=await fetch("/api/shop/orders",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const result=await r.json();if(!r.ok)throw new Error(result.error||"Order failed.");
  msg.textContent="Thank you! Your order number is #"+result.order_id+". Total: LKR "+money(result.total_lkr)+".";
  cart={};save();form.reset();
 }catch(err){msg.textContent=err.message}
};
loadProducts().then(renderCart);
</script></body></html>`;
}

function loginPage() {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin Login</title><style>${styles}</style></head><body><main style="max-width:420px;margin:80px auto"><div class="card"><h1>IK FASHION</h1><h2>Admin Login</h2><form id="login"><label>Admin password</label><input type="password" name="password" required><button>Login</button></form><p id="message"></p></div></main><script>
document.getElementById("login").onsubmit=async e=>{e.preventDefault();const password=new FormData(e.target).get("password");const r=await fetch("/api/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password})});const d=await r.json();if(r.ok)location.href="/admin";else document.getElementById("message").textContent=d.error||"Login failed."};
</script></body></html>`;
}

function adminPage() {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IK Fashion Admin</title><style>${styles}
.layout{display:grid;grid-template-columns:190px 1fr;gap:20px}.sidebar{background:var(--black);padding:20px;color:white}.sidebar button{display:block;width:100%;text-align:left;margin:8px 0;background:#333}.panel{min-width:0}@media(max-width:700px){.layout{grid-template-columns:1fr}}
</style></head><body><header><h2>IK FASHION ADMIN</h2><button id="logout">Logout</button></header><main class="layout"><aside class="sidebar">
<button data-page="dashboard">Dashboard</button><button data-page="products">Products</button><button data-page="inventory">Inventory</button><button data-page="orders">Orders</button>
</aside><section class="panel" id="panel">Loading...</section></main>
<script>
const panel=document.getElementById("panel");
let allProducts=[];
async function api(url,options={}){const r=await fetch(url,{...options,headers:{"Content-Type":"application/json",...(options.headers||{})}});const d=await r.json();if(!r.ok)throw new Error(d.error||"Request failed");return d}
function el(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n}
function field(label,name,value="",type="text"){const wrap=el("div");wrap.append(el("label",label));const input=el("input");input.name=name;input.value=value??"";input.type=type;wrap.append(input);return wrap}
async function page(name){
 panel.innerHTML="Loading...";
 try{
  if(name==="dashboard"){
   const d=await api("/api/admin/dashboard");panel.innerHTML="<h1>Dashboard</h1>";
   const grid=el("div");grid.className="grid";
   [["Products",d.products],["Variants",d.variants],["Total orders",d.totalOrders],["Pending",d.pendingOrders],["Completed",d.completedOrders],["Cancelled",d.cancelledOrders],["Order value (LKR)",Number(d.orderValue).toLocaleString("en-LK")]].forEach(([label,value])=>{const c=el("div");c.className="card";c.append(el("p",label),el("div",String(value)));c.lastChild.className="stat";grid.append(c)});
   panel.append(grid);
  }
  if(name==="products"){
   allProducts=(await api("/api/admin/products")).products;
   panel.innerHTML="<h1>Products</h1>";
   const form=el("form");form.className="card";form.append(el("h2","Add product"));
   ["Product name","Category","Brand","Image URL","Description"].forEach((label,i)=>form.append(field(label,["product_name","category","brand","image_url","description"][i])));
   form.append(el("h3","First variant"));
   ["SKU","Size","Colour","Selling price (LKR)","Cost price (LKR)"].forEach((label,i)=>form.append(field(label,["sku","size","colour","selling_price_lkr","cost_price_lkr"][i])));
   const btn=el("button","Save product");btn.type="submit";form.append(btn);
   form.onsubmit=async e=>{e.preventDefault();const f=new FormData(form);const body=Object.fromEntries(f.entries());body.variants=[{sku:body.sku,size:body.size,colour:body.colour,selling_price_lkr:body.selling_price_lkr,cost_price_lkr:body.cost_price_lkr}];["sku","size","colour","selling_price_lkr","cost_price_lkr"].forEach(k=>delete body[k]);try{await api("/api/admin/products",{method:"POST",body:JSON.stringify(body)});alert("Product added.");page("products")}catch(err){alert(err.message)}};
   panel.append(form);
   allProducts.forEach(p=>{
    const c=el("div");c.className="card";c.append(el("h3",p.product_name+" — "+p.category),el("p",p.description||""));
    const edit=el("button","Edit details");edit.onclick=async()=>{
     const name=prompt("Product name",p.product_name);if(name===null)return;
     const category=prompt("Category",p.category);if(category===null)return;
     const brand=prompt("Brand",p.brand||"");if(brand===null)return;
     const image=prompt("Image URL",p.image_url||"");if(image===null)return;
     const description=prompt("Description",p.description||"");if(description===null)return;
     try{await api("/api/admin/products/update",{method:"POST",body:JSON.stringify({product_id:p.product_id,product_name:name,category,brand,image_url:image,description})});page("products")}catch(err){alert(err.message)}
    };
    const status=el("button",p.is_active?"Deactivate product":"Reactivate product");status.onclick=async()=>{try{await api("/api/admin/products/status",{method:"POST",body:JSON.stringify({product_id:p.product_id,is_active:!p.is_active})});page("products")}catch(err){alert(err.message)}};
    c.append(edit,status);
    (p.variants||[]).forEach(v=>{const line=el("p",v.sku+" | "+(v.size||"") +" | "+(v.colour||"")+" | LKR "+v.selling_price_lkr+" | Good: "+v.good_stock+" | Damaged: "+v.damaged_stock);c.append(line)});
    panel.append(c);
   });
  }
  if(name==="inventory"){
   allProducts=(await api("/api/admin/products")).products;
   panel.innerHTML="<h1>Inventory</h1>";
   allProducts.forEach(p=>(p.variants||[]).forEach(v=>{
    const c=el("div");c.className="card";c.append(el("h3",p.product_name+" — "+v.sku),el("p","Good stock: "+v.good_stock+" | Damaged stock: "+v.damaged_stock));
    const form=el("form");form.append(el("label","Movement type"));
    const select=el("select");select.name="movement_type";
    [["stock_received","Receive stock"],["opening_stock","Opening stock"],["mark_damaged","Mark as damaged"],["damaged_writeoff","Write off damaged stock"]].forEach(([value,label])=>{const o=el("option",label);o.value=value;select.append(o)});
    form.append(select,field("Quantity","quantity","1","number"),field("Note","reference_note"));
    const btn=el("button","Update stock");btn.type="submit";form.append(btn);
    form.onsubmit=async e=>{e.preventDefault();const f=new FormData(form);try{await api("/api/admin/inventory",{method:"POST",body:JSON.stringify({variant_id:v.variant_id,movement_type:f.get("movement_type"),quantity:Number(f.get("quantity")),reference_note:f.get("reference_note")})});alert("Stock updated.");page("inventory")}catch(err){alert(err.message)}};
    c.append(form);panel.append(c);
   }));
  }
  if(name==="orders"){
   const d=await api("/api/admin/orders");panel.innerHTML="<h1>Orders</h1>";
   (d.orders||[]).forEach(o=>{
    const c=el("div");c.className="card";
    c.append(el("h3","Order #"+o.order_id+" — LKR "+Number(o.total_lkr).toLocaleString("en-LK")));
    c.append(el("p",o.customer_name+" | "+o.phone));
    c.append(el("p",o.delivery_address));
    c.append(el("p","Payment: "+o.payment_method+" / "+o.payment_status+" | Order: "+o.order_status));
    const status=el("select");["pending","processing","completed","cancelled"].forEach(s=>{const opt=el("option",s);opt.value=s;opt.selected=s===o.order_status;status.append(opt)});
    const pay=el("select");["pending","paid","failed"].forEach(s=>{const opt=el("option",s);opt.value=s;opt.selected=s===o.payment_status;pay.append(opt)});
    const btn=el("button","Save order");btn.onclick=async()=>{try{await api("/api/admin/orders/update",{method:"POST",body:JSON.stringify({order_id:o.order_id,order_status:status.value,payment_status:pay.value})});alert("Order updated.");page("orders")}catch(err){alert(err.message)}};
    c.append(el("label","Order status"),status,el("label","Payment status"),pay,btn);panel.append(c);
   });
  }
 }catch(err){panel.textContent=err.message}
}
document.querySelectorAll("[data-page]").forEach(b=>b.onclick=()=>page(b.dataset.page));
document.getElementById("logout").onclick=async()=>{await fetch("/api/admin/logout",{method:"POST"});location.href="/admin/login"};
page("dashboard");
</script></body></html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      if (path === "/api/admin/login" && method === "POST") {
        return await loginAdmin(request, env);
      }

      if (path === "/api/admin/logout" && method === "POST") {
        return new Response(JSON.stringify({ success: true }), {
          headers: {
            "Content-Type": "application/json",
            "Set-Cookie": clearSessionCookie(),
            ...corsHeaders()
          }
        });
      }

      if (path === "/api/shop/products" && method === "GET") {
        const products = await getProducts(env, false);
        return json({ products: products.map(p => ({
          ...p,
          variants: p.variants.filter(v => v.is_active === 1)
        })) });
      }

      if (path === "/api/shop/orders" && method === "POST") {
        return await createOrder(request, env);
      }

      if (path === "/admin/login" || path === "/admin/login/") {
        if (await requireAdmin(request, env)) {
          return Response.redirect(new URL("/admin", request.url), 302);
        }
        return html(loginPage());
      }

      if (path === "/admin" || path === "/admin/") {
        if (!await requireAdmin(request, env)) {
          return Response.redirect(new URL("/admin/login", request.url), 302);
        }
        return html(adminPage());
      }

      if (path.startsWith("/api/admin/")) {
        if (!await requireAdmin(request, env)) {
          return json({ error: "Please log in again." }, 401);
        }

        if (path === "/api/admin/dashboard" && method === "GET") {
          return json(await getDashboard(env));
        }

        if (path === "/api/admin/products" && method === "GET") {
          return json({ products: await getProducts(env, true) });
        }

        if (path === "/api/admin/products" && method === "POST") {
          return await createProduct(request, env);
        }

        if (path === "/api/admin/products/update" && method === "POST") {
          return await updateProduct(request, env);
        }

        if (path === "/api/admin/products/status" && method === "POST") {
          return await setProductStatus(request, env);
        }

        if (path === "/api/admin/variants" && method === "POST") {
          return await addVariant(request, env);
        }

        if (path === "/api/admin/variants/status" && method === "POST") {
          return await setVariantStatus(request, env);
        }

        if (path === "/api/admin/inventory" && method === "POST") {
          return await addInventoryMovement(request, env);
        }

        if (path === "/api/admin/orders" && method === "GET") {
          return json({ orders: await getOrders(env) });
        }

        if (path === "/api/admin/orders/update" && method === "POST") {
          return await updateOrder(request, env);
        }

        return json({ error: "Admin API route not found." }, 404);
      }

      if (path === "/") {
        return html(shopPage());
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return new Response("Not found", { status: 404 });
    } catch (error) {
      return json({
        error: "Something went wrong. Please try again.",
        detail: env.ENVIRONMENT === "development" ? String(error) : undefined
      }, 500);
    }
  }
};
