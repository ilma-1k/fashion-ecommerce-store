
const encoder = new TextEncoder();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;
const MAX_ORDER_ITEMS = 30;
const MAX_ORDER_QUANTITY = 100;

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
    "raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(value));
  return base64url(new Uint8Array(signature));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

async function createSession(secret) {
  const payload = base64url(encoder.encode(JSON.stringify({
    exp: Date.now() + 8 * 60 * 60 * 1000
  })));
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
    if (!constantTimeEqual(signature, await sign(payload, secret))) return false;
    const data = JSON.parse(new TextDecoder().decode(fromBase64url(payload)));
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
    INSERT INTO admin_login_attempts (ip_address, attempts, window_started_at)
    VALUES (?, 1, ?)
    ON CONFLICT(ip_address) DO UPDATE SET
      attempts = CASE WHEN ? - window_started_at >= ? THEN 1 ELSE attempts + 1 END,
      window_started_at = CASE WHEN ? - window_started_at >= ? THEN ? ELSE window_started_at END
  `).bind(ip, now, now, LOCKOUT_DURATION, now, LOCKOUT_DURATION, now).run();
}

async function clearLoginAttempts(env, ip) {
  await env.DB.prepare(
    "DELETE FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).run();
}

// -------------------- HELPERS --------------------

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
}

function money(value) {
  return new Intl.NumberFormat("en-LK", {
    style: "currency",
    currency: "LKR",
    maximumFractionDigits: 0
  }).format(value || 0);
}

function pageHeaders() {
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store"
  };
}

const sharedStyles = `
:root{--ivory:#faf9f6;--beige:#e9dfd1;--black:#24221f;--muted:#858078;--border:#e9e5df}
*{box-sizing:border-box}
body{margin:0;background:var(--ivory);color:var(--black);font-family:Arial,sans-serif}
.layout{display:flex;min-height:100vh}
.sidebar{width:235px;background:var(--black);color:white;padding:28px 18px;flex-shrink:0}
.brand{font-size:20px;letter-spacing:2px}
.brand-sub{color:#c9bca9;font-size:10px;letter-spacing:3px}
.nav-title{color:#a9a39a;font-size:10px;margin:35px 12px 12px}
.nav a{display:block;color:#d8d4ce;text-decoration:none;padding:13px 12px;border-radius:7px;font-size:14px}
.nav a.active,.nav a:hover{background:#49443d;color:white}
.main{flex:1;min-width:0;padding:30px 4%}
.subtitle{color:var(--muted);font-size:14px}
.panel{background:white;border:1px solid var(--border);border-radius:10px;padding:22px;margin-top:25px}
input,select,textarea{width:100%;padding:11px;border:1px solid #d6c5ae;border-radius:6px;margin-top:7px;font:inherit}
label{display:block;font-size:13px;margin-bottom:15px}
textarea{min-height:75px;resize:vertical}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}
button{background:var(--black);color:white;border:0;border-radius:6px;padding:12px 17px;cursor:pointer}
button:disabled{opacity:.55;cursor:not-allowed}
.secondary{background:var(--beige);color:var(--black)}
table{width:100%;border-collapse:collapse;margin-top:15px}
th,td{text-align:left;padding:12px 8px;border-bottom:1px solid var(--border);font-size:13px}
th{color:var(--muted)}
.table-wrap{overflow-x:auto}
.logout-button{background:#49443d}
@media(max-width:700px){
.layout{display:block}.sidebar{width:100%;padding:20px}
.nav{display:flex;overflow-x:auto;gap:5px}.nav a{white-space:nowrap}
.grid{grid-template-columns:1fr}.main{padding:22px 15px}
}`;

function sidebar(active) {
  const links = [
    ["/admin", "Overview", "overview"],
    ["/admin/products", "Products", "products"],
    ["/admin/inventory", "Inventory", "inventory"],
    ["/admin/orders", "Orders", "orders"]
  ];

  return `
  <aside class="sidebar">
    <div class="brand">FASHION STORE</div>
    <div class="brand-sub">ADMINISTRATION</div>
    <div class="nav-title">MAIN MENU</div>
    <nav class="nav">
      ${links.map(([href, label, key]) =>
        `<a class="${active === key ? "active" : ""}" href="${href}">${label}</a>`
      ).join("")}
    </nav>
    <div class="nav-title">ACCOUNT</div>
    <form method="POST" action="/api/admin/logout">
      <button class="logout-button" type="submit">Logout</button>
    </form>
  </aside>`;
}

// -------------------- LOGIN --------------------

const loginPage = `
<!DOCTYPE html><html><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fashion Store Admin</title>
<style>
body{margin:0;background:#faf9f6;font-family:Arial;display:grid;place-items:center;min-height:100vh;color:#24221f}
.login-box{background:white;padding:35px;border-radius:12px;width:min(340px,85%);border:1px solid #e9e5df}
input{width:100%;padding:12px;border:1px solid #d6c5ae;border-radius:6px;box-sizing:border-box}
label{display:block;margin:20px 0 8px}
button{width:100%;margin-top:20px;padding:12px;background:#24221f;color:white;border:0;border-radius:6px}
</style></head><body>
<div class="login-box"><h1>FASHION STORE</h1><p>Administrator Login</p>
<form method="POST" action="/api/admin/login">
<label>Admin Password</label><input type="password" name="password" required maxlength="256">
<button type="submit">Login</button></form></div></body></html>`;

// -------------------- DASHBOARD --------------------

function dashboardPage(data) {
  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Fashion Store Dashboard</title><style>
  ${sharedStyles}
  .welcome{background:var(--beige);border-radius:12px;padding:27px;margin-bottom:28px}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px}
  .card{background:white;border:1px solid var(--border);border-radius:10px;padding:21px}
  .card-label{color:var(--muted);font-size:12px}
  .card-value{font-size:25px;font-weight:600;margin:17px 0}
  </style></head><body><div class="layout">
  ${sidebar("overview")}<main class="main">
  <h1>Dashboard Overview</h1>
  <section class="welcome"><h2>Welcome to your store.</h2>
  <p>Manage your products, stock and orders from one place.</p></section>
  <h2>Business Overview</h2><section class="cards">
  <div class="card"><div class="card-label">TOTAL PRODUCTS</div><div class="card-value">${data.products}</div></div>
  <div class="card"><div class="card-label">PRODUCT VARIANTS</div><div class="card-value">${data.variants}</div></div>
  <div class="card"><div class="card-label">TOTAL ORDERS</div><div class="card-value">${data.totalOrders}</div></div>
  <div class="card"><div class="card-label">PENDING ORDERS</div><div class="card-value">${data.pendingOrders}</div></div>
  <div class="card"><div class="card-label">COMPLETED ORDERS</div><div class="card-value">${data.completedOrders}</div></div>
  <div class="card"><div class="card-label">CANCELLED ORDERS</div><div class="card-value">${data.cancelledOrders}</div></div>
  <div class="card"><div class="card-label">ORDER VALUE (EXCL. CANCELLED)</div><div class="card-value">${money(data.orderValue)}</div></div>
  </section></main></div></body></html>`;
}

// -------------------- PRODUCTS ADMIN PAGE --------------------

function productsPage(products) {
  const rows = products.map(p => `
    <tr>
      <td>${escapeHtml(p.product_name)}</td>
      <td>${escapeHtml(p.category)}</td>
      <td>${escapeHtml(p.brand || "-")}</td>
      <td>${p.variant_count}</td>
      <td>${p.is_active ? "Active" : "Inactive"}</td>
      <td>
        <button type="button" class="secondary" onclick="editProduct(${p.product_id})">Edit</button>
        <button type="button" onclick="changeProductStatus(${p.product_id},${p.is_active ? 0 : 1})">
          ${p.is_active ? "Deactivate" : "Reactivate"}
        </button>
      </td>
    </tr>`).join("");

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Products | Fashion Store</title><style>
  ${sharedStyles}
  .variant{border:1px solid var(--border);border-radius:8px;padding:15px;margin:15px 0}
  .remove{background:#8b3434;padding:8px 12px}
  .edit-panel{display:none}
  </style></head><body><div class="layout">
  ${sidebar("products")}<main class="main">
  <h1>Products</h1>
  <p class="subtitle">Add and manage your clothing collection.</p>

  <section class="panel">
  <h2>Add a New Product</h2>
  <form id="productForm">
  <div class="grid">
  <label>Product Name *<input name="product_name" required maxlength="150"></label>
  <label>Category *<select name="category" required>

  ${sidebar("products")}<main class="main">
  <h1>Products</h1>
  <p class="subtitle">Add and manage your clothing collection.</p>

  <section class="panel">
  <h2>Add a New Product</h2>
  <form id="productForm">
  <div class="grid">
  <label>Product Name *<input name="product_name" required maxlength="150"></label>
  <label>Category *<select name="category" required>
  <option value="">Select category</option><option>Men</option>
  <option>Women</option><option>Kids</option>
  <option>Accessories</option><option>Other</option></select></label>
  <label>Brand<input name="brand" maxlength="100"></label>
  <label>Image URL<input name="image_url" type="url" maxlength="1000"></label>
  </div>
  <label>Description<textarea name="description" maxlength="2000"></textarea></label>
  <h2>Product Variants</h2>
  <div id="variants"></div>
  <button type="button" class="secondary" id="addVariant">+ Add Another Variant</button>
  <p><button type="submit" id="saveButton">Save Product</button></p>
  <div id="message" role="status"></div>
  </form></section>

  <section class="panel">
  <h2>Edit Product</h2>
  <div id="editPanel" class="edit-panel">
    <form id="editForm">
      <input type="hidden" name="product_id">
      <div class="grid">
        <label>Product Name *<input name="product_name" required maxlength="150"></label>
        <label>Category *<input name="category" required maxlength="100"></label>
        <label>Brand<input name="brand" maxlength="100"></label>
        <label>Image URL<input name="image_url" type="url" maxlength="1000"></label>
      </div>
      <label>Description<textarea name="description" maxlength="2000"></textarea></label>
      <h3>Variants</h3>
      <div id="editVariants"></div>
      <button type="button" class="secondary" id="addEditVariant">+ Add Another Variant</button>
      <p>
        <button type="submit" id="editSaveButton">Save Changes</button>
        <button type="button" class="secondary" onclick="closeEdit()">Close</button>
      </p>
      <div id="editMessage" role="status"></div>
    </form>
  </div>
  <p id="editInstructions">Select Edit beside a product to change its details.</p>
  </section>

  <section class="panel">
  <h2>Saved Products</h2>
  <div class="table-wrap"><table>
  <thead><tr>
    <th>Product</th><th>Category</th><th>Brand</th>
    <th>Variants</th><th>Status</th><th>Actions</th>
  </tr></thead>
  <tbody>${rows || '<tr><td colspan="6">No products added yet.</td></tr>'}</tbody>
  </table></div>
  </section>
  </main></div>

  <script>
  const container=document.getElementById("variants");
  const form=document.getElementById("productForm");
  const message=document.getElementById("message");

  function addVariant(){
    const box=document.createElement("div");
    box.className="variant";
    box.innerHTML='<h3>Variant</h3><div class="grid">'+
      '<label>Size *<input class="size" required maxlength="40"></label>'+
      '<label>Colour *<input class="colour" required maxlength="50"></label>'+
      '<label>Selling Price (LKR) *<input class="selling" type="number" min="1" required></label>'+
      '<label>Cost Price (LKR)<input class="cost" type="number" min="0"></label>'+
      '</div><button type="button" class="remove">Remove Variant</button>';

    box.querySelector(".remove").onclick=()=>{
      if(container.children.length>1)box.remove();
    };
    container.appendChild(box);
  }

  document.getElementById("addVariant").onclick=addVariant;
  addVariant();

  form.onsubmit=async e=>{
    e.preventDefault();
    const button=document.getElementById("saveButton");
    button.disabled=true;
    message.textContent="Saving...";

    const variants=[...container.children].map(b=>({
      size:b.querySelector(".size").value.trim(),
      colour:b.querySelector(".colour").value.trim(),
      selling_price_lkr:Number(b.querySelector(".selling").value),
      cost_price_lkr:b.querySelector(".cost").value===""?null:Number(b.querySelector(".cost").value)
    }));

    const data={
      product_name:form.elements.product_name.value.trim(),
      category:form.elements.category.value,
      brand:form.elements.brand.value.trim(),
      image_url:form.elements.image_url.value.trim(),
      description:form.elements.description.value.trim(),
      variants
    };

    try{
      const r=await fetch("/api/admin/products",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify(data)
      });
      const result=await r.json();
      if(!r.ok)throw new Error(result.error);
      message.textContent="Product saved successfully.";
      setTimeout(()=>location.reload(),1000);
    }catch(err){
      message.textContent=err.message||"Unable to save product.";
    }finally{
      button.disabled=false;
    }
  };

  const editPanel=document.getElementById("editPanel");
  const editForm=document.getElementById("editForm");
  const editVariants=document.getElementById("editVariants");

  function addEditVariant(v={}){
    const box=document.createElement("div");
    box.className="variant";
    box.dataset.variantId=v.variant_id||"";

    box.innerHTML=
      '<h3>Variant <span class="variantSku"></span></h3>'+
      '<div class="grid">'+
      '<label>Size *<input class="size" required maxlength="40"></label>'+
      '<label>Colour *<input class="colour" required maxlength="50"></label>'+
      '<label>Selling Price (LKR) *<input class="selling" type="number" min="1" required></label>'+
      '<label>Cost Price (LKR)<input class="cost" type="number" min="0"></label>'+
      '</div>'+
      '<label><input class="active" type="checkbox" style="width:auto"> Active variant</label>'+
      '<button type="button" class="remove">Deactivate variant</button>';

    box.querySelector(".size").value=v.size||"";
    box.querySelector(".colour").value=v.colour||"";
    box.querySelector(".selling").value=v.selling_price_lkr||"";
    box.querySelector(".cost").value=v.cost_price_lkr??"";
    box.querySelector(".active").checked=v.is_active===undefined?true:!!v.is_active;
    box.querySelector(".variantSku").textContent=v.sku||"New variant";

    box.querySelector(".remove").onclick=()=>{
      if(!confirm("Deactivate this variant? Its inventory and order history will be retained."))return;
      box.querySelector(".active").checked=false;
    };

    editVariants.appendChild(box);
  }

  document.getElementById("addEditVariant").onclick=()=>addEditVariant();

  async function editProduct(id){
    editPanel.style.display="block";
    document.getElementById("editInstructions").style.display="none";
    document.getElementById("editMessage").textContent="Loading product...";
    editVariants.innerHTML="";

    try{
      const r=await fetch("/api/admin/products/details?id="+id);
      const data=await r.json();
      if(!r.ok)throw new Error(data.error||"Unable to load product.");

      editForm.elements.product_id.value=data.product.product_id;
      editForm.elements.product_name.value=data.product.product_name;
      editForm.elements.category.value=data.product.category;
      editForm.elements.brand.value=data.product.brand||"";
      editForm.elements.image_url.value=data.product.image_url||"";
      editForm.elements.description.value=data.product.description||"";

      data.variants.forEach(v=>addEditVariant(v));
      document.getElementById("editMessage").textContent="";
      editPanel.scrollIntoView({behavior:"smooth"});
    }catch(err){
      document.getElementById("editMessage").textContent=err.message;
    }
  }

  function closeEdit(){
    editPanel.style.display="none";
    document.getElementById("editInstructions").style.display="block";
  }

  editForm.onsubmit=async e=>{
    e.preventDefault();
    const button=document.getElementById("editSaveButton");
    const msg=document.getElementById("editMessage");
    button.disabled=true;
    msg.textContent="Saving changes...";

    const variants=[...editVariants.children].map(b=>({
      variant_id:b.dataset.variantId?Number(b.dataset.variantId):null,
      size:b.querySelector(".size").value.trim(),
      colour:b.querySelector(".colour").value.trim(),
      selling_price_lkr:Number(b.querySelector(".selling").value),
      cost_price_lkr:b.querySelector(".cost").value===""?null:Number(b.querySelector(".cost").value),
      is_active:b.querySelector(".active").checked
    }));

    const data={
      product_id:Number(editForm.elements.product_id.value),
      product_name:editForm.elements.product_name.value.trim(),
      category:editForm.elements.category.value.trim(),
      brand:editForm.elements.brand.value.trim(),
      image_url:editForm.elements.image_url.value.trim(),
      description:editForm.elements.description.value.trim(),
      variants
    };

    try{
      const r=await fetch("/api/admin/products/update",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify(data)
      });
      const result=await r.json();
      if(!r.ok)throw new Error(result.error||"Unable to update product.");
      msg.textContent="Product updated successfully.";
      setTimeout(()=>location.reload(),1000);
    }catch(err){
      msg.textContent=err.message;
    }finally{
      button.disabled=false;
    }
  };

  async function changeProductStatus(id,status){
    const action=status?"reactivate":"deactivate";
    if(!confirm("Are you sure you want to "+action+" this product?"))return;

    try{
      const r=await fetch("/api/admin/products/status",{
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({product_id:id,is_active:status})
      });
      const result=await r.json();
      if(!r.ok)throw new Error(result.error||"Unable to update product status.");
      location.reload();
    }catch(err){
      alert(err.message);

    }
  }
  </script></body></html>`;
}

// -------------------- INVENTORY ADMIN PAGE --------------------

function inventoryPage(variants, history) {
  const options = variants.map(v => `
    <option value="${v.variant_id}">${escapeHtml(v.product_name)} — ${escapeHtml(v.size || "-")} / ${escapeHtml(v.colour || "-")} (${escapeHtml(v.sku)})</option>`).join("");

  const rows = variants.map(v => `
    <tr><td>${escapeHtml(v.product_name)}</td><td>${escapeHtml(v.sku)}</td>
    <td>${escapeHtml(v.size || "-")}</td><td>${escapeHtml(v.colour || "-")}</td>
    <td>${v.good_stock}</td><td>${v.damaged_stock}</td><td>${money(v.selling_price_lkr)}</td></tr>`).join("");

  const historyRows = history.map(h => `
    <tr><td>${escapeHtml(h.product_name)}</td><td>${escapeHtml(h.sku)}</td>
    <td>${escapeHtml(h.movement_type.replaceAll("_", " "))}</td>
    <td>${h.good_change > 0 ? "+" : ""}${h.good_change}</td>
    <td>${h.damaged_change > 0 ? "+" : ""}${h.damaged_change}</td>
    <td>${escapeHtml(h.reference_note || "-")}</td><td>${escapeHtml(h.created_at)}</td></tr>`).join("");

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Inventory | Fashion Store</title><style>
  ${sharedStyles}
  .summary{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
  .summary-card{background:white;border:1px solid var(--border);padding:18px;border-radius:9px}
  .summary-value{font-size:25px;font-weight:bold;margin-top:12px}
  @media(max-width:700px){.summary{grid-template-columns:1fr}}
  </style></head><body><div class="layout">
  ${sidebar("inventory")}<main class="main"><h1>Inventory Management</h1>
  <p class="subtitle">Track available stock and damaged items.</p>
  <section class="summary">
  <div class="summary-card">TOTAL GOOD STOCK<div class="summary-value">${variants.reduce((s,v)=>s+v.good_stock,0)}</div></div>
  <div class="summary-card">TOTAL DAMAGED STOCK<div class="summary-value">${variants.reduce((s,v)=>s+v.damaged_stock,0)}</div></div>
  <div class="summary-card">PRODUCT VARIANTS<div class="summary-value">${variants.length}</div></div>
  </section>
  <section class="panel"><h2>Record a Stock Movement</h2>
  <form id="movementForm"><label>Product variant *<select name="variant_id" required>
  <option value="">Select a product variant</option>${options}</select></label>
  <div class="grid"><label>Movement type *<select name="movement_type" required>
  <option value="">Select movement</option><option value="opening_stock">Initial stock entry</option>
  <option value="stock_received">New stock received</option><option value="mark_damaged">Move good stock to damaged</option>
  <option value="damaged_writeoff">Remove damaged stock</option><option value="sale">Record a sale</option>
  </select></label><label>Quantity *<input name="quantity" type="number" min="1" required></label></div>
  <label>Note<input name="reference_note" maxlength="250"></label>
  <button id="movementButton">Save Stock Movement</button><p id="movementMessage"></p>
  </form></section>
  <section class="panel"><h2>Current Stock</h2><div class="table-wrap"><table>
  <thead><tr><th>Product</th><th>SKU</th><th>Size</th><th>Colour</th><th>Good</th><th>Damaged</th><th>Price</th></tr></thead>
  <tbody>${rows || '<tr><td colspan="7">No product variants yet. Add products first.</td></tr>'}</tbody></table></div></section>
  <section class="panel"><h2>Stock Movement History</h2><div class="table-wrap"><table>
  <thead><tr><th>Product</th><th>SKU</th><th>Movement</th><th>Good change</th><th>Damaged change</th><th>Note</th><th>Date</th></tr></thead>
  <tbody>${historyRows || '<tr><td colspan="7">No stock movements recorded yet.</td></tr>'}</tbody></table></div></section>
  </main></div>
  <script>
  const form=document.getElementById("movementForm");
  form.onsubmit=async e=>{
    e.preventDefault();const b=document.getElementById("movementButton");
    const msg=document.getElementById("movementMessage");b.disabled=true;msg.textContent="Saving...";
    try{
      const r=await fetch("/api/admin/inventory/movements",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({variant_id:Number(form.elements.variant_id.value),movement_type:form.elements.movement_type.value,
      quantity:Number(form.elements.quantity.value),reference_note:form.elements.reference_note.value.trim()})});
      const result=await r.json();if(!r.ok)throw new Error(result.error);
      msg.textContent="Stock updated successfully.";setTimeout(()=>location.reload(),900);
    }catch(err){msg.textContent=err.message||"Unable to update stock.";}
    finally{b.disabled=false;}
  };
  </script></body></html>`;
}

// -------------------- ADMIN ORDERS PAGE --------------------

function ordersPage(orders, items) {
  const itemsByOrder = new Map();

  for (const item of items) {
    if (!itemsByOrder.has(item.order_id)) itemsByOrder.set(item.order_id, []);
    itemsByOrder.get(item.order_id).push(item);
  }

  const rows = orders.map(o => {
    const orderItems = itemsByOrder.get(o.order_id) || [];
    const itemRows = orderItems.map(item => `
      <tr>
        <td>${escapeHtml(item.product_name)}</td>
        <td>${escapeHtml(item.sku)}</td>
        <td>${escapeHtml(item.size || "-")}</td>
        <td>${escapeHtml(item.colour || "-")}</td>
        <td>${item.quantity}</td>
        <td>${money(item.unit_price_lkr)}</td>
        <td>${money(item.line_total_lkr)}</td>
      </tr>`).join("");

    return `
      <tr>
        <td>#${o.order_id}</td>
        <td>${escapeHtml(o.customer_name)}</td>
        <td>${escapeHtml(o.phone)}</td>
        <td>${escapeHtml(o.payment_method === "bank_transfer" ? "Bank transfer" : "Cash on delivery")}</td>
        <td>${escapeHtml(o.payment_status)}</td>
        <td>${escapeHtml(o.order_status)}</td>
        <td>${money(o.total_lkr)}</td>
        <td>${escapeHtml(o.created_at)}</td>
        <td><button type="button" class="secondary" onclick="toggleDetails(${o.order_id})">View details</button></td>
      </tr>
      <tr id="details-${o.order_id}" style="display:none">
        <td colspan="9">
          <div class="order-details">
            <h3>Order #${o.order_id} details</h3>
            <p><strong>Customer:</strong> ${escapeHtml(o.customer_name)}</p>
            <p><strong>Phone:</strong> ${escapeHtml(o.phone)}</p>
            <p><strong>Delivery address:</strong> ${escapeHtml(o.delivery_address)}</p>
            <p><strong>Subtotal:</strong> ${money(o.subtotal_lkr)}</p>
            <p><strong>Delivery fee:</strong> ${money(o.delivery_fee_lkr)}</p>
            <p><strong>Total:</strong> ${money(o.total_lkr)}</p>
            <h4>Purchased items</h4>
            <div class="table-wrap"><table>
              <thead><tr><th>Product</th><th>SKU</th><th>Size</th><th>Colour</th><th>Quantity</th><th>Unit price</th><th>Line total</th></tr></thead>
              <tbody>${itemRows || '<tr><td colspan="7">No order items found.</td></tr>'}</tbody>
            </table></div>
            <h4>Update order</h4>
            <div class="grid">
              <label>Order status<select id="order-status-${o.order_id}">
                ${["pending","confirmed","processing","shipped","delivered","cancelled"].map(status =>
                  `<option value="${status}" ${o.order_status === status ? "selected" : ""}>${status.charAt(0).toUpperCase() + status.slice(1)}</option>`
                ).join("")}
              </select></label>
              <label>Payment status<select id="payment-status-${o.order_id}">
                ${["pending","paid","failed","refunded"].map(status =>
                  `<option value="${status}" ${o.payment_status === status ? "selected" : ""}>${status.charAt(0).toUpperCase() + status.slice(1)}</option>`
                ).join("")}
              </select></label>
            </div>
            <button type="button" onclick="updateOrder(${o.order_id})">Save changes</button>
            <p id="order-message-${o.order_id}" role="status"></p>
          </div>
        </td>
      </tr>`;
  }).join("");

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Orders | Fashion Store</title><style>
  ${sharedStyles}
  .order-details{padding:20px;background:#faf9f6;border-radius:8px}
  .order-details h3{margin-top:0}
  .order-details h4{margin-top:25px}
  .order-details p{font-size:14px;line-height:1.5}
  .order-details button{margin-top:8px}
  </style></head><body><div class="layout">
  ${sidebar("orders")}<main class="main">
  <h1>Customer Orders</h1>
  <p class="subtitle">View customer details, purchased items and manage order progress.</p>
  <section class="panel"><div class="table-wrap"><table>
  <thead><tr><th>Order</th><th>Customer</th><th>Phone</th><th>Payment method</th>
  <th>Payment status</th><th>Order status</th><th>Total</th><th>Date</th><th>Details</th></tr></thead>
  <tbody>${rows || '<tr><td colspan="9">No orders received yet.</td></tr>'}</tbody>
  </table></div></section></main></div>
  <script>
  function toggleDetails(id){
    const row=document.getElementById("details-"+id);
    row.style.display=row.style.display==="none"?"table-row":"none";
  }

  async function updateOrder(id){
    const button=event.target;
    const message=document.getElementById("order-message-"+id);
    const orderStatus=document.getElementById("order-status-"+id).value;
    const paymentStatus=document.getElementById("payment-status-"+id).value;

    if(orderStatus==="cancelled" && !confirm("Cancel this order and restore its sold stock?"))return;

    button.disabled=true;
    message.textContent="Updating order...";

    try{
      const response=await fetch("/api/admin/orders/update",{
        method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({order_id:id,order_status:orderStatus,payment_status:paymentStatus})
      });
      const result=await response.json();
      if(!response.ok)throw new Error(result.error||"Unable to update order.");
      message.textContent=result.message||"Order updated successfully.";
      setTimeout(()=>location.reload(),1000);
    }catch(error){
      message.textContent=error.message||"Unable to update order.";
    }finally{
      button.disabled=false;
    }
  }
  </script></body></html>`;
}

// -------------------- CUSTOMER STOREFRONT --------------------


const shopPage = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FASHION STORE | Online Shopping</title>
<style>
:root{--ivory:#faf9f6;--beige:#e9dfd1;--black:#24221f;--muted:#858078;--border:#e9e5df}
*{box-sizing:border-box}
body{margin:0;background:var(--ivory);color:var(--black);font-family:Arial,sans-serif}
header{background:white;border-bottom:1px solid var(--border);padding:20px 5%;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:5}
.logo{font-size:21px;letter-spacing:3px;font-weight:bold}
header a{color:var(--black);text-decoration:none}
.hero{padding:65px 7%;background:var(--beige)}
.hero h1{font-size:clamp(32px,5vw,54px);margin:0 0 12px}
.hero p{color:#665f55;line-height:1.6}
main{padding:35px 5%}
.products{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:22px}
.product{background:white;border:1px solid var(--border);border-radius:10px;overflow:hidden}
.product img{width:100%;height:290px;object-fit:cover;background:#eee}
.no-image{height:290px;display:grid;place-items:center;background:#eee;color:#777}
.product-info{padding:17px}
.product-info h3{margin:0 0 8px}
.price{font-weight:bold;margin:12px 0}
.product select,.product input{width:100%;padding:10px;margin:6px 0 12px;border:1px solid #d6c5ae;border-radius:5px}
button{background:var(--black);color:white;border:0;border-radius:5px;padding:12px 16px;cursor:pointer}
button:disabled{opacity:.5}
.cart{background:white;border:1px solid var(--border);border-radius:10px;padding:22px;margin-top:35px}
.cart-row{display:flex;justify-content:space-between;gap:15px;padding:12px 0;border-bottom:1px solid var(--border)}
.cart-row button{padding:5px 10px;background:#8b3434}
.checkout{margin-top:25px;padding-top:20px;border-top:1px solid var(--border)}
.checkout label{display:block;font-size:13px;margin:12px 0}
.checkout input,.checkout textarea{width:100%;padding:11px;border:1px solid #d6c5ae;border-radius:5px;margin-top:6px}
.checkout textarea{min-height:80px}
.payment-option{display:flex;gap:10px;align-items:center}
.payment-option input{width:auto}
.bank-details{display:none;background:#faf9f6;border:1px solid #d6c5ae;border-radius:8px;padding:18px;margin:15px 0;line-height:1.7}
.bank-details h3{margin-top:0}
.bank-row{padding:7px 0;border-bottom:1px solid var(--border)}
.bank-row:last-of-type{border-bottom:0}
.bank-row strong{display:inline-block;min-width:145px}
.bank-note{font-size:13px;color:#665f55;margin-top:12px}
#message{margin-top:15px;line-height:1.5}
footer{padding:30px;text-align:center;color:var(--muted)}
@media(max-width:850px){.products{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.products{grid-template-columns:1fr}.product img,.no-image{height:250px}.bank-row strong{display:block}}
</style></head><body>
<header><a href="/shop" class="logo">FASHION STORE</a><a href="#cart">MY CART 🛍</a></header>
<section class="hero"><h1>Find your style.</h1>
<p>Discover your next favourite pieces in our clothing collection.</p></section>
<main><h2>Our Collection</h2><p id="loading">Loading products...</p>
<div class="products" id="products"></div>

<label class="payment-option"><input type="radio" name="payment_method" value="cod" checked> Cash on Delivery</label>
<label class="payment-option"><input type="radio" name="payment_method" value="bank_transfer"> Bank Transfer</label>

<div id="bankDetails" class="bank-details">
<h3>Bank Transfer Details</h3>
<p>Please transfer the order amount to the following bank account:</p>
<div class="bank-row"><strong>Bank:</strong> Bank of Ceylon</div>
<div class="bank-row"><strong>Account holder:</strong> A M F ILMAA</div>
<div class="bank-row"><strong>Account number:</strong> 0081245262</div>
<div class="bank-row"><strong>Branch:</strong> Galle</div>
<p class="bank-note">
Please use your order number as the bank transfer reference.
Your order will remain pending until the store verifies your payment.
</p>
</div>

<button id="placeOrder" type="submit">Place Order</button>
<div id="message" role="status"></div>
</form></div></section></main>
<footer>FASHION STORE · Thank you for shopping with us.</footer>
<script>
let products=[];
let cart=JSON.parse(localStorage.getItem("fashion_cart")||"{}");
const productArea=document.getElementById("products");
const cartArea=document.getElementById("cartItems");
const totalArea=document.getElementById("cartTotal");
const message=document.getElementById("message");
const bankDetails=document.getElementById("bankDetails");
const checkoutForm=document.getElementById("checkoutForm");

function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function money(v){return "LKR "+Number(v||0).toLocaleString("en-LK");}
function saveCart(){localStorage.setItem("fashion_cart",JSON.stringify(cart));}

function showOrderConfirmation(order){
  const items=Array.isArray(order.items)?order.items:[];
  const itemRows=items.map(item=>
    '<tr><td><strong>'+esc(item.product_name)+'</strong><br><small>'+esc(item.size||"-")+' / '+esc(item.colour||"-")+'</small></td>'+
    '<td>'+Number(item.quantity)+'</td><td>'+money(item.unit_price_lkr)+'</td><td>'+money(item.line_total_lkr)+'</td></tr>'
  ).join("");
  const bank=order.payment_method==="bank_transfer";
  const paymentInstructions=bank
    ? '<section class="info"><h2>Bank transfer instructions</h2><p>Please transfer <strong>'+money(order.total_lkr)+'</strong> to:</p>'+
      '<p><strong>Bank:</strong> Bank of Ceylon<br><strong>Account holder:</strong> A M F ILMAA<br>'+
      '<strong>Account number:</strong> 0081245262<br><strong>Branch:</strong> Galle</p>'+
      '<p>Use order #'+esc(order.order_id)+' as your transfer reference. Your order will remain pending until the store verifies the payment.</p></section>'
    : '<section class="info"><h2>Cash on delivery</h2><p>Please pay <strong>'+money(order.total_lkr)+'</strong> when your order is delivered.</p></section>';

  document.title="Order #"+order.order_id+" | FASHION STORE";
  document.body.innerHTML=[
    '<style>',
    '*{box-sizing:border-box}body{margin:0;background:#faf9f6;color:#24221f;font-family:Arial,sans-serif}',
    '.confirm-wrap{max-width:850px;margin:45px auto;padding:0 18px}.brand{text-align:center;letter-spacing:3px;font-weight:bold;font-size:22px}',
    '.success{text-align:center;background:#e9dfd1;padding:30px 20px;border-radius:12px;margin:25px 0}',
    '.success h1{margin:0 0 10px}.panel{background:white;border:1px solid #e9e5df;border-radius:10px;padding:22px;margin:18px 0}',
    '.details{display:grid;grid-template-columns:1fr 1fr;gap:18px}.details p{line-height:1.6;margin:6px 0}',
    'table{width:100%;border-collapse:collapse;margin-top:15px}th,td{text-align:left;padding:12px 8px;border-bottom:1px solid #e9e5df;font-size:14px}',
    '.totals{max-width:360px;margin:18px 0 0 auto}.total-row{display:flex;justify-content:space-between;padding:7px 0}.grand{font-size:19px;font-weight:bold;border-top:1px solid #d6c5ae;margin-top:8px;padding-top:13px}',
    '.info{background:#faf9f6;border:1px solid #d6c5ae;border-radius:8px;padding:18px;margin-top:18px;line-height:1.7}',
    '.actions{display:flex;gap:12px;justify-content:center;flex-wrap:wrap;margin:25px 0}button{border:0;border-radius:6px;padding:13px 20px;background:#24221f;color:white;cursor:pointer;font-size:14px}.secondary{background:#e9dfd1;color:#24221f}',
    '@media(max-width:600px){.details{grid-template-columns:1fr}th,td{font-size:12px;padding:9px 5px}}',
    '@media print{body{background:white}.confirm-wrap{margin:0 auto}.actions{display:none}.panel{break-inside:avoid}}',
    '</style>',
    '<main class="confirm-wrap">',
    '<div class="brand">FASHION STORE</div>',
    '<section class="success"><h1>Thank you for your order!</h1><p>Your order has been placed successfully.</p><strong>Order number: #'+esc(order.order_id)+'</strong></section>',
    '<section class="panel"><h2>Order details</h2><div class="details">',
    '<div><strong>Customer</strong><p>'+esc(order.customer_name)+'</p><strong>Phone</strong><p>'+esc(order.phone)+'</p></div>',
    '<div><strong>Delivery address</strong><p>'+esc(order.delivery_address)+'</p><strong>Order status</strong><p>'+esc(order.order_status||"pending")+'</p></div>',
    '</div></section>',
    '<section class="panel"><h2>Items ordered</h2><div style="overflow-x:auto"><table><thead><tr><th>Product</th><th>Qty</th><th>Unit price</th><th>Line total</th></tr></thead><tbody>',
    itemRows,
    '</tbody></table></div>',
    '<div class="totals"><div class="total-row"><span>Subtotal</span><strong>'+money(order.subtotal_lkr)+'</strong></div>',
    '<div class="total-row"><span>Delivery fee</span><strong>'+money(order.delivery_fee_lkr)+'</strong></div>',
    '<div class="total-row grand"><span>Total</span><strong>'+money(order.total_lkr)+'</strong></div></div></section>',
    '<section class="panel"><h2>Payment information</h2><p><strong>Method:</strong> '+(bank?"Bank transfer":"Cash on delivery")+'</p>',
    '<p><strong>Payment status:</strong> '+esc(order.payment_status||"pending")+'</p>',
    paymentInstructions,
    '</section>',
    '<div class="actions"><button type="button" onclick="window.print()">Print Order</button><button type="button" class="secondary" onclick="window.location.href=\'/shop\'">Continue Shopping</button></div>',
    '<p style="text-align:center;color:#858078">FASHION STORE · Thank you for shopping with us.</p>',
    '</main>'
  ].join("");
}

function updatePaymentDetails(){
  const selected=checkoutForm.elements.payment_method.value;
  bankDetails.style.display=selected==="bank_transfer"?"block":"none";
}

checkoutForm.querySelectorAll('input[name="payment_method"]').forEach(input=>{
  input.addEventListener("change",updatePaymentDetails);
});

function drawProducts(){
  document.getElementById("loading").style.display="none";
  if(!products.length){productArea.innerHTML="<p>Our collection is being prepared. Please check again soon.</p>";return;}
  productArea.innerHTML=products.map(p=>{
    const available=p.variants.filter(v=>v.good_stock>0);
    const image=p.image_url?
      '<img src="'+esc(p.image_url)+'" alt="'+esc(p.product_name)+'" loading="lazy">':
      '<div class="no-image">FASHION STORE</div>';
    const options=available.map(v=>'<option value="'+v.variant_id+'">'+esc(v.size)+' / '+esc(v.colour)+' — '+money(v.selling_price_lkr)+' ('+v.good_stock+' available)</option>').join("");
    return '<article class="product">'+image+'<div class="product-info"><h3>'+esc(p.product_name)+'</h3>'+
      '<p>'+esc(p.description||"")+'</p><p>'+esc(p.category)+'</p>'+
      (available.length?
      '<select id="variant-'+p.product_id+'">'+options+'</select><button type="button" onclick="addToCart('+p.product_id+')">Add to Cart</button>':
      '<p>Currently out of stock</p>')+'</div></article>';
  }).join("");
}

function addToCart(productId){
  const select=document.getElementById("variant-"+productId);
  if(!select)return;
  const id=select.value;
  const product=products.find(p=>p.product_id===productId);
  const variant=product.variants.find(v=>v.variant_id===Number(id));
  if(!variant)return;
  const existing=cart[id]?cart[id].quantity:0;
  if(existing>=variant.good_stock){alert("You cannot add more than the available stock.");return;}
  cart[id]={variant_id:variant.variant_id,quantity:existing+1};
  saveCart();drawCart();
}

function drawCart(){
  const entries=Object.values(cart);
  if(!entries.length){cartArea.textContent="Your cart is empty.";totalArea.textContent="Total: LKR 0";return;}
  let total=0;
  cartArea.innerHTML=entries.map(item=>{
    let v=null,p=null;
    for(const product of products){
      const found=product.variants.find(x=>x.variant_id===item.variant_id);
      if(found){v=found;p=product;break;}
    }
    if(!v)return "";
    const line=v.selling_price_lkr*item.quantity;total+=line;
    return '<div class="cart-row"><div><strong>'+esc(p.product_name)+'</strong><br>'+
      esc(v.size)+' / '+esc(v.colour)+' · '+money(v.selling_price_lkr)+' × '+item.quantity+
      '</div><div><strong>'+money(line)+'</strong><br><button type="button" onclick="removeItem('+v.variant_id+')">Remove</button></div></div>';
  }).join("");
  totalArea.textContent="Total: "+money(total);
}

function removeItem(id){delete cart[id];saveCart();drawCart();}

async function loadProducts(){
  try{
    const r=await fetch("/api/shop/products");
    if(!r.ok)throw new Error("Could not load products.");
    products=await r.json();drawProducts();drawCart();
  }catch(e){document.getElementById("loading").textContent=e.message;}
}

checkoutForm.onsubmit=async e=>{
  e.preventDefault();
  if(!Object.keys(cart).length){message.textContent="Your cart is empty.";return;}
  const button=document.getElementById("placeOrder");
  button.disabled=true;message.textContent="Placing your order...";
  const form=e.target;
  const paymentMethod=form.elements.payment_method.value;
  const data={
    customer_name:form.elements.customer_name.value.trim(),
    phone:form.elements.phone.value.trim(),
    delivery_address:form.elements.delivery_address.value.trim(),
    payment_method:paymentMethod,
    items:Object.values(cart)
  };
  try{
    const r=await fetch("/api/shop/checkout",{
      method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)
    });
    const result=await r.json();
    if(!r.ok)throw new Error(result.error||"Unable to place your order.");

    cart={};saveCart();
    showOrderConfirmation(result);
  }catch(err){
    message.textContent=err.message;
  }finally{
    button.disabled=false;
  }
};

updatePaymentDetails();
loadProducts();
</script></body></html>`;


// -------------------- VALIDATION --------------------

function validateProduct(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return "Invalid product information.";
  if (typeof data.product_name !== "string" || !data.product_name.trim() || data.product_name.length > 150) return "Enter a valid product name.";
  if (typeof data.category !== "string" || !data.category.trim() || data.category.length > 100) return "Select a valid category.";
  if (typeof data.brand !== "string" || data.brand.length > 100) return "Brand must be 100 characters or fewer.";
  if (typeof data.description !== "string" || data.description.length > 2000) return "Description must be 2000 characters or fewer.";
  if (typeof data.image_url !== "string" || data.image_url.length > 1000) return "Invalid image URL.";

  if (data.image_url) {
    try {
      if (new URL(data.image_url).protocol !== "https:") return "Image URLs must use HTTPS.";
    } catch {
      return "Enter a valid image URL.";
    }
  }

  if (!Array.isArray(data.variants) || data.variants.length < 1 || data.variants.length > 50) {
    return "Add between 1 and 50 product variants.";
  }

  const combinations = new Set();

  for (const v of data.variants) {
    if (!v || typeof v.size !== "string" || !v.size.trim() || v.size.length > 40) return "Every variant needs a valid size.";
    if (typeof v.colour !== "string" || !v.colour.trim() || v.colour.length > 50) return "Every variant needs a valid colour.";
    if (!Number.isSafeInteger(v.selling_price_lkr) || v.selling_price_lkr <= 0) return "Selling prices must be positive whole numbers.";
    if (v.cost_price_lkr !== null && (!Number.isSafeInteger(v.cost_price_lkr) || v.cost_price_lkr < 0)) return "Cost prices must be zero or positive whole numbers.";

    const key = v.size.trim().toLowerCase() + "|" + v.colour.trim().toLowerCase();
    if (combinations.has(key)) return "Duplicate size and colour combination.";
    combinations.add(key);
  }

  return null;
}

function calculateMovement(type, quantity) {
  switch (type) {
    case "opening_stock":
    case "stock_received": return { good: quantity, damaged: 0 };
    case "mark_damaged": return { good: -quantity, damaged: quantity };
    case "damaged_writeoff": return { good: 0, damaged: -quantity };
    case "sale": return { good: -quantity, damaged: 0 };
    default: return null;
  }
}

            COALESCE((
              SELECT SUM(m.good_change)
              FROM inventory_movements m
              WHERE m.variant_id = v.variant_id
            ), 0) AS good_stock
          FROM products p
          JOIN product_variants v ON v.product_id = p.product_id
          WHERE p.is_active = 1 AND v.is_active = 1
          ORDER BY p.product_id DESC, v.variant_id
        `).all();

        const grouped = new Map();

        for (const row of result.results) {
          if (!grouped.has(row.product_id)) {
            grouped.set(row.product_id, {
              product_id: row.product_id,
              product_name: row.product_name,
              description: row.description,
              category: row.category,
              image_url: row.image_url,
              variants: []
            });
          }

          grouped.get(row.product_id).variants.push({
            variant_id: row.variant_id,
            sku: row.sku,
            size: row.size,
            colour: row.colour,
            selling_price_lkr: row.selling_price_lkr,
            good_stock: row.good_stock
          });
        }

        return Response.json([...grouped.values()], {
          headers: { "Cache-Control": "no-store" }
        });
      } catch (error) {
        console.error("Shop products error:", error);
        return Response.json({ error: "Unable to load products." }, { status: 500 });
      }
    }

    // Public checkout
    if (path === "/api/shop/checkout" && request.method === "POST") {
      if (!isSameOrigin(request, url)) {
        return Response.json({ error: "Invalid request origin." }, { status: 403 });
      }

      let data;
      try {
        data = await request.json();
      } catch {
        return Response.json({ error: "Invalid checkout information." }, { status: 400 });
      }

      if (!data || typeof data !== "object" || Array.isArray(data)) {
        return Response.json({ error: "Invalid checkout information." }, { status: 400 });
      }

      if (typeof data.customer_name !== "string" || data.customer_name.trim().length < 2 || data.customer_name.length > 120) {
        return Response.json({ error: "Enter your full name." }, { status: 400 });
      }
      if (typeof data.phone !== "string" || data.phone.trim().length < 7 || data.phone.length > 30) {
        return Response.json({ error: "Enter a valid phone number." }, { status: 400 });
      }
      if (typeof data.delivery_address !== "string" || data.delivery_address.trim().length < 5 || data.delivery_address.length > 1000) {
        return Response.json({ error: "Enter your delivery address." }, { status: 400 });
      }
      if (!["cod", "bank_transfer"].includes(data.payment_method)) {
        return Response.json({ error: "Select a valid payment method." }, { status: 400 });
      }
      if (!Array.isArray(data.items) || data.items.length < 1 || data.items.length > MAX_ORDER_ITEMS) {
        return Response.json({ error: "Your cart is empty or contains too many items." }, { status: 400 });
      }

      const quantities = new Map();

      for (const item of data.items) {
        if (!item || !Number.isSafeInteger(item.variant_id) || item.variant_id <= 0 ||
            !Number.isSafeInteger(item.quantity) || item.quantity <= 0 || item.quantity > MAX_ORDER_QUANTITY) {
          return Response.json({ error: "Invalid product or quantity in your cart." }, { status: 400 });
        }
        quantities.set(item.variant_id, (quantities.get(item.variant_id) || 0) + item.quantity);
      }

      if (quantities.size > MAX_ORDER_ITEMS) {
        return Response.json({ error: "Your cart contains too many different items." }, { status: 400 });
      }

      try {
        const orderLines = [];
        let subtotal = 0;

        for (const [variantId, quantity] of quantities) {
          const variant = await env.DB.prepare(`
            SELECT v.variant_id, v.sku, v.size, v.colour, v.selling_price_lkr,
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

          if (!variant) {
            return Response.json({ error: "One of the products in your cart is no longer available." }, { status: 400 });
          }

          if (variant.good_stock < quantity) {
            return Response.json({
              error: `Not enough stock for ${variant.product_name} (${variant.size} / ${variant.colour}). Available: ${variant.good_stock}.`
            }, { status: 409 });
          }

          const lineTotal = variant.selling_price_lkr * quantity;
          subtotal += lineTotal;
          orderLines.push({ ...variant, quantity, line_total: lineTotal });
        }

        if (!Number.isSafeInteger(subtotal) || subtotal <= 0) {
          return Response.json({ error: "Invalid order total." }, { status: 400 });
        }

        // Configure delivery fee before public launch.
        const deliveryFee = 0;
        const total = subtotal + deliveryFee;

        const orderResult = await env.DB.prepare(`
          INSERT INTO orders
            (customer_name, phone, delivery_address, payment_method,
             payment_status, order_status, subtotal_lkr, delivery_fee_lkr, total_lkr)
          VALUES (?, ?, ?, ?, 'pending', 'pending', ?, ?, ?)
        `).bind(
          data.customer_name.trim(),
          data.phone.trim(),
          data.delivery_address.trim(),
          data.payment_method,
          subtotal,
          deliveryFee,
          total
        ).run();

        const orderId = orderResult.meta.last_row_id;
        if (!orderId) throw new Error("Could not create order ID.");

        try {
          const statements = [];

          for (const line of orderLines) {
            statements.push(env.DB.prepare(`
              INSERT INTO order_items
                (order_id, variant_id, product_name, sku, size, colour, quantity, unit_price_lkr, line_total_lkr)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `).bind(
              orderId, line.variant_id, line.product_name, line.sku,
              line.size, line.colour, line.quantity,
              line.selling_price_lkr, line.line_total
            ));

            statements.push(env.DB.prepare(`
              INSERT INTO inventory_movements
                (variant_id, movement_type, good_change, damaged_change, reference_note)
              VALUES (?, 'sale', ?, 0, ?)
            `).bind(
              line.variant_id,
              -line.quantity,
              "Online order #" + orderId
            ));
          }

          await env.DB.batch(statements);
        } catch (error) {
          await env.DB.prepare("DELETE FROM orders WHERE order_id = ?").bind(orderId).run();
          throw error;
        }

        return Response.json({
          success: true,
          order_id: orderId,
          customer_name: data.customer_name.trim(),
          phone: data.phone.trim(),
          delivery_address: data.delivery_address.trim(),
          payment_method: data.payment_method,
          order_status: "pending",
          payment_status: "pending",
          subtotal_lkr: subtotal,
          delivery_fee_lkr: deliveryFee,
          total_lkr: total,
          items: orderLines.map(line => ({
            product_name: line.product_name,
            sku: line.sku,
            size: line.size,
            colour: line.colour,
            quantity: line.quantity,
            unit_price_lkr: line.selling_price_lkr,
            line_total_lkr: line.line_total
          })),
          message: "Order placed successfully."
        }, { headers: { "Cache-Control": "no-store" } });
      } catch (error) {
        console.error("Checkout error:", error);
        const message = String(error?.message || "");

        if (message.includes("INSUFFICIENT_GOOD_STOCK")) {
          return Response.json({ error: "Stock has just changed. Please refresh your cart and try again." }, { status: 409 });
        }

        return Response.json({ error: "We could not complete your order. Please try again." }, { status: 500 });
      }
    }

    // Database test
    if (path === "/api/test-db") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return new Response("Unauthorized", { status: 401 });
      }

      const result = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
      ).all();

      return Response.json({ success: true, tables: result.results });
    }

    // Admin login page
    if (path === "/admin/login" && request.method === "GET") {
      return new Response(loginPage, { headers: pageHeaders() });
    }

    // Admin login
    if (path === "/api/admin/login" && request.method === "POST") {
      if (!isSameOrigin(request, url)) return new Response("Invalid request origin", { status: 403 });

      const ip = getClientIp(request);

      await env.DB.prepare(
        "DELETE FROM admin_login_attempts WHERE window_started_at < ?"
      ).bind(Date.now() - 24 * 60 * 60 * 1000).run();

      if (await isLoginBlocked(env, ip)) {
        return new Response("Too many failed login attempts. Please try again after 15 minutes.", { status: 429 });
      }

      let form;
      try {
        form = await request.formData();
      } catch {
        return new Response("Invalid form submission", { status: 400 });
      }

      const password = form.get("password");

      if (typeof password !== "string" || password.length > 256 || password !== env.ADMIN_PASSWORD) {
        await recordFailedLogin(env, ip);
        return new Response("Incorrect password", { status: 401 });

<label class="payment-option"><input type="radio" name="payment_method" value="cod" checked> Cash on Delivery</label>
<label class="payment-option"><input type="radio" name="payment_method" value="bank_transfer"> Bank Transfer</label>

<div id="bankDetails" class="bank-details">
<h3>Bank Transfer Details</h3>
<p>Please transfer the order amount to the following bank account:</p>
<div class="bank-row"><strong>Bank:</strong> Bank of Ceylon</div>
<div class="bank-row"><strong>Account holder:</strong> A M F ILMAA</div>
<div class="bank-row"><strong>Account number:</strong> 0081245262</div>
<div class="bank-row"><strong>Branch:</strong> Galle</div>
<p class="bank-note">
Please use your order number as the bank transfer reference.
Your order will remain pending until the store verifies your payment.
</p>
</div>

<button id="placeOrder" type="submit">Place Order</button>
<div id="message" role="status"></div>
</form></div></section></main>
<footer>FASHION STORE · Thank you for shopping with us.</footer>
<script>
let products=[];
let cart=JSON.parse(localStorage.getItem("fashion_cart")||"{}");
const productArea=document.getElementById("products");
const cartArea=document.getElementById("cartItems");
const totalArea=document.getElementById("cartTotal");
const message=document.getElementById("message");
const bankDetails=document.getElementById("bankDetails");
const checkoutForm=document.getElementById("checkoutForm");

function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function money(v){return "LKR "+Number(v||0).toLocaleString("en-LK");}
function saveCart(){localStorage.setItem("fashion_cart",JSON.stringify(cart));}

function showOrderConfirmation(order){
  const items=Array.isArray(order.items)?order.items:[];
  const itemRows=items.map(item=>
    '<tr><td><strong>'+esc(item.product_name)+'</strong><br><small>'+esc(item.size||"-")+' / '+esc(item.colour||"-")+'</small></td>'+
    '<td>'+Number(item.quantity)+'</td><td>'+money(item.unit_price_lkr)+'</td><td>'+money(item.line_total_lkr)+'</td></tr>'
  ).join("");
  const bank=order.payment_method==="bank_transfer";
  const paymentInstructions=bank
    ? '<section class="info"><h2>Bank transfer instructions</h2><p>Please transfer <strong>'+money(order.total_lkr)+'</strong> to:</p>'+
      '<p><strong>Bank:</strong> Bank of Ceylon<br><strong>Account holder:</strong> A M F ILMAA<br>'+
      '<strong>Account number:</strong> 0081245262<br><strong>Branch:</strong> Galle</p>'+
      '<p>Use order #'+esc(order.order_id)+' as your transfer reference. Your order will remain pending until the store verifies the payment.</p></section>'
    : '<section class="info"><h2>Cash on delivery</h2><p>Please pay <strong>'+money(order.total_lkr)+'</strong> when your order is delivered.</p></section>';

  document.title="Order #"+order.order_id+" | FASHION STORE";
  document.body.innerHTML=[
    '<style>',
    '*{box-sizing:border-box}body{margin:0;background:#faf9f6;color:#24221f;font-family:Arial,sans-serif}',
    '.confirm-wrap{max-width:850px;margin:45px auto;padding:0 18px}.brand{text-align:center;letter-spacing:3px;font-weight:bold;font-size:22px}',
    '.success{text-align:center;background:#e9dfd1;padding:30px 20px;border-radius:12px;margin:25px 0}',
    '.success h1{margin:0 0 10px}.panel{background:white;border:1px solid #e9e5df;border-radius:10px;padding:22px;margin:18px 0}',
    '.details{display:grid;grid-template-columns:1fr 1fr;gap:18px}.details p{line-height:1.6;margin:6px 0}',
    'table{width:100%;border-collapse:collapse;margin-top:15px}th,td{text-align:left;padding:12px 8px;border-bottom:1px solid #e9e5df;font-size:14px}',
    '.totals{max-width:360px;margin:18px 0 0 auto}.total-row{display:flex;justify-content:space-between;padding:7px 0}.grand{font-size:19px;font-weight:bold;border-top:1px solid #d6c5ae;margin-top:8px;padding-top:13px}',
    '.info{background:#faf9f6;border:1px solid #d6c5ae;border-radius:8px;padding:18px;margin-top:18px;line-height:1.7}',
    '.actions{display:flex;gap:12px;justify-content:center;flex-wrap:wrap;margin:25px 0}button{border:0;border-radius:6px;padding:13px 20px;background:#24221f;color:white;cursor:pointer;font-size:14px}.secondary{background:#e9dfd1;color:#24221f}',
    '@media(max-width:600px){.details{grid-template-columns:1fr}th,td{font-size:12px;padding:9px 5px}}',
    '@media print{body{background:white}.confirm-wrap{margin:0 auto}.actions{display:none}.panel{break-inside:avoid}}',
    '</style>',
    '<main class="confirm-wrap">',
    '<div class="brand">FASHION STORE</div>',
    '<section class="success"><h1>Thank you for your order!</h1><p>Your order has been placed successfully.</p><strong>Order number: #'+esc(order.order_id)+'</strong></section>',
    '<section class="panel"><h2>Order details</h2><div class="details">',
    '<div><strong>Customer</strong><p>'+esc(order.customer_name)+'</p><strong>Phone</strong><p>'+esc(order.phone)+'</p></div>',
    '<div><strong>Delivery address</strong><p>'+esc(order.delivery_address)+'</p><strong>Order status</strong><p>'+esc(order.order_status||"pending")+'</p></div>',
    '</div></section>',
    '<section class="panel"><h2>Items ordered</h2><div style="overflow-x:auto"><table><thead><tr><th>Product</th><th>Qty</th><th>Unit price</th><th>Line total</th></tr></thead><tbody>',
    itemRows,
    '</tbody></table></div>',
    '<div class="totals"><div class="total-row"><span>Subtotal</span><strong>'+money(order.subtotal_lkr)+'</strong></div>',
    '<div class="total-row"><span>Delivery fee</span><strong>'+money(order.delivery_fee_lkr)+'</strong></div>',
    '<div class="total-row grand"><span>Total</span><strong>'+money(order.total_lkr)+'</strong></div></div></section>',
    '<section class="panel"><h2>Payment information</h2><p><strong>Method:</strong> '+(bank?"Bank transfer":"Cash on delivery")+'</p>',
    '<p><strong>Payment status:</strong> '+esc(order.payment_status||"pending")+'</p>',
    paymentInstructions,
    '</section>',
    '<div class="actions"><button type="button" onclick="window.print()">Print Order</button><button type="button" class="secondary" onclick="window.location.href=\'/shop\'">Continue Shopping</button></div>',
    '<p style="text-align:center;color:#858078">FASHION STORE · Thank you for shopping with us.</p>',
    '</main>'
  ].join("");
}

function updatePaymentDetails(){
  const selected=checkoutForm.elements.payment_method.value;
  bankDetails.style.display=selected==="bank_transfer"?"block":"none";
}

checkoutForm.querySelectorAll('input[name="payment_method"]').forEach(input=>{
  input.addEventListener("change",updatePaymentDetails);
});

function drawProducts(){
  document.getElementById("loading").style.display="none";
  if(!products.length){productArea.innerHTML="<p>Our collection is being prepared. Please check again soon.</p>";return;}
  productArea.innerHTML=products.map(p=>{
    const available=p.variants.filter(v=>v.good_stock>0);
    const image=p.image_url?
      '<img src="'+esc(p.image_url)+'" alt="'+esc(p.product_name)+'" loading="lazy">':
      '<div class="no-image">FASHION STORE</div>';
    const options=available.map(v=>'<option value="'+v.variant_id+'">'+esc(v.size)+' / '+esc(v.colour)+' — '+money(v.selling_price_lkr)+' ('+v.good_stock+' available)</option>').join("");
    return '<article class="product">'+image+'<div class="product-info"><h3>'+esc(p.product_name)+'</h3>'+
      '<p>'+esc(p.description||"")+'</p><p>'+esc(p.category)+'</p>'+
      (available.length?
      '<select id="variant-'+p.product_id+'">'+options+'</select><button type="button" onclick="addToCart('+p.product_id+')">Add to Cart</button>':
      '<p>Currently out of stock</p>')+'</div></article>';
  }).join("");
}

function addToCart(productId){
  const select=document.getElementById("variant-"+productId);
  if(!select)return;
  const id=select.value;
  const product=products.find(p=>p.product_id===productId);
  const variant=product.variants.find(v=>v.variant_id===Number(id));
  if(!variant)return;
  const existing=cart[id]?cart[id].quantity:0;
  if(existing>=variant.good_stock){alert("You cannot add more than the available stock.");return;}
  cart[id]={variant_id:variant.variant_id,quantity:existing+1};
  saveCart();drawCart();
}

function drawCart(){
  const entries=Object.values(cart);
  if(!entries.length){cartArea.textContent="Your cart is empty.";totalArea.textContent="Total: LKR 0";return;}
  let total=0;
  cartArea.innerHTML=entries.map(item=>{
    let v=null,p=null;
    for(const product of products){
      const found=product.variants.find(x=>x.variant_id===item.variant_id);
      if(found){v=found;p=product;break;}
    }
    if(!v)return "";
    const line=v.selling_price_lkr*item.quantity;total+=line;
    return '<div class="cart-row"><div><strong>'+esc(p.product_name)+'</strong><br>'+
      esc(v.size)+' / '+esc(v.colour)+' · '+money(v.selling_price_lkr)+' × '+item.quantity+
      '</div><div><strong>'+money(line)+'</strong><br><button type="button" onclick="removeItem('+v.variant_id+')">Remove</button></div></div>';
  }).join("");
  totalArea.textContent="Total: "+money(total);
}

function removeItem(id){delete cart[id];saveCart();drawCart();}

async function loadProducts(){
  try{
    const r=await fetch("/api/shop/products");
    if(!r.ok)throw new Error("Could not load products.");
    products=await r.json();drawProducts();drawCart();
  }catch(e){document.getElementById("loading").textContent=e.message;}
}

checkoutForm.onsubmit=async e=>{
  e.preventDefault();
  if(!Object.keys(cart).length){message.textContent="Your cart is empty.";return;}
  const button=document.getElementById("placeOrder");
  button.disabled=true;message.textContent="Placing your order...";
  const form=e.target;
  const paymentMethod=form.elements.payment_method.value;
  const data={
    customer_name:form.elements.customer_name.value.trim(),
    phone:form.elements.phone.value.trim(),
    delivery_address:form.elements.delivery_address.value.trim(),
    payment_method:paymentMethod,
    items:Object.values(cart)
  };
  try{
    const r=await fetch("/api/shop/checkout",{
      method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)
    });
    const result=await r.json();
    if(!r.ok)throw new Error(result.error||"Unable to place your order.");

    cart={};saveCart();
    showOrderConfirmation(result);
  }catch(err){
    message.textContent=err.message;
  }finally{
    button.disabled=false;
  }
};

updatePaymentDetails();
loadProducts();
</script></body></html>`;


// -------------------- VALIDATION --------------------

function validateProduct(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return "Invalid product information.";
  if (typeof data.product_name !== "string" || !data.product_name.trim() || data.product_name.length > 150) return "Enter a valid product name.";
  if (typeof data.category !== "string" || !data.category.trim() || data.category.length > 100) return "Select a valid category.";
  if (typeof data.brand !== "string" || data.brand.length > 100) return "Brand must be 100 characters or fewer.";
  if (typeof data.description !== "string" || data.description.length > 2000) return "Description must be 2000 characters or fewer.";
  if (typeof data.image_url !== "string" || data.image_url.length > 1000) return "Invalid image URL.";

  if (data.image_url) {
    try {
      if (new URL(data.image_url).protocol !== "https:") return "Image URLs must use HTTPS.";
    } catch {
      return "Enter a valid image URL.";
    }
  }

  if (!Array.isArray(data.variants) || data.variants.length < 1 || data.variants.length > 50) {
    return "Add between 1 and 50 product variants.";
  }

  const combinations = new Set();

  for (const v of data.variants) {
    if (!v || typeof v.size !== "string" || !v.size.trim() || v.size.length > 40) return "Every variant needs a valid size.";
    if (typeof v.colour !== "string" || !v.colour.trim() || v.colour.length > 50) return "Every variant needs a valid colour.";
    if (!Number.isSafeInteger(v.selling_price_lkr) || v.selling_price_lkr <= 0) return "Selling prices must be positive whole numbers.";
    if (v.cost_price_lkr !== null && (!Number.isSafeInteger(v.cost_price_lkr) || v.cost_price_lkr < 0)) return "Cost prices must be zero or positive whole numbers.";

    const key = v.size.trim().toLowerCase() + "|" + v.colour.trim().toLowerCase();
    if (combinations.has(key)) return "Duplicate size and colour combination.";
    combinations.add(key);
  }

  return null;
}

function calculateMovement(type, quantity) {
  switch (type) {
    case "opening_stock":
    case "stock_received": return { good: quantity, damaged: 0 };
    case "mark_damaged": return { good: -quantity, damaged: quantity };
    case "damaged_writeoff": return { good: 0, damaged: -quantity };
    case "sale": return { good: -quantity, damaged: 0 };
    default: return null;
  }
}

          if (v.variant_id !== null && v.variant_id !== undefined) {
            statements.push(env.DB.prepare(`
              UPDATE product_variants
              SET size = ?,
                  colour = ?,
                  selling_price_lkr = ?,
                  cost_price_lkr = ?,
                  is_active = ?
              WHERE variant_id = ? AND product_id = ?
            `).bind(
              v.size.trim(),
              v.colour.trim(),
              Number(v.selling_price_lkr),
              v.cost_price_lkr === null || v.cost_price_lkr === "" ? null : Number(v.cost_price_lkr),
              v.is_active === false ? 0 : 1,
              Number(v.variant_id),
              id
            ));
          } else {
            const sku = "IK-" +
              String(id).padStart(4, "0") + "-" +
              String(nextSkuNumber++).padStart(3, "0");

            statements.push(env.DB.prepare(`
              INSERT INTO product_variants
                (product_id, sku, size, colour, selling_price_lkr,
                 cost_price_lkr, is_active)
              VALUES (?, ?, ?, ?, ?, ?, 1)
            `).bind(
              id,
              sku,
              v.size.trim(),
              v.colour.trim(),
              Number(v.selling_price_lkr),
              v.cost_price_lkr === null || v.cost_price_lkr === "" ? null : Number(v.cost_price_lkr)
            ));
          }
        }

        // Omitted old variants are deactivated, never deleted.
        for (const oldVariant of existing) {
          if (!submittedIds.has(Number(oldVariant.variant_id))) {
            statements.push(env.DB.prepare(`
              UPDATE product_variants
              SET is_active = 0
              WHERE variant_id = ? AND product_id = ?
            `).bind(oldVariant.variant_id, id));
          }
        }

        await env.DB.batch(statements);

        return Response.json({ success: true });
      } catch (error) {
        console.error("Product update error:", error);
        return Response.json({
          error: error.message || "Unable to update product."
        }, { status: 400 });
      }
    }

    // -------------------- PRODUCT STATUS API --------------------

    if (path === "/api/admin/products/status" && request.method === "POST") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.json({ error: "Unauthorized." }, { status: 401 });
      }

      if (!isSameOrigin(request, url)) {
        return Response.json({ error: "Invalid request origin." }, { status: 403 });
      }

      try {
        const data = await request.json();
        const id = Number(data.product_id);

        if (!Number.isSafeInteger(id) || id <= 0 ||
            (data.is_active !== 0 && data.is_active !== 1)) {
          return Response.json({ error: "Invalid product status details." }, { status: 400 });
        }

        const result = await env.DB.prepare(`
          UPDATE products
          SET is_active = ?
          WHERE product_id = ?
        `).bind(data.is_active, id).run();

        if (!result.meta.changes) {
          return Response.json({ error: "Product not found." }, { status: 404 });
        }

        return Response.json({ success: true });
      } catch (error) {
        console.error("Product status error:", error);
        return Response.json({ error: "Unable to update product status." }, { status: 400 });
      }
    }

    // Products admin page
    if (path === "/admin/products" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const result = await env.DB.prepare(`
          SELECT p.product_id, p.product_name, p.category, p.brand, p.is_active,
            COUNT(v.variant_id) AS variant_count
          FROM products p
          LEFT JOIN product_variants v ON p.product_id = v.product_id
          GROUP BY p.product_id, p.product_name, p.category, p.brand, p.is_active
          ORDER BY p.product_id DESC
        `).all();

        return new Response(productsPage(result.results), { headers: pageHeaders() });
      } catch (error) {
        console.error(error);
        return new Response("Unable to load products.", { status: 500 });
      }
    }

    // -------------------- INVENTORY MOVEMENT API --------------------

    if (path === "/api/admin/inventory/movements" && request.method === "POST") {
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

      if (!data || !Number.isSafeInteger(data.variant_id) || data.variant_id <= 0) {
        return Response.json({ error: "Select a valid product variant." }, { status: 400 });
      }

      if (!Number.isSafeInteger(data.quantity) || data.quantity <= 0 || data.quantity > 1000000) {
        return Response.json({ error: "Enter a valid quantity." }, { status: 400 });
      }

      if (typeof data.reference_note !== "string" || data.reference_note.length > 250) {
        return Response.json({ error: "The note must be 250 characters or fewer." }, { status: 400 });
      }

      const changes = calculateMovement(data.movement_type, data.quantity);
      if (!changes) return Response.json({ error: "Select a valid stock movement type." }, { status: 400 });

      try {
        const variant = await env.DB.prepare(
          "SELECT variant_id FROM product_variants WHERE variant_id = ? AND is_active = 1"
        ).bind(data.variant_id).first();

        if (!variant) return Response.json({ error: "Product variant not found." }, { status: 404 });

        const current = await env.DB.prepare(`
          SELECT COALESCE(SUM(good_change),0) AS good_stock,
                 COALESCE(SUM(damaged_change),0) AS damaged_stock
          FROM inventory_movements WHERE variant_id = ?
        `).bind(data.variant_id).first();

        if (current.good_stock + changes.good < 0) {
          return Response.json({ error: "Not enough good stock." }, { status: 400 });
        }

        if (current.damaged_stock + changes.damaged < 0) {
          return Response.json({ error: "Not enough damaged stock." }, { status: 400 });
        }

        await env.DB.prepare(`
          INSERT INTO inventory_movements
            (variant_id, movement_type, good_change, damaged_change, reference_note)
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          data.variant_id,
          data.movement_type,
          changes.good,
          changes.damaged,
          data.reference_note.trim() || null
        ).run();

        return Response.json({ success: true, message: "Stock movement saved." });
      } catch (error) {
        console.error("Inventory movement error:", error);

        if (String(error?.message || "").includes("INSUFFICIENT_")) {
          return Response.json({ error: "Stock has changed. Refresh the page and try again." }, { status: 409 });
        }

        return Response.json({ error: "Unable to update stock." }, { status: 500 });
      }
    }

    // Inventory page
    if (path === "/admin/inventory" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const [variants, history] = await Promise.all([
          env.DB.prepare(`
            SELECT v.variant_id, v.sku, v.size, v.colour, v.selling_price_lkr, p.product_name,
              COALESCE(SUM(m.good_change),0) AS good_stock,
              COALESCE(SUM(m.damaged_change),0) AS damaged_stock
            FROM product_variants v
            JOIN products p ON p.product_id = v.product_id
            LEFT JOIN inventory_movements m ON m.variant_id = v.variant_id
            WHERE v.is_active = 1 AND p.is_active = 1
            GROUP BY v.variant_id, v.sku, v.size, v.colour, v.selling_price_lkr, p.product_name
            ORDER BY p.product_name, v.size, v.colour
          `).all(),

          env.DB.prepare(`
            SELECT m.movement_type, m.good_change, m.damaged_change, m.reference_note, m.created_at,
              v.sku, p.product_name
            FROM inventory_movements m
            JOIN product_variants v ON v.variant_id = m.variant_id
            JOIN products p ON p.product_id = v.product_id
            ORDER BY m.movement_id DESC LIMIT 100
          `).all()
        ]);

        return new Response(inventoryPage(variants.results, history.results), { headers: pageHeaders() });
      } catch (error) {
        console.error(error);
        return new Response("Unable to load inventory.", { status: 500 });
      }
    }

    // -------------------- UPDATE ORDER API --------------------

    if (path === "/api/admin/orders/update" && request.method === "POST") {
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
        return Response.json({ error: "Invalid request data." }, { status: 400 });
      }

      const validOrderStatuses = [
        "pending", "confirmed", "processing",
        "shipped", "delivered", "cancelled"
      ];

      const validPaymentStatuses = [
        "pending", "paid", "failed", "refunded"
      ];

      if (!data || !Number.isSafeInteger(data.order_id) || data.order_id <= 0 ||
          !validOrderStatuses.includes(data.order_status) ||
          !validPaymentStatuses.includes(data.payment_status)) {
        return Response.json({ error: "Invalid order information." }, { status: 400 });
      }

      try {
        const current = await env.DB.prepare(
          "SELECT order_status FROM orders WHERE order_id = ?"
        ).bind(data.order_id).first();

        if (!current) {
          return Response.json({ error: "Order not found." }, { status: 404 });
        }

        if (current.order_status === "cancelled" && data.order_status !== "cancelled") {
          return Response.json({ error: "Cancelled orders cannot be reopened." }, { status: 409 });
        }

        if (current.order_status === "delivered" && data.order_status !== "delivered") {
          return Response.json({ error: "Delivered orders cannot be reopened or changed." }, { status: 409 });
        }

        if (current.order_status === "shipped" &&
            !["shipped", "delivered", "cancelled"].includes(data.order_status)) {
          return Response.json({ error: "A shipped order cannot move backwards." }, { status: 409 });
        }

        if (current.order_status === "processing" &&
            !["processing", "shipped", "cancelled"].includes(data.order_status)) {
          return Response.json({ error: "A processing order cannot move backwards." }, { status: 409 });
        }

        if (current.order_status === "confirmed" &&
            !["confirmed", "processing", "shipped", "cancelled"].includes(data.order_status)) {
          return Response.json({ error: "A confirmed order cannot move backwards." }, { status: 409 });
        }

        if (data.order_status === "cancelled" && data.payment_status === "paid") {
          return Response.json({
            error: "A cancelled order cannot remain marked as paid. Record a refund if payment was received."
          }, { status: 400 });
        }

        if (current.order_status !== "cancelled" && data.order_status === "cancelled") {
          const referenceNote = "Stock restored for cancelled order #" + data.order_id;

          const results = await env.DB.batch([
            env.DB.prepare(`
              UPDATE orders
              SET order_status = 'cancelled', payment_status = ?
              WHERE order_id = ?
                AND order_status NOT IN ('cancelled', 'delivered')
            `).bind(data.payment_status, data.order_id),

            env.DB.prepare(`
              INSERT INTO inventory_movements
                (variant_id, movement_type, good_change, damaged_change, reference_note)
              SELECT variant_id, 'cancellation', quantity, 0, ?
              FROM order_items
              WHERE order_id = ? AND changes() = 1
            `).bind(referenceNote, data.order_id)
          ]);

          if (!results[0]?.meta?.changes) {
            return Response.json({
              error: "This order has already been changed. Refresh the page."
            }, { status: 409 });
          }
        } else {
          await env.DB.prepare(`
            UPDATE orders
            SET order_status = ?, payment_status = ?
            WHERE order_id = ?
          `).bind(data.order_status, data.payment_status, data.order_id).run();
        }

        return Response.json({
          success: true,
          message: "Order updated successfully."
        });
      } catch (error) {
        console.error("Order update error:", error);
        return Response.json({ error: "Unable to update this order." }, { status: 500 });
      }
    }

    // -------------------- ADMIN ORDERS PAGE --------------------

    if (path === "/admin/orders" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const [orders, items] = await Promise.all([
          env.DB.prepare(`
            SELECT order_id, customer_name, phone, delivery_address,
              payment_method, payment_status, order_status,
              subtotal_lkr, delivery_fee_lkr, total_lkr, created_at
            FROM orders
            ORDER BY order_id DESC LIMIT 200
          `).all(),

          env.DB.prepare(`
            SELECT order_id, product_name, sku, size, colour,
              quantity, unit_price_lkr, line_total_lkr
            FROM order_items
            ORDER BY order_item_id
          `).all()
        ]);

        return new Response(
          ordersPage(orders.results, items.results),
          { headers: pageHeaders() }
        );
      } catch (error) {
        console.error(error);
        return new Response("Unable to load orders.", { status: 500 });
      }
    }

    // -------------------- UPDATED DASHBOARD --------------------

    if (path === "/admin" && request.method === "GET") {
      if (!await verifySession(request, env.SESSION_SECRET)) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      try {
        const [products, variants, orderStats] = await Promise.all([
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM products WHERE is_active = 1"
          ).first(),

          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM product_variants WHERE is_active = 1"
          ).first(),

          env.DB.prepare(`
            SELECT
              COUNT(*) AS total_orders,
              SUM(CASE WHEN order_status = 'pending' THEN 1 ELSE 0 END) AS pending_orders,
              SUM(CASE WHEN order_status = 'delivered' THEN 1 ELSE 0 END) AS completed_orders,
              SUM(CASE WHEN order_status = 'cancelled' THEN 1 ELSE 0 END) AS cancelled_orders,
              COALESCE(
                SUM(
                  CASE
                    WHEN order_status != 'cancelled' THEN total_lkr
                    ELSE 0
                  END
                ),
                0
              ) AS order_value
            FROM orders
          `).first()
        ]);

        return new Response(dashboardPage({
          products: products.total,
          variants: variants.total,
          totalOrders: orderStats.total_orders || 0,
          pendingOrders: orderStats.pending_orders || 0,
          completedOrders: orderStats.completed_orders || 0,
          cancelledOrders: orderStats.cancelled_orders || 0,
          orderValue: orderStats.order_value || 0
        }), { headers: pageHeaders() });

      } catch (error) {
        console.error(error);
        return new Response("Unable to load dashboard.", { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
