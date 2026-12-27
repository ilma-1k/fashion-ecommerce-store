const encoder = new TextEncoder();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;
const SESSION_DURATION = 8 * 60 * 60 * 1000;
const MAX_ORDER_ITEMS = 30;
const MAX_ORDER_QUANTITY = 100;
const DELIVERY_FEE_LKR = 0;
const MAX_GALLERY_IMAGES = 4;

const CLOUDINARY_CONFIG = {
  cloudName: "fyd8lgt8",
  uploadPreset: "ifo_product_uploads",
  receiptUploadPreset: "ifo_payment_receipts"
};

const BANK_DETAILS = {
  bank: "Bank of Ceylon",
  holder: "A M F ILMAA",
  account: "0081245262",
  branch: "Galle"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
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
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(value))
  );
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

    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64url(parts[0]))
    );

    return payload.admin === true && payload.expires > Date.now();
  } catch {
    return false;
  }
}

function cookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const match = header.match(
    new RegExp("(?:^|;\\s*)" + name + "=([^;]+)")
  );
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
  if (!Number.isInteger(number) || number < min || number > max) {
    return null;
  }
  return number;
}

function sanitizeMediaUrl(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return "";
  } catch {
    return "";
  }
}

function normalizeMediaPayload(body) {
  const rawList = Array.isArray(body.image_urls)
    ? body.image_urls
    : (() => {
        if (!body.gallery_json) return [];
        try {
          const parsed = JSON.parse(body.gallery_json);
          return Array.isArray(parsed) ? parsed : [];
        } catch {
          return [];
        }
      })();

  const images = [];
  for (const entry of rawList) {
    const clean = sanitizeMediaUrl(entry);
    if (clean && !images.includes(clean)) {
      images.push(clean);
    }
    if (images.length >= MAX_GALLERY_IMAGES) break;
  }

  const primary = sanitizeMediaUrl(body.image_url) || images[0] || "";
  if (primary && !images.includes(primary)) {
    images.unshift(primary);
    if (images.length > MAX_GALLERY_IMAGES) {
      images.length = MAX_GALLERY_IMAGES;
    }
  }

  const videoUrl = sanitizeMediaUrl(body.video_url);
  return {
    image_url: primary,
    gallery_images: images,
    gallery_json: JSON.stringify(images),
    video_url: videoUrl
  };
}

function parseGallery(rawGallery, fallbackImage) {
  let images = [];
  if (typeof rawGallery === "string" && rawGallery.trim()) {
    try {
      const parsed = JSON.parse(rawGallery);
      if (Array.isArray(parsed)) {
        images = parsed.map(sanitizeMediaUrl).filter(Boolean);
      }
    } catch {
      images = [];
    }
  }
  const cleanFallback = sanitizeMediaUrl(fallbackImage);
  if (cleanFallback && !images.includes(cleanFallback)) {
    images.unshift(cleanFallback);
  }
  return images.slice(0, MAX_GALLERY_IMAGES);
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

  if (
    record &&
    record.attempts >= MAX_LOGIN_ATTEMPTS &&
    now - record.window_started_at < LOCKOUT_DURATION
  ) {
    return json({
      error: "Too many attempts. Try again in 15 minutes."
    }, 429);
  }

  const passwordBytes = encoder.encode(body.password);
  const expectedBytes = encoder.encode(env.ADMIN_PASSWORD);
  let mismatch = passwordBytes.length ^ expectedBytes.length;

  const maxLength = Math.max(
    passwordBytes.length,
    expectedBytes.length
  );

  for (let i = 0; i < maxLength; i++) {
    mismatch |=
      (passwordBytes[i] || 0) ^ (expectedBytes[i] || 0);
  }

  if (mismatch !== 0) {
    if (!record || now - record.window_started_at >= LOCKOUT_DURATION) {
      await env.DB.prepare(`
        INSERT INTO admin_login_attempts
        (ip_address, attempts, window_started_at)
        VALUES (?, 1, ?)
        ON CONFLICT(ip_address) DO UPDATE SET
          attempts = 1,
          window_started_at = excluded.window_started_at
      `).bind(ip, now).run();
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
  let result;
  try {
    result = await env.DB.prepare(`
      SELECT
        p.product_id,
        p.product_name,
        p.description,
        p.category,
        p.brand,
        p.image_url,
        p.gallery_json,
        p.video_url,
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
      ${includeInactive
        ? ""
        : "WHERE p.is_active = 1 AND (v.is_active = 1 OR v.variant_id IS NULL)"}
      ORDER BY p.product_id DESC, v.variant_id
    `).all();
  } catch {
    result = await env.DB.prepare(`
      SELECT
        p.product_id,
        p.product_name,
        p.description,
        p.category,
        p.brand,
        p.image_url,
        NULL AS gallery_json,
        NULL AS video_url,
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
      ${includeInactive
        ? ""
        : "WHERE p.is_active = 1 AND (v.is_active = 1 OR v.variant_id IS NULL)"}
      ORDER BY p.product_id DESC, v.variant_id
    `).all();
  }

  const grouped = new Map();

  for (const row of result.results || []) {
    if (!grouped.has(row.product_id)) {
      const imageUrls = parseGallery(row.gallery_json, row.image_url);
      grouped.set(row.product_id, {
        product_id: row.product_id,
        product_name: row.product_name,
        description: row.description,
        category: row.category,
        brand: row.brand,
        image_url: imageUrls[0] || row.image_url || "",
        image_urls: imageUrls,
        video_url: sanitizeMediaUrl(row.video_url),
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
    return json({
      error: "Product name and category are required."
    }, 400);
  }

  if (!Array.isArray(body.variants) || body.variants.length === 0) {
    return json({
      error: "Add at least one product variant."
    }, 400);
  }

  if (body.variants.length > 100) {
    return json({ error: "Too many variants." }, 400);
  }

  const preparedVariants = [];

  for (const variant of body.variants) {
    const price = safeNumber(variant.selling_price_lkr, 1);

    const costIsBlank =
      variant.cost_price_lkr === "" ||
      variant.cost_price_lkr == null;

    const cost = costIsBlank
      ? null
      : safeNumber(variant.cost_price_lkr);

    if (!price || (!costIsBlank && cost === null)) {
      return json({ error: "Check the variant prices." }, 400);
    }

    preparedVariants.push({
      sku: String(
        variant.sku ||
        `IFO-${crypto.randomUUID().slice(0, 8)}`
      ).trim(),
      size: variant.size || "",
      colour: variant.colour || "",
      price,
      cost
    });
  }

  const media = normalizeMediaPayload(body);

  let inserted;
  try {
    inserted = await env.DB.prepare(`
      INSERT INTO products
      (product_name, description, category, brand, image_url, gallery_json, video_url)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).bind(
      String(body.product_name).trim(),
      body.description || "",
      body.category,
      body.brand || "",
      media.image_url,
      media.gallery_json,
      media.video_url
    ).run();
  } catch {
    inserted = await env.DB.prepare(`
      INSERT INTO products
      (product_name, description, category, brand, image_url)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      String(body.product_name).trim(),
      body.description || "",
      body.category,
      body.brand || "",
      media.image_url
    ).run();
  }

  const productId = inserted.meta.last_row_id;

  if (!productId) {
    return json({ error: "Could not create product." }, 500);
  }

  const variantStatements = preparedVariants.map(variant =>
    env.DB.prepare(`
      INSERT INTO product_variants
      (product_id, sku, size, colour, selling_price_lkr, cost_price_lkr)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      productId,
      variant.sku,
      variant.size,
      variant.colour,
      variant.price,
      variant.cost
    )
  );

  await env.DB.batch(variantStatements);

  return json({ success: true, product_id: productId });
}
async function updateProduct(request, env) {
  const body = await readJSON(request);

  if (
    !body ||
    !safeNumber(body.product_id, 1) ||
    !body.product_name ||
    !body.category
  ) {
    return json({ error: "Invalid product details." }, 400);
  }

  const media = normalizeMediaPayload(body);

  try {
    await env.DB.prepare(`
      UPDATE products
      SET product_name = ?, description = ?, category = ?, brand = ?,
          image_url = ?, gallery_json = ?, video_url = ?
      WHERE product_id = ?
    `).bind(
      body.product_name,
      body.description || "",
      body.category,
      body.brand || "",
      media.image_url,
      media.gallery_json,
      media.video_url,
      body.product_id
    ).run();
  } catch {
    await env.DB.prepare(`
      UPDATE products
      SET product_name = ?, description = ?, category = ?, brand = ?, image_url = ?
      WHERE product_id = ?
    `).bind(
      body.product_name,
      body.description || "",
      body.category,
      body.brand || "",
      media.image_url,
      body.product_id
    ).run();
  }

  return json({ success: true });
}

async function setProductStatus(request, env) {
  const body = await readJSON(request);

  if (!body || !safeNumber(body.product_id, 1)) {
    return json({ error: "Invalid product." }, 400);
  }

  await env.DB.prepare(
    "UPDATE products SET is_active = ? WHERE product_id = ?"
  ).bind(body.is_active ? 1 : 0, body.product_id).run();

  return json({ success: true });
}

async function deleteProduct(request, env) {
  const body = await readJSON(request);
  const productId = safeNumber(body?.product_id, 1);

  if (!productId) {
    return json({ error: "Invalid product." }, 400);
  }

  const existing = await env.DB.prepare(
    "SELECT product_id FROM products WHERE product_id = ?"
  ).bind(productId).first();

  if (!existing) {
    return json({ error: "Product not found." }, 404);
  }

  const linkedOrders = await env.DB.prepare(`
    SELECT COUNT(*) AS count
    FROM order_items oi
    JOIN product_variants pv ON pv.variant_id = oi.variant_id
    WHERE pv.product_id = ?
  `).bind(productId).first();

  if ((linkedOrders?.count || 0) > 0) {
    return json({
      error: "This product is linked to existing orders and cannot be permanently deleted. Deactivate it instead."
    }, 409);
  }

  await env.DB.batch([
    env.DB.prepare(`
      DELETE FROM inventory_movements
      WHERE variant_id IN (
        SELECT variant_id FROM product_variants WHERE product_id = ?
      )
    `).bind(productId),
    env.DB.prepare(
      "DELETE FROM product_variants WHERE product_id = ?"
    ).bind(productId),
    env.DB.prepare(
      "DELETE FROM products WHERE product_id = ?"
    ).bind(productId)
  ]);

  return json({ success: true });
}

async function addVariant(request, env) {
  const body = await readJSON(request);

  if (!body || !safeNumber(body.product_id, 1) || !body.sku) {
    return json({ error: "Product and SKU are required." }, 400);
  }

  const price = safeNumber(body.selling_price_lkr, 1);

  if (!price) {
    return json({ error: "Invalid selling price." }, 400);
  }

  const costIsBlank =
    body.cost_price_lkr === "" ||
    body.cost_price_lkr == null;

  const cost = costIsBlank
    ? null
    : safeNumber(body.cost_price_lkr);

  if (!costIsBlank && cost === null) {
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

  return json({
    success: true,
    variant_id: result.meta.last_row_id
  });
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

  const allowed = [
    "opening_stock",
    "stock_received",
    "mark_damaged",
    "damaged_writeoff"
  ];

  if (!quantity || !variantId || !allowed.includes(type)) {
    return json({ error: "Invalid stock movement." }, 400);
  }

  const changes = calculateMovement(type, quantity);

  if (!changes) {
    return json({ error: "Invalid movement." }, 400);
  }

  const current = await env.DB.prepare(`
    SELECT
      COALESCE(SUM(good_change), 0) AS good_stock,
      COALESCE(SUM(damaged_change), 0) AS damaged_stock
    FROM inventory_movements
    WHERE variant_id = ?
  `).bind(variantId).first();

  if (
    changes.good < 0 &&
    current.good_stock < Math.abs(changes.good)
  ) {
    return json({ error: "Not enough good stock." }, 400);
  }

  if (
    changes.damaged < 0 &&
    current.damaged_stock < Math.abs(changes.damaged)
  ) {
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

  const orderId = safeNumber(body?.order_id, 1);
  const orderStatus = body?.order_status;
  const paymentStatus = body?.payment_status;

  const allowedOrderStatuses = [
    "pending",
    "processing",
    "completed",
    "cancelled"
  ];

  const allowedPaymentStatuses = [
    "pending",
    "paid",
    "failed"
  ];

  if (
    !orderId ||
    !allowedOrderStatuses.includes(orderStatus) ||
    !allowedPaymentStatuses.includes(paymentStatus)
  ) {
    return json({ error: "Invalid order details." }, 400);
  }

  const order = await env.DB.prepare(`
    SELECT order_id, order_status
    FROM orders
    WHERE order_id = ?
  `).bind(orderId).first();

  if (!order) {
    return json({ error: "Order not found." }, 404);
  }

  const oldStatus = order.order_status;

  const restoringStock =
    oldStatus !== "cancelled" &&
    orderStatus === "cancelled";

  const deductingStock =
    oldStatus === "cancelled" &&
    orderStatus !== "cancelled";

  let updateSQL = `
    UPDATE orders
    SET order_status = ?, payment_status = ?
    WHERE order_id = ?
      AND order_status = ?
  `;

  // Only reopen an order if enough stock is available.
  if (deductingStock) {
    updateSQL += `
      AND NOT EXISTS (
        SELECT oi.variant_id
        FROM order_items oi
        WHERE oi.order_id = orders.order_id
        GROUP BY oi.variant_id
        HAVING (
          SELECT COALESCE(SUM(good_change), 0)
          FROM inventory_movements
          WHERE variant_id = oi.variant_id
        ) < SUM(oi.quantity)
      )
    `;
  }

  const statements = [
    env.DB.prepare(updateSQL).bind(
      orderStatus,
      paymentStatus,
      orderId,
      oldStatus
    )
  ];

  // Restore stock only when the status really changes to cancelled.
  if (restoringStock) {
    statements.push(env.DB.prepare(`
      INSERT INTO inventory_movements
      (
        variant_id,
        movement_type,
        good_change,
        damaged_change,
        reference_note
      )
      SELECT
        variant_id,
        'sale_cancelled',
        quantity,
        0,
        ?
      FROM order_items
      WHERE order_id = ?
        AND changes() = 1
    `).bind(
      `Cancellation of Order #${orderId}`,
      orderId
    ));
  }

  // Deduct stock again only when reopening a cancelled order.
  if (deductingStock) {
    statements.push(env.DB.prepare(`
      INSERT INTO inventory_movements
      (
        variant_id,
        movement_type,
        good_change,
        damaged_change,
        reference_note
      )
      SELECT
        variant_id,
        'sale',
        -quantity,
        0,
        ?
      FROM order_items
      WHERE order_id = ?
        AND changes() = 1
    `).bind(
      `Reopened Order #${orderId}`,
      orderId
    ));
  }

  const results = await env.DB.batch(statements);

  // The order may have changed while another admin was updating it,
  // or there may not be enough stock to reopen it.
  if (!(results[0]?.meta?.changes > 0)) {
    return json({
      error: "The order could not be updated. It may have been changed by another admin, or there is not enough stock to reopen it. Refresh and try again."
    }, 409);
  }

  return json({ success: true });
}



async function deleteOrder(request, env) {
  const body = await readJSON(request);
  const orderId = safeNumber(body?.order_id, 1);

  if (!orderId) {
    return json({ error: "Invalid order." }, 400);
  }

  const order = await env.DB.prepare(`
    SELECT order_id, order_status
    FROM orders
    WHERE order_id = ?
  `).bind(orderId).first();

  if (!order) {
    return json({ error: "Order not found." }, 404);
  }

  if (order.order_status !== "cancelled") {
    return json({
      error: "Only cancelled orders can be deleted. This protects your stock records."
    }, 409);
  }

  await env.DB.batch([
    env.DB.prepare(`
      DELETE FROM order_items
      WHERE order_id = ?
    `).bind(orderId),

    env.DB.prepare(`
      DELETE FROM orders
      WHERE order_id = ?
        AND order_status = 'cancelled'
    `).bind(orderId)
  ]);

  return json({ success: true });
}

async function createOrder(request, env) {
  const body = await readJSON(request);

  if (
    !body ||
    !body.customer_name ||
    !body.phone ||
    !body.delivery_address ||
    !Array.isArray(body.items)
  ) {
    return json({
      error: "Complete all customer and order details."
    }, 400);
  }

  if (
    body.items.length === 0 ||
    body.items.length > MAX_ORDER_ITEMS
  ) {
    return json({
      error: "Your cart is empty or contains too many items."
    }, 400);
  }

  if (
    !["cash_on_delivery", "bank_transfer"].includes(body.payment_method)
  ) {
    return json({ error: "Select a valid payment method." }, 400);
  }
  let paymentReceiptUrl = null;

if (body.payment_method === "bank_transfer") {
  try {
    const receiptUrl = new URL(body.payment_receipt_url || "");

    if (
      receiptUrl.protocol !== "https:" ||
      receiptUrl.hostname !== "res.cloudinary.com" ||
      !receiptUrl.pathname.startsWith(
        `/${CLOUDINARY_CONFIG.cloudName}/`
      )
    ) {
      throw new Error("Invalid receipt URL.");
    }

    paymentReceiptUrl = receiptUrl.toString();
  } catch {
    return json({
      error: "A valid bank transfer receipt is required."
    }, 400);
  }
} else if (body.payment_receipt_url) {
  return json({
    error: "A receipt should only be submitted for bank transfer."
  }, 400);
}

  const quantities = new Map();

  for (const item of body.items) {
    const id = safeNumber(item.variant_id, 1);
    const quantity = safeNumber(item.quantity, 1, MAX_ORDER_QUANTITY);

    if (!id || !quantity) {
      return json({ error: "Invalid cart item." }, 400);
    }

    quantities.set(id, (quantities.get(id) || 0) + quantity);
  }

  if (
    [...quantities.values()].some(q => q > MAX_ORDER_QUANTITY)
  ) {
    return json({
      error: "Maximum quantity per variant is 100."
    }, 400);
  }

  const items = [];
  let subtotal = 0;

  for (const [variantId, quantity] of quantities) {
    const variant = await env.DB.prepare(`
      SELECT
        v.variant_id,
        v.sku,
        v.size,
        v.colour,
        v.selling_price_lkr,
        p.product_name,
        COALESCE((
          SELECT SUM(m.good_change)
          FROM inventory_movements m
          WHERE m.variant_id = v.variant_id
        ), 0) AS good_stock
      FROM product_variants v
      JOIN products p ON p.product_id = v.product_id
      WHERE v.variant_id = ?
        AND v.is_active = 1
        AND p.is_active = 1
    `).bind(variantId).first();

    if (!variant) {
      return json({
        error: "A product in your cart is unavailable."
      }, 400);
    }

    if (variant.good_stock < quantity) {
      return json({
        error: `Not enough stock for ${variant.product_name}.`
      }, 400);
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

  
  const statements = [];

  // Insert the order first.
  statements.push(env.DB.prepare(`
    INSERT INTO orders
    (
      customer_name,
      phone,
      delivery_address,
      payment_method,
      payment_status,
      order_status,
      subtotal_lkr,
      delivery_fee_lkr,
      total_lkr,
      payment_receipt_url
    )
    VALUES (?, ?, ?, ?, 'pending', 'pending', ?, ?, ?, ?)
  `).bind(
    String(body.customer_name).trim(),
    String(body.phone).trim(),
    String(body.delivery_address).trim(),
    body.payment_method,
    subtotal,
    DELIVERY_FEE_LKR,
    total,
    paymentReceiptUrl
  ));

  // Insert order items using the order created above.
  for (const item of items) {
    statements.push(env.DB.prepare(`
      INSERT INTO order_items
      (
        order_id,
        variant_id,
        product_name,
        sku,
        size,
        colour,
        quantity,
        unit_price_lkr,
        line_total_lkr
      )
      SELECT
        (SELECT MAX(order_id) FROM orders),
        ?, ?, ?, ?, ?, ?, ?, ?
      WHERE changes() = 1
    `).bind(
      item.variant_id,
      item.product_name,
      item.sku,
      item.size,
      item.colour,
      item.quantity,
      item.unit_price_lkr,
      item.line_total_lkr
    ));
  }

  // Deduct stock for every ordered variant.
  for (const item of items) {
    statements.push(env.DB.prepare(`
      INSERT INTO inventory_movements
      (
        variant_id,
        movement_type,
        good_change,
        damaged_change,
        reference_note
      )
      SELECT
        ?,
        'sale',
        ?,
        0,
        'Order #' || (SELECT MAX(order_id) FROM orders)
      WHERE changes() = 1
    `).bind(
      item.variant_id,
      -item.quantity
    ));
  }

  let batchResults;

  try {
    batchResults = await env.DB.batch(statements);
  } catch (error) {
    if (String(error).includes("Not enough good stock")) {
      return json({
        error: "Some items are no longer available in the requested quantity. Please refresh your cart."
      }, 409);
    }

    throw error;
  }

  const orderId = batchResults[0]?.meta?.last_row_id;

  if (!orderId) {
    return json({
      error: "Could not create your order."
    }, 500);
  }

  return json({
    success: true,
    order_id: orderId,
    subtotal_lkr: subtotal,
    delivery_fee_lkr: DELIVERY_FEE_LKR,
    total_lkr: total,
    payment_method: body.payment_method
  });
}

async function trackCustomerOrder(request, env) {
  const url = new URL(request.url);
  const orderId = safeNumber(url.searchParams.get("order_id"), 1);
  const phone = String(url.searchParams.get("phone") || "").trim();

  if (!orderId || !phone || phone.length > 30) {
    return json({
      error: "Enter your order number and checkout phone number."
    }, 400);
  }

  const order = await env.DB.prepare(`
    SELECT *
    FROM orders
    WHERE order_id = ? AND phone = ?
    LIMIT 1
  `).bind(orderId, phone).first();

  if (!order) {
    return json({
      error: "We couldn't find an order matching those details. Check your order number and phone number."
    }, 404);
  }

  const result = await env.DB.prepare(`
    SELECT
      product_name,
      sku,
      size,
      colour,
      quantity,
      unit_price_lkr,
      line_total_lkr
    FROM order_items
    WHERE order_id = ?
    ORDER BY rowid ASC
  `).bind(orderId).all();

  return json({
    success: true,
    order: {
      order_id: order.order_id,
      customer_name: order.customer_name,
      delivery_address: order.delivery_address,
      payment_method: order.payment_method,
      payment_status: order.payment_status,
      order_status: order.order_status,
      subtotal_lkr: order.subtotal_lkr,
      delivery_fee_lkr: order.delivery_fee_lkr,
      total_lkr: order.total_lkr,
      created_at: order.created_at || null,
      items: (result.results || []).map(item => ({
        product_name: item.product_name,
        sku: item.sku,
        size: item.size,
        colour: item.colour,
        quantity: item.quantity,
        unit_price_lkr: item.unit_price_lkr,
        line_total_lkr: item.line_total_lkr
      }))
    }
  });
}
const styles = `
:root{
  --ivory:#faf8f2;
  --beige:#e8dfd0;
  --black:#171717;
  --muted:#777;
  --danger:#a61b1b;
}
*{box-sizing:border-box}
body{
  margin:0;
  background:var(--ivory);
  color:var(--black);
  font-family:Arial,sans-serif;
}
header{
  background:var(--black);
  color:white;
  padding:22px 5%;
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:15px;
  flex-wrap:wrap;
}
header h2{
  margin:0;
  letter-spacing:3px;
}
nav{
  display:flex;
  gap:18px;
  flex-wrap:wrap;
}
nav a{
  color:white;
  text-decoration:none;
}
main{
  max-width:1200px;
  margin:30px auto;
  padding:0 20px;
}
h1,h2{font-weight:500}
button,.button{
  background:var(--black);
  color:white;
  border:0;
  padding:12px 18px;
  cursor:pointer;
  border-radius:3px;
  margin-right:8px;
  margin-top:6px;
}
button.danger{
  background:var(--danger);
}
button:hover{opacity:.85}
button:disabled{
  opacity:.4;
  cursor:not-allowed;
}
input,select,textarea{
  width:100%;
  padding:12px;
  margin:7px 0 15px;
  border:1px solid #ccc;
  background:white;
  border-radius:3px;
}
label{font-size:14px}
.card{
  background:white;
  padding:20px;
  border:1px solid #e8e2d8;
  border-radius:5px;
  margin-bottom:18px;
}
.grid{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(240px,1fr));
  gap:20px;
}
.product .hero-media{
  width:100%;
  height:250px;
  object-fit:contain;
  background:var(--beige);
  border-radius:3px;
}
@media (min-width: 768px) {
  .product .hero-media {
    object-fit: contain;
  }
}
.gallery-thumbs{
  display:flex;
  gap:6px;
  margin-top:8px;
  flex-wrap:wrap;
}
.gallery-thumbs img{
  width:52px;
  height:52px;
  object-fit:cover;
  border-radius:3px;
  border:2px solid transparent;
  cursor:pointer;
}
.gallery-thumbs img.active{
  border-color:var(--black);
}
.product video{
  width:100%;
  max-height:220px;
  margin-top:10px;
  border-radius:3px;
  background:#000;
}
.preview-row{
  display:flex;
  gap:10px;
  flex-wrap:wrap;
  margin:8px 0 14px;
}
.preview-item{
  position:relative;
  width:84px;
}
.preview-item img{
  width:84px;
  height:84px;
  object-fit:cover;
  border-radius:4px;
  border:1px solid #ddd;
}
.preview-item button{
  position:absolute;
  top:-6px;
  right:-6px;
  padding:2px 6px;
  margin:0;
  font-size:11px;
  background:var(--danger);
}
.product h3{margin-bottom:5px}
.muted{color:var(--muted)}
.price{font-weight:bold}
table{
  width:100%;
  border-collapse:collapse;
  background:white;
}
th,td{
  text-align:left;
  padding:12px;
  border-bottom:1px solid #eee;
}
.small{font-size:13px}
.stat{
  font-size:25px;
  font-weight:bold;
}
footer{
  text-align:center;
  padding:30px;
  background:var(--beige);
  margin-top:50px;
}
.track-result{
  margin-top:20px;
  padding:18px;
  background:var(--ivory);
  border:1px solid var(--beige);
  border-radius:5px;
}
.track-result h3{margin-top:0}
.track-item{
  padding:12px 0;
  border-bottom:1px solid #e8e2d8;
}
.track-status{
  display:inline-block;
  padding:7px 12px;
  background:var(--beige);
  border-radius:3px;
  font-size:13px;
  font-weight:bold;
}
@media(max-width:600px){
  header{align-items:flex-start}
  table{font-size:12px}
  th,td{padding:7px}
}
`;

function shopPage() {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="application-name" content="I.F.O.">
<meta name="theme-color" content="#171717">
<title>I.F.O. | Galle</title>
<style>${styles}</style>
<style>
:root {
  --ifo-olive: #68704b;
  --ifo-olive-dark: #414832;
  --ifo-beige: #e9dfcf;
  --ifo-ivory: #faf8f2;
  --ifo-black: #202019;
}

html {
  scroll-behavior: smooth;
}

body {
  background: var(--ifo-ivory);
  color: var(--ifo-black);
  font-family: Georgia, "Times New Roman", serif;
}

header {
  position: sticky;
  top: 0;
  z-index: 50;
  padding: 20px 6%;
  background: rgba(250,248,242,.96);
  color: var(--ifo-black);
  border-bottom: 1px solid #e5dece;
  backdrop-filter: blur(12px);
}

header h2 {
  font-family: Georgia, serif;
  font-size: 27px;
  letter-spacing: 6px;
  font-weight: 600;
}

nav {
  gap: 25px;
}

nav a {
  color: var(--ifo-black);
  font-family: Arial, sans-serif;
  font-size: 12px;
  letter-spacing: 1.5px;
  text-transform: uppercase;
  transition: color .25s ease;
}

nav a:hover {
  color: var(--ifo-olive);
}

main {
  max-width: 1440px;
  margin: 0 auto;
  padding: 0 5%;
}

.ifo-hero {
  min-height: 570px;
  display: grid;
  grid-template-columns: 1fr 1fr;
  overflow: hidden;
  margin: 35px 0 75px;
  background: var(--ifo-beige);
  animation: ifoFadeIn .9s ease both;
}

.ifo-hero-copy {
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: flex-start;
  padding: 65px 9%;
}

.ifo-eyebrow {
  font-family: Arial, sans-serif;
  font-size: 11px;
  letter-spacing: 4px;
  color: var(--ifo-olive-dark);
  text-transform: uppercase;
  margin-bottom: 25px;
}

.ifo-hero h1 {
  font-size: clamp(45px, 6vw, 76px);
  line-height: 1.04;
  font-weight: 400;
  letter-spacing: -2px;
  margin: 0 0 22px;
}

.ifo-hero-copy p {
  font-family: Arial, sans-serif;
  font-size: 14px;
  line-height: 1.9;
  color: #625e52;
  max-width: 360px;
  margin-bottom: 28px;
}

.ifo-button {
  display: inline-block;
  padding: 16px 28px;
  background: var(--ifo-olive-dark);
  color: white;
  text-decoration: none;
  font-family: Arial, sans-serif;
  font-size: 11px;
  letter-spacing: 2px;
  text-transform: uppercase;
  transition: all .3s ease;
}

.ifo-button:hover {
  background: var(--ifo-black);
  transform: translateY(-3px);
}

.ifo-hero-art {
  min-height: 570px;
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  background:
    radial-gradient(ellipse at 50% 45%, #f8f1e5 0%, transparent 48%),
    linear-gradient(140deg, #879071, #596348);
}

.ifo-art-circle {
  width: min(70%, 390px);
  aspect-ratio: 1;
  border: 1px solid rgba(250,248,242,.7);
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #faf8f2;
  text-align: center;
  position: relative;
}

.ifo-art-circle::before {
  content: "";
  position: absolute;
  inset: 16px;
  border: 1px solid rgba(250,248,242,.35);
  border-radius: 50%;
}

.ifo-art-word {
  font-size: clamp(45px, 7vw, 86px);
  letter-spacing: 9px;
  font-weight: 400;
}

.ifo-art-caption {
  position: absolute;
  bottom: 35px;
  right: 35px;
  color: white;
  font-family: Arial, sans-serif;
  font-size: 10px;
  letter-spacing: 3px;
  text-transform: uppercase;
}

.ifo-intro {
  text-align: center;
  margin: 70px auto 45px;
}

.ifo-intro span {
  font-family: Arial, sans-serif;
  color: var(--ifo-olive);
  font-size: 10px;
  letter-spacing: 4px;
  text-transform: uppercase;
}

.ifo-intro h2 {
  font-size: clamp(32px, 4vw, 48px);
  font-weight: 400;
  margin: 15px 0;
}

#products {
  scroll-margin-top: 100px;
}

.grid {
  gap: 24px;
}

.product {
  border: 1px solid #e9e2d6;
  border-radius: 0;
  padding: 13px;
  background: #fffefa;
  transition: transform .35s ease, box-shadow .35s ease;
}

.product:hover {
  transform: translateY(-6px);
  box-shadow: 0 15px 35px rgba(50,45,30,.09);
}

.product .hero-media {
  height: 320px;
  object-fit: contain !important;
  background: #f0ebdf;
  border-radius: 0;
}

.product h3 {
  font-family: Georgia, serif;
  font-size: 19px;
  font-weight: 400;
}

.product .price {
  color: var(--ifo-olive-dark);
  font-family: Arial, sans-serif;
}

.gallery-thumbs img {
  border-radius: 0;
}

button, .button {
  background: var(--ifo-olive-dark);
  border-radius: 0;
  font-family: Arial, sans-serif;
  letter-spacing: 1px;
  transition: all .25s ease;
}

button:hover {
  background: var(--ifo-black);
}

#cart {
  margin-top: 70px;
  padding: 35px;
  border-radius: 0;
}

#cart h2 {
  font-size: 29px;
}

footer {
  background: var(--ifo-olive-dark);
  color: white;
  font-family: Arial, sans-serif;
  letter-spacing: 2px;
  font-size: 11px;
}

@keyframes ifoFadeIn {
  from {
    opacity: 0;
    transform: translateY(18px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@media(max-width: 760px) {
  header {
    padding: 16px 5%;
  }

  header h2 {
    font-size: 23px;
  }

  nav {
    gap: 13px;
  }

  nav a {
    font-size: 10px;
  }

  main {
    padding: 0 4%;
  }

  .ifo-hero {
    grid-template-columns: 1fr;
    margin: 20px 0 50px;
  }

  .ifo-hero-copy {
    padding: 55px 8%;
  }

  .ifo-hero-art {
    min-height: 350px;
  }

  .ifo-hero h1 {
    font-size: 49px;
  }

  .product .hero-media {
    height: 260px;
  }

  #cart {
    padding: 20px;
  }
}

@media(prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: .01ms !important;
    transition-duration: .01ms !important;
    scroll-behavior: auto !important;
  }
}
.ifo-header-logo {
  width: 75px;
  height: 75px;
  object-fit: contain;
  display: block;
}

.ifo-hero-logo {
  width: min(82%, 410px);
  height: auto;
  object-fit: contain;
  background: #faf8f2;
  padding: 10px;
  box-shadow: 0 15px 40px rgba(0,0,0,.12);
}

@media(max-width:760px) {
  .ifo-header-logo {
    width: 60px;
    height: 60px;
  }

  .ifo-hero-logo {
    width: min(78%, 300px);
  }
}
</style>
</head>
<body>

<header>
  <a href="/" aria-label="Home">
    <img
      class="ifo-header-logo"
      src="https://res.cloudinary.com/fyd8lgt8/image/upload/v1798390060/WhatsApp_Image_2026-12-27_at_22.00.42.jpg"
      alt="Ilma Factory Outlet Logo"
    >
  </a>
  <nav>
    <a href="/">Home</a>
    <a href="#products">Shop</a>
    <a href="#cart">Cart (<span id="cartCount">0</span>)</a>
    <a href="#track-order">Track Order</a>
  </nav>
</header>

<main>

  <section class="ifo-hero">

    <div class="ifo-hero-copy">
      <span class="ifo-eyebrow">I.F.O. · Galle, Sri Lanka</span>

      <h1>Wear your<br>own story.</h1>

      <p>
        Discover a collection created for your everyday moments.
        Timeless style, thoughtful details and effortless confidence.
      </p>

      <a href="#products" class="ifo-button">
        Explore the collection
      </a>
    </div>
<div class="ifo-hero-art">

  <img
    class="ifo-hero-logo"
    src=src="https://res.cloudinary.com/fyd8lgt8/image/upload/v1798391660/WhatsApp_Image_2026-12-27_at_22.00.42.jpg"
    alt="Ilma Factory Outlet - Ready Made Garments"
  >

  <span class="ifo-art-caption">
    A style of your own
  </span>

</div>
  </section>

  <section class="ifo-intro">
    <span>Discover I.F.O.</span>
    <h2>Find your next favourite.</h2>
    <p class="muted">
      Explore our latest collections.
    </p>
  </section>

  <h2 id="products">Our Collection</h2>
  <div class="grid" id="productGrid">Loading products...</div>

  <section id="cart" class="card">
    <h2>Your Shopping Bag</h2>
    <div id="cartItems">Your cart is empty.</div>

    <h3>Total: LKR <span id="cartTotal">0</span></h3>

    <h2>Checkout</h2>

    <form id="checkoutForm">
      <label>Full name</label>
      <input name="customer_name" required maxlength="100">

      <label>Phone number</label>
      <input name="phone" required maxlength="30">

      <label>Delivery address</label>
      <textarea name="delivery_address" required maxlength="500"></textarea>

      <label>
        <input type="radio" name="payment_method"
          value="cash_on_delivery" checked style="width:auto">
        Cash on delivery
      </label>
      <br>

      <label>
        <input type="radio" name="payment_method"
          value="bank_transfer" style="width:auto">
        Bank transfer
      </label>

      <div class="card">
        <h3>Bank Transfer Details</h3>
        <p>Bank: ${BANK_DETAILS.bank}</p>
        <p>Account holder: ${BANK_DETAILS.holder}</p>
        <p>Account number: ${BANK_DETAILS.account}</p>
        <p>Branch: ${BANK_DETAILS.branch}</p>
        <p class="small muted">
          Your bank transfer will be checked manually.
          Your order remains pending until payment is verified.
        </p>
        </div> 
        
      <div id="receiptUploadSection" style="display:none; margin:15px 0;">
      <label for="paymentReceipt">
      Upload Bank Transfer Receipt
      </label>
      
  <input
    type="file"
    id="paymentReceipt"
    accept=".jpg,.jpeg,.png,.pdf"
  >

  <p class="small muted">
    Accepted formats: JPG, PNG and PDF. Maximum size: 5 MB.
  </p>
</div>

      <button type="submit">Place Order</button>
    </form>

    <p id="checkoutMessage"></p>
  </section>

  <section id="track-order" class="card">
    <h2>Track My Order</h2>
    <p>Already placed an order? Enter your order number and the phone number you used at checkout to view your order details.</p>

    <form id="trackForm">
      <label>Order number</label>
      <input
        name="order_id"
        type="number"
        min="1"
        step="1"
        required
        placeholder="Example: 1"
      >

      <label>Checkout phone number</label>
      <input
        name="phone"
        type="tel"
        maxlength="30"
        required
        placeholder="Enter the same phone number used at checkout"
      >

      <button type="submit" id="trackButton">Find My Order</button>
    </form>

    <p id="trackMessage" role="status"></p>
    <div id="trackResult"></div>
  </section>
</main>

<footer>I.F.O. · Galle, Sri Lanka</footer>

<script>
let products = [];
let cart = {};

try {
  const savedCart =
    localStorage.getItem("ifo_cart") ||
    localStorage.getItem("ik_cart") ||
    "{}";

  const parsedCart = JSON.parse(savedCart);
  cart = parsedCart && typeof parsedCart === "object" ? parsedCart : {};
} catch {
  cart = {};
}

const money = n => Number(n || 0).toLocaleString("en-LK");

function save() {
  localStorage.setItem("ifo_cart", JSON.stringify(cart));
  renderCart();
}

async function loadProducts() {
  const grid = document.getElementById("productGrid");

  try {
    const response = await fetch("/api/shop/products", {
      cache: "no-store"
    });

    if (!response.ok) {
      throw new Error("Could not load products.");
    }

    const data = await response.json();
    products = Array.isArray(data.products) ? data.products : [];

    grid.innerHTML = "";

    products.forEach(product => {
      const gallery = Array.isArray(product.image_urls) && product.image_urls.length
        ? product.image_urls
        : (product.image_url ? [product.image_url] : []);

      (product.variants || []).forEach(variant => {
        if (variant.is_active !== 1) return;

        const card = document.createElement("div");
        card.className = "card product";

        let mainImg = null;
        if (gallery.length) {
                  mainImg = document.createElement("img");
          mainImg.className = "hero-media";
          mainImg.src = gallery[0];
          mainImg.alt = product.product_name;
          mainImg.loading = "lazy";
          card.append(mainImg);

          if (gallery.length > 1) {
            const thumbs = document.createElement("div");
            thumbs.className = "gallery-thumbs";
            gallery.forEach((url, idx) => {
              const thumb = document.createElement("img");
              thumb.src = url;
              thumb.alt = product.product_name + " photo " + (idx + 1);
              thumb.loading = "lazy";
              if (idx === 0) thumb.classList.add("active");
              thumb.onclick = () => {
                mainImg.src = url;
                thumbs.querySelectorAll("img").forEach(i => i.classList.remove("active"));
                thumb.classList.add("active");
              };
              thumbs.append(thumb);
            });
            card.append(thumbs);
          }
        }

        if (product.video_url) {
          const video = document.createElement("video");
          video.src = product.video_url;
          video.controls = true;
          video.preload = "metadata";
          card.append(video);
        }

        const title = document.createElement("h3");
        title.textContent = product.product_name;

        const description = document.createElement("p");
        description.textContent = product.description || "";

        const price = document.createElement("p");
        price.className = "price";
        price.textContent =
          "LKR " + money(variant.selling_price_lkr);

        const variantText = document.createElement("p");
        variantText.className = "small";
        variantText.textContent =
          [variant.size, variant.colour].filter(Boolean).join(" · ");

        const stock = document.createElement("p");
        stock.className = "small muted";
        stock.textContent =
          variant.good_stock > 0 ? "In stock" : "Out of stock";

        const button = document.createElement("button");
        button.textContent = "Add to bag";
        button.disabled = variant.good_stock <= 0;

        button.onclick = () => {
          cart[variant.variant_id] =
            (Number(cart[variant.variant_id]) || 0) + 1;

          if (cart[variant.variant_id] > variant.good_stock) {
            cart[variant.variant_id] = variant.good_stock;
          }

          save();
        };

        card.append(
          title,
          description,
          price,
          variantText,
          stock,
          button
        );

        grid.append(card);
      });
    });

    if (!grid.children.length) {
      grid.textContent = "Our collection is coming soon.";
    }
  } catch (error) {
    grid.textContent =
      "We could not load the collection. Please refresh the page.";
    console.error(error);
  }
}

function renderCart() {
  const area = document.getElementById("cartItems");
  area.innerHTML = "";

  let total = 0;
  let count = 0;

  Object.entries(cart).forEach(([id, quantity]) => {
    const product = products.find(p =>
      (p.variants || []).some(
        v => String(v.variant_id) === id
      )
    );

    const variant = product?.variants.find(
      v => String(v.variant_id) === id
    );

    if (!variant || !Number.isInteger(Number(quantity)) || Number(quantity) < 1) {
      delete cart[id];
      return;
    }

    const line = variant.selling_price_lkr * Number(quantity);
    total += line;
    count += Number(quantity);

    const row = document.createElement("p");

    row.textContent =
      product.product_name +
      " (" +
      [variant.size, variant.colour].filter(Boolean).join(", ") +
      ") × " +
      quantity +
      " — LKR " +
      money(line) +
      " ";

    const remove = document.createElement("button");
    remove.textContent = "Remove";

    remove.onclick = () => {
      delete cart[id];
      save();
    };

    row.append(remove);
    area.append(row);
  });

  if (!count) {
    area.textContent = "Your cart is empty.";
  }

  document.getElementById("cartTotal").textContent = money(total);
  document.getElementById("cartCount").textContent = count;

  localStorage.setItem("ifo_cart", JSON.stringify(cart));
}

function displayTrackedOrder(order) {
  const result = document.getElementById("trackResult");
  result.innerHTML = "";

  const box = document.createElement("div");
  box.className = "track-result";

  const heading = document.createElement("h3");
  heading.textContent = "Order #" + order.order_id;
  box.append(heading);

  const status = document.createElement("p");
  status.className = "track-status";

  const statusLabels = {
    pending: "Pending",
    processing: "Processing",
    completed: "Completed / Delivered",
    cancelled: "Cancelled"
  };

  status.textContent =
    "Order status: " +
    (statusLabels[order.order_status] || order.order_status);

  box.append(status);

  const payment = document.createElement("p");
  payment.textContent =
    "Payment status: " + order.payment_status;
  box.append(payment);

  const method = document.createElement("p");
  method.textContent =
    "Payment method: " +
    (order.payment_method === "cash_on_delivery"
      ? "Cash on delivery"
      : "Bank transfer");
  box.append(method);

  const customer = document.createElement("p");
  customer.textContent = "Customer: " + order.customer_name;
  box.append(customer);

  const address = document.createElement("p");
  address.textContent = "Delivery address: " + order.delivery_address;
  box.append(address);

  if (order.created_at) {
    const date = document.createElement("p");
    date.textContent = "Order date: " + order.created_at;
    box.append(date);
  }

  const itemsHeading = document.createElement("h3");
  itemsHeading.textContent = "Items ordered";
  box.append(itemsHeading);

  (order.items || []).forEach(item => {
    const line = document.createElement("div");
    line.className = "track-item";

    const name = document.createElement("strong");
    name.textContent = item.product_name;
    line.append(name);

    const details = document.createElement("p");
    details.textContent =
      [
        item.size,
        item.colour,
        "Quantity: " + item.quantity
      ].filter(Boolean).join(" · ");
    line.append(details);

    const price = document.createElement("p");
    price.textContent =
      "LKR " + money(item.line_total_lkr);
    line.append(price);

    box.append(line);
  });

  const subtotal = document.createElement("p");
  subtotal.textContent =
    "Subtotal: LKR " + money(order.subtotal_lkr);
  box.append(subtotal);

  const delivery = document.createElement("p");
  delivery.textContent =
    "Delivery fee: LKR " + money(order.delivery_fee_lkr);
  box.append(delivery);

  const total = document.createElement("h3");
  total.textContent =
    "Total: LKR " + money(order.total_lkr);
  box.append(total);

  result.append(box);
}

document.getElementById("trackForm").onsubmit = async event => {
  event.preventDefault();

  const formData = new FormData(event.target);
  const orderId = String(formData.get("order_id") || "").trim();
  const phone = String(formData.get("phone") || "").trim();

  const message = document.getElementById("trackMessage");
  const result = document.getElementById("trackResult");
  const button = document.getElementById("trackButton");

  message.textContent = "Looking for your order...";
  result.innerHTML = "";
  button.disabled = true;

  try {
    const params = new URLSearchParams({
      order_id: orderId,
      phone
    });

    const response = await fetch(
      "/api/shop/orders/track?" + params.toString(),
      { cache: "no-store" }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Could not find your order.");
    }

    displayTrackedOrder(data.order);
    message.textContent = "Your order details are below.";
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false;
  }
};

const paymentRadios = document.querySelectorAll(
  'input[name="payment_method"]'
);

function updateReceiptVisibility() {
  const selected = document.querySelector(
    'input[name="payment_method"]:checked'
  );

  const section = document.getElementById("receiptUploadSection");
  const input = document.getElementById("paymentReceipt");

  const isBankTransfer =
    selected && selected.value === "bank_transfer";

  section.style.display = isBankTransfer ? "block" : "none";
  input.required = isBankTransfer;

  if (!isBankTransfer) {
    input.value = "";
  }
}

paymentRadios.forEach(radio => {
  radio.addEventListener("change", updateReceiptVisibility);
});

updateReceiptVisibility();

document.getElementById("checkoutForm").onsubmit = async event => {
  event.preventDefault();

  if (!Object.keys(cart).length) {
    document.getElementById("checkoutMessage").textContent =
      "Your cart is empty.";
    return;
  }
  const form = event.target;
  const submitButton = form.querySelector('button[type="submit"]');

  if (submitButton.disabled) return;

   submitButton.disabled = true;
  const formData = new FormData(form);
  const paymentMethod = formData.get("payment_method");
  const message = document.getElementById("checkoutMessage");
  const receiptInput = document.getElementById("paymentReceipt");

  const body = {
    customer_name: formData.get("customer_name"),
    phone: formData.get("phone"),
    delivery_address: formData.get("delivery_address"),
    payment_method: paymentMethod,
    items: Object.entries(cart).map(([variant_id, quantity]) => ({
      variant_id: Number(variant_id),
      quantity: Number(quantity)
    }))
  };

  try {
    if (paymentMethod === "bank_transfer") {
      const file = receiptInput.files[0];

      if (!file) {
        throw new Error("Please upload your bank transfer receipt.");
      }

      const allowedTypes = [
        "image/jpeg",
        "image/png",
        "application/pdf"
      ];

      if (!allowedTypes.includes(file.type)) {
        throw new Error("Please upload a JPG, PNG or PDF file.");
      }

      if (file.size > 5 * 1024 * 1024) {
        throw new Error("Receipt file must be 5 MB or smaller.");
      }

      message.textContent = "Uploading your payment receipt...";

      const uploadData = new FormData();
      uploadData.append("file", file);
      uploadData.append(
        "upload_preset",
        "${CLOUDINARY_CONFIG.receiptUploadPreset}"
      );

      const uploadResponse = await fetch(
        "https://api.cloudinary.com/v1_1/${CLOUDINARY_CONFIG.cloudName}/auto/upload",
        {
          method: "POST",
          body: uploadData
        }
      );

      const uploadResult = await uploadResponse.json();

      if (!uploadResponse.ok || !uploadResult.secure_url) {
        throw new Error(
          uploadResult.error?.message ||
          "Receipt upload failed. Please try again."
        );
      }

      body.payment_receipt_url = uploadResult.secure_url;
    }

    message.textContent = "Placing your order...";

    const response = await fetch("/api/shop/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(body)
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Order failed.");
    }

    message.textContent =
      "Thank you! Your order number is #" +
      result.order_id +
      ". Total: LKR " +
      money(result.total_lkr) +
      ". Please save your order number and use Track My Order below to view your order.";

    cart = {};
    save();
    form.reset();
    updateReceiptVisibility();

    document.querySelector(
      'input[name="order_id"]'
    ).value = result.order_id;

    document.getElementById("track-order").scrollIntoView({
      behavior: "smooth"
    });

    document.querySelector(
      '#trackForm input[name="phone"]'
    ).value = body.phone;

    document.getElementById("trackMessage").textContent =
      "Your order number and phone number have been filled in. Click Find My Order to view your order details.";

   } catch (error) {
    message.textContent = error.message;
  } finally {
    submitButton.disabled = false;
  }
};

loadProducts().then(renderCart);
</script>

</body>
</html>`;
}

function loginPage() {
  return `<!DOCTYPE html>
  <html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>I.F.O. Admin Login</title>
<style>${styles}</style>
</head>
<body>

<main style="max-width:420px;margin:80px auto">
  <div class="card">
    <h1>I.F.O.</h1>
    <h2>Admin Login</h2>

    <form id="login">
      <label>Admin password</label>
      <input type="password" name="password" required>
      <button type="submit">Login</button>
    </form>

    <p id="message"></p>
  </div>
</main>

<script>
document.getElementById("login").onsubmit = async event => {
  event.preventDefault();

  const password =
    new FormData(event.target).get("password");

  const response = await fetch("/api/admin/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ password })
  });

  const data = await response.json();

  if (response.ok) {
    location.href = "/admin";
  } else {
    document.getElementById("message").textContent =
      data.error || "Login failed.";
  }
};
</script>

</body>
</html>`;
}

function adminPage() {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>I.F.O. Admin</title>
<style>
${styles}
.layout{
  display:grid;
  grid-template-columns:190px 1fr;
  gap:20px;
}
.sidebar{
  background:var(--black);
  padding:20px;
  color:white;
}
.sidebar button{
  display:block;
  width:100%;
  text-align:left;
  margin:8px 0;
  background:#333;
}
.panel{min-width:0}
@media(max-width:700px){
  .layout{grid-template-columns:1fr}
}
</style>
</head>
<body>

<header>
  <h2>I.F.O. ADMIN</h2>
  <button id="logout">Logout</button>
</header>

<main class="layout">
  <aside class="sidebar">
    <button data-page="dashboard">Dashboard</button>
    <button data-page="products">Products</button>
    <button data-page="inventory">Inventory</button>
    <button data-page="orders">Orders</button>
  </aside>

  <section class="panel" id="panel">Loading...</section>
</main>

<script>
const panel = document.getElementById("panel");
let allProducts = [];

const CLOUDINARY = {
  cloudName: "${CLOUDINARY_CONFIG.cloudName}",
  uploadPreset: "${CLOUDINARY_CONFIG.uploadPreset}"
};

async function uploadToCloudinary(file, resourceType = "image") {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("upload_preset", CLOUDINARY.uploadPreset);

  const response = await fetch(
    "https://api.cloudinary.com/v1_1/" + CLOUDINARY.cloudName + "/" + resourceType + "/upload",
    { method: "POST", body: formData }
  );

  const data = await response.json();
  if (!response.ok || !data.secure_url) {
    throw new Error(data.error?.message || "Cloudinary upload failed.");
  }
  return data.secure_url;
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || "Request failed");
  }

  return data;
}

function el(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function field(label, name, value = "", type = "text") {
  const wrap = el("div");
  wrap.append(el("label", label));

  const input = el("input");
  input.name = name;
  input.value = value ?? "";
  input.type = type;

  wrap.append(input);
  return wrap;
}

function buildMediaUploader(initialImages = [], initialVideo = "") {
  const state = {
    images: [...initialImages].slice(0, 4),
    videoUrl: initialVideo || ""
  };

  const wrap = el("div");
  wrap.className = "card";
  wrap.append(el("h3", "Photos & Video (Cloudinary)"));

  const photoLabel = el("label", "Upload product photos (up to 4)");
  const photoInput = el("input");
  photoInput.type = "file";
  photoInput.accept = "image/*";
  photoInput.multiple = true;

  const previewRow = el("div");
  previewRow.className = "preview-row";

  const statusText = el("p", "");
  statusText.className = "small muted";

  function renderPreviews() {
    previewRow.innerHTML = "";
    state.images.forEach((url, idx) => {
      const item = el("div");
      item.className = "preview-item";

      const img = el("img");
      img.src = url;
      img.alt = "Preview " + (idx + 1);

      const removeBtn = el("button", "×");
      removeBtn.type = "button";
      removeBtn.onclick = () => {
        state.images.splice(idx, 1);
        renderPreviews();
      };

      item.append(img, removeBtn);
      previewRow.append(item);
    });
  }

  photoInput.onchange = async () => {
    const files = Array.from(photoInput.files || []);
    if (!files.length) return;

    const remaining = 4 - state.images.length;
    if (remaining <= 0) {
      alert("Maximum 4 photos per product.");
      photoInput.value = "";
      return;
    }

    const batch = files.slice(0, remaining);
    statusText.textContent = "Uploading photos...";
    try {
      for (const file of batch) {
        const url = await uploadToCloudinary(file, "image");
        state.images.push(url);
      }
      renderPreviews();
      statusText.textContent = "Photos uploaded.";
    } catch (err) {
      statusText.textContent = err.message;
      alert(err.message);
    } finally {
      photoInput.value = "";
    }
  };

  const videoLabel = el("label", "Upload product video (optional)");
  const videoInput = el("input");
  videoInput.type = "file";
  videoInput.accept = "video/*";

  const videoUrlField = field("Video URL", "video_url", state.videoUrl);
  const videoUrlInput = videoUrlField.querySelector("input");
  videoUrlInput.onchange = () => {
    state.videoUrl = videoUrlInput.value.trim();
  };

  videoInput.onchange = async () => {
    const file = (videoInput.files || [])[0];
    if (!file) return;
    statusText.textContent = "Uploading video...";
    try {
      const url = await uploadToCloudinary(file, "video");
      state.videoUrl = url;
      videoUrlInput.value = url;
      statusText.textContent = "Video uploaded.";
    } catch (err) {
      statusText.textContent = err.message;
      alert(err.message);
    } finally {
      videoInput.value = "";
    }
  };

  renderPreviews();
  wrap.append(
    photoLabel,
    photoInput,
    previewRow,
    videoLabel,
    videoInput,
    videoUrlField,
    statusText
  );

  return {
    element: wrap,
    getMedia: () => ({
      image_url: state.images[0] || "",
      image_urls: [...state.images],
      video_url: videoUrlInput.value.trim() || state.videoUrl || ""
    })
  };
}

async function page(name) {
  panel.innerHTML = "Loading...";

  try {
    if (name === "dashboard") {
      const data = await api("/api/admin/dashboard");

      panel.innerHTML = "<h1>I.F.O. Dashboard</h1>";

      const grid = el("div");
      grid.className = "grid";

      [
        ["Products", data.products],
        ["Variants", data.variants],
        ["Total orders", data.totalOrders],
        ["Pending", data.pendingOrders],
        ["Completed", data.completedOrders],
        ["Cancelled", data.cancelledOrders],
        [
          "Order value (LKR)",
          Number(data.orderValue).toLocaleString("en-LK")
        ]
      ].forEach(([label, value]) => {
        const card = el("div");
        card.className = "card";
        card.append(el("p", label), el("div", String(value)));
        card.lastChild.className = "stat";
        grid.append(card);
      });

      panel.append(grid);
    }

    if (name === "products") {
      allProducts = (await api("/api/admin/products")).products;

      panel.innerHTML = "<h1>Products</h1>";

      const form = el("form");
      form.className = "card";
      form.append(el("h2", "Add product"));

      [
        "Product name",
        "Category",
        "Brand",
        "Image URL (optional)",
        "Description"
      ].forEach((label, index) => {
        form.append(field(
          label,
          [
            "product_name",
            "category",
            "brand",
            "image_url",
            "description"
          ][index]
        ));
      });

      const uploader = buildMediaUploader([], "");
      form.append(uploader.element);

     const variantsContainer = el("div");
variantsContainer.className = "card";

variantsContainer.append(el("h3", "Product variants"));

function addVariantRow() {
  const row = el("div");
  row.dataset.variantRow = "true";
  row.className = "card";

  row.append(el("h4", "Variant"));

  [
    ["SKU", "sku"],
    ["Size", "size"],
    ["Colour", "colour"],
    ["Selling price (LKR)", "selling_price_lkr"],
    ["Cost price (LKR)", "cost_price_lkr"]
  ].forEach(([label, name]) => {
    row.append(field(label, name));
  });

  const removeButton = el("button", "Remove variant");
  removeButton.type = "button";
  removeButton.className = "danger";

  removeButton.onclick = () => {
    if (variantsContainer.querySelectorAll("[data-variant-row]").length > 1) {
      row.remove();
    } else {
      alert("A product must have at least one variant.");
    }
  };

  row.append(removeButton);
  variantsContainer.append(row);
}

const addVariantButton = el("button", "Add another variant");
addVariantButton.type = "button";

addVariantButton.onclick = () => {
  addVariantRow();
};

addVariantRow();

variantsContainer.append(addVariantButton);
form.append(variantsContainer);

      const button = el("button", "Save product");
      button.type = "submit";
      form.append(button);

      form.onsubmit = async event => {
        event.preventDefault();

        const formData = new FormData(form);
        const body = Object.fromEntries(formData.entries());
        const media = uploader.getMedia();

        body.image_urls = media.image_urls;
        body.image_url = media.image_url || body.image_url || "";
        body.video_url = media.video_url || body.video_url || "";

       body.variants = Array.from(
  variantsContainer.querySelectorAll("[data-variant-row]")
).map(row => ({
  sku: row.querySelector('[name="sku"]').value.trim(),
  size: row.querySelector('[name="size"]').value.trim(),
  colour: row.querySelector('[name="colour"]').value.trim(),
  selling_price_lkr: row.querySelector('[name="selling_price_lkr"]').value,
  cost_price_lkr: row.querySelector('[name="cost_price_lkr"]').value
}));
        [
          "sku",
          "size",
          "colour",
          "selling_price_lkr",
          "cost_price_lkr"
        ].forEach(key => delete body[key]);

        try {
          await api("/api/admin/products", {
            method: "POST",
            body: JSON.stringify(body)
          });

          alert("Product added.");
          page("products");
        } catch (error) {
          alert(error.message);
        }
      };

      panel.append(form);

      allProducts.forEach(product => {
        const card = el("div");
        card.className = "card";

        card.append(
          el("h3", product.product_name + " — " + product.category),
          el("p", product.description || "")
        );

        const productImages = Array.isArray(product.image_urls) && product.image_urls.length
          ? product.image_urls
          : (product.image_url ? [product.image_url] : []);

        if (productImages.length) {
          const previewRow = el("div");
          previewRow.className = "preview-row";
          productImages.forEach((url, idx) => {
            const item = el("div");
            item.className = "preview-item";
            const img = el("img");
            img.src = url;
            img.alt = product.product_name + " " + (idx + 1);
            item.append(img);
            previewRow.append(item);
          });
          card.append(previewRow);
        }

        if (product.video_url) {
          const vidNote = el("p", "Video: " + product.video_url);
          vidNote.className = "small muted";
          card.append(vidNote);
        }

        const edit = el("button", "Edit details");

        edit.onclick = async () => {
          const name = prompt(
            "Product name",
            product.product_name
          );
          if (name === null) return;

          const category = prompt(
            "Category",
            product.category
          );
          if (category === null) return;

          const brand = prompt(
            "Brand",
            product.brand || ""
          );
          if (brand === null) return;

          const image = prompt(
            "Primary Image URL",
            product.image_url || ""
          );
          if (image === null) return;

          const galleryInput = prompt(
            "Gallery Image URLs (comma-separated, up to 4)",
            productImages.join(", ")
          );
          if (galleryInput === null) return;

          const videoUrl = prompt(
            "Video URL (optional)",
            product.video_url || ""
          );
          if (videoUrl === null) return;

          const description = prompt(
            "Description",
            product.description || ""
          );
          if (description === null) return;

          const imageUrls = galleryInput
            .split(",")
            .map(s => s.trim())
            .filter(Boolean)
            .slice(0, 4);

          try {
            await api("/api/admin/products/update", {
              method: "POST",
              body: JSON.stringify({
                product_id: product.product_id,
                product_name: name,
                category,
                brand,
                image_url: image || imageUrls[0] || "",
                image_urls: imageUrls,
                video_url: videoUrl.trim(),
                description
              })
            });

            page("products");
          } catch (error) {
            alert(error.message);
          }
        };

        const status = el(
          "button",
          product.is_active
            ? "Deactivate product"
            : "Reactivate product"
        );

        status.onclick = async () => {
          try {
            await api("/api/admin/products/status", {
              method: "POST",
              body: JSON.stringify({
                product_id: product.product_id,
                is_active: !product.is_active
              })
            });

            page("products");
          } catch (error) {
            alert(error.message);
          }
        };

        const del = el("button", "Delete product");
        del.className = "danger";
        del.onclick = async () => {
          if (!confirm("Permanently delete " + product.product_name + "? This cannot be undone.")) {
            return;
          }
          try {
            await api("/api/admin/products/delete", {
              method: "POST",
              body: JSON.stringify({
                product_id: product.product_id
              })
            });
            alert("Product deleted.");
            page("products");
          } catch (error) {
            alert(error.message);
          }
        };

        card.append(edit, status, del);

        (product.variants || []).forEach(variant => {
          card.append(el(
            "p",
            variant.sku +
            " | " + (variant.size || "") +
            " | " + (variant.colour || "") +
            " | LKR " + variant.selling_price_lkr +
            " | Good: " + variant.good_stock +
            " | Damaged: " + variant.damaged_stock
          ));
        });

        panel.append(card);
      });
    }

    if (name === "inventory") {
      allProducts = (await api("/api/admin/products")).products;

      panel.innerHTML = "<h1>Inventory</h1>";

      allProducts.forEach(product =>
        (product.variants || []).forEach(variant => {
          const card = el("div");
          card.className = "card";

          card.append(
            el("h3", product.product_name + " — " + variant.sku),
            el(
              "p",
              "Good stock: " + variant.good_stock +
              " | Damaged stock: " + variant.damaged_stock
            )
          );

          const form = el("form");
          form.append(el("label", "Movement type"));

          const select = el("select");
          select.name = "movement_type";

          [
            ["stock_received", "Receive stock"],
            ["opening_stock", "Opening stock"],
            ["mark_damaged", "Mark as damaged"],
            ["damaged_writeoff", "Write off damaged stock"]
          ].forEach(([value, label]) => {
            const option = el("option", label);
            option.value = value;
            select.append(option);
          });

          form.append(
            select,
            field("Quantity", "quantity", "1", "number"),
            field("Note", "reference_note")
          );

          const button = el("button", "Update stock");
          button.type = "submit";
          form.append(button);

          form.onsubmit = async event => {
            event.preventDefault();

            const formData = new FormData(form);

            try {
              await api("/api/admin/inventory", {
                method: "POST",
                body: JSON.stringify({
                  variant_id: variant.variant_id,
                  movement_type: formData.get("movement_type"),
                  quantity: Number(formData.get("quantity")),
                  reference_note: formData.get("reference_note")
                })
              });

              alert("Stock updated.");
              page("inventory");
            } catch (error) {
              alert(error.message);
            }
          };

          card.append(form);
          panel.append(card);
        })
      );
    }

    if (name === "orders") {
      const data = await api("/api/admin/orders");

      panel.innerHTML = "<h1>Orders</h1>";

      (data.orders || []).forEach(order => {
        const card = el("div");
        card.className = "card";

        card.append(
          el(
            "h3",
            "Order #" + order.order_id +
            " — LKR " +
            Number(order.total_lkr).toLocaleString("en-LK")
          ),
          el(
            "p",
            order.customer_name + " | " + order.phone
          ),
          el("p", order.delivery_address),
          el(
            "p",
            "Payment: " + order.payment_method +
            " / " + order.payment_status +
            " | Order: " + order.order_status
          )
        );
      if (order.payment_method === "bank_transfer") {
  const receiptHeading = el("h4", "Customer payment receipt");
  card.append(receiptHeading);

  if (order.payment_receipt_url) {
    const receiptUrl = order.payment_receipt_url;
    const cleanUrl = receiptUrl.split("?")[0].split("#")[0];
    const isPDF = /\.pdf$/i.test(cleanUrl);
    const isImage = /\.(jpg|jpeg|png|webp)$/i.test(cleanUrl);

    if (isImage) {
      const preview = el("img");

      preview.src = receiptUrl;
      preview.alt = "Customer payment receipt";
      preview.style.display = "block";
      preview.style.width = "100%";
      preview.style.maxWidth = "450px";
      preview.style.maxHeight = "500px";
      preview.style.objectFit = "contain";
      preview.style.margin = "10px 0";
      preview.style.border = "1px solid #ddd";
      preview.style.borderRadius = "6px";

      card.append(preview);

    } else if (isPDF) {
      const preview = el("iframe");

      preview.src = receiptUrl;
      preview.title = "Customer payment receipt PDF";
      preview.style.display = "block";
      preview.style.width = "100%";
      preview.style.height = "450px";
      preview.style.border = "1px solid #ddd";
      preview.style.borderRadius = "6px";
      preview.style.margin = "10px 0";

      card.append(preview);

    } else {
      card.append(
        el("p", "Receipt uploaded. Open it using the link below.")
      );
    }

    const receiptLink = el("a", "Open payment receipt");

    receiptLink.href = receiptUrl;
    receiptLink.target = "_blank";
    receiptLink.rel = "noopener noreferrer";
    receiptLink.style.display = "inline-block";
    receiptLink.style.margin = "10px 0";

    card.append(receiptLink);

  } else {
    card.append(
      el("p", "No payment receipt has been uploaded for this order.")
    );
  }
}

        const status = el("select");

        [
          "pending",
          "processing",
          "completed",
          "cancelled"
        ].forEach(value => {
          const option = el("option", value);
          option.value = value;
          option.selected = value === order.order_status;
          status.append(option);
        });

        const payment = el("select");

        ["pending", "paid", "failed"].forEach(value => {
          const option = el("option", value);
          option.value = value;
          option.selected = value === order.payment_status;
          payment.append(option);
        });
const button = el("button", "Save order");

button.onclick = async () => {
  button.disabled = true;

  try {
    await api("/api/admin/orders/update", {
      method: "POST",
      body: JSON.stringify({
        order_id: order.order_id,
        order_status: status.value,
        payment_status: payment.value
      })
    });

    alert("Order updated successfully.");
    page("orders");
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
  }
};
const deleteButton = el("button", "Delete order");
deleteButton.className = "danger";

deleteButton.onclick = async () => {
  const confirmed = confirm(
    "Are you sure you want to permanently delete Order #" +
    order.order_id + "?"
  );

  if (!confirmed) return;

  try {
    await api("/api/admin/orders/delete", {
      method: "POST",
      body: JSON.stringify({
        order_id: order.order_id
      })
    });

    alert("Order deleted successfully.");
    page("orders");
  } catch (error) {
    alert(error.message);
  }
};

card.append(
  el("label", "Order status"),
  status,
  el("label", "Payment status"),
  payment,
  button,
  deleteButton
);
        panel.append(card);
      });
    }
  } catch (error) {
    panel.textContent = error.message;
  }
}

document.querySelectorAll("[data-page]").forEach(button => {
  button.onclick = () => page(button.dataset.page);
});

document.getElementById("logout").onclick = async () => {
  await fetch("/api/admin/logout", { method: "POST" });
  location.href = "/admin/login";
};

page("dashboard");
</script>

</body>
</html>`;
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
        return new Response(
          JSON.stringify({ success: true }),
          {
            headers: {
              "Content-Type": "application/json",
              "Set-Cookie": clearSessionCookie(),
              ...corsHeaders()
            }
          }
        );
      }

      if (path === "/api/shop/products" && method === "GET") {
        const products = await getProducts(env, false);

        return json({
          products: products.map(product => ({
            ...product,
            variants: product.variants.filter(
              variant => variant.is_active === 1
            )
          }))
        });
      }

      if (
        path === "/api/shop/orders/track" &&
        method === "GET"
      ) {
        return await trackCustomerOrder(request, env);
      }

      if (path === "/api/shop/orders" && method === "POST") {
        return await createOrder(request, env);
      }

      if (
        path === "/admin/login" ||
        path === "/admin/login/"
      ) {
        if (await requireAdmin(request, env)) {
          return Response.redirect(
            new URL("/admin", request.url),
            302
          );
        }

        return html(loginPage());
      }

      if (path === "/admin" || path === "/admin/") {
        if (!await requireAdmin(request, env)) {
          return Response.redirect(
            new URL("/admin/login", request.url),
            302
          );
        }

        return html(adminPage());
      }

      if (path.startsWith("/api/admin/")) {
        if (!await requireAdmin(request, env)) {
          return json({ error: "Please log in again." }, 401);
        }

        if (
          path === "/api/admin/dashboard" &&
          method === "GET"
        ) {
          return json(await getDashboard(env));
        }

        if (
          path === "/api/admin/products" &&
          method === "GET"
        ) {
          return json({
            products: await getProducts(env, true)
          });
        }

        if (
          path === "/api/admin/products" &&
          method === "POST"
        ) {
          return await createProduct(request, env);
        }

        if (
          path === "/api/admin/products/update" &&
          method === "POST"
        ) {
          return await updateProduct(request, env);
        }

        if (
          path === "/api/admin/products/status" &&
          method === "POST"
        ) {
          return await setProductStatus(request, env);
        }

        if (
          path === "/api/admin/products/delete" &&
          method === "POST"
        ) {
          return await deleteProduct(request, env);
        }

        if (
          path === "/api/admin/variants" &&
          method === "POST"
        ) {
          return await addVariant(request, env);
        }

        if (
          path === "/api/admin/variants/status" &&
          method === "POST"
        ) {
          return await setVariantStatus(request, env);
        }

        if (
          path === "/api/admin/inventory" &&
          method === "POST"
        ) {
          return await addInventoryMovement(request, env);
        }

        if (
          path === "/api/admin/orders" &&
          method === "GET"
        ) {
          return json({ orders: await getOrders(env) });
        }

        if (
          path === "/api/admin/orders/update" &&
          method === "POST"
        ) {
          return await updateOrder(request, env);
        }
        if (
  path === "/api/admin/orders/delete" &&
  method === "POST"
) {
  return await deleteOrder(request, env);
}

        return json({
          error: "Admin API route not found."
        }, 404);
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
        detail: env.ENVIRONMENT === "development"
          ? String(error)
          : undefined
      }, 500);
    }
  }
};
