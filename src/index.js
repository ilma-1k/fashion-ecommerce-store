
const encoder = new TextEncoder();

const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000;

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);

  return btoa(binary)
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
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

  const signature = await sign(payload, secret);

  return `${payload}.${signature}`;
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

    const expectedSignature = await sign(payload, secret);

    if (!constantTimeEqual(signature, expectedSignature)) {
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

  if (!result) return false;

  const now = Date.now();

  return (
    result.attempts >= MAX_LOGIN_ATTEMPTS &&
    now - result.window_started_at < LOCKOUT_DURATION
  );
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
    ip,
    now,
    now,
    LOCKOUT_DURATION,
    now,
    LOCKOUT_DURATION,
    now
  ).run();
}

async function clearLoginAttempts(env, ip) {
  await env.DB.prepare(
    "DELETE FROM admin_login_attempts WHERE ip_address = ?"
  ).bind(ip).run();
}

const loginPage = `
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Fashion Store Admin</title>
</head>
<body>
  <h1>Fashion Store Admin</h1>

  <form method="POST" action="/api/admin/login">
    <label>Admin Password</label><br>
    <input type="password" name="password" required maxlength="256">
    <button type="submit">Login</button>
  </form>
</body>
</html>
`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET || !env.DB) {
      return new Response("Server configuration error", {
        status: 500
      });
    }

    if (url.pathname === "/api/test-db") {
      const authenticated = await verifySession(
        request,
        env.SESSION_SECRET
      );

      if (!authenticated) {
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

    if (url.pathname === "/admin/login" && request.method === "GET") {
      return new Response(loginPage, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    if (
      url.pathname === "/api/admin/login" &&
      request.method === "POST"
    ) {
      if (!isSameOrigin(request, url)) {
        return new Response("Invalid request origin", {
          status: 403
        });
      }

      const ip = getClientIp(request);

      // Remove old records to prevent unnecessary database growth.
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
        return new Response("Invalid form submission", {
          status: 400
        });
      }

      const password = form.get("password");

      if (
        typeof password !== "string" ||
        password.length > 256 ||
        password !== env.ADMIN_PASSWORD
      ) {
        await recordFailedLogin(env, ip);

        return new Response("Incorrect password", {
          status: 401
        });
      }

      await clearLoginAttempts(env, ip);

      const session = await createSession(env.SESSION_SECRET);

      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/admin",
          "Cache-Control": "no-store",
          "Set-Cookie": `admin_session=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
        }
      });
    }

    if (
      url.pathname === "/api/admin/logout" &&
      request.method === "POST"
    ) {
      if (!isSameOrigin(request, url)) {
        return new Response("Invalid request origin", {
          status: 403
        });
      }

      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/admin/login",
          "Cache-Control": "no-store",
          "Set-Cookie": "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
        }
      });
    }

    if (url.pathname === "/admin") {
      const authenticated = await verifySession(
        request,
        env.SESSION_SECRET
      );

      if (!authenticated) {
        return Response.redirect(
          `${url.origin}/admin/login`,
          303
        );
      }

      return new Response(`
        <!DOCTYPE html>
        <html>
        <head>
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Fashion Store Admin</title>
        </head>
        <body>
          <h1>Fashion Store Admin</h1>
          <p>You are successfully logged in!</p>

          <form method="POST" action="/api/admin/logout">
            <button type="submit">Logout</button>
          </form>
        </body>
        </html>
      `, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    return env.ASSETS.fetch(request);
  },
};
