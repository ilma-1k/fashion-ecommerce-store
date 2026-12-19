
const encoder = new TextEncoder();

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
    ["sign", "verify"]
  );
  return key;
}

async function createSession(secret) {
  const payload = base64url(
    encoder.encode(JSON.stringify({
      exp: Date.now() + 8 * 60 * 60 * 1000
    }))
  );

  const key = await sign(payload, secret);
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(payload)
  );

  return `${payload}.${base64url(new Uint8Array(signature))}`;
}

async function verifySession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return false;

  try {
    const [payload, signature] = match[1].split(".");
    if (!payload || !signature) return false;

    const key = await sign(payload, secret);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64url(signature),
      encoder.encode(payload)
    );

    if (!valid) return false;

    const data = JSON.parse(
      new TextDecoder().decode(fromBase64url(payload))
    );

    return data.exp > Date.now();
  } catch {
    return false;
  }
}

const loginPage = `
<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Admin Login</title>
</head>
<body>
  <h1>Fashion Store Admin</h1>
  <form method="POST" action="/api/admin/login">
    <label>Admin Password</label><br>
    <input type="password" name="password" required>
    <button type="submit">Login</button>
  </form>
</body>
</html>
`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/test-db") {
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
        headers: { "Content-Type": "text/html; charset=utf-8" }
      });
    }

    if (url.pathname === "/api/admin/login" && request.method === "POST") {
      const form = await request.formData();
      const password = form.get("password");

      if (
        typeof password !== "string" ||
        password.length > 256 ||
        password !== env.ADMIN_PASSWORD
      ) {
        return new Response("Incorrect password", { status: 401 });
      }

      const session = await createSession(env.ADMIN_PASSWORD);

      return new Response(null, {
        status: 303,
        headers: {
          "Location": "/admin",
          "Set-Cookie": `admin_session=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
        }
      });
    }

    if (url.pathname === "/api/admin/logout" && request.method === "POST") {
      return new Response("Logged out", {
        headers: {
          "Set-Cookie": "admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
        }
      });
    }

    if (url.pathname === "/admin") {
      const authenticated = await verifySession(
        request,
        env.ADMIN_PASSWORD
      );

      if (!authenticated) {
        return Response.redirect(`${url.origin}/admin/login`, 303);
      }

      return new Response(`
        <h1>Fashion Store Admin</h1>
        <p>You are successfully logged in!</p>
        <form method="POST" action="/api/admin/logout">
          <button type="submit">Logout</button>
        </form>
      `, {
        headers: { "Content-Type": "text/html; charset=utf-8" }
      });
    }

    return env.ASSETS.fetch(request);
  },
};
