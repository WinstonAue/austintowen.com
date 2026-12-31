// functions/_middleware.js
// Cloudflare Pages Middleware — True edge passcode gate matching Field Notes Liquid Glass

const COOKIE_NAME = "fn_auth";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}

function renderGatePage(errorMessage = "") {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Field Notes — Private</title>
  <style>
    :root {
      --bg: #070709;
      --orb-1: rgba(94, 158, 255, 0.28);
      --orb-2: rgba(168, 85, 247, 0.22);
      --orb-3: rgba(56, 189, 248, 0.16);
      --glass-bg: rgba(28, 28, 34, 0.56);
      --glass-border: rgba(255, 255, 255, 0.16);
      --glass-highlight: rgba(255, 255, 255, 0.28);
      --text: #f5f5f7;
      --muted: rgba(245, 245, 247, 0.62);
      --input-bg: rgba(255, 255, 255, 0.08);
      --btn-bg: #f5f5f7;
      --btn-text: #0a0a0c;
      --err: #ff6b6b;
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f2f2f7;
        --orb-1: rgba(59, 130, 246, 0.22);
        --orb-2: rgba(168, 85, 247, 0.16);
        --orb-3: rgba(14, 165, 233, 0.14);
        --glass-bg: rgba(255, 255, 255, 0.62);
        --glass-border: rgba(255, 255, 255, 0.72);
        --glass-highlight: rgba(255, 255, 255, 0.9);
        --text: #111114;
        --muted: rgba(17, 17, 20, 0.58);
        --input-bg: rgba(0, 0, 0, 0.05);
        --btn-bg: #111114;
        --btn-text: #ffffff;
        --err: #d93025;
      }
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100svh;
      display: grid;
      place-items: center;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", system-ui, sans-serif;
      overflow: hidden;
      position: relative;
    }
    .orb {
      position: fixed;
      border-radius: 50%;
      filter: blur(72px);
      pointer-events: none;
      z-index: 0;
    }
    .orb-1 { width: 340px; height: 340px; background: var(--orb-1); top: -80px; left: -60px; }
    .orb-2 { width: 320px; height: 320px; background: var(--orb-2); bottom: -80px; right: -40px; }
    .orb-3 { width: 240px; height: 240px; background: var(--orb-3); top: 45%; left: 50%; transform: translate(-50%, -50%); }
    .card {
      position: relative;
      z-index: 1;
      width: 100%;
      max-width: 360px;
      padding: 32px 26px 26px;
      border-radius: 28px;
      background: var(--glass-bg);
      border: 1px solid var(--glass-border);
      backdrop-filter: blur(26px) saturate(180%);
      -webkit-backdrop-filter: blur(26px) saturate(180%);
      box-shadow:
        inset 0 1px 0 var(--glass-highlight),
        0 20px 50px rgba(0, 0, 0, 0.28);
      text-align: center;
    }
    h1 {
      font-size: 24px;
      font-weight: 600;
      letter-spacing: -0.03em;
      margin-bottom: 6px;
    }
    p {
      font-size: 14px;
      color: var(--muted);
      margin-bottom: 22px;
      line-height: 1.4;
    }
    form { display: grid; gap: 12px; }
    input[type="password"] {
      width: 100%;
      padding: 13px 16px;
      border-radius: 16px;
      border: 1px solid var(--glass-border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 16px;
      text-align: center;
      letter-spacing: 0.06em;
      outline: none;
    }
    input[type="password"]:focus {
      border-color: var(--text);
    }
    button {
      width: 100%;
      padding: 13px 16px;
      border-radius: 999px;
      border: none;
      background: var(--btn-bg);
      color: var(--btn-text);
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
    }
    .error {
      margin-top: 12px;
      font-size: 13px;
      color: var(--err);
    }
  </style>
</head>
<body>
  <div class="orb orb-1"></div>
  <div class="orb orb-2"></div>
  <div class="orb orb-3"></div>
  <main class="card">
    <h1>Field Notes</h1>
    <p>Enter the passcode to continue.</p>
    <form method="POST" action="/">
      <input
        type="password"
        name="password"
        placeholder="Passcode"
        autocomplete="current-password"
        autofocus
        required
      />
      <button type="submit">Unlock</button>
    </form>
    ${errorMessage ? `<div class="error">${errorMessage}</div>` : ""}
  </main>
</body>
</html>`;
  return new Response(html, {
    status: errorMessage ? 401 : 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const expectedPassword = env.CFP_PASSWORD;

  // Fail closed if the secret isn't configured yet
  if (!expectedPassword) {
    return new Response("Site password is not configured.", { status: 500 });
  }

  const expectedToken = await sha256Hex(`field-notes-v1:${expectedPassword}`);
  const currentCookie = getCookie(request, COOKIE_NAME);

  // Already unlocked
  if (currentCookie === expectedToken) {
    return next();
  }

  // Handle passcode submission
  if (request.method === "POST") {
    const formData = await request.formData();
    const submitted = String(formData.get("password") || "");

    if (submitted === expectedPassword) {
      const url = new URL(request.url);
      return new Response(null, {
        status: 302,
        headers: {
          Location: url.pathname + url.search,
          "Set-Cookie": `${COOKIE_NAME}=${expectedToken}; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
          "Cache-Control": "no-store",
        },
      });
    }
    return renderGatePage("Incorrect passcode. Please try again.");
  }

  // Show the passcode screen
  return renderGatePage();
}
