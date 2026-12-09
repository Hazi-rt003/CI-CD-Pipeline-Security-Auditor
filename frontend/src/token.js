// Where the login token is kept.
//
// Known limitation: the token is readable by JavaScript, so a successful
// cross-site scripting (XSS) attack could steal it. An httpOnly cookie
// would avoid that but needs CSRF protection; for this project
// Web Storage is an accepted trade-off. React escapes all rendered text
// and the reports are served with a script-blocking CSP, which reduces
// the XSS risk.
//
// "Remember me" → localStorage: survives closing the browser, until the
// token expires (REMEMBER_ME_DAYS on the server).
// Otherwise → sessionStorage: cleared when the browser tab is closed,
// and the token itself expires after ACCESS_TOKEN_MINUTES.

const KEY = "auditor-session";

function read(storage) {
  try {
    const session = JSON.parse(storage.getItem(KEY));
    if (session?.token && session.expiresAt > Date.now()) return session;
    storage.removeItem(KEY);
  } catch {
    // Storage unavailable or corrupt: treat as logged out.
  }
  return null;
}

export function getSession() {
  return read(sessionStorage) ?? read(localStorage);
}

export function getToken() {
  return getSession()?.token ?? null;
}

export function saveToken(token, expiresInSeconds, rememberMe) {
  clearToken();
  const session = { token, expiresAt: Date.now() + expiresInSeconds * 1000 };

  try {
    (rememberMe ? localStorage : sessionStorage).setItem(KEY, JSON.stringify(session));
  } catch {
    // Storage blocked: the login works until the page is reloaded.
  }
}

export function clearToken() {
  for (const storage of [localStorage, sessionStorage]) {
    try {
      storage.removeItem(KEY);
    } catch {
      // ignore
    }
  }
}
