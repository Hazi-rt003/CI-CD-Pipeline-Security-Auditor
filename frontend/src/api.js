// Small wrapper around the FastAPI backend.

import { clearToken, getToken, saveToken } from "./token.js";

// Fired when the API rejects the saved token (expired or revoked);
// AuthProvider listens and logs the user out.
export const LOGGED_OUT_EVENT = "auditor:logged-out";

export class ApiError extends Error {
  constructor(message, status, detail) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

function errorMessage(detail, status) {
  if (typeof detail === "string") return detail;
  if (detail?.message) return detail.message;
  if (Array.isArray(detail) && detail[0]?.msg) return detail[0].msg;
  return `Request failed (HTTP ${status}).`;
}

async function request(path, options = {}) {
  const { auth = true, headers = {}, ...rest } = options;
  const token = auth ? getToken() : null;
  let response;

  try {
    response = await fetch(`/api${path}`, {
      ...rest,
      headers: {
        ...(typeof rest.body === "string" ? { "Content-Type": "application/json" } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
    });
  } catch {
    throw new ApiError(
      "Cannot reach the backend. Is uvicorn running on port 8000?",
      0
    );
  }

  const body = await response.json().catch(() => null);

  if (response.status === 401 && token) {
    clearToken();
    window.dispatchEvent(new Event(LOGGED_OUT_EVENT));
  }

  if (!response.ok) {
    throw new ApiError(
      errorMessage(body?.detail, response.status),
      response.status,
      body?.detail
    );
  }

  return body;
}

function query(params) {
  const search = new URLSearchParams();

  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, value);
    }
  });

  const text = search.toString();
  return text ? `?${text}` : "";
}

export const api = {
  register: (email, password) =>
    request("/auth/register", {
      method: "POST",
      auth: false,
      body: JSON.stringify({ email, password }),
    }),

  // Standard OAuth2 password form: the email goes in "username".
  async login(email, password, rememberMe) {
    const result = await request("/auth/login", {
      method: "POST",
      auth: false,
      body: new URLSearchParams({
        username: email,
        password,
        remember_me: rememberMe ? "true" : "false",
      }),
    });
    saveToken(result.access_token, result.expires_in, rememberMe);
    return result;
  },

  me: () => request("/auth/me"),

  createScan: (repositoryUrl) =>
    request("/scans", {
      method: "POST",
      body: JSON.stringify({ repository_url: repositoryUrl }),
    }),

  listScans: (params = {}) => request(`/scans${query(params)}`),

  getScan: (id) => request(`/scans/${id}`),

  getFindings: (id) => request(`/scans/${id}/findings`),

  listRepositories: () => request("/repositories"),

  // Links and new tabs cannot carry the Authorization header, so ask the
  // API for a short-lived token that only opens this scan's report.
  async reportUrl(id, format = "html", download = true) {
    const { token } = await request(`/scans/${id}/report-link`, { method: "POST" });
    return `/api/scans/${id}/report${query({ format, download, token })}`;
  },
};
