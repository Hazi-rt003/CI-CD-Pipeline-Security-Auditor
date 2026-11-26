// Small wrapper around the FastAPI backend.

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
  let response;

  try {
    response = await fetch(`/api${path}`, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
  } catch {
    throw new ApiError(
      "Cannot reach the backend. Is uvicorn running on port 8000?",
      0
    );
  }

  const body = await response.json().catch(() => null);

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
  createScan: (repositoryUrl) =>
    request("/scans", {
      method: "POST",
      body: JSON.stringify({ repository_url: repositoryUrl }),
    }),

  listScans: (params = {}) => request(`/scans${query(params)}`),

  getScan: (id) => request(`/scans/${id}`),

  getFindings: (id) => request(`/scans/${id}/findings`),

  listRepositories: () => request("/repositories"),

  reportUrl: (id, format = "html", download = true) =>
    `/api/scans/${id}/report${query({ format, download })}`,
};
