export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Unknown"];

export const SCANNERS = {
  workflow: "Workflow",
  secrets: "Secrets",
  dependencies: "Dependencies",
};

export const SCANNER_DESCRIPTIONS = {
  workflow: "GitHub Actions configuration",
  secrets: "Gitleaks",
  dependencies: "OSV-Scanner",
};

export const isActive = (scan) =>
  scan.status === "pending" || scan.status === "running";

export function formatDate(value) {
  if (!value) return "—";

  return new Date(value).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function timeAgo(value) {
  if (!value) return "—";

  const seconds = Math.round((Date.now() - new Date(value)) / 1000);

  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  if (seconds < 86400 * 30) return `${Math.round(seconds / 86400)} d ago`;

  return formatDate(value);
}

export function duration(start, end) {
  if (!start || !end) return null;

  const seconds = Math.max(0, Math.round((new Date(end) - new Date(start)) / 1000));

  return seconds < 60
    ? `${seconds}s`
    : `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

export const shortSha = (sha) => (sha ? sha.slice(0, 7) : "—");
