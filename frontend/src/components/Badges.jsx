export function SeverityBadge({ severity }) {
  return (
    <span className={`badge severity-${severity.toLowerCase()}`}>
      {severity}
    </span>
  );
}

const STATUS_LABELS = {
  pending: "Queued",
  running: "Scanning",
  completed: "Completed",
  failed: "Failed",
};

export function StatusBadge({ status, hasErrors = false }) {
  const label =
    status === "completed" && hasErrors
      ? "Completed with errors"
      : STATUS_LABELS[status] ?? status;

  return (
    <span className={`status status-${status}${hasErrors ? " status-partial" : ""}`}>
      {(status === "pending" || status === "running") && (
        <span className="spinner" aria-hidden="true" />
      )}
      {label}
    </span>
  );
}
