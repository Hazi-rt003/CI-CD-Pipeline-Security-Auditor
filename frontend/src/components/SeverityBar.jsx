import { SEVERITIES } from "../format.js";

// Stacked horizontal bar showing the share of each severity level.
export default function SeverityBar({ summary, height = 8 }) {
  if (!summary.total) {
    return <div className="severity-bar empty" style={{ height }} />;
  }

  const label = SEVERITIES.filter((s) => summary[s.toLowerCase()])
    .map((s) => `${summary[s.toLowerCase()]} ${s}`)
    .join(", ");

  return (
    <div className="severity-bar" style={{ height }} role="img" aria-label={label} title={label}>
      {SEVERITIES.map((severity) => {
        const count = summary[severity.toLowerCase()];

        return count ? (
          <span
            key={severity}
            className={`fill-${severity.toLowerCase()}`}
            style={{ flexGrow: count }}
          />
        ) : null;
      })}
    </div>
  );
}
