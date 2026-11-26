import { Link, useNavigate } from "react-router-dom";

import { duration, formatDate, timeAgo } from "../format.js";
import { StatusBadge } from "./Badges.jsx";
import SeverityBar from "./SeverityBar.jsx";

export default function ScanTable({ scans, showRepository = true }) {
  const navigate = useNavigate();

  if (!scans.length) {
    return <p className="empty-state">No scans yet.</p>;
  }

  return (
    <div className="table-wrap">
      <table className="scan-table">
        <thead>
          <tr>
            <th>Scan</th>
            {showRepository && <th>Repository</th>}
            <th>Status</th>
            <th className="num">Critical</th>
            <th className="num">High</th>
            <th className="num">Total</th>
            <th className="bar-col">Severity mix</th>
            <th>Started</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => {
            const hasErrors = Object.keys(scan.scanner_errors).length > 0;
            const finished = scan.status === "completed";

            return (
              <tr
                key={scan.id}
                className="clickable"
                onClick={() => navigate(`/scans/${scan.id}`)}
              >
                <td>
                  <Link to={`/scans/${scan.id}`} onClick={(e) => e.stopPropagation()}>
                    #{scan.id}
                  </Link>
                </td>
                {showRepository && (
                  <td className="repo-cell" title={scan.repository.url}>
                    {scan.repository.name}
                  </td>
                )}
                <td>
                  <StatusBadge status={scan.status} hasErrors={hasErrors} />
                </td>
                <td className={`num ${scan.summary.critical ? "text-critical" : "muted"}`}>
                  {finished ? scan.summary.critical : "—"}
                </td>
                <td className={`num ${scan.summary.high ? "text-high" : "muted"}`}>
                  {finished ? scan.summary.high : "—"}
                </td>
                <td className="num">{finished ? scan.summary.total : "—"}</td>
                <td className="bar-col">
                  {finished && <SeverityBar summary={scan.summary} />}
                </td>
                <td title={formatDate(scan.started_at || scan.created_at)}>
                  {timeAgo(scan.started_at || scan.created_at)}
                  {duration(scan.started_at, scan.completed_at) && (
                    <span className="muted"> · {duration(scan.started_at, scan.completed_at)}</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
