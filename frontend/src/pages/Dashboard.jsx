import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api.js";
import { StatusBadge } from "../components/Badges.jsx";
import ScanForm from "../components/ScanForm.jsx";
import ScanTable from "../components/ScanTable.jsx";
import SeverityBar from "../components/SeverityBar.jsx";
import { isActive, timeAgo } from "../format.js";

const POLL_INTERVAL_MS = 3000;

export default function Dashboard() {
  const [scans, setScans] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    let timer;

    async function load() {
      try {
        const data = await api.listScans({ limit: 200 });
        if (cancelled) return;
        setScans(data);
        setError(null);

        // Refresh while any scan is still in progress.
        if (data.some(isActive)) timer = setTimeout(load, POLL_INTERVAL_MS);
      } catch (err) {
        if (!cancelled) setError(err);
      }
    }

    load();

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, []);

  // Latest scan of each repository, and its latest *completed* scan
  // (which reflects the repository's current security posture).
  const repositories = useMemo(() => {
    if (!scans) return [];

    const byRepository = new Map();

    for (const scan of scans) {
      const entry = byRepository.get(scan.repository.id) ?? {
        repository: scan.repository,
        latest: scan,
        latestCompleted: null,
        scanCount: 0,
      };

      entry.scanCount += 1;
      if (!entry.latestCompleted && scan.status === "completed") {
        entry.latestCompleted = scan;
      }

      byRepository.set(scan.repository.id, entry);
    }

    return [...byRepository.values()];
  }, [scans]);

  const totals = useMemo(() => {
    const sum = { total: 0, critical: 0, high: 0 };

    repositories.forEach(({ latestCompleted }) => {
      if (!latestCompleted) return;
      sum.total += latestCompleted.summary.total;
      sum.critical += latestCompleted.summary.critical;
      sum.high += latestCompleted.summary.high;
    });

    return sum;
  }, [repositories]);

  return (
    <div className="stack">
      <ScanForm />

      {error && (
        <div className="alert alert-error" role="alert">{error.message}</div>
      )}

      {scans === null && !error && <p className="loading">Loading…</p>}

      {scans !== null && (
        <>
          <div className="stat-grid">
            <Stat label="Repositories" value={repositories.length} />
            <Stat label="Scans run" value={scans.length} />
            <Stat
              label="Open findings"
              value={totals.total}
              hint="From each repository's latest scan"
            />
            <Stat
              label="Critical & high"
              value={totals.critical + totals.high}
              tone={totals.critical + totals.high ? "danger" : undefined}
              hint={`${totals.critical} critical · ${totals.high} high`}
            />
          </div>

          {repositories.length > 0 && (
            <section className="panel">
              <div className="panel-header">
                <h2>Repositories</h2>
                <p className="muted">Security posture from each repository's latest completed scan.</p>
              </div>
              <ul className="repo-list">
                {repositories.map((entry) => (
                  <RepositoryRow key={entry.repository.id} {...entry} />
                ))}
              </ul>
            </section>
          )}

          <section className="panel">
            <div className="panel-header row">
              <h2>Recent scans</h2>
              {scans.length > 8 && <Link to="/history">View all →</Link>}
            </div>
            <ScanTable scans={scans.slice(0, 8)} />
          </section>
        </>
      )}
    </div>
  );
}

function Stat({ label, value, hint, tone }) {
  return (
    <div className={`stat${tone ? ` stat-${tone}` : ""}`}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {hint && <span className="stat-hint">{hint}</span>}
    </div>
  );
}

function RepositoryRow({ repository, latest, latestCompleted, scanCount }) {
  const summary = latestCompleted?.summary;
  const target = latestCompleted ?? latest;

  return (
    <li>
      <Link to={`/scans/${target.id}`} className="repo-row">
        <div className="repo-info">
          <span className="repo-name">{repository.name}</span>
          <span className="muted small">
            {scanCount} scan{scanCount === 1 ? "" : "s"} · last {timeAgo(latest.created_at)}
          </span>
        </div>
        <div className="repo-bar">
          {summary ? (
            <>
              <SeverityBar summary={summary} />
              <span className="small">
                {summary.critical > 0 && <span className="text-critical">{summary.critical} critical · </span>}
                {summary.high > 0 && <span className="text-high">{summary.high} high · </span>}
                {summary.total} total
              </span>
            </>
          ) : (
            <span className="muted small">No completed scan yet</span>
          )}
        </div>
        {(isActive(latest) || latest.status === "failed") && (
          <StatusBadge status={latest.status} />
        )}
      </Link>
    </li>
  );
}
