import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { api } from "../api.js";
import { StatusBadge } from "../components/Badges.jsx";
import FindingsList from "../components/FindingsList.jsx";
import SeverityBar from "../components/SeverityBar.jsx";
import SeverityCards from "../components/SeverityCards.jsx";
import {
  SCANNERS,
  SCANNER_DESCRIPTIONS,
  duration,
  formatDate,
  isActive,
  shortSha,
} from "../format.js";

const POLL_INTERVAL_MS = 2000;

export default function ScanDetail() {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState(null);
  const [error, setError] = useState(null);
  const [severity, setSeverity] = useState(null);

  // Load the scan, and keep polling while it is still running.
  useEffect(() => {
    let cancelled = false;
    let timer;

    setScan(null);
    setFindings(null);
    setError(null);
    setSeverity(null);

    async function load() {
      try {
        const data = await api.getScan(scanId);
        if (cancelled) return;
        setScan(data);

        if (isActive(data)) {
          timer = setTimeout(load, POLL_INTERVAL_MS);
        } else {
          const items = await api.getFindings(scanId);
          if (!cancelled) setFindings(items);
        }
      } catch (err) {
        if (!cancelled) setError(err);
      }
    }

    load();

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [scanId]);

  if (error) {
    return (
      <div className="panel error-panel">
        <h2>{error.status === 404 ? "Scan not found" : "Could not load scan"}</h2>
        <p>{error.message}</p>
        <Link to="/">← Back to dashboard</Link>
      </div>
    );
  }

  if (!scan) return <p className="loading">Loading scan…</p>;

  const scannerErrors = Object.entries(scan.scanner_errors);
  const took = duration(scan.started_at, scan.completed_at);

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <p className="breadcrumb">
            <Link to="/history">Scan history</Link> / Scan #{scan.id}
          </p>
          <h1>{scan.repository.name}</h1>
          <p className="muted repo-url">{scan.repository.url}</p>
        </div>
        <StatusBadge status={scan.status} hasErrors={scannerErrors.length > 0} />
      </div>

      <dl className="scan-meta">
        <div><dt>Commit</dt><dd>{scan.commit_sha ? <code title={scan.commit_sha}>{shortSha(scan.commit_sha)}</code> : "Not a Git checkout"}</dd></div>
        <div><dt>Started</dt><dd>{formatDate(scan.started_at || scan.created_at)}</dd></div>
        <div><dt>Duration</dt><dd>{took ?? "—"}</dd></div>
        <div><dt>Findings</dt><dd>{scan.status === "completed" ? scan.summary.total : "—"}</dd></div>
      </dl>

      {isActive(scan) && (
        <div className="panel progress-panel">
          <span className="spinner large" aria-hidden="true" />
          <div>
            <h2>{scan.status === "pending" ? "Waiting to start…" : "Scanning repository…"}</h2>
            <p className="muted">
              Cloning the repository and running the workflow, secret and
              dependency scanners. This page updates automatically.
            </p>
          </div>
        </div>
      )}

      {scan.status === "failed" && (
        <div className="alert alert-error" role="alert">
          <strong>Scan failed.</strong> {scan.error_message}
        </div>
      )}

      {scannerErrors.length > 0 && (
        <div className="alert alert-warning">
          <strong>Some scanners did not complete, so results may be incomplete:</strong>
          <ul>
            {scannerErrors.map(([name, message]) => (
              <li key={name}>
                <strong>{SCANNERS[name] ?? name}:</strong> {message}
              </li>
            ))}
          </ul>
        </div>
      )}

      {!isActive(scan) && (
        <>
          <section className="panel">
            <div className="panel-header row">
              <h2>Severity summary</h2>
              <ReportMenu scanId={scan.id} />
            </div>
            <SeverityCards summary={scan.summary} selected={severity} onSelect={setSeverity} />
            <SeverityBar summary={scan.summary} height={10} />

            <div className="scanner-cards">
              {Object.entries(SCANNERS).map(([key, label]) => {
                const failed = key in scan.scanner_errors;
                const count = findings?.filter((f) => f.scanner === key).length;

                return (
                  <div key={key} className={`scanner-card${failed ? " failed" : ""}`}>
                    <span className="scanner-name">{label}</span>
                    <span className="muted">{SCANNER_DESCRIPTIONS[key]}</span>
                    <span className="scanner-count">
                      {failed ? "Failed" : count === undefined ? "…" : `${count} finding${count === 1 ? "" : "s"}`}
                    </span>
                  </div>
                );
              })}
            </div>
          </section>

          {findings === null ? (
            <p className="loading">Loading findings…</p>
          ) : (
            <FindingsList
              findings={findings}
              severity={severity}
              onClearSeverity={() => setSeverity(null)}
            />
          )}
        </>
      )}
    </div>
  );
}

function ReportMenu({ scanId }) {
  const [error, setError] = useState(null);

  async function download(format) {
    setError(null);

    try {
      const link = document.createElement("a");
      link.href = await api.reportUrl(scanId, format);
      link.download = "";
      link.click();
    } catch (err) {
      setError(err.message);
    }
  }

  async function view() {
    setError(null);
    // Open the tab during the click so popup blockers allow it, then
    // point it at the report once the link token has been fetched.
    const tab = window.open("", "_blank");

    try {
      const url = await api.reportUrl(scanId, "html", false);

      if (tab) {
        tab.opener = null;
        tab.location.href = url;
      } else {
        window.location.href = url;
      }
    } catch (err) {
      tab?.close();
      setError(err.message);
    }
  }

  return (
    <div className="report-actions">
      <button type="button" className="button" onClick={() => download("pdf")}>
        Download PDF
      </button>
      <button type="button" className="button" onClick={() => download("excel")}>
        Download Excel
      </button>
      <button type="button" className="button" onClick={view}>
        View report
      </button>
      {error && <p className="form-error small" role="alert">{error}</p>}
    </div>
  );
}
