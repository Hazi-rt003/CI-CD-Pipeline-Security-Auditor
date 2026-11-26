import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api } from "../api.js";

export default function ScanForm() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      const scan = await api.createScan(url.trim());
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(err);
      setSubmitting(false);
    }
  }

  const runningScanId = error?.status === 409 ? error.detail?.scan_id : null;

  return (
    <form className="scan-form panel" onSubmit={handleSubmit}>
      <div className="panel-header">
        <h2>Scan a repository</h2>
        <p className="muted">
          Checks GitHub Actions workflows, hardcoded secrets and vulnerable
          dependencies.
        </p>
      </div>

      <div className="scan-form-row">
        <label className="visually-hidden" htmlFor="repository-url">
          Repository URL
        </label>
        <input
          id="repository-url"
          type="text"
          placeholder="https://github.com/owner/repository"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          disabled={submitting}
          required
          autoComplete="off"
          spellCheck="false"
        />
        <button type="submit" className="primary" disabled={submitting || !url.trim()}>
          {submitting ? "Starting…" : "Start scan"}
        </button>
      </div>

      {error && (
        <p className="form-error" role="alert">
          {error.message}
          {runningScanId && (
            <>
              {" "}
              <Link to={`/scans/${runningScanId}`}>View the running scan →</Link>
            </>
          )}
        </p>
      )}
    </form>
  );
}
