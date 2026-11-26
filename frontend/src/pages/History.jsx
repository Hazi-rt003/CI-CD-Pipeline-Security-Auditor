import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { api } from "../api.js";
import ScanTable from "../components/ScanTable.jsx";

const PAGE_SIZE = 50;

export default function History() {
  const [searchParams, setSearchParams] = useSearchParams();
  const repositoryId = searchParams.get("repository") ?? "";

  const [repositories, setRepositories] = useState([]);
  const [scans, setScans] = useState(null);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.listRepositories().then(setRepositories).catch(setError);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setScans(null);

    api
      .listScans({ repository_id: repositoryId, limit: PAGE_SIZE })
      .then((data) => {
        if (cancelled) return;
        setScans(data);
        setHasMore(data.length === PAGE_SIZE);
      })
      .catch((err) => !cancelled && setError(err));

    return () => {
      cancelled = true;
    };
  }, [repositoryId]);

  async function loadMore() {
    setLoadingMore(true);

    try {
      const data = await api.listScans({
        repository_id: repositoryId,
        limit: PAGE_SIZE,
        offset: scans.length,
      });
      setScans([...scans, ...data]);
      setHasMore(data.length === PAGE_SIZE);
    } catch (err) {
      setError(err);
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1>Scan history</h1>
          <p className="muted">Every scan run, newest first.</p>
        </div>
        <label className="filter">
          <span className="muted small">Repository</span>
          <select
            value={repositoryId}
            onChange={(event) =>
              setSearchParams(event.target.value ? { repository: event.target.value } : {})
            }
          >
            <option value="">All repositories</option>
            {repositories.map((repository) => (
              <option key={repository.id} value={repository.id}>
                {repository.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && <div className="alert alert-error" role="alert">{error.message}</div>}

      <section className="panel">
        {scans === null ? (
          <p className="loading">Loading scans…</p>
        ) : (
          <>
            <ScanTable scans={scans} showRepository={!repositoryId} />
            {hasMore && (
              <button type="button" className="load-more" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? "Loading…" : "Load more"}
              </button>
            )}
          </>
        )}
      </section>
    </div>
  );
}
