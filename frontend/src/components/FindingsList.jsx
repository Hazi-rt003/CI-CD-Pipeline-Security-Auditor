import { useMemo, useState } from "react";

import { SCANNERS } from "../format.js";
import { SeverityBadge } from "./Badges.jsx";

const DETAIL_LABELS = {
  package: "Package",
  version: "Installed version",
  fixed_version: "Fixed in",
  ecosystem: "Ecosystem",
  vulnerability_id: "Advisory",
  aliases: "Also known as",
  commit: "Commit",
  author: "Author",
  commit_date: "Committed",
  fingerprint: "Fingerprint",
  occurrences: "Commits containing it",
};

function advisoryUrl(id) {
  if (/^(GHSA|PYSEC|CVE|RUSTSEC|GO|OSV)-/i.test(id)) {
    return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
  }
  return null;
}

function DetailValue({ name, value }) {
  if (Array.isArray(value)) {
    return value.map((item, index) => (
      <span key={item}>
        {index > 0 && ", "}
        <DetailValue name="vulnerability_id" value={item} />
      </span>
    ));
  }

  if (name === "vulnerability_id" && advisoryUrl(String(value))) {
    return (
      <a href={advisoryUrl(String(value))} target="_blank" rel="noreferrer noopener">
        {value}
      </a>
    );
  }

  return <code>{String(value)}</code>;
}

function FindingRow({ finding }) {
  const [open, setOpen] = useState(false);
  const details = Object.entries(finding.details).filter(
    ([, value]) => value !== null && value !== "" && !(Array.isArray(value) && !value.length)
  );

  return (
    <li className={`finding ${open ? "open" : ""}`}>
      <button
        type="button"
        className="finding-summary"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
      >
        <SeverityBadge severity={finding.severity} />
        <span className="finding-text">
          <span className="finding-title">{finding.title}</span>
          <span className="finding-description">{finding.description}</span>
        </span>
        <span className="finding-location">
          {finding.file}
          {finding.line ? `:${finding.line}` : ""}
        </span>
        <span className="chevron" aria-hidden="true">›</span>
      </button>

      {open && (
        <div className="finding-body">
          <p className="finding-meta">
            <code>{finding.rule_id}</code>
            <span>{SCANNERS[finding.scanner] ?? finding.scanner} scanner</span>
          </p>
          <p>{finding.description}</p>
          <div className="recommendation">
            <strong>Recommendation</strong>
            <p>{finding.recommendation}</p>
          </div>
          {details.length > 0 && (
            <dl className="finding-details">
              {details.map(([key, value]) => (
                <div key={key}>
                  <dt>{DETAIL_LABELS[key] ?? key}</dt>
                  <dd>
                    <DetailValue name={key} value={value} />
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      )}
    </li>
  );
}

export default function FindingsList({ findings, severity, onClearSeverity }) {
  const [scanner, setScanner] = useState("all");
  const [search, setSearch] = useState("");

  const scannerCounts = useMemo(() => {
    const counts = { all: findings.length };
    Object.keys(SCANNERS).forEach((key) => {
      counts[key] = findings.filter((f) => f.scanner === key).length;
    });
    return counts;
  }, [findings]);

  const visible = useMemo(() => {
    const term = search.trim().toLowerCase();

    return findings.filter(
      (finding) =>
        (scanner === "all" || finding.scanner === scanner) &&
        (!severity || finding.severity === severity) &&
        (!term ||
          [finding.title, finding.rule_id, finding.file, finding.description,
            JSON.stringify(finding.details)]
            .join(" ")
            .toLowerCase()
            .includes(term))
    );
  }, [findings, scanner, severity, search]);

  return (
    <section className="panel">
      <div className="findings-toolbar">
        <div className="tabs" role="tablist">
          {["all", ...Object.keys(SCANNERS)].map((key) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={scanner === key}
              className={scanner === key ? "active" : ""}
              onClick={() => setScanner(key)}
            >
              {key === "all" ? "All" : SCANNERS[key]}
              <span className="tab-count">{scannerCounts[key]}</span>
            </button>
          ))}
        </div>
        <input
          type="search"
          className="search"
          placeholder="Search findings…"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          aria-label="Search findings"
        />
      </div>

      {severity && (
        <p className="filter-note">
          Showing <strong>{severity}</strong> findings only.{" "}
          <button type="button" className="link" onClick={onClearSeverity}>
            Show all severities
          </button>
        </p>
      )}

      {visible.length ? (
        <ul className="findings">
          {visible.map((finding) => (
            <FindingRow key={finding.id} finding={finding} />
          ))}
        </ul>
      ) : (
        <p className="empty-state">
          {findings.length ? "No findings match these filters." : "No security issues were found."}
        </p>
      )}
    </section>
  );
}
