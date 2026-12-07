import { Link, NavLink, Route, Routes } from "react-router-dom";

import SettingsMenu from "./components/SettingsMenu.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import History from "./pages/History.jsx";
import ScanDetail from "./pages/ScanDetail.jsx";

export default function App() {
  return (
    <>
      <header className="app-header">
        <div className="container header-inner">
          <Link to="/" className="brand">
            <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">
              <path fill="currentColor" d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3zm-1.2 14.2-3.5-3.5 1.4-1.4 2.1 2.1 4.8-4.8 1.4 1.4-6.2 6.2z" />
            </svg>
            <span>Pipeline Security Auditor</span>
          </Link>
          <nav>
            <NavLink to="/" end>Dashboard</NavLink>
            <NavLink to="/history">Scan history</NavLink>
          </nav>
          <SettingsMenu />
        </div>
      </header>

      <main className="container">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/history" element={<History />} />
          <Route path="/scans/:scanId" element={<ScanDetail />} />
          <Route
            path="*"
            element={
              <div className="panel">
                <h2>Page not found</h2>
                <Link to="/">← Back to dashboard</Link>
              </div>
            }
          />
        </Routes>
      </main>
    </>
  );
}
