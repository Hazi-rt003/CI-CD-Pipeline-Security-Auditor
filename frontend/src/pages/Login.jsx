import { useState } from "react";
import { Link, useLocation } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import AuthLayout from "../components/AuthLayout.jsx";

export default function Login() {
  const { login, sessionExpired } = useAuth();
  const location = useLocation();
  const [email, setEmail] = useState(location.state?.email ?? "");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(event) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      await login(email.trim(), password, rememberMe);
      // GuestOnly redirects once the user is set.
    } catch (err) {
      setError(err);
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout title="Log in" brand>
      {sessionExpired && !error && (
        <p className="alert alert-warning" role="status">
          Your session has expired. Please log in again.
        </p>
      )}

      <form className="auth-form" onSubmit={handleSubmit}>
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
            autoFocus
          />
        </label>

        <label className="field">
          <span>Password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>

        <label className="checkbox">
          <input
            type="checkbox"
            checked={rememberMe}
            onChange={(event) => setRememberMe(event.target.checked)}
          />
          <span>
            Remember me
            <small className="muted">Stay logged in on this device after closing the browser.</small>
          </span>
        </label>

        {error && <p className="alert alert-error" role="alert">{error.message}</p>}

        <button type="submit" className="primary" disabled={submitting}>
          {submitting ? "Logging in…" : "Log in"}
        </button>
      </form>

      <p className="auth-switch">
        New here? <Link to="/register">Create an account</Link>
      </p>
    </AuthLayout>
  );
}
