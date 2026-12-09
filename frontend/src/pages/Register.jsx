import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../api.js";
import { useAuth } from "../auth.jsx";
import AuthLayout from "../components/AuthLayout.jsx";

const MIN_LENGTH = 10;

export default function Register() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const tooShort = password.length > 0 && password.length < MIN_LENGTH;
  const mismatch = confirm.length > 0 && confirm !== password;

  async function handleSubmit(event) {
    event.preventDefault();
    if (password.length < MIN_LENGTH || password !== confirm) return;

    setError(null);
    setSubmitting(true);

    try {
      await api.register(email.trim(), password);
      // Signed up: log straight in (GuestOnly then opens the dashboard).
      await login(email.trim(), password, false);
    } catch (err) {
      setError(err);
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout title="Create an account" subtitle="Your scans are private to your account.">
      <form className="auth-form" onSubmit={handleSubmit}>
        <label className="field">
          <span>Email</span>
          <input
            type="email"
            autoComplete="email"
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
            autoComplete="new-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            minLength={MIN_LENGTH}
            maxLength={128}
            required
            aria-invalid={tooShort}
            aria-describedby="password-hint"
          />
          <small id="password-hint" className={tooShort ? "hint invalid" : "hint"}>
            At least {MIN_LENGTH} characters. A passphrase of a few words works well.
          </small>
        </label>

        <label className="field">
          <span>Confirm password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(event) => setConfirm(event.target.value)}
            required
            aria-invalid={mismatch}
          />
          {mismatch && <small className="hint invalid">Passwords do not match.</small>}
        </label>

        {error && <p className="alert alert-error" role="alert">{error.message}</p>}

        <button
          type="submit"
          className="primary"
          disabled={submitting || password.length < MIN_LENGTH || password !== confirm}
        >
          {submitting ? "Creating account…" : "Create account"}
        </button>
      </form>

      <p className="auth-switch">
        Already have an account? <Link to="/login">Log in</Link>
      </p>
    </AuthLayout>
  );
}
