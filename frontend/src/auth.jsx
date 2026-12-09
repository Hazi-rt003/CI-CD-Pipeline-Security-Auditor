import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { api, LOGGED_OUT_EVENT } from "./api.js";
import { clearToken, getSession } from "./token.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  // undefined = still checking the saved token, null = logged out.
  const [user, setUser] = useState(() => (getSession() ? undefined : null));
  const [sessionExpired, setSessionExpired] = useState(false);

  useEffect(() => {
    if (user !== undefined) return;

    api.me()
      .then(setUser)
      .catch(() => {
        clearToken();
        setUser(null);
      });
  }, [user]);

  // The API answered 401: the token expired or is no longer valid.
  useEffect(() => {
    const onLoggedOut = () => {
      setUser(null);
      setSessionExpired(true);
    };
    window.addEventListener(LOGGED_OUT_EVENT, onLoggedOut);
    return () => window.removeEventListener(LOGGED_OUT_EVENT, onLoggedOut);
  }, []);

  // Log out exactly when the token expires, even if the page is idle.
  useEffect(() => {
    const session = getSession();
    if (!user || !session) return;

    // setTimeout cannot wait longer than ~24.8 days.
    const delay = Math.min(session.expiresAt - Date.now(), 2 ** 31 - 1);
    const timer = setTimeout(() => {
      clearToken();
      setUser(null);
      setSessionExpired(true);
    }, delay);
    return () => clearTimeout(timer);
  }, [user]);

  const login = useCallback(async (email, password, rememberMe) => {
    await api.login(email, password, rememberMe);
    setSessionExpired(false);
    setUser(await api.me());
  }, []);

  const logout = useCallback(() => {
    clearToken();
    setSessionExpired(false);
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider value={{ user, login, logout, sessionExpired }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}

// Wraps pages that need a logged-in user; others go to the login page
// and come back here afterwards.
export function RequireAuth({ children }) {
  const { user } = useAuth();
  const location = useLocation();

  if (user === undefined) {
    return (
      <div className="loading-page">
        <span className="spinner large" aria-hidden="true" />
        <span className="visually-hidden">Loading…</span>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace state={{ from: location }} />;
  }

  return children;
}

// Login and register pages: a logged-in user is sent to the dashboard.
export function GuestOnly({ children }) {
  const { user } = useAuth();
  const location = useLocation();

  if (user) {
    const from = location.state?.from;
    return <Navigate to={from ? from.pathname + from.search : "/"} replace />;
  }

  return children;
}
