export default function AuthLayout({ title, subtitle, brand = false, children }) {
  return (
    <div className="auth-page">
      <section className="auth-card panel">
        {brand && <p className="auth-brand">Pipeline Security Auditor</p>}
        <h1>{title}</h1>
        {subtitle && <p className="muted">{subtitle}</p>}
        <div className="auth-body">{children}</div>
      </section>
    </div>
  );
}
