import { useEffect, useId, useRef, useState } from "react";

import { SEVERITIES } from "../format.js";
import { FONT_SIZES, THEMES, useSettings } from "../settings.js";

// WCAG 2.1 AA minimums: normal text 4.5:1, graphics such as bars 3:1.
const TEXT_MINIMUM = 4.5;
const GRAPHIC_MINIMUM = 3;

function parseColour(value) {
  const [r, g, b] = (value.match(/[\d.]+/g) || []).map(Number);
  return [r, g, b];
}

function luminance(colour) {
  const [r, g, b] = parseColour(colour).map((channel) => {
    const c = channel / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}

function Ratio({ value, minimum, label }) {
  if (value == null) return <td />;

  const passes = value >= minimum;

  return (
    <td className={passes ? "ratio pass" : "ratio fail"}>
      <span className="visually-hidden">{label}: </span>
      {value.toFixed(1)}:1 <span aria-hidden="true">{passes ? "✓" : "✗"}</span>
      <span className="visually-hidden">{passes ? " passes" : " fails"}</span>
    </td>
  );
}

function ColourCheck({ panelRef, theme }) {
  const rowsRef = useRef(null);
  const [results, setResults] = useState({});

  useEffect(() => {
    // Measure after the new theme has been applied to the page.
    const measure = () => {
      const panel = panelRef.current;
      const rows = rowsRef.current;
      if (!panel || !rows) return;

      const surface = getComputedStyle(panel).backgroundColor;
      const measured = {};

      for (const row of rows.querySelectorAll("[data-severity]")) {
        const badge = getComputedStyle(row.querySelector(".badge"));
        const fill = getComputedStyle(row.querySelector(".swatch")).backgroundColor;

        measured[row.dataset.severity] = {
          badge: contrast(badge.color, badge.backgroundColor),
          text: contrast(badge.color, surface),
          bar: contrast(fill, surface),
        };
      }

      setResults(measured);
    };

    const frame = requestAnimationFrame(measure);
    const scheme = window.matchMedia("(prefers-color-scheme: dark)");
    scheme.addEventListener("change", measure);

    return () => {
      cancelAnimationFrame(frame);
      scheme.removeEventListener("change", measure);
    };
  }, [panelRef, theme]);

  const failures = Object.values(results).filter(
    (r) => r.badge < TEXT_MINIMUM || r.text < TEXT_MINIMUM || r.bar < GRAPHIC_MINIMUM
  ).length;

  return (
    <>
      <table className="colour-check" ref={rowsRef}>
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col" title="Badge text on its badge background (needs 4.5:1)">Badge</th>
            <th scope="col" title="Severity text on the panel (needs 4.5:1)">Text</th>
            <th scope="col" title="Severity bar on the panel (needs 3:1)">Bar</th>
          </tr>
        </thead>
        <tbody>
          {SEVERITIES.map((severity) => {
            const key = severity.toLowerCase();
            const result = results[severity];

            return (
              <tr key={severity} data-severity={severity}>
                <th scope="row">
                  <span className="swatch" style={{ background: `var(--${key})` }} aria-hidden="true" />
                  <span className={`badge severity-${key}`}>{severity}</span>
                </th>
                <Ratio value={result?.badge} minimum={TEXT_MINIMUM} label="Badge" />
                <Ratio value={result?.text} minimum={TEXT_MINIMUM} label="Text" />
                <Ratio value={result?.bar} minimum={GRAPHIC_MINIMUM} label="Bar" />
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className={`check-summary ${failures ? "fail" : "pass"}`} role="status">
        {Object.keys(results).length === 0
          ? "Measuring…"
          : failures
            ? `${failures} severity colour${failures > 1 ? "s" : ""} below WCAG AA in this theme.`
            : "All severity colours meet WCAG AA contrast in this theme."}
      </p>
    </>
  );
}

function Choice({ legend, name, options, value, onChange }) {
  return (
    <fieldset className="segmented">
      <legend>{legend}</legend>
      <div className="segmented-options">
        {options.map((option) => (
          <label key={option.value} className={option.value === value ? "selected" : ""}>
            <input
              type="radio"
              name={name}
              value={option.value}
              checked={option.value === value}
              onChange={() => onChange(option.value)}
            />
            {option.label}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export default function SettingsMenu() {
  const [settings, update] = useSettings();
  const [open, setOpen] = useState(false);
  const wrapperRef = useRef(null);
  const buttonRef = useRef(null);
  const panelRef = useRef(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) return;

    const onPointerDown = (event) => {
      if (!wrapperRef.current?.contains(event.target)) setOpen(false);
    };
    const onKeyDown = (event) => {
      if (event.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <div className="settings" ref={wrapperRef}>
      <button
        ref={buttonRef}
        type="button"
        className={`icon-button${open ? " active" : ""}`}
        aria-label="Settings"
        title="Settings"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((value) => !value)}
      >
        <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
          <path
            fill="currentColor"
            d="M19.14 12.94a7.07 7.07 0 0 0 0-1.88l2.03-1.58a.5.5 0 0 0 .12-.64l-1.92-3.32a.5.5 0 0 0-.6-.22l-2.39.96a7.03 7.03 0 0 0-1.63-.94l-.36-2.54a.5.5 0 0 0-.5-.42h-3.84a.5.5 0 0 0-.5.42l-.36 2.54c-.59.24-1.13.56-1.63.94l-2.39-.96a.5.5 0 0 0-.6.22L2.65 8.84a.5.5 0 0 0 .12.64l2.03 1.58a7.07 7.07 0 0 0 0 1.88l-2.03 1.58a.5.5 0 0 0-.12.64l1.92 3.32c.13.22.39.3.6.22l2.39-.96c.5.38 1.04.7 1.63.94l.36 2.54c.04.24.25.42.5.42h3.84c.25 0 .46-.18.5-.42l.36-2.54c.59-.24 1.13-.56 1.63-.94l2.39.96c.22.08.47 0 .6-.22l1.92-3.32a.5.5 0 0 0-.12-.64l-2.03-1.58zM12 15.5A3.5 3.5 0 1 1 12 8.5a3.5 3.5 0 0 1 0 7z"
          />
        </svg>
      </button>

      {open && (
        <div
          id={panelId}
          ref={panelRef}
          className="settings-panel"
          role="dialog"
          aria-label="Display settings"
        >
          <h2>Settings</h2>

          <Choice
            legend="Theme"
            name="theme"
            options={THEMES}
            value={settings.theme}
            onChange={(theme) => update({ theme })}
          />

          <Choice
            legend="Text size"
            name="font-size"
            options={FONT_SIZES}
            value={settings.fontSize}
            onChange={(fontSize) => update({ fontSize })}
          />

          <section className="settings-section" aria-labelledby={`${panelId}-check`}>
            <h3 id={`${panelId}-check`}>Colour check</h3>
            <p className="muted small">
              Contrast of each severity colour in the current theme, measured
              against WCAG AA (text 4.5:1, bars 3:1).
            </p>
            <ColourCheck panelRef={panelRef} theme={settings.theme} />
          </section>
        </div>
      )}
    </div>
  );
}
