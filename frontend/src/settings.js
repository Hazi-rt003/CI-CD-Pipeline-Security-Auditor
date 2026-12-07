import { useCallback, useEffect, useState } from "react";

// Display preferences, saved in this browser only. index.html applies
// the saved values before the app loads so the page never flashes in
// the wrong theme or size.

const STORAGE_KEY = "auditor-settings";

export const THEMES = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

export const FONT_SIZES = [
  { value: "small", label: "Small" },
  { value: "default", label: "Default" },
  { value: "large", label: "Large" },
  { value: "x-large", label: "Extra large" },
];

const DEFAULTS = { theme: "system", fontSize: "default" };

function load() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY)) || {};
    return {
      theme: THEMES.some((t) => t.value === saved.theme) ? saved.theme : DEFAULTS.theme,
      fontSize: FONT_SIZES.some((f) => f.value === saved.fontSize)
        ? saved.fontSize
        : DEFAULTS.fontSize,
    };
  } catch {
    return DEFAULTS;
  }
}

function apply({ theme, fontSize }) {
  const root = document.documentElement;

  if (theme === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", theme);

  if (fontSize === "default") root.removeAttribute("data-font-size");
  else root.setAttribute("data-font-size", fontSize);
}

export function useSettings() {
  const [settings, setSettings] = useState(load);

  useEffect(() => {
    apply(settings);

    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Storage unavailable (e.g. private mode): settings last for this visit.
    }
  }, [settings]);

  const update = useCallback(
    (changes) => setSettings((current) => ({ ...current, ...changes })),
    []
  );

  return [settings, update];
}
