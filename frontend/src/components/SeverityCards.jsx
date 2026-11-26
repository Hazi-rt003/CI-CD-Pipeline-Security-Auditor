import { SEVERITIES } from "../format.js";

// One card per severity level. When `onSelect` is given the cards act as
// filter toggles.
export default function SeverityCards({ summary, selected, onSelect }) {
  return (
    <div className="severity-cards">
      {SEVERITIES.map((severity) => {
        const count = summary[severity.toLowerCase()];
        const isSelected = selected === severity;
        const Element = onSelect ? "button" : "div";

        return (
          <Element
            key={severity}
            type={onSelect ? "button" : undefined}
            className={`severity-card card-${severity.toLowerCase()}${
              isSelected ? " selected" : ""
            }${count ? "" : " zero"}`}
            onClick={onSelect ? () => onSelect(isSelected ? null : severity) : undefined}
            aria-pressed={onSelect ? isSelected : undefined}
          >
            <span className="count">{count}</span>
            <span className="label">{severity}</span>
          </Element>
        );
      })}
    </div>
  );
}
