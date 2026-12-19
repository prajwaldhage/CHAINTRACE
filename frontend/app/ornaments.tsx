/* Decorative brand geometry. The arcs do not encode measurements. */
export function Mark() {
  return (
    <svg viewBox="0 0 34 36" className="mark" aria-hidden="true">
      <rect x="2" y="2" width="12" height="12" rx="6" fill="var(--coral)" />
      <rect x="19" y="2" width="12" height="20" rx="6" fill="var(--amber)" />
      <rect x="2" y="18" width="12" height="16" rx="6" fill="var(--low)" />
      <rect x="19" y="25" width="12" height="10" rx="5" fill="var(--teal)" />
    </svg>
  );
}

export function Orbit() {
  return (
    <svg
      className="orbit"
      viewBox="0 0 156 164"
      fill="none"
      strokeWidth="13"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="M9 126A105 105 0 0 1 146 11" stroke="#b48268" />
      <path
        d="M9 126A105 105 0 0 1 146 11"
        pathLength="100"
        strokeDasharray="65 100"
        stroke="var(--teal)"
      />
      <path
        d="M9 126A105 105 0 0 1 146 11"
        pathLength="100"
        strokeDasharray="25 100"
        stroke="var(--amber)"
      />
      <path d="M37 126A78 78 0 0 1 146 41" stroke="var(--ink)" />
      <path
        d="M37 126A78 78 0 0 1 146 41"
        pathLength="100"
        strokeDasharray="59 100"
        stroke="var(--peach)"
      />
      <path
        d="M37 126A78 78 0 0 1 146 41"
        pathLength="100"
        strokeDasharray="21 100"
        stroke="var(--low)"
      />
      <circle cx="111" cy="109" r="43" fill="var(--coral)" className="orb" />
      <path
        d="M89 110h10l6-16 11 30 6-14h10"
        stroke="white"
        strokeWidth="3.6"
        strokeLinejoin="round"
      />
    </svg>
  );
}
