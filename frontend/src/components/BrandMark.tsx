export function BrandMark({ className = 'h-6 w-6' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="2"
        y="2"
        width="28"
        height="28"
        rx="7"
        className="fill-tp-primary"
      />
      <path
        d="M10 11.5H22M16 11.5V22.5"
        className="stroke-tp-primaryInk"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <circle cx="22.5" cy="21.5" r="3.5" className="fill-tp-accent" />
    </svg>
  );
}
