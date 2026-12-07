/** Three linked events: each one holds the digest of the one before it. */
export function Logo() {
  return (
    <span className="flex items-center gap-2">
      <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden className="text-accent">
        <rect x="1" y="9" width="8" height="8" rx="2" fill="none" stroke="currentColor" strokeWidth="2" />
        <rect x="9" y="9" width="8" height="8" rx="2" fill="currentColor" />
        <rect x="17" y="9" width="8" height="8" rx="2" fill="none" stroke="currentColor" strokeWidth="2" />
      </svg>
      <span className="font-mono text-[15px] font-semibold tracking-tight text-primary">openkeri</span>
    </span>
  );
}
