/**
 * Three linked events on a diagonal: each one overlaps the one before it, and
 * the sealed event sits in the middle. The wordmark is drawn as shapes, so it
 * asks no font of the page. The same marks, as files, are in `brand/`.
 */
export function Logo() {
  return (
    <>
      {/* On a narrow screen the symbol alone, so that the three sections fit beside it. */}
      <svg width="22" height="22" viewBox="0 0 48 48" aria-hidden className="block text-accent sm:hidden">
        <rect x="4.5" y="4.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" strokeWidth="5"/>
        <rect x="26.5" y="26.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" strokeWidth="5"/>
        <rect x="12" y="12" width="24" height="24" rx="6" fill="currentColor"/>
      </svg>
      <svg
        width="118"
        height="22"
        viewBox="0 0 257 48"
        aria-hidden
        className="hidden text-primary sm:block"
      >
      {/* The heavier cut of the symbol, for sizes under 24 px. */}
      <g className="text-accent">
        <rect x="4.5" y="4.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" strokeWidth="5"/>
        <rect x="26.5" y="26.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" strokeWidth="5"/>
        <rect x="12" y="12" width="24" height="24" rx="6" fill="currentColor"/>
      </g>
      <svg x="64" y="0.25" width="193.1" height="47.5" viewBox="-2 -10 154.5 38">
        <path d="M6.5,0 H8.5 A6.5,6.5 0 0 1 15,6.5 V11.5 A6.5,6.5 0 0 1 8.5,18 H6.5 A6.5,6.5 0 0 1 0,11.5 V6.5 A6.5,6.5 0 0 1 6.5,0 Z" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M29.0,0 H31.0 A6.5,6.5 0 0 1 37.5,6.5 V11.5 A6.5,6.5 0 0 1 31.0,18 H29.0 A6.5,6.5 0 0 1 22.5,11.5 V6.5 A6.5,6.5 0 0 1 29.0,0 Z" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M22.5,6.5 V26" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M45.0,9.0 H60.0 V6.5 A6.5,6.5 0 0 0 53.5,0 H51.5 A6.5,6.5 0 0 0 45.0,6.5 V11.5 A6.5,6.5 0 0 0 51.5,18 H59.0" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M67.5,19.8 V6.5 A6.5,6.5 0 0 1 74.0,0 H76.0 A6.5,6.5 0 0 1 82.5,6.5 V19.8" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M90.0,-8 V19.8" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M103.0,-1.8 L90.0,11.16" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M95.46,6.48 L103.5,19.8" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M110.5,9.0 H125.5 V6.5 A6.5,6.5 0 0 0 119.0,0 H117.0 A6.5,6.5 0 0 0 110.5,6.5 V11.5 A6.5,6.5 0 0 0 117.0,18 H124.5" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M133.0,19.8 V6.5 A6.5,6.5 0 0 1 139.5,0 H143.0" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <path d="M150.5,-1.8 V19.8" fill="none" stroke="currentColor" strokeWidth="3.6" strokeLinejoin="round" />
        <g className="text-accent">
          <rect x="148.25" y="-9.6" width="4.5" height="4.5" rx="1.125" fill="currentColor"/>
        </g>
      </svg>
      </svg>
    </>
  );
}
