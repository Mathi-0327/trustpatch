import { useEffect, useState } from 'react';
import { BrandMark } from './BrandMark';

/**
 * Non-blocking 460ms entrance reveal shown once on initial page mount.
 * Uses pointer-events-none so the underlying page is immediately interactive.
 */
export function SiteEntrance() {
  const [visible, setVisible] = useState(() => {
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      return false;
    }
    return true;
  });

  useEffect(() => {
    if (!visible) return;
    const timer = window.setTimeout(() => setVisible(false), 480);
    return () => window.clearTimeout(timer);
  }, [visible]);

  if (!visible) return null;

  return (
    <div
      aria-hidden="true"
      className="tp-entrance-veil pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-tp-bg/95 backdrop-blur-sm"
    >
      <div className="absolute inset-x-0 top-0 h-0.5 overflow-hidden bg-tp-border/40">
        <div className="tp-scan-beam h-full w-1/2 bg-gradient-to-r from-transparent via-tp-accent to-transparent" />
      </div>

      <div className="tp-entrance-mark flex flex-col items-center gap-3">
        <div className="relative flex h-14 w-14 items-center justify-center rounded-2xl border border-tp-borderStrong bg-tp-surface shadow-elevated">
          <BrandMark className="h-8 w-8" />
        </div>
        <div className="flex items-center gap-2 font-display text-base font-bold tracking-tight text-tp-ink">
          <span>TrustPatch</span>
          <span className="h-1.5 w-1.5 rounded-full bg-tp-accent" />
          <span className="font-mono text-[11px] font-medium text-tp-accent">STUDIO</span>
        </div>
      </div>
    </div>
  );
}
