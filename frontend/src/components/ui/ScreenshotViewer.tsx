/**
 * A page capture shown centred in its card, and enlarged on demand.
 *
 * The thumbnail fits its box and is centred. A click opens a full-screen
 * viewer with zoom controls; Escape closes it, and + / - / 0 zoom from the
 * keyboard. The image is the one the API serves: nothing here loads a remote
 * address, and the picture is never made clickable.
 */

import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Minus, Plus, RotateCcw, X } from 'lucide-react';

import { cn } from '@/lib/cn';
import { fill, strings } from '@/lib/i18n';

const MIN_ZOOM = 1;
const MAX_ZOOM = 5;
const DOUBLE_CLICK_ZOOM = 2.5;

function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(value * 100) / 100));
}

interface ScreenshotViewerProps {
  src: string;
  alt: string;
  /** Height and fit of the thumbnail, for the card it sits in. */
  thumbClassName?: string;
}

export function ScreenshotViewer({ src, alt, thumbClassName = 'max-h-96' }: ScreenshotViewerProps) {
  const [open, setOpen] = useState(false);
  const [zoom, setZoom] = useState(MIN_ZOOM);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    closeRef.current?.focus();

    function onKey(event: KeyboardEvent) {
      if (event.key === 'Escape') setOpen(false);
      else if (event.key === '+' || event.key === '=') setZoom((z) => clampZoom(z * 1.25));
      else if (event.key === '-') setZoom((z) => clampZoom(z / 1.25));
      else if (event.key === '0') setZoom(MIN_ZOOM);
    }
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  function close() {
    setOpen(false);
    setZoom(MIN_ZOOM);
  }

  const viewer = (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={alt}
      className="fixed inset-0 z-50 flex flex-col bg-black/90 text-white"
    >
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-white/10 px-3 py-2">
        <span className="truncate text-sm" title={alt}>
          {alt}
        </span>
        <div className="flex items-center gap-1">
          <ToolbarButton
            label={strings.common.zoomOut}
            disabled={zoom <= MIN_ZOOM}
            onClick={() => setZoom((z) => clampZoom(z / 1.25))}
          >
            <Minus className="h-4 w-4" aria-hidden />
          </ToolbarButton>
          <span className="w-14 text-center text-xs tabular-nums" aria-live="polite">
            {Math.round(zoom * 100)}%
          </span>
          <ToolbarButton
            label={strings.common.zoomIn}
            disabled={zoom >= MAX_ZOOM}
            onClick={() => setZoom((z) => clampZoom(z * 1.25))}
          >
            <Plus className="h-4 w-4" aria-hidden />
          </ToolbarButton>
          <ToolbarButton
            label={strings.screenshotViewer.fitToScreen}
            onClick={() => setZoom(MIN_ZOOM)}
          >
            <RotateCcw className="h-4 w-4" aria-hidden />
          </ToolbarButton>
          <ToolbarButton label={strings.common.close} onClick={close} buttonRef={closeRef}>
            <X className="h-4 w-4" aria-hidden />
          </ToolbarButton>
        </div>
      </div>

      {/* Clicking the empty area around the picture closes the viewer. */}
      <div
        className="flex min-h-0 flex-1 overflow-auto"
        onClick={(event) => {
          if (event.target === event.currentTarget) close();
        }}
      >
        <img
          src={src}
          alt={alt}
          onClick={() => setZoom((z) => (z > MIN_ZOOM ? MIN_ZOOM : DOUBLE_CLICK_ZOOM))}
          className={cn(
            'm-auto block select-none',
            zoom === MIN_ZOOM ? 'cursor-zoom-in' : 'cursor-zoom-out',
          )}
          style={
            zoom === MIN_ZOOM
              ? { maxWidth: '100%', maxHeight: 'calc(100vh - 3.5rem)' }
              : { width: `${zoom * 100}%`, maxWidth: 'none' }
          }
          draggable={false}
        />
      </div>
    </div>
  );

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={fill(strings.screenshotViewer.enlargeAlt, { alt })}
        className="block w-full cursor-zoom-in focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        <img
          src={src}
          alt={alt}
          loading="lazy"
          className={cn('mx-auto w-full object-contain object-center', thumbClassName)}
        />
      </button>
      {open ? createPortal(viewer, document.body) : null}
    </>
  );
}

function ToolbarButton({
  label,
  onClick,
  disabled,
  children,
  buttonRef,
}: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
  children: React.ReactNode;
  buttonRef?: React.Ref<HTMLButtonElement>;
}) {
  return (
    <button
      type="button"
      ref={buttonRef}
      onClick={onClick}
      disabled={disabled}
      aria-label={label}
      title={label}
      className="rounded-md p-2 hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white disabled:opacity-40"
    >
      {children}
    </button>
  );
}
