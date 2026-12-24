/** A modal on the native <dialog>: focus trap, Escape and backdrop come from the browser. */

import { X } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';

import { Button } from '@/components/ui';
import { strings } from '@/lib/i18n';

export function Dialog({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement | null>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      className="m-auto max-h-[85vh] w-[min(56rem,94vw)] overflow-y-auto rounded-lg border border-border bg-surface-raised p-0 text-content shadow-lg backdrop:bg-black/50"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border-subtle px-4 py-3">
        <h2 className="text-sm font-semibold">{title}</h2>
        <Button
          size="sm"
          variant="ghost"
          aria-label={strings.common.close}
          icon={<X className="h-4 w-4" aria-hidden />}
          onClick={onClose}
        />
      </header>
      <div className="p-4">{children}</div>
    </dialog>
  );
}
