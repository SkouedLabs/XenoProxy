/** Warns before unsaved changes are lost, on a reload, a link or a tab of the page. */

import { useEffect } from 'react';

import { strings } from './i18n';

const dirtyForms = new Set<symbol>();

/** True when nothing would be lost, or when the reader accepts to lose it. */
export function confirmLeave(
  ask: (message: string) => boolean = (m) => window.confirm(m),
): boolean {
  return dirtyForms.size === 0 || ask(strings.unsaved.leave);
}

/** Register a form with unsaved changes; the returned function forgets it. */
export function holdChanges(): () => void {
  const form = Symbol('form');
  dirtyForms.add(form);
  return () => void dirtyForms.delete(form);
}

export interface FollowedLink {
  href: string;
  target: string;
  download: boolean;
}

/** Whether following a link replaces the current page inside the application. */
export function leavesPage(link: FollowedLink, current: string): boolean {
  if (link.download || (link.target && link.target !== '_self')) return false;
  const to = new URL(link.href, current);
  const from = new URL(current);
  // Another site unloads the document, which `beforeunload` already covers.
  if (to.origin !== from.origin) return false;
  return to.pathname !== from.pathname || to.search !== from.search;
}

function onClick(event: MouseEvent) {
  if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
    return;
  const anchor = event.target instanceof Element ? event.target.closest('a[href]') : null;
  if (!(anchor instanceof HTMLAnchorElement)) return;
  const link = {
    href: anchor.href,
    target: anchor.target,
    download: anchor.hasAttribute('download'),
  };
  if (!leavesPage(link, window.location.href) || confirmLeave()) return;
  event.preventDefault();
  event.stopPropagation();
}

function onBeforeUnload(event: BeforeUnloadEvent) {
  event.preventDefault();
}

export function useUnsavedChanges(dirty: boolean): void {
  useEffect(() => {
    if (!dirty) return;
    const release = holdChanges();
    window.addEventListener('beforeunload', onBeforeUnload);
    // The capture phase runs before the router's own click handler. The same function
    // registered by two forms is one listener, so the question is asked once.
    document.addEventListener('click', onClick, true);
    return () => {
      release();
      if (dirtyForms.size > 0) return;
      window.removeEventListener('beforeunload', onBeforeUnload);
      document.removeEventListener('click', onClick, true);
    };
  }, [dirty]);
}
