import { describe, expect, it, vi } from 'vitest';

import { confirmLeave, holdChanges, leavesPage } from './useUnsavedChanges';

const here = 'https://xeno.example.com/admin/settings?tab=smtp';
const link = (href: string, rest = {}) => ({ href, target: '', download: false, ...rest });

describe('confirmLeave', () => {
  it('asks only while a form holds changes', () => {
    const ask = vi.fn(() => false);
    expect(confirmLeave(ask)).toBe(true);
    const release = holdChanges();
    expect(confirmLeave(ask)).toBe(false);
    expect(ask).toHaveBeenCalledTimes(1);
    release();
    expect(confirmLeave(ask)).toBe(true);
  });
});

describe('leavesPage', () => {
  it('covers another page and another tab of the same page', () => {
    expect(leavesPage(link('/jobs'), here)).toBe(true);
    expect(leavesPage(link('/admin/settings?tab=oidc'), here)).toBe(true);
  });

  it('ignores anchors, new windows, downloads and other sites', () => {
    expect(leavesPage(link(`${here}#top`), here)).toBe(false);
    expect(leavesPage(link('/jobs', { target: '_blank' }), here)).toBe(false);
    expect(leavesPage(link('/api/v1/x', { download: true }), here)).toBe(false);
    expect(leavesPage(link('https://example.org/'), here)).toBe(false);
  });
});
