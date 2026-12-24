import { describe, expect, it } from 'vitest';

import { hasSectionChanges, withoutSecrets } from './section-changes';

const saved = { host: 'mail.example.com', ports: [25], password_set: true };
const secrets = new Set(['password']);

describe('hasSectionChanges', () => {
  it('compares values, not references', () => {
    expect(hasSectionChanges({ ...saved, ports: [25] }, saved, secrets, {})).toBe(false);
    expect(hasSectionChanges({ ...saved, ports: [587] }, saved, secrets, {})).toBe(true);
  });

  it('counts a typed secret and a cleared one, not an empty field', () => {
    expect(hasSectionChanges({ ...saved, password: '' }, saved, secrets, {})).toBe(false);
    expect(hasSectionChanges({ ...saved, password: 'typed' }, saved, secrets, {})).toBe(true);
    expect(hasSectionChanges(saved, saved, secrets, { password: true })).toBe(true);
  });

  it('is clean again once the typed secret is saved', () => {
    const after = withoutSecrets({ ...saved, password: 'typed' }, secrets);
    expect(hasSectionChanges(after, after, secrets, {})).toBe(false);
  });
});
