import { describe, expect, it } from 'vitest';

import type { InvNode } from './api';
import { mentionedNodes } from './mentions';

const node = (value: string) => ({ id: value, value, kind: 'domain' }) as InvNode;
const found = (answer: string, ...values: string[]) =>
  mentionedNodes(answer, values.map(node)).map((item) => item.value);

describe('mentionedNodes', () => {
  it('finds a value at the end of a sentence, in quotes and whatever its case', () => {
    expect(found('Look at Example.com.', 'example.com')).toEqual(['example.com']);
    expect(found('`192.0.2.1`, then', '192.0.2.1')).toEqual(['192.0.2.1']);
  });

  it('does not take a part of a longer value for the value', () => {
    expect(found('www.example.com', 'example.com')).toEqual([]);
    expect(found('example.com.br and 192.0.2.10', 'example.com', '192.0.2.1')).toEqual([]);
    expect(found('www.example.com and example.com', 'example.com')).toEqual(['example.com']);
  });

  it('ignores values too short to mean anything', () => {
    expect(found('port 80', '80')).toEqual([]);
  });
});
