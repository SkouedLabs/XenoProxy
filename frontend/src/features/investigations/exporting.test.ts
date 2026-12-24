import { expect, test } from 'vitest';

import { cell } from './exporting';

test('a cell a spreadsheet would run as a formula is neutralised', () => {
  for (const value of ['=CMD()', '+1', '-1', '@SUM(A1)', '\t=1', '\r=1']) {
    expect(cell(value)).toBe(`"'${value}"`);
  }
});

test('quotes are doubled and plain text is untouched', () => {
  expect(cell('a "b", c')).toBe('"a ""b"", c"');
  expect(cell('example.com')).toBe('"example.com"');
});
