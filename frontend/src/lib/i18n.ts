/** The interface strings. English is the only language; another one is another file beside it. */

import { createElement, Fragment, type ReactNode } from 'react';

import en from '@/locales/en.json';

export const strings = en;

/** Fill the `{name}` placeholders of a string; an unknown one is left visible. */
export function fill(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    name in values ? String(values[name]) : whole,
  );
}

/** Same as `fill` for a sentence that holds elements (a link, a name in bold), so it stays one string. */
export function rich(template: string, values: Record<string, ReactNode>): ReactNode {
  const parts = template.split(/(\{\w+\})/).map((part) => {
    const name = /^\{(\w+)\}$/.exec(part)?.[1];
    return name !== undefined && name in values ? values[name] : part;
  });
  return createElement(Fragment, null, ...parts);
}
