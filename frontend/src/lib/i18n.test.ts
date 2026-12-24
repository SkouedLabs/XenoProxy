/// <reference types="vite/client" />
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

import { fill, rich, strings } from './i18n';

const sources = import.meta.glob<string>('/src/**/*.{ts,tsx}', {
  query: '?raw',
  import: 'default',
  eager: true,
});
const code = Object.entries(sources)
  .filter(([path]) => !path.includes('.test.'))
  .map(([, text]) => text)
  .join('\n');

describe('fill', () => {
  it('replaces the placeholders it is given and leaves the others visible', () => {
    expect(fill('From {address} with {agent}', { address: '192.0.2.1' })).toBe(
      'From 192.0.2.1 with {agent}',
    );
  });
});

describe('rich', () => {
  it('puts elements inside a sentence and leaves unknown placeholders visible', () => {
    const sentence = rich('Delete {name} from {group}?', { name: createElement('b', null, 'a<b') });
    expect(renderToStaticMarkup(sentence)).toBe('Delete <b>a&lt;b</b> from {group}?');
  });
});

const TEXT_ATTRIBUTES = new Set([
  'alt',
  'aria-label',
  'description',
  'hint',
  'label',
  'placeholder',
  'title',
]);
/** The JSON literal and an example address: the same in every language. */
const TECHNICAL = /^(null|https?:\/\/\S+)$/;
const CODE_TAGS = new Set(['code', 'kbd', 'pre', 'samp']);

/** The words written directly in a component. Text without a lowercase word (GET, TLP) is technical. */
function hardCodedTexts(path: string, text: string): string[] {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found: string[] = [];
  const report = (node: ts.Node, words: string) => {
    if (!/\p{Ll}{2}/u.test(words.replace(/&\w+;/g, ''))) return;
    if (TECHNICAL.test(words.trim())) return;
    const line = file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
    found.push(`${path}:${line} ${words.trim()}`);
  };
  /** The literals an expression can evaluate to: `a ?? 'x'`, `c ? 'x' : 'y'`, `x ${a}`. */
  const reportValue = (node: ts.Expression | undefined): void => {
    if (!node) return;
    if (ts.isStringLiteralLike(node)) report(node, node.text);
    else if (ts.isTemplateExpression(node))
      report(
        node,
        [node.head, ...node.templateSpans.map((span) => span.literal)]
          .map((part) => part.text)
          .join(' '),
      );
    else if (ts.isParenthesizedExpression(node)) reportValue(node.expression);
    else if (ts.isConditionalExpression(node)) {
      reportValue(node.whenTrue);
      reportValue(node.whenFalse);
    } else if (ts.isBinaryExpression(node)) reportValue(node.right);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isJsxElement(node) && CODE_TAGS.has(node.openingElement.tagName.getText(file))) return;
    if (ts.isJsxText(node)) report(node, node.text);
    if (ts.isJsxExpression(node) && !ts.isJsxAttribute(node.parent)) reportValue(node.expression);
    if (ts.isJsxAttribute(node) && TEXT_ATTRIBUTES.has(node.name.getText(file))) {
      const value = node.initializer;
      if (value && ts.isStringLiteral(value)) report(value, value.text);
      if (value && ts.isJsxExpression(value)) reportValue(value.expression);
    }
    if (
      ts.isCallExpression(node) &&
      /^(toast\.\w+|(window\.)?confirm)$/.test(node.expression.getText(file))
    )
      node.arguments.forEach(reportValue);
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

describe('locales/en.json', () => {
  it('holds every text the components show', () => {
    expect(
      hardCodedTexts('x.tsx', '<p title="Two words">{a ?? `Hello ${b}`}<b>GET</b></p>'),
    ).toHaveLength(2);
    const texts = Object.entries(sources)
      .filter(([path]) => path.endsWith('.tsx') && !path.includes('.test.'))
      .flatMap(([path, text]) => hardCodedTexts(path, text));
    expect(texts).toEqual([]);
  });

  it('holds no string the interface does not use', () => {
    const unused = Object.entries(strings).flatMap(([section, entries]) =>
      // The verdict labels are read by verdict, not key by key.
      section === 'verdict' && code.includes('strings.verdict')
        ? []
        : Object.keys(entries)
            .map((key) => `${section}.${key}`)
            .filter((key) => !new RegExp(`strings\\.${key.replace('.', '\\.')}\\b`).test(code)),
    );
    expect(unused).toEqual([]);
  });

  it('is where the navigation takes its labels', () => {
    const shell = sources['/src/app/AppShell.tsx'] ?? '';
    expect(shell).toContain('strings.nav.jobs');
    expect(shell).not.toMatch(/\blabel: '/);
  });
});
