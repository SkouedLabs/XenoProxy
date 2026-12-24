/**
 * A small, safe Markdown renderer for text an administrator writes (the legal
 * notice). It builds React elements only: no raw HTML, no images, and a link is
 * kept only when its address is http, https or mailto. Anything else stays text.
 *
 * Supported: headings (#, ##, ###), paragraphs, bullet and numbered lists,
 * blockquotes, horizontal rules, fenced code, and inline **bold**, *italic*,
 * `code` and [label](address). The assistant's renderer is deliberately separate:
 * it shows untrusted model output and must never grow links.
 */

import { Fragment } from 'react';

import { cn } from '@/lib/cn';

const SAFE_SCHEMES = new Set(['http:', 'https:', 'mailto:']);

/** The address when it is safe to link to, else null. */
export function safeHref(raw: string): string | null {
  const value = raw.trim();
  if (!value || /[\s<>"]/.test(value)) return null;
  try {
    const url = new URL(value);
    return SAFE_SCHEMES.has(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

const INLINE = /(\[[^\]\n]+\]\([^)\s]+\)|\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\s][^*\n]*\*)/g;
const LINK = /^\[([^\]]+)\]\(([^)\s]+)\)$/;

export function Inline({ text }: { text: string }) {
  const parts = text.split(INLINE);
  return (
    <>
      {parts.map((part, index) => {
        if (!part) return null;
        const key = `${index}-${part.length}`;
        const link = LINK.exec(part);
        if (link) {
          const href = safeHref(link[2] ?? '');
          if (!href) return <Fragment key={key}>{link[1]}</Fragment>;
          return (
            <a
              key={key}
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-primary underline underline-offset-2 hover:opacity-80"
            >
              {link[1]}
            </a>
          );
        }
        if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
          return (
            <strong key={key} className="font-semibold text-text">
              {part.slice(2, -2)}
            </strong>
          );
        }
        if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
          return (
            <code
              key={key}
              className="rounded bg-surface-raised px-1 py-0.5 font-mono text-[0.85em]"
            >
              {part.slice(1, -1)}
            </code>
          );
        }
        if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
          return <em key={key}>{part.slice(1, -1)}</em>;
        }
        return <Fragment key={key}>{part}</Fragment>;
      })}
    </>
  );
}

type Block =
  | { kind: 'heading'; level: number; text: string }
  | { kind: 'paragraph'; text: string }
  | { kind: 'quote'; text: string }
  | { kind: 'rule' }
  | { kind: 'code'; text: string }
  | { kind: 'list'; ordered: boolean; items: string[] };

const HEADING = /^(#{1,3})\s+(.*)$/;
const BULLET = /^\s*[-*+]\s+(.*)$/;
const NUMBERED = /^\s*\d+[.)]\s+(.*)$/;
const RULE = /^\s*([-*_])(\s*\1){2,}\s*$/;

export function parseMarkdown(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let paragraph: string[] = [];
  const flush = () => {
    if (paragraph.length) blocks.push({ kind: 'paragraph', text: paragraph.join(' ') });
    paragraph = [];
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (line.trim().startsWith('```')) {
      flush();
      const code: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? '').trim().startsWith('```')) {
        code.push(lines[i] ?? '');
        i += 1;
      }
      blocks.push({ kind: 'code', text: code.join('\n') });
      continue;
    }
    if (!line.trim()) {
      flush();
      continue;
    }
    if (RULE.test(line)) {
      flush();
      blocks.push({ kind: 'rule' });
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading) {
      flush();
      blocks.push({
        kind: 'heading',
        level: (heading[1] ?? '#').length,
        text: (heading[2] ?? '').trim(),
      });
      continue;
    }
    if (line.trimStart().startsWith('>')) {
      flush();
      const quote: string[] = [];
      while (i < lines.length && (lines[i] ?? '').trimStart().startsWith('>')) {
        quote.push((lines[i] ?? '').trimStart().replace(/^>\s?/, ''));
        i += 1;
      }
      i -= 1;
      blocks.push({ kind: 'quote', text: quote.join(' ') });
      continue;
    }
    const bullet = BULLET.exec(line);
    const numbered = bullet ? null : NUMBERED.exec(line);
    if (bullet || numbered) {
      flush();
      const ordered = Boolean(numbered);
      const pattern = ordered ? NUMBERED : BULLET;
      const items: string[] = [];
      while (i < lines.length) {
        const match = pattern.exec(lines[i] ?? '');
        if (!match) break;
        items.push(match[1] ?? '');
        i += 1;
      }
      i -= 1;
      blocks.push({ kind: 'list', ordered, items });
      continue;
    }
    paragraph.push(line.trim());
  }
  flush();
  return blocks;
}

const HEADINGS: Record<number, string> = {
  1: 'mt-6 text-xl font-semibold text-text first:mt-0',
  2: 'mt-5 text-base font-semibold text-text first:mt-0',
  3: 'mt-4 text-sm font-semibold uppercase tracking-wide text-muted first:mt-0',
};

export function Markdown({ source, className }: { source: string; className?: string }) {
  const blocks = parseMarkdown(source);
  return (
    <div className={cn('space-y-3 break-words text-sm leading-relaxed text-muted', className)}>
      {blocks.map((block, index) => {
        const key = `${block.kind}-${index}`;
        switch (block.kind) {
          case 'heading': {
            const Tag = block.level === 1 ? 'h3' : block.level === 2 ? 'h4' : 'h5';
            return (
              <Tag key={key} className={HEADINGS[block.level]}>
                <Inline text={block.text} />
              </Tag>
            );
          }
          case 'quote':
            return (
              <blockquote key={key} className="border-l-2 border-border-strong pl-3 italic">
                <Inline text={block.text} />
              </blockquote>
            );
          case 'rule':
            return <hr key={key} className="my-4 border-border" />;
          case 'code':
            return (
              <pre
                key={key}
                className="overflow-x-auto rounded-lg bg-surface-raised p-3 font-mono text-xs"
              >
                {block.text}
              </pre>
            );
          case 'list': {
            const Tag = block.ordered ? 'ol' : 'ul';
            return (
              <Tag
                key={key}
                className={cn('space-y-1 pl-5', block.ordered ? 'list-decimal' : 'list-disc')}
              >
                {block.items.map((item, itemIndex) => (
                  <li key={`${key}-${itemIndex}`}>
                    <Inline text={item} />
                  </li>
                ))}
              </Tag>
            );
          }
          default:
            return (
              <p key={key}>
                <Inline text={block.text} />
              </p>
            );
        }
      })}
    </div>
  );
}
