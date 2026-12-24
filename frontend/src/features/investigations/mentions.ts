/** Which nodes of the graph an answer names, so the reader can go to them. */

import type { InvNode } from './api';

const MAX_MENTIONS = 12;
const MIN_LENGTH = 3;

/** `example.com` is named in "example.com." but not in "www.example.com" or "example.com.br". */
function names(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    const before = text[at - 1] ?? '';
    const after = text.slice(at + value.length, at + value.length + 2);
    if (!/[\p{L}\p{N}_.@-]/u.test(before) && !/^(?:[\p{L}\p{N}_@-]|\.[\p{L}\p{N}])/u.test(after))
      return true;
  }
  return false;
}

export function mentionedNodes(answer: string, nodes: InvNode[]): InvNode[] {
  const text = answer.toLowerCase();
  return nodes
    .filter((node) => node.value.length >= MIN_LENGTH && names(text, node.value.toLowerCase()))
    .slice(0, MAX_MENTIONS);
}
