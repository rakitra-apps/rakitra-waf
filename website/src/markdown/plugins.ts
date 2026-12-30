// SPDX-License-Identifier: AGPL-3.0-only
// What GitHub does with Markdown and Nimbus does not: callouts such as "> [!NOTE]", and diagrams.
import icons from '@iconify-json/ph/icons.json' with { type: 'json' };
import type { Element, ElementContent } from 'hast';
import { defineHastPlugin, defineMdastPlugin } from 'satteri';

const kinds: Record<string, { type: string; label: string; icon: string }> = {
  NOTE: { type: 'note', label: 'Note', icon: 'info' },
  TIP: { type: 'tip', label: 'Tip', icon: 'lightbulb' },
  IMPORTANT: { type: 'note', label: 'Important', icon: 'info' },
  WARNING: { type: 'caution', label: 'Warning', icon: 'warning' },
  CAUTION: { type: 'danger', label: 'Caution', icon: 'warning-circle' },
};

const element = (
  tagName: string,
  properties: Element['properties'],
  children: ElementContent[] = [],
): Element => ({ type: 'element', tagName, properties, children });

function icon(name: string): Element {
  const body = (icons.icons as Record<string, { body: string }>)[name]!.body;
  return element(
    'svg',
    { viewBox: '0 0 256 256', ariaHidden: 'true', className: ['aside-icon'] },
    [...body.matchAll(/ d="([^"]+)"/g)].map((path) =>
      element('path', { fill: 'currentColor', d: path[1]! }),
    ),
  );
}

export const alerts = defineHastPlugin({
  name: 'rakitra:alerts',
  element: {
    filter: ['blockquote'],
    visit(node) {
      const at = node.children.findIndex((child) => child.type === 'element');
      const first = node.children[at];
      if (first?.type !== 'element' || first.tagName !== 'p') return;
      // The parser may cut "[!NOTE]" into several texts.
      const end = first.children.findIndex((child) => child.type !== 'text');
      const count = end < 0 ? first.children.length : end;
      const text = first.children
        .slice(0, count)
        .map((child) => (child.type === 'text' ? child.value : ''))
        .join('');
      const found = /^\[!([A-Z]+)\]\s*/.exec(text);
      if (!found) return;
      const kind = kinds[found[1]!];
      if (!kind) throw new Error(`Unknown callout [!${found[1]}]`);
      const rest: ElementContent[] = [
        { type: 'text', value: text.slice(found[0].length) },
        ...first.children.slice(count),
      ];
      return element(
        'aside',
        { className: ['aside'], dataType: kind.type, role: 'note', ariaLabel: kind.label },
        [
          icon(kind.icon),
          element('div', { className: ['aside-body'] }, [
            element('p', { className: ['aside-title'] }, [{ type: 'text', value: kind.label }]),
            element('p', {}, rest),
            ...(node.children.slice(at + 1) as ElementContent[]),
          ]),
        ],
      );
    },
  },
});

/** src/scripts/mermaid.ts draws them in the browser. */
export const diagrams = defineMdastPlugin({
  name: 'rakitra:diagrams',
  code(node) {
    if (node.lang !== 'mermaid') return;
    const text = node.value.replaceAll('&', '&amp;').replaceAll('<', '&lt;');
    return { type: 'html', value: `<pre class="mermaid">${text}</pre>` };
  },
});
