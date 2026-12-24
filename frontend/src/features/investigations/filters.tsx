/** Rules that decide which nodes are shown, and how the graph is drawn. */

import { Plus, X } from 'lucide-react';

import { Button, Card, Input, Segmented, Select, Toggle } from '@/components/ui';
import { fill, strings } from '@/lib/i18n';
import type { InvNode } from './api';

export type RuleField = 'value' | 'kind' | 'flag' | 'note' | 'origin' | 'property' | 'relations';
export type RuleTest = 'contains' | 'lacks' | 'is' | 'is_not' | 'at_least' | 'at_most';

export interface Rule {
  field: RuleField;
  test: RuleTest;
  text: string;
}

export interface RuleSet {
  match: 'all' | 'any';
  rules: Rule[];
}

export const NO_RULES: RuleSet = { match: 'all', rules: [] };

const FIELDS: { value: RuleField; label: string }[] = [
  { value: 'value', label: strings.common.value },
  { value: 'kind', label: strings.common.kind },
  { value: 'flag', label: strings.filters.flag },
  { value: 'note', label: strings.filters.note },
  { value: 'origin', label: strings.filters.foundBy },
  { value: 'property', label: strings.filters.propertyOrDetail },
  { value: 'relations', label: strings.filters.numberOfRelations },
];

const TEXT_TESTS: { value: RuleTest; label: string }[] = [
  { value: 'contains', label: 'contains' },
  { value: 'lacks', label: strings.filters.doesNotContain },
  { value: 'is', label: 'is' },
  { value: 'is_not', label: strings.filters.isNot },
];
const COUNT_TESTS: { value: RuleTest; label: string }[] = [
  { value: 'at_least', label: strings.filters.atLeast },
  { value: 'at_most', label: strings.filters.atMost },
];

function textOf(node: InvNode, field: RuleField): string {
  switch (field) {
    case 'value':
      return node.value;
    case 'kind':
      return node.kind;
    case 'flag':
      return node.flag ?? '';
    case 'note':
      return node.note;
    case 'origin':
      return node.origin;
    default:
      return `${JSON.stringify(node.props)} ${JSON.stringify(node.data)}`;
  }
}

function passes(node: InvNode, links: number, rule: Rule): boolean {
  if (rule.field === 'relations') {
    const wanted = Number(rule.text);
    return rule.test === 'at_most' ? links <= wanted : links >= wanted;
  }
  const text = textOf(node, rule.field).toLowerCase();
  const wanted = rule.text.trim().toLowerCase();
  switch (rule.test) {
    case 'lacks':
      return !text.includes(wanted);
    case 'is':
      return text === wanted;
    case 'is_not':
      return text !== wanted;
    default:
      return text.includes(wanted);
  }
}

/** A rule still being typed hides nothing. */
export function activeRules(set: RuleSet): Rule[] {
  return set.rules.filter((rule) => rule.text.trim() !== '');
}

export function applyRules(
  nodes: InvNode[],
  links: Map<string, string[]>,
  set: RuleSet,
): InvNode[] {
  const rules = activeRules(set);
  if (rules.length === 0) return nodes;
  return nodes.filter((node) => {
    const test = (rule: Rule) => passes(node, links.get(node.id)?.length ?? 0, rule);
    return set.match === 'all' ? rules.every(test) : rules.some(test);
  });
}

export function RulesPanel({
  set,
  shown,
  total,
  onChange,
  onClose,
}: {
  set: RuleSet;
  shown: number;
  total: number;
  onChange: (next: RuleSet) => void;
  onClose: () => void;
}) {
  const edit = (index: number, rule: Rule) =>
    onChange({ ...set, rules: set.rules.map((item, at) => (at === index ? rule : item)) });
  const add = () =>
    onChange({ ...set, rules: [...set.rules, { field: 'value', test: 'contains', text: '' }] });
  return (
    <Card
      className="mb-3"
      title={strings.filters.showOnlyTheNodesThatMatch}
      description={fill(strings.filters.shownOfTotalNodesShownNothingIs, { shown, total })}
      actions={
        <Button
          size="sm"
          variant="ghost"
          aria-label={strings.filters.closeTheRules}
          onClick={onClose}
        >
          <X className="h-4 w-4" aria-hidden />
        </Button>
      }
    >
      {set.rules.length > 1 ? (
        <Segmented
          className="mb-3"
          label={strings.filters.howTheRulesCombine}
          value={set.match}
          onChange={(match) => onChange({ ...set, match })}
          options={[
            { value: 'all', label: strings.filters.everyRule },
            { value: 'any', label: strings.filters.anyRule },
          ]}
        />
      ) : null}
      {set.rules.map((rule, index) => {
        const count = rule.field === 'relations';
        return (
          <div key={index} className="mb-2 flex flex-wrap items-center gap-2">
            <Select
              className="h-8 w-44 text-xs"
              aria-label={strings.filters.field}
              value={rule.field}
              onChange={(event) => {
                const field = event.target.value as RuleField;
                const counted = field === 'relations';
                edit(index, {
                  field,
                  test: counted === count ? rule.test : counted ? 'at_least' : 'contains',
                  text: counted === count ? rule.text : '',
                });
              }}
            >
              {FIELDS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </Select>
            <Select
              className="h-8 w-36 text-xs"
              aria-label={strings.filters.test}
              value={rule.test}
              onChange={(event) => edit(index, { ...rule, test: event.target.value as RuleTest })}
            >
              {(count ? COUNT_TESTS : TEXT_TESTS).map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </Select>
            <Input
              className="h-8 w-56 text-xs"
              aria-label={strings.filters.comparedWith}
              type={count ? 'number' : 'text'}
              min={0}
              list={rule.field === 'kind' ? 'inv-kinds' : undefined}
              value={rule.text}
              onChange={(event) => edit(index, { ...rule, text: event.target.value })}
            />
            <Button
              size="sm"
              variant="ghost"
              aria-label={strings.filters.removeTheRule}
              onClick={() => onChange({ ...set, rules: set.rules.filter((_, at) => at !== index) })}
            >
              <X className="h-4 w-4" aria-hidden />
            </Button>
          </div>
        );
      })}
      <div className="flex gap-2">
        <Button size="sm" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={add}>
          {strings.filters.addARule}
        </Button>
        {set.rules.length > 0 ? (
          <Button size="sm" variant="ghost" onClick={() => onChange(NO_RULES)}>
            {strings.common.clear}
          </Button>
        ) : null}
      </div>
    </Card>
  );
}

export type Labels = 'auto' | 'always' | 'never';

export interface Display {
  labels: Labels;
  relations: Labels;
  /** Multiplies every distance the layouts aim for. */
  spacing: number;
  minimap: boolean;
}

const DEFAULTS: Display = { labels: 'auto', relations: 'auto', spacing: 1, minimap: true };
const STORED = 'xenoproxy.investigation.display';

export function loadDisplay(): Display {
  try {
    const saved = JSON.parse(window.localStorage.getItem(STORED) ?? '{}') as Partial<Display>;
    const label = (value: unknown): Labels =>
      value === 'always' || value === 'never' ? value : 'auto';
    const spacing = Number(saved.spacing);
    return {
      labels: label(saved.labels),
      relations: label(saved.relations),
      spacing: spacing >= 0.6 && spacing <= 2.5 ? spacing : 1,
      minimap: saved.minimap !== false,
    };
  } catch {
    return DEFAULTS;
  }
}

export function storeDisplay(display: Display) {
  try {
    window.localStorage.setItem(STORED, JSON.stringify(display));
  } catch {
    // Storage refused by the browser: the settings last until the page closes.
  }
}

const LABEL_OPTIONS: { value: Labels; label: string }[] = [
  { value: 'auto', label: strings.filters.byZoom },
  { value: 'always', label: strings.filters.always },
  { value: 'never', label: strings.filters.never },
];

export function DisplayForm({
  display,
  onChange,
}: {
  display: Display;
  onChange: (next: Display) => void;
}) {
  return (
    <div className="space-y-4 text-sm">
      <div>
        <p className="field-label">{strings.filters.namesOfTheNodes}</p>
        <Segmented
          label={strings.filters.namesOfTheNodes}
          value={display.labels}
          onChange={(labels) => onChange({ ...display, labels })}
          options={LABEL_OPTIONS}
        />
      </div>
      <div>
        <p className="field-label">{strings.filters.namesOfTheRelations}</p>
        <Segmented
          label={strings.filters.namesOfTheRelations}
          value={display.relations}
          onChange={(relations) => onChange({ ...display, relations })}
          options={LABEL_OPTIONS}
        />
      </div>
      <div>
        <label className="field-label" htmlFor="display-spacing">
          {fill(strings.filters.spacingSpacing, { spacing: display.spacing.toFixed(1) })}
        </label>
        <input
          id="display-spacing"
          type="range"
          min={0.6}
          max={2.5}
          step={0.1}
          className="w-full accent-primary"
          value={display.spacing}
          onChange={(event) => onChange({ ...display, spacing: Number(event.target.value) })}
        />
        <p className="text-xs text-faint">{strings.filters.usedByTheNextArrangeAndForTheNodes}</p>
      </div>
      <Toggle
        label={strings.filters.overviewMapInTheCorner}
        checked={display.minimap}
        onChange={(minimap) => onChange({ ...display, minimap })}
      />
      <Button size="sm" variant="ghost" onClick={() => onChange(DEFAULTS)}>
        {strings.filters.reset}
      </Button>
      <p className="text-xs text-faint">{strings.filters.keptInThisBrowserOnly}</p>
    </div>
  );
}
