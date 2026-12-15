// @vitest-environment node
/**
 * One vocabulary for the Servers admin area (docs/servers.md, "Words"): every
 * sentence a words module or `edgeCodes.ts` hands the page uses the glossary
 * word, never the old technical one, carries no em-dash, and a visible lead
 * (`title` / `line`) is one sentence. Code identifiers are not copy: only
 * string literals that read as prose (a space in them, or a capitalised word)
 * are checked, and never an object key, an import, a type or a comparison.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import ts from 'typescript';
import { parse } from 'svelte/compiler';
import { describe, expect, test } from 'vitest';
import BASELINE from './adminCopyBaseline.json';

const CLIENT = resolve(__dirname, '..');
const ADMIN = join(CLIENT, 'routes/admin');

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

/** The words modules: every `*words.ts` under Servers and Edges, the settings fields, the attention rows and the code copy. */
const FILES = [
  ...[join(ADMIN, 'servers'), join(ADMIN, 'edges')]
    .flatMap(walk)
    .filter((p) => /words\.ts$/i.test(p) && !p.endsWith('.test.ts')),
  join(ADMIN, 'edges/settings/fields.ts'),
  // Settings -> Everyday's lines.
  join(ADMIN, 'edges/settings/everyday.ts'),
  // The country page's tab labels and its Overview's digests.
  join(ADMIN, 'edges/countries/sections.ts'),
  // The SNIs tab's pills, problems and list cards.
  join(ADMIN, 'edges/names/lib/snisModel.ts'),
  // The attention rows' own sentences (subjects, facts, confirms, toasts).
  join(ADMIN, 'edges/lib/attention.ts'),
  join(ADMIN, 'edges/lib/attentionCalls.ts'),
  join(CLIENT, 'lib/edgeCodes.ts'),
].sort();

/** The "never in UI" column of the glossary: concept -> the word that must not appear. */
const NEVER: ReadonlyArray<readonly [string, RegExp]> = [
  ['instance (say Backend)', /\binstances?\b/i],
  ['backend server (say Backend)', /\bbackend servers?\b/i],
  // "Remnawave panel" names the backend type when one is added.
  ['panel (say Backend)', /(?<!Remnawave )\bpanels?\b/i],
  ['origin (say Node)', /\borigins?\b/i],
  ['relay (say Node)', /\brelays?\b/i],
  ['listener (say Transport)', /\blisteners?\b/i],
  ['inbound (say Transport)', /\binbounds?\b/i],
  ['tag (say Transport)', /\btags?\b/i],
  ['edge (say Address)', /\bedges?\b/i],
  // A provider's DDoS protection is its own product, not a fronted node.
  ['protect (say Fronted / Front a node)', /(?<!DDoS )\bprotect(s|ed|ing|ion)?\b/i],
  ['rotate (say Replace)', /\brotat(e|es|ed|ing|ion|ions)\b/i],
  ['burn (say Replace now, it is blocked)', /\bburn(s|ed|t|ing)?\b/i],
  ['qualification (say Trusted)', /\bqualif/i],
  ['quarantine (say Paused for safety)', /\bquarantin/i],
  ['family (say SNI list or App)', /\bfamil(y|ies)\b/i],
  ['em-dash', /—/],
];

/**
 * Raw ids the Advanced tab shows as they are, in mono: a string here may use a
 * "never" word because it names the raw thing itself. Keep this list short.
 */
const RAW_ID_EXCEPTIONS: ReadonlySet<string> = new Set<string>([]);

interface Copy {
  file: string;
  line: number;
  text: string;
  /** The property the string is the value of (`title`, `label`, ...), when it is one. */
  prop: string | null;
}

/** A literal's text with `${...}` as a stand-in word, or null when it is not a literal. */
function literalText(n: ts.Node): string | null {
  if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) return n.text;
  if (ts.isTemplateExpression(n))
    return n.head.text + n.templateSpans.map((s) => `X${s.literal.text}`).join('');
  return null;
}

/** A literal that is code, not copy: a key, an import, a type, a comparison, an index. */
function isCode(n: ts.Node): boolean {
  const p = n.parent;
  if (!p) return true;
  if (ts.isImportDeclaration(p) || ts.isExportDeclaration(p) || ts.isExternalModuleReference(p))
    return true;
  if (ts.isLiteralTypeNode(p) || ts.isElementAccessExpression(p) || ts.isCaseClause(p)) return true;
  if (ts.isPropertyAssignment(p) && p.name === n) return true;
  if (ts.isBinaryExpression(p)) {
    const op = p.operatorToken.kind;
    if (
      op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      op === ts.SyntaxKind.EqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsToken
    )
      return true;
  }
  // `.startsWith('edge.')`, `.includes('x')`, `new RegExp('...')`: arguments of string methods.
  if (ts.isCallExpression(p) && ts.isPropertyAccessExpression(p.expression)) {
    const m = p.expression.name.text;
    if (['startsWith', 'endsWith', 'includes', 'split', 'replace', 'test', 'has'].includes(m))
      return true;
  }
  return false;
}

/** Reads as prose: a space in it, or a capitalised word (not an ALL_CAPS or dotted code). */
const isProse = (text: string): boolean => /\s/.test(text) || /^[A-Z][a-z]/.test(text);

/** The nearest property name the literal is the value of, through `?:` and `??`. */
function propOf(n: ts.Node): string | null {
  let cur: ts.Node = n;
  while (
    cur.parent &&
    (ts.isConditionalExpression(cur.parent) ||
      ts.isParenthesizedExpression(cur.parent) ||
      (ts.isBinaryExpression(cur.parent) &&
        cur.parent.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken))
  )
    cur = cur.parent;
  const p = cur.parent;
  if (p && ts.isPropertyAssignment(p) && p.initializer === cur)
    return ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) ? p.name.text : null;
  return null;
}

function copyOf(path: string): Copy[] {
  const source = readFileSync(path, 'utf8');
  const sf = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true);
  const out: Copy[] = [];
  const visit = (n: ts.Node): void => {
    const text = literalText(n);
    if (text !== null) {
      if (!isCode(n) && isProse(text))
        out.push({
          file: relative(CLIENT, path),
          line: sf.getLineAndCharacterOfPosition(n.getStart()).line + 1,
          text,
          prop: propOf(n),
        });
      // A template's spans may hold literals of their own.
      if (ts.isTemplateExpression(n)) n.templateSpans.forEach((s) => visit(s.expression));
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

const COPY = FILES.flatMap(copyOf);

describe('admin copy speaks the glossary', () => {
  test('the scan finds the words modules and their copy', () => {
    expect(FILES.some((f) => f.endsWith('servers/lib/words.ts'))).toBe(true);
    expect(FILES.some((f) => f.endsWith('lib/edgeCodes.ts'))).toBe(true);
    expect(FILES.some((f) => f.endsWith('simple/runWords.ts'))).toBe(true);
    expect(COPY.length).toBeGreaterThan(1000);
  });

  test('no copy uses a word the glossary says never to show', () => {
    const offenders: string[] = [];
    for (const c of COPY) {
      if (RAW_ID_EXCEPTIONS.has(c.text)) continue;
      for (const [why, re] of NEVER)
        if (re.test(c.text)) offenders.push(`${c.file}:${c.line} [${why}] ${c.text}`);
    }
    expect(offenders).toEqual([]);
  });

  test('a visible lead (title / line) is one sentence', () => {
    // A sentence ends at . ! or ? followed by a space and a capital.
    const long = COPY.filter(
      (c) => (c.prop === 'title' || c.prop === 'line') && /[.!?]\s+[A-Z(]/.test(c.text),
    ).map((c) => `${c.file}:${c.line} ${c.text}`);
    expect(long).toEqual([]);
  });

  test('the glossary catches what it should and spares what it should', () => {
    const hit = (s: string) => NEVER.some(([, re]) => re.test(s));
    for (const bad of [
      'Open the origin.',
      'A published edge is blocked.',
      'Rotate the address.',
      'The listener is off.',
      'Quarantined for safety.',
      'An SNI family.',
      'Protect a node.',
      'The panel cannot reach it.',
      'Words — with a dash.',
    ])
      expect(hit(bad), bad).toBe(true);
    for (const ok of [
      'Front a node.',
      'Add a Remnawave panel.',
      'Turn on DDoS protection.',
      'EdgeOne serves it.',
      'The node relayed it.',
      'Replace now, it is blocked.',
    ])
      expect(hit(ok), ok).toBe(false);
  });
});

/**
 * The Svelte pages' own words: text in the markup and the static values of
 * the attributes that are read (title, label, aria-label, placeholder, body,
 * text, description, confirmLabel, emptyText, alt). Words built in a script
 * block are the words modules' job (above).
 */
const SVELTE_ATTRS = new Set([
  'title',
  'label',
  'aria-label',
  'placeholder',
  'body',
  'text',
  'description',
  'confirmLabel',
  'emptyText',
  'alt',
]);

function markupOf(path: string): string[] {
  const ast = parse(readFileSync(path, 'utf8'), { modern: true });
  const out: string[] = [];
  const visit = (n: unknown): void => {
    if (!n || typeof n !== 'object') return;
    if (Array.isArray(n)) return n.forEach(visit);
    const node = n as { type?: string; data?: string; name?: string; value?: unknown };
    if (node.type === 'Text' && node.data?.trim()) out.push(node.data);
    // An attribute (or a directive) is read only for the attributes above, and
    // never walked into: a class, an id or a binding is not copy.
    if (node.type === 'Attribute' || node.type?.endsWith('Directive')) {
      if (
        node.type === 'Attribute' &&
        node.name &&
        SVELTE_ATTRS.has(node.name) &&
        Array.isArray(node.value)
      )
        for (const v of node.value as { type: string; data?: string }[])
          if (v.type === 'Text' && v.data) out.push(v.data);
      return;
    }
    for (const [k, v] of Object.entries(node))
      if (k !== 'parent' && k !== 'instance' && k !== 'module' && k !== 'css') visit(v);
  };
  visit((ast as unknown as { fragment: unknown }).fragment);
  return out;
}

const SVELTE_FILES = [join(ADMIN, 'servers'), join(ADMIN, 'edges')]
  .flatMap(walk)
  .filter((p) => p.endsWith('.svelte'))
  .sort();

/** How many "never" words a page's markup shows. */
const neverCount = (path: string): number =>
  markupOf(path).reduce((n, t) => n + NEVER.filter(([, re]) => re.test(t)).length, 0);

describe('the Servers pages speak the glossary too', () => {
  /**
   * A ceiling per page (adminCopyBaseline.json, path -> count): the words some
   * older pages still show. A page never shows more than its ceiling, a new
   * page shows none, and a page that loses some lowers its ceiling in the same
   * change, so the count only goes down.
   */
  const ceilings = BASELINE as Record<string, number>;

  test('the scan reads the pages', () => {
    expect(SVELTE_FILES.length).toBeGreaterThan(200);
    expect(markupOf(join(ADMIN, 'servers/NodePage.svelte')).length).toBeGreaterThan(20);
  });

  test('no page shows more glossary words than its ceiling, and a fixed page lowers it', () => {
    const over: string[] = [];
    const stale: string[] = [];
    for (const path of SVELTE_FILES) {
      const file = relative(ADMIN, path);
      const n = neverCount(path);
      const max = ceilings[file] ?? 0;
      if (n > max) over.push(`${file}: ${n} > ${max}`);
      else if (n < max) stale.push(`${file}: ${n} < ${max} (lower its ceiling)`);
    }
    expect(over).toEqual([]);
    expect(stale).toEqual([]);
  });

  test('every ceiling names a page that exists', () => {
    const files = new Set(SVELTE_FILES.map((p) => relative(ADMIN, p)));
    expect(Object.keys(ceilings).filter((f) => !files.has(f))).toEqual([]);
  });
});
