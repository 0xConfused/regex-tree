// SPDX-License-Identifier: AGPL-3.0-or-later

export interface HyperscanFlags {
  caseless: boolean; // HS_FLAG_CASELESS (i)
  dotall: boolean; // HS_FLAG_DOTALL (s)
  multiline: boolean; // HS_FLAG_MULTILINE (m)
  utf8: boolean; // HS_FLAG_UTF8 (8)
  ungreedy: boolean; // HS_FLAG_UNGREEDY (U)
  allowEmpty: boolean; // HS_FLAG_ALLOWEMPTY
  singleMatch: boolean; // HS_FLAG_SINGLEMATCH
}

export type DiagnosticSeverity = 'error' | 'warning' | 'info';

export interface ComplianceDiagnostic {
  id: string;
  rule: string;
  severity: DiagnosticSeverity;
  title: string;
  detail: string;
  remediation?: string;
  start: number;
  end: number;
  snippet: string;
}

export interface ComplianceRuleCheck {
  id: string;
  label: string;
  status: 'pass' | 'fail' | 'warn' | 'note';
  summary: string;
}

// AST Node Types
export type AstNode =
  | AstEmpty
  | AstLiteral
  | AstShorthand
  | AstDot
  | AstAnchor
  | AstCharClass
  | AstGroup
  | AstQuantifier
  | AstSequence
  | AstAlternation;

interface AstSpan {
  start: number;
  end: number;
}

export interface AstEmpty extends AstSpan {
  type: 'empty';
}

export interface AstLiteral extends AstSpan {
  type: 'literal';
  value: string;
  raw: string;
  escaped: boolean;
}

export interface AstShorthand extends AstSpan {
  type: 'shorthand';
  raw: string; // e.g. \d, \w, \s, \D
  code: string;
}

export interface AstDot extends AstSpan {
  type: 'dot';
  raw: '.';
}

export interface AstAnchor extends AstSpan {
  type: 'anchor';
  raw: string; // ^, $, \b, \B, \A, \z, \Z
}

export interface AstCharClass extends AstSpan {
  type: 'charclass';
  raw: string;
  negated: boolean;
  body: string;
}

export interface AstGroup extends AstSpan {
  type: 'group';
  kind: 'capturing' | 'non-capturing' | 'named' | 'inline-flags';
  name?: string;
  inlineFlags?: string;
  scoped?: boolean; // true for (?flags:...) with a colon, even when body is empty
  body: AstNode;
}

export interface AstQuantifier extends AstSpan {
  type: 'quantifier';
  min: number;
  max: number | null; // null = unbounded
  lazy: boolean;
  rawQuant: string;
  child: AstNode;
}

export interface AstSequence extends AstSpan {
  type: 'sequence';
  items: AstNode[];
}

export interface AstAlternation extends AstSpan {
  type: 'alternation';
  branches: AstNode[];
}

// Logic Tree Model (strictly forward-only, zero backtracking)
export type LogicNodeKind =
  | 'or'
  | 'seq'
  | 'literal'
  | 'charclass'
  | 'shorthand'
  | 'dot'
  | 'anchor'
  | 'repeat'
  | 'flag'
  | 'flag-group'
  | 'epsilon';

export type OrOrigin = 'alternation' | 'optional' | 'bounded' | 'star';

export interface LogicNode {
  id: string;
  kind: LogicNodeKind;
  label: string;
  pattern: string;
  origin?: OrOrigin;
  branchIndex?: number; // For expanded top-level branch roots
  children: LogicNode[];
  min?: number;
  max?: number | null;
  lazy?: boolean;
  negated?: boolean;
  inlineFlags?: string; // e.g. 'i', '-i', 'ims-U', '^i'
  isFlagScope?: boolean; // Restores outer flags on exit (regular group containing standalone flag)
  quoted?: boolean; // Literal from \Q...\E (no escape interpretation)
  factoredDueToLimit?: boolean;
  mergedCount?: number;
}

export interface BranchMetrics {
  minLen: number;
  maxLen: number | null;
  anchoredStart: boolean;
  anchoredEnd: boolean;
  canMatchEmpty: boolean;
  hasWildcardOrRepeat: boolean;
  literals: string[];
}

export interface ExpandedBranch {
  id: string;
  index: number;
  pattern: string;
  tokens: BranchToken[];
  metrics: BranchMetrics;
  hasNestedOr: boolean;
  duplicateCount: number;
}

export interface BranchToken {
  kind: 'literal' | 'charclass' | 'shorthand' | 'dot' | 'anchor' | 'repeat' | 'epsilon' | 'or-group';
  text: string;
  lazy?: boolean;
}

export interface ExpansionOptions {
  expandMode: 'expanded' | 'factored';
  expandOptional: boolean;
  expandBounded: boolean;
  expandStarToOptional: boolean;
  deduplicate: boolean;
  maxBranches: number;
  maxUnrollRepeat: number;
}

export interface PatternSummary {
  minLen: number;
  maxLen: number | null;
  anchoredStart: boolean;
  anchoredEnd: boolean;
  canMatchEmpty: boolean;
  orOperatorCount: number;
  maxOrDepth: number;
  capturingGroupCount: number;
  lazyQuantifierCount: number;
  totalBranches: number;
  theoreticalBranches: number | 'overflow';
  truncated: boolean;
  deduplicatedRemoved: number;
}

export interface HyperscanAnalysis {
  rawPattern: string;
  flags: HyperscanFlags;
  compliant: boolean;
  ast: AstNode | null;
  diagnostics: ComplianceDiagnostic[];
  ruleChecks: ComplianceRuleCheck[];
  tree: LogicNode | null;
  branches: ExpandedBranch[];
  summary: PatternSummary;
}

const BACKTRACK_VERBS = new Set([
  'SKIP',
  'FAIL',
  'F',
  'PRUNE',
  'COMMIT',
  'THEN',
  'ACCEPT',
  'MARK',
]);

const NEWLINE_VERBS = new Set([
  'CR',
  'LF',
  'CRLF',
  'ANYCRLF',
  'ANY',
  'BSR_ANYCRLF',
  'BSR_UNICODE',
  'LIMIT_MATCH',
  'LIMIT_RECURSION',
  'NO_AUTO_POSSESS',
  'NO_START_OPT',
  'NOTEMPTY',
  'NOTEMPTY_ATSTART',
]);

const HYPERSCAN_REPEAT_LIMIT = 65535;
const MAX_SAFE_THEORETICAL = 1_000_000_000;

function safeMultiply(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  if (a > MAX_SAFE_THEORETICAL / b) return MAX_SAFE_THEORETICAL + 1;
  return a * b;
}

function makeSnippet(pattern: string, start: number, end: number): string {
  const s = Math.max(0, start);
  const e = Math.min(pattern.length, Math.max(s + 1, end));
  return pattern.slice(s, e);
}

export function formatFlagsString(flags: HyperscanFlags): string {
  let out = '';
  if (flags.caseless) out += 'i';
  if (flags.dotall) out += 's';
  if (flags.multiline) out += 'm';
  if (flags.utf8) out += '8';
  if (flags.ungreedy) out += 'U';
  if (flags.singleMatch) out += 'W';
  return out;
}

/**
 * Apply a PCRE/Hyperscan inline flag modifier string (e.g. "i", "-i", "im-s", "^i")
 * onto an existing HyperscanFlags object without mutating it.
 */
export function applyInlineFlags(
  base: HyperscanFlags,
  flagChars: string | undefined
): HyperscanFlags {
  if (!flagChars) return base;
  const next: HyperscanFlags = { ...base };
  let enabled = true;
  for (let i = 0; i < flagChars.length; i += 1) {
    const ch = flagChars[i];
    if (ch === '^' && i === 0) {
      next.caseless = false;
      next.dotall = false;
      next.multiline = false;
      next.ungreedy = false;
      enabled = true;
      continue;
    }
    if (ch === '-') {
      enabled = false;
      continue;
    }
    if (ch === 'i') next.caseless = enabled;
    else if (ch === 's') next.dotall = enabled;
    else if (ch === 'm') next.multiline = enabled;
    else if (ch === 'U') next.ungreedy = enabled;
  }
  return next;
}

export function describeInlineFlags(flagChars: string | undefined): string {
  if (!flagChars) return '';
  const parts: string[] = [];
  let enabled = true;
  const names: Record<string, string> = {
    i: 'caseless',
    s: 'dotall',
    m: 'multiline',
    U: 'ungreedy',
    x: 'extended',
    J: 'dupnames',
  };
  for (let i = 0; i < flagChars.length; i += 1) {
    const ch = flagChars[i];
    if (ch === '^' && i === 0) {
      parts.push('reset(imsU)');
      enabled = true;
      continue;
    }
    if (ch === '-') {
      enabled = false;
      continue;
    }
    const name = names[ch] ?? ch;
    parts.push(`${enabled ? '+' : '-'}${name}`);
  }
  return parts.join(', ');
}

class HyperscanParser {
  private input: string;
  private len: number;
  private pos = 0;
  private diagnostics: ComplianceDiagnostic[] = [];
  private flags: HyperscanFlags;
  private extendedMode = false;
  private diagSeq = 0;

  // Track rule hits for ComplianceRuleCheck summary
  private hits = {
    backref: false,
    lookaround: false,
    atomic: false,
    conditional: false,
    recursion: false,
    possessive: false,
    verb: false,
    unsupportedEscape: false,
    syntax: false,
    repeatLimit: false,
    lazy: false,
    capture: false,
    callout: false,
  };

  constructor(input: string, flags: HyperscanFlags) {
    this.input = input;
    this.len = input.length;
    this.flags = flags;
  }

  private addDiag(
    rule: string,
    severity: DiagnosticSeverity,
    title: string,
    detail: string,
    start: number,
    end: number,
    remediation?: string
  ) {
    this.diagnostics.push({
      id: `d-${++this.diagSeq}`,
      rule,
      severity,
      title,
      detail,
      remediation,
      start: Math.max(0, Math.min(start, this.len)),
      end: Math.max(0, Math.min(Math.max(end, start + 1), this.len)),
      snippet: makeSnippet(this.input, start, end),
    });
  }

  public parse(): {
    ast: AstNode | null;
    diagnostics: ComplianceDiagnostic[];
    hits: typeof this.hits;
  } {
    if (this.len === 0) {
      return {
        ast: { type: 'empty', start: 0, end: 0 },
        diagnostics: this.diagnostics,
        hits: this.hits,
      };
    }

    const ast = this.parseAlternation(false);
    if (this.pos < this.len) {
      const ch = this.input[this.pos];
      if (ch === ')') {
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_UNMATCHED_PAREN',
          'error',
          'Unmatched closing parenthesis',
          `Found ")" at index ${this.pos} without a matching opening "(".`,
          this.pos,
          this.pos + 1,
          'Remove the extra ")" or escape it as \\).'
        );
      }
    }

    return {
      ast,
      diagnostics: this.diagnostics,
      hits: this.hits,
    };
  }

  private parseAlternation(inGroup: boolean): AstNode {
    const start = this.pos;
    const branches: AstNode[] = [];
    branches.push(this.parseSequence(inGroup));

    while (this.pos < this.len && this.input[this.pos] === '|') {
      this.pos += 1;
      branches.push(this.parseSequence(inGroup));
    }

    if (branches.length === 1) {
      return branches[0];
    }

    return {
      type: 'alternation',
      branches,
      start,
      end: this.pos,
    };
  }

  private parseSequence(inGroup: boolean): AstNode {
    const start = this.pos;
    const items: AstNode[] = [];

    while (this.pos < this.len) {
      const ch = this.input[this.pos];
      if (this.extendedMode) {
        if (
          ch === ' ' ||
          ch === '\t' ||
          ch === '\n' ||
          ch === '\r' ||
          ch === '\f' ||
          ch === '\v'
        ) {
          this.pos += 1;
          continue;
        }
        if (ch === '#') {
          const nlIdx = this.input.indexOf('\n', this.pos + 1);
          this.pos = nlIdx === -1 ? this.len : nlIdx + 1;
          continue;
        }
      }
      if (ch === '|') break;
      if (ch === ')' && inGroup) break;
      if (ch === ')' && !inGroup) {
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_UNMATCHED_PAREN',
          'error',
          'Unmatched closing parenthesis',
          `Found ")" at index ${this.pos} with no opening group.`,
          this.pos,
          this.pos + 1,
          'Escape literal parentheses with \\).'
        );
        this.pos += 1;
        continue;
      }

      const atom = this.parseAtom();
      if (!atom) continue;

      // In PCRE/Hyperscan, a quantifier immediately following a multi-char \Q...\E
      // applies only to the final character inside the quoted span (e.g. \Qab\E+ === a(?:b)+).
      if (
        atom.type === 'literal' &&
        atom.raw.startsWith('\\Q') &&
        this.hasQuantifierAt(this.pos)
      ) {
        const chars = Array.from(atom.value);
        if (chars.length > 1) {
          const prefix = chars.slice(0, -1).join('');
          const lastChar = chars[chars.length - 1];
          const prefixNode: AstLiteral = {
            type: 'literal',
            value: prefix,
            raw: `\\Q${prefix}\\E`,
            escaped: true,
            start: atom.start,
            end: atom.end,
          };
          const lastNode: AstLiteral = {
            type: 'literal',
            value: lastChar,
            raw: `\\Q${lastChar}\\E`,
            escaped: true,
            start: atom.start,
            end: atom.end,
          };
          items.push(prefixNode);
          items.push(this.parseQuantifier(lastNode));
          continue;
        }
      }

      const quantified = this.parseQuantifier(atom);
      items.push(quantified);
    }

    if (items.length === 0) {
      return { type: 'empty', start, end: this.pos };
    }
    if (items.length === 1) {
      return items[0];
    }
    return {
      type: 'sequence',
      items,
      start,
      end: this.pos,
    };
  }

  private parseAtom(): AstNode | null {
    const start = this.pos;
    const ch = this.input[this.pos];

    // Check stray quantifiers with no preceding atom
    if (ch === '*' || ch === '+' || ch === '?') {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_ORPHAN_QUANTIFIER',
        'error',
        'Quantifier without target atom',
        `Quantifier "${ch}" at index ${start} has no preceding expression to repeat.`,
        start,
        start + 1,
        `Escape literal "${ch}" as \\${ch} or precede it with an expression.`
      );
      this.pos += 1;
      return { type: 'literal', value: ch, raw: ch, escaped: false, start, end: this.pos };
    }

    if (ch === '{') {
      const quantMatch = this.matchBraceQuantifier(this.pos);
      if (quantMatch) {
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_ORPHAN_QUANTIFIER',
          'error',
          'Brace quantifier without target atom',
          `Quantifier "${quantMatch.raw}" at index ${start} has no preceding atom.`,
          start,
          start + quantMatch.raw.length,
          'Escape "{" as \\{ or attach the quantifier to an atom.'
        );
        this.pos += quantMatch.raw.length;
        return {
          type: 'literal',
          value: quantMatch.raw,
          raw: quantMatch.raw,
          escaped: false,
          start,
          end: this.pos,
        };
      }
      this.pos += 1;
      return { type: 'literal', value: '{', raw: '{', escaped: false, start, end: this.pos };
    }

    if (ch === '(') {
      return this.parseGroup();
    }

    if (ch === '[') {
      return this.parseCharClass();
    }

    if (ch === '.') {
      this.pos += 1;
      return { type: 'dot', raw: '.', start, end: this.pos };
    }

    if (ch === '^' || ch === '$') {
      this.pos += 1;
      return { type: 'anchor', raw: ch, start, end: this.pos };
    }

    if (ch === '\\') {
      return this.parseEscape();
    }

    this.pos += 1;
    return { type: 'literal', value: ch, raw: ch, escaped: false, start, end: this.pos };
  }

  private parseGroup(): AstNode {
    const start = this.pos;
    this.pos += 1; // consume '('

    if (this.pos >= this.len) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_UNCLOSED_GROUP',
        'error',
        'Unclosed group parenthesis',
        `Opening "(" at index ${start} has no matching ")".`,
        start,
        this.pos,
        'Add a closing ")" or escape as \\(.'
      );
      return { type: 'empty', start, end: this.pos };
    }

    // Backtracking / PCRE verbs: (*SKIP), (*FAIL), (*UTF8), etc.
    if (this.input[this.pos] === '*') {
      const closeIdx = this.input.indexOf(')', this.pos + 1);
      if (closeIdx === -1) {
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_UNCLOSED_VERB',
          'error',
          'Unclosed control verb directive',
          `Directive starting at index ${start} is missing ")".`,
          start,
          this.len
        );
        this.pos = this.len;
        return { type: 'empty', start, end: this.pos };
      }
      const verbBody = this.input.slice(this.pos + 1, closeIdx);
      const verbName = verbBody.split(/[:=]/)[0].toUpperCase();
      this.pos = closeIdx + 1;

      if (BACKTRACK_VERBS.has(verbName)) {
        this.hits.verb = true;
        this.addDiag(
          'HS_NO_BACKTRACK_VERB',
          'error',
          `Unsupported backtracking control verb (*${verbName})`,
          'Hyperscan uses finite automata without backtracking and rejects PCRE backtracking control verbs.',
          start,
          this.pos,
          'Remove the control verb and express alternatives explicitly as independent OR branches.'
        );
      } else if (verbName === 'UTF8' || verbName === 'UTF') {
        this.addDiag(
          'HS_INLINE_UTF8',
          'info',
          `Inline (*${verbName}) directive`,
          'Prefer passing HS_FLAG_UTF8 at compile time via flags instead of inline (*UTF8).',
          start,
          this.pos
        );
      } else if (verbName === 'UCP') {
        this.addDiag(
          'HS_INLINE_UCP',
          'warning',
          'Inline (*UCP) directive',
          'Hyperscan controls Unicode property semantics via compile-time HS_FLAG_UCP, not inline (*UCP).',
          start,
          this.pos
        );
      } else if (NEWLINE_VERBS.has(verbName)) {
        this.hits.verb = true;
        this.addDiag(
          'HS_NO_PCRE_VERB',
          'error',
          `Unsupported PCRE directive (*${verbName})`,
          `Hyperscan does not support the inline directive (*${verbBody}).`,
          start,
          this.pos,
          'Remove the inline PCRE verb and configure matching behavior via Hyperscan compile flags.'
        );
      } else {
        this.hits.verb = true;
        this.addDiag(
          'HS_UNKNOWN_VERB',
          'error',
          `Unsupported directive (*${verbBody})`,
          'Inline (*...) PCRE verbs are not supported in Hyperscan.',
          start,
          this.pos
        );
      }
      return { type: 'empty', start, end: this.pos };
    }

    // Special (?...) groups
    if (this.input[this.pos] === '?') {
      this.pos += 1;
      if (this.pos >= this.len) {
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_INCOMPLETE_GROUP',
          'error',
          'Incomplete group specifier',
          `Group "(?" at index ${start} ended unexpectedly.`,
          start,
          this.pos
        );
        return { type: 'empty', start, end: this.pos };
      }

      const next = this.input[this.pos];

      // Non-capturing (?:...)
      if (next === ':') {
        this.pos += 1;
        const savedExtended = this.extendedMode;
        const body = this.parseAlternation(true);
        this.expectCloseParen(start);
        this.extendedMode = savedExtended;
        return {
          type: 'group',
          kind: 'non-capturing',
          body,
          start,
          end: this.pos,
        };
      }

      // Lookahead (?=...) or (?!...)
      if (next === '=' || next === '!') {
        this.hits.lookaround = true;
        const kindLabel = next === '=' ? 'Positive lookahead (?=...)' : 'Negative lookahead (?!...)';
        this.pos += 1;
        const body = this.parseAlternation(true);
        this.expectCloseParen(start);
        this.addDiag(
          'HS_NO_LOOKAROUND',
          'error',
          `${kindLabel} is not supported`,
          'Hyperscan streaming automata do not support zero-width lookaround assertions.',
          start,
          this.pos,
          'Rewrite as an explicit forward sequence or split matching logic in post-processing.'
        );
        return { type: 'group', kind: 'non-capturing', body, start, end: this.pos };
      }

      // Lookbehind (?<=...) or (?<!...) or named (?<name>...)
      if (next === '<') {
        const afterLt = this.input[this.pos + 1];
        if (afterLt === '=' || afterLt === '!') {
          this.hits.lookaround = true;
          const kindLabel =
            afterLt === '=' ? 'Positive lookbehind (?<=...)' : 'Negative lookbehind (?<!...)';
          this.pos += 2;
          const body = this.parseAlternation(true);
          this.expectCloseParen(start);
          this.addDiag(
            'HS_NO_LOOKAROUND',
            'error',
            `${kindLabel} is not supported`,
            'Hyperscan does not support zero-width lookbehind assertions.',
            start,
            this.pos,
            'Match the prefix explicitly as part of the pattern and trim offsets in the application layer.'
          );
          return { type: 'group', kind: 'non-capturing', body, start, end: this.pos };
        }
        // Named capturing group (?<name>...)
        const nameEnd = this.input.indexOf('>', this.pos + 1);
        if (nameEnd !== -1) {
          const name = this.input.slice(this.pos + 1, nameEnd);
          this.hits.capture = true;
          this.pos = nameEnd + 1;
          const savedExtended = this.extendedMode;
          const body = this.parseAlternation(true);
          this.expectCloseParen(start);
          this.extendedMode = savedExtended;
          return {
            type: 'group',
            kind: 'named',
            name,
            body,
            start,
            end: this.pos,
          };
        }
      }

      // Atomic group (?>...)
      if (next === '>') {
        this.hits.atomic = true;
        this.pos += 1;
        const body = this.parseAlternation(true);
        this.expectCloseParen(start);
        this.addDiag(
          'HS_NO_ATOMIC_GROUP',
          'error',
          'Atomic group (?>...) is not supported',
          'Hyperscan never backtracks, so PCRE atomic/possessive grouping semantics are rejected.',
          start,
          this.pos,
          'Replace (?>...) with a non-capturing group (?:...).'
        );
        return { type: 'group', kind: 'non-capturing', body, start, end: this.pos };
      }

      // Conditional pattern (?(cond)yes|no)
      if (next === '(') {
        this.hits.conditional = true;
        this.pos += 1;
        const body = this.parseAlternation(true);
        this.expectCloseParen(start);
        this.addDiag(
          'HS_NO_CONDITIONAL',
          'error',
          'Conditional subpattern (?(cond)...) is not supported',
          'Conditional patterns require backtracking/capture state unsupported by Hyperscan.',
          start,
          this.pos,
          'Expand conditional branches into separate top-level OR expressions.'
        );
        return { type: 'group', kind: 'non-capturing', body, start, end: this.pos };
      }

      // Recursion (?R), (?0), (?1), (?-1), (?+1), (?&name)
      if (next === 'R' || next === '&' || next === '0' || ((next >= '1' && next <= '9' || next === '-' || next === '+') && /^[-+]?\d+\)/.test(this.input.slice(this.pos)))) {
        const closeIdx = this.input.indexOf(')', this.pos);
        const endIdx = closeIdx === -1 ? this.len : closeIdx + 1;
        this.hits.recursion = true;
        const rawSub = this.input.slice(start, endIdx);
        this.pos = endIdx;
        this.addDiag(
          'HS_NO_RECURSION',
          'error',
          `Subpattern recursion/subroutine ${rawSub} is not supported`,
          'Recursive regexes exceed regular language / finite-automaton bounds required by Hyperscan.',
          start,
          endIdx,
          'Unroll recursion to a finite nesting depth or replace with an iterative parser.'
        );
        return { type: 'literal', value: rawSub, raw: rawSub, escaped: false, start, end: endIdx };
      }

      // Callout (?C...)
      if (next === 'C') {
        const closeIdx = this.input.indexOf(')', this.pos);
        const endIdx = closeIdx === -1 ? this.len : closeIdx + 1;
        this.hits.callout = true;
        const rawSub = this.input.slice(start, endIdx);
        this.pos = endIdx;
        this.addDiag(
          'HS_NO_CALLOUT',
          'error',
          `PCRE callout ${rawSub} is not supported`,
          'Hyperscan does not invoke runtime PCRE callout callbacks during automata matching.',
          start,
          endIdx
        );
        return { type: 'empty', start, end: endIdx };
      }

      // Python-style named groups (?P<name>...), (?P=name), (?P>name)
      if (next === 'P') {
        const pKind = this.input[this.pos + 1];
        if (pKind === '<') {
          const nameEnd = this.input.indexOf('>', this.pos + 2);
          if (nameEnd !== -1) {
            const name = this.input.slice(this.pos + 2, nameEnd);
            this.hits.capture = true;
            this.pos = nameEnd + 1;
            const savedExtended = this.extendedMode;
            const body = this.parseAlternation(true);
            this.expectCloseParen(start);
            this.extendedMode = savedExtended;
            return { type: 'group', kind: 'named', name, body, start, end: this.pos };
          }
        } else if (pKind === '=') {
          const closeIdx = this.input.indexOf(')', this.pos + 2);
          const endIdx = closeIdx === -1 ? this.len : closeIdx + 1;
          this.hits.backref = true;
          const rawSub = this.input.slice(start, endIdx);
          this.pos = endIdx;
          this.addDiag(
            'HS_NO_BACKREF',
            'error',
            `Named backreference ${rawSub} is not supported`,
            'Backreferences require match memory and are rejected by Hyperscan.',
            start,
            endIdx,
            'Remove the backreference or validate equality in application code after matching.'
          );
          return { type: 'literal', value: rawSub, raw: rawSub, escaped: false, start, end: endIdx };
        } else if (pKind === '>') {
          const closeIdx = this.input.indexOf(')', this.pos + 2);
          const endIdx = closeIdx === -1 ? this.len : closeIdx + 1;
          this.hits.recursion = true;
          const rawSub = this.input.slice(start, endIdx);
          this.pos = endIdx;
          this.addDiag(
            'HS_NO_RECURSION',
            'error',
            `Named subroutine ${rawSub} is not supported`,
            'Subpattern calls are not supported by Hyperscan.',
            start,
            endIdx
          );
          return { type: 'literal', value: rawSub, raw: rawSub, escaped: false, start, end: endIdx };
        }
      }

      // Comment group (?#...)
      if (next === '#') {
        const closeIdx = this.input.indexOf(')', this.pos + 1);
        this.pos = closeIdx === -1 ? this.len : closeIdx + 1;
        if (closeIdx === -1) {
          this.hits.syntax = true;
          this.addDiag('SYNTAX_UNCLOSED_GROUP', 'error', 'Unclosed comment group', 'Comment (?#... is missing ")".', start, this.len);
        }
        return { type: 'empty', start, end: this.pos };
      }

      // Inline flag group (?i), (?-i), (?i-m:...), (?s), (?^i:...)
      const flagMatch = this.input.slice(this.pos).match(/^(\^?[imsUxJ]*(?:-[imsUxJ]*)?)([:)])/);
      if (flagMatch && flagMatch[1].length > 0 && flagMatch[1] !== '-') {
        const flagChars = flagMatch[1];
        const delimiter = flagMatch[2];
        this.pos += flagMatch[0].length;
        const enabledPart = flagChars.split('-')[0] ?? '';
        const disabledPart = flagChars.includes('-') ? flagChars.split('-')[1] ?? '' : '';
        const nextExtended = (current: boolean): boolean => {
          let ext = flagChars.startsWith('^') ? false : current;
          if (enabledPart.includes('x')) ext = true;
          if (disabledPart.includes('x')) ext = false;
          return ext;
        };
        if (enabledPart.includes('x')) {
          this.addDiag(
            'HS_FLAG_EXTENDED_NOTE',
            'warning',
            'Inline extended mode (?x) detected',
            'Unescaped whitespace and # comments are ignored while (?x) is active.',
            start,
            this.pos
          );
        }
        if (delimiter === ')') {
          this.extendedMode = nextExtended(this.extendedMode);
          return {
            type: 'group',
            kind: 'inline-flags',
            inlineFlags: flagChars,
            scoped: false,
            body: { type: 'empty', start: this.pos, end: this.pos },
            start,
            end: this.pos,
          };
        }
        const savedExtended = this.extendedMode;
        this.extendedMode = nextExtended(this.extendedMode);
        const body = this.parseAlternation(true);
        this.expectCloseParen(start);
        this.extendedMode = savedExtended;
        return {
          type: 'group',
          kind: 'inline-flags',
          inlineFlags: flagChars,
          scoped: true,
          body,
          start,
          end: this.pos,
        };
      }

      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_UNKNOWN_GROUP',
        'error',
        `Unsupported or invalid group "(?${next}"`,
        `Unrecognized group construct at index ${start}.`,
        start,
        Math.min(this.len, start + 4)
      );
      const body = this.parseAlternation(true);
      this.expectCloseParen(start);
      return { type: 'group', kind: 'non-capturing', body, start, end: this.pos };
    }

    // Standard capturing group (...)
    this.hits.capture = true;
    const savedExtended = this.extendedMode;
    const body = this.parseAlternation(true);
    this.expectCloseParen(start);
    this.extendedMode = savedExtended;
    return {
      type: 'group',
      kind: 'capturing',
      body,
      start,
      end: this.pos,
    };
  }

  private expectCloseParen(openStart: number) {
    if (this.pos < this.len && this.input[this.pos] === ')') {
      this.pos += 1;
    } else {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_UNCLOSED_GROUP',
        'error',
        'Unclosed group parenthesis',
        `Opening "(" at index ${openStart} has no matching ")".`,
        openStart,
        Math.min(this.len, openStart + 2),
        'Add the closing ")" or escape the literal parenthesis as \\(.'
      );
    }
  }

  private parseCharClass(): AstNode {
    const start = this.pos;
    this.pos += 1; // consume '['
    let negated = false;
    if (this.pos < this.len && this.input[this.pos] === '^') {
      negated = true;
      this.pos += 1;
    }
    const bodyStart = this.pos;
    let closed = false;
    let first = true;
    let prevCharCode: number | null = null;
    let expectingRangeEnd = false;

    while (this.pos < this.len) {
      const ch = this.input[this.pos];
      if (ch === ']' && !first) {
        closed = true;
        this.pos += 1;
        break;
      }
      first = false;

      // POSIX class [:alpha:] or [:^alpha:]
      if (ch === '[' && this.input[this.pos + 1] === ':') {
        const posixEnd = this.input.indexOf(':]', this.pos + 2);
        if (posixEnd !== -1) {
          const posixTok = this.input.slice(this.pos, posixEnd + 2);
          const posixMatch = posixTok.match(/^\[:(\^?)([a-zA-Z]+):\]$/);
          const posixName = posixMatch ? `[:${posixMatch[2]}:]` : '';
          if (!posixMatch || !(posixName in POSIX_CLASS_PARTS)) {
            this.hits.syntax = true;
            this.addDiag(
              'SYNTAX_INVALID_POSIX',
              'error',
              `Unknown POSIX character class ${posixTok}`,
              `Class ${posixTok} is not a valid Hyperscan/PCRE POSIX character class name.`,
              this.pos,
              posixEnd + 2
            );
          }
          this.pos = posixEnd + 2;
          prevCharCode = null;
          expectingRangeEnd = false;
          continue;
        }
      }

      if (ch === '\\') {
        const escStart = this.pos;
        this.pos += 1;
        if (this.pos >= this.len) break;
        const esc = this.input[this.pos];
        if (esc === 'C' || esc === 'X' || esc === 'R' || esc === 'K') {
          this.hits.unsupportedEscape = true;
          this.addDiag(
            'HS_NO_UNSUPPORTED_ESCAPE',
            'error',
            `Unsupported escape \\${esc} in character class`,
            `Escape \\${esc} is not supported by Hyperscan.`,
            escStart,
            this.pos + 1
          );
          this.pos += 1;
          prevCharCode = null;
          expectingRangeEnd = false;
          continue;
        }
        let escCode: number | null = null;
        if (esc === 'x') {
          if (this.input[this.pos + 1] === '{') {
            const closeIdx = this.input.indexOf('}', this.pos + 2);
            if (closeIdx === -1) {
              this.hits.syntax = true;
              this.addDiag(
                'SYNTAX_INVALID_HEX',
                'error',
                'Unclosed \\x{...} hex escape in character class',
                `Hex escape starting at index ${escStart} is missing closing "}".`,
                escStart,
                Math.min(this.len, this.pos + 2)
              );
              this.pos = Math.min(this.len, this.pos + 2);
            } else {
              const hexBody = this.input.slice(this.pos + 2, closeIdx);
              if (!/^[0-9a-fA-F]+$/.test(hexBody)) {
                this.hits.syntax = true;
                this.addDiag(
                  'SYNTAX_INVALID_HEX',
                  'error',
                  `Invalid hex escape \\x{${hexBody}}`,
                  'Braced hex escapes must contain one or more hexadecimal digits (0-9, A-F).',
                  escStart,
                  closeIdx + 1
                );
              } else {
                const cp = parseInt(hexBody, 16);
                if (cp > 0x10ffff) {
                  this.hits.syntax = true;
                  this.addDiag(
                    'SYNTAX_INVALID_HEX',
                    'error',
                    `Hex code point out of range: \\x{${hexBody}}`,
                    'Code point exceeds maximum Unicode value U+10FFFF.',
                    escStart,
                    closeIdx + 1
                  );
                } else if (cp > 0xff && !this.flags.utf8) {
                  this.addDiag(
                    'HS_HEX_REQUIRES_UTF8',
                    'error',
                    `Hex escape \\x{${hexBody}} requires UTF-8 mode`,
                    'Hyperscan rejects code points above 0xFF unless HS_FLAG_UTF8 is enabled.',
                    escStart,
                    closeIdx + 1
                  );
                } else {
                  escCode = cp;
                }
              }
              this.pos = closeIdx + 1;
            }
          } else {
            const h1 = this.input[this.pos + 1];
            const h2 = this.input[this.pos + 2];
            if (!h1 || !/[0-9a-fA-F]/.test(h1)) {
              const end = Math.min(this.len, this.pos + (h1 ? 3 : 1));
              this.hits.syntax = true;
              this.addDiag(
                'SYNTAX_INVALID_HEX',
                'error',
                `Invalid hex escape ${this.input.slice(escStart, end)}`,
                'Hex escapes must be followed by valid hexadecimal digits (0-9, A-F).',
                escStart,
                end
              );
              this.pos = Math.min(this.len, this.pos + (h1 ? 2 : 1));
            } else if (h2 && /[0-9a-fA-F]/.test(h2)) {
              escCode = parseInt(h1 + h2, 16);
              this.pos += 3;
            } else {
              escCode = parseInt(h1, 16);
              this.pos += 2;
            }
          }
        } else {
          if (esc === 't') escCode = 0x09;
          else if (esc === 'n') escCode = 0x0a;
          else if (esc === 'r') escCode = 0x0d;
          else if (esc === 'f') escCode = 0x0c;
          else if (esc === 'v') escCode = 0x0b;
          else if (esc === 'a') escCode = 0x07;
          else if (esc === 'b') escCode = 0x08;
          else if (esc === 'e') escCode = 0x1b;
          else if (esc === '0') escCode = 0x00;
          this.pos += 1;
        }
        if (expectingRangeEnd && prevCharCode !== null && escCode !== null) {
          if (escCode < prevCharCode) {
            this.hits.syntax = true;
            this.addDiag(
              'SYNTAX_INVALID_RANGE',
              'error',
              `Invalid character range "${charToStepLabel(prevCharCode)}-${charToStepLabel(escCode)}"`,
              `Range start code point (${prevCharCode}) is greater than end (${escCode}).`,
              Math.max(bodyStart, escStart - 2),
              this.pos,
              'Order the character range ascending.'
            );
          }
          expectingRangeEnd = false;
          prevCharCode = null;
        } else {
          prevCharCode = escCode;
          expectingRangeEnd = false;
        }
        continue;
      }

      if (ch === '-' && prevCharCode !== null && this.input[this.pos + 1] !== ']' && this.pos + 1 < this.len && !expectingRangeEnd) {
        expectingRangeEnd = true;
        this.pos += 1;
        continue;
      }

      const code = ch.charCodeAt(0);
      if (expectingRangeEnd && prevCharCode !== null) {
        if (code < prevCharCode) {
          this.hits.syntax = true;
          this.addDiag(
            'SYNTAX_INVALID_RANGE',
            'error',
            `Invalid character range "${String.fromCharCode(prevCharCode)}-${ch}"`,
            `Range start code point (${prevCharCode}) is greater than end (${code}).`,
            this.pos - 2,
            this.pos + 1,
            'Order the character range ascending, e.g. [a-z] instead of [z-a].'
          );
        }
        expectingRangeEnd = false;
        prevCharCode = null;
      } else {
        prevCharCode = code;
      }
      this.pos += 1;
    }

    if (!closed) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_UNCLOSED_CLASS',
        'error',
        'Unclosed character class',
        `Character class starting at index ${start} is missing closing "]".`,
        start,
        this.pos,
        'Add "]" to close the character class or escape "[" as \\[.'
      );
    }

    const raw = this.input.slice(start, this.pos);
    const body = this.input.slice(bodyStart, closed ? this.pos - 1 : this.pos);
    return {
      type: 'charclass',
      raw,
      negated,
      body,
      start,
      end: this.pos,
    };
  }

  private parseEscape(): AstNode {
    const start = this.pos;
    this.pos += 1; // consume '\'
    if (this.pos >= this.len) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_DANGLING_BACKSLASH',
        'error',
        'Dangling backslash escape',
        'Pattern ends with an incomplete escape sequence "\\".',
        start,
        this.pos,
        'Escape a literal backslash as \\\\ or remove the trailing \\.'
      );
      return { type: 'literal', value: '\\', raw: '\\', escaped: false, start, end: this.pos };
    }

    const next = this.input[this.pos];

    // Literal quoting \Q...\E
    if (next === 'Q') {
      const endIdx = this.input.indexOf('\\E', this.pos + 1);
      const text = endIdx === -1 ? this.input.slice(this.pos + 1) : this.input.slice(this.pos + 1, endIdx);
      this.pos = endIdx === -1 ? this.len : endIdx + 2;
      if (text.length === 0) {
        return { type: 'empty', start, end: this.pos };
      }
      return {
        type: 'literal',
        value: text,
        raw: this.input.slice(start, this.pos),
        escaped: true,
        start,
        end: this.pos,
      };
    }

    // Backreferences \1..\9 (or multi-digit)
    if (next >= '1' && next <= '9') {
      let end = this.pos + 1;
      while (end < this.len && this.input[end] >= '0' && this.input[end] <= '9') {
        end += 1;
      }
      const raw = this.input.slice(start, end);
      this.pos = end;
      this.hits.backref = true;
      this.addDiag(
        'HS_NO_BACKREF',
        'error',
        `Backreference ${raw} is not supported`,
        'Hyperscan compiles to finite automata without capture memory, so backreferences are strictly unsupported.',
        start,
        end,
        'Replace with explicit alternations or check repeated tokens in post-match code.'
      );
      return { type: 'literal', value: raw, raw, escaped: true, start, end };
    }

    // Named / relative backreferences \k<name>, \k'name', \k{name}, \g{...}, \g1
    if (next === 'k' || next === 'g') {
      const after = this.input[this.pos + 1];
      if (after === '<' || after === "'" || after === '{' || (next === 'g' && after && /[-+0-9]/.test(after))) {
        let end = this.pos + 2;
        if (after === '<') end = this.input.indexOf('>', this.pos + 2) + 1;
        else if (after === "'") end = this.input.indexOf("'", this.pos + 2) + 1;
        else if (after === '{') end = this.input.indexOf('}', this.pos + 2) + 1;
        else {
          while (end < this.len && /[0-9]/.test(this.input[end])) end += 1;
        }
        if (end <= 0) end = Math.min(this.len, this.pos + 2);
        const raw = this.input.slice(start, end);
        this.pos = end;
        this.hits.backref = true;
        this.addDiag(
          'HS_NO_BACKREF',
          'error',
          `Backreference ${raw} is not supported`,
          'Hyperscan does not support named or relative backreferences.',
          start,
          end,
          'Express fixed alternatives explicitly via OR branches or verify post-match.'
        );
        return { type: 'literal', value: raw, raw, escaped: true, start, end };
      }
    }

    // \K (reset match start)
    if (next === 'K') {
      this.pos += 1;
      this.hits.lookaround = true;
      this.addDiag(
        'HS_NO_KEEP_K',
        'error',
        'Keep reset \\K is not supported',
        'Hyperscan cannot discard previously matched prefix bytes with \\K.',
        start,
        this.pos,
        'Include the prefix in the match or advance the start offset in application code.'
      );
      return { type: 'anchor', raw: '\\K', start, end: this.pos };
    }

    // Unsupported escapes in Hyperscan: \R, \X, \C, \G
    if (next === 'R' || next === 'X' || next === 'C' || next === 'G') {
      this.pos += 1;
      this.hits.unsupportedEscape = true;
      const descMap: Record<string, string> = {
        R: 'Generic newline sequence \\R is unsupported in Hyperscan; use (?:\\r\\n|[\\r\\n]) instead.',
        X: 'Extended Unicode grapheme cluster \\X is unsupported in Hyperscan.',
        C: 'Single code-unit match \\C is unsupported in Hyperscan.',
        G: 'First-match-position anchor \\G is unsupported in Hyperscan.',
      };
      this.addDiag(
        `HS_NO_ESCAPE_${next}`,
        'error',
        `Unsupported escape \\${next}`,
        descMap[next],
        start,
        this.pos,
        next === 'R' ? 'Replace \\R with (?:\\r\\n|[\\r\\n]).' : 'Rewrite using explicit character classes or anchors.'
      );
      return { type: 'shorthand', raw: `\\${next}`, code: next, start, end: this.pos };
    }

    // Anchors \b, \B, \A, \z, \Z
    if (next === 'b' || next === 'B' || next === 'A' || next === 'z' || next === 'Z') {
      this.pos += 1;
      return { type: 'anchor', raw: `\\${next}`, start, end: this.pos };
    }

    // Shorthand classes \d, \D, \w, \W, \s, \S, \h, \H, \v, \V
    if ('dDwWsShHvV'.includes(next)) {
      this.pos += 1;
      return { type: 'shorthand', raw: `\\${next}`, code: next, start, end: this.pos };
    }

    // Hex escape \xHH, \xH, or \x{...}
    if (next === 'x') {
      if (this.input[this.pos + 1] === '{') {
        const closeIdx = this.input.indexOf('}', this.pos + 2);
        if (closeIdx === -1) {
          const end = Math.min(this.len, this.pos + 2);
          const raw = this.input.slice(start, end);
          this.pos = end;
          this.hits.syntax = true;
          this.addDiag(
            'SYNTAX_INVALID_HEX',
            'error',
            'Unclosed \\x{...} hex escape',
            `Hex escape starting at index ${start} is missing closing "}".`,
            start,
            end
          );
          return { type: 'literal', value: raw, raw, escaped: true, start, end };
        }
        const hexBody = this.input.slice(this.pos + 2, closeIdx);
        const end = closeIdx + 1;
        const raw = this.input.slice(start, end);
        this.pos = end;
        if (!/^[0-9a-fA-F]+$/.test(hexBody)) {
          this.hits.syntax = true;
          this.addDiag(
            'SYNTAX_INVALID_HEX',
            'error',
            `Invalid hex escape ${raw}`,
            'Braced hex escapes must contain one or more hexadecimal digits (0-9, A-F).',
            start,
            end
          );
        } else {
          const cp = parseInt(hexBody, 16);
          if (cp > 0x10ffff) {
            this.hits.syntax = true;
            this.addDiag(
              'SYNTAX_INVALID_HEX',
              'error',
              `Hex code point out of range: ${raw}`,
              'Code point exceeds maximum Unicode value U+10FFFF.',
              start,
              end
            );
          } else if (cp > 0xff && !this.flags.utf8) {
            this.addDiag(
              'HS_HEX_REQUIRES_UTF8',
              'error',
              `Hex escape ${raw} requires UTF-8 mode`,
              'Hyperscan rejects code points above 0xFF unless HS_FLAG_UTF8 is enabled.',
              start,
              end
            );
          }
        }
        return { type: 'literal', value: raw, raw, escaped: true, start, end };
      }
      const h1 = this.input[this.pos + 1];
      const h2 = this.input[this.pos + 2];
      if (!h1 || !/[0-9a-fA-F]/.test(h1)) {
        const end = Math.min(this.len, this.pos + (h1 ? 3 : 1));
        const raw = this.input.slice(start, end);
        this.pos = end;
        this.hits.syntax = true;
        this.addDiag(
          'SYNTAX_INVALID_HEX',
          'error',
          `Invalid hex escape ${raw}`,
          'Hex escapes must be followed by valid hexadecimal digits (0-9, A-F).',
          start,
          end,
          'Use two hex digits (e.g. \\x41) or braced form \\x{41}.'
        );
        return { type: 'literal', value: raw, raw, escaped: true, start, end };
      }
      const end = h2 && /[0-9a-fA-F]/.test(h2) ? this.pos + 3 : this.pos + 2;
      const raw = this.input.slice(start, end);
      this.pos = end;
      return { type: 'literal', value: raw, raw, escaped: true, start, end };
    }

    // Unicode property \p{...} / \P{...}
    if (next === 'p' || next === 'P') {
      if (this.input[this.pos + 1] === '{') {
        const closeIdx = this.input.indexOf('}', this.pos + 2);
        const end = closeIdx === -1 ? Math.min(this.len, this.pos + 2) : closeIdx + 1;
        const raw = this.input.slice(start, end);
        this.pos = end;
        if (!this.flags.utf8) {
          this.addDiag(
            'HS_UCP_REQUIRES_UTF8',
            'warning',
            `Unicode property ${raw} without UTF-8 flag`,
            'Enable HS_FLAG_UTF8 (and HS_FLAG_UCP at compile time) when using Unicode property classes.',
            start,
            end
          );
        }
        return { type: 'shorthand', raw, code: next, start, end };
      }
    }

    // Standard escaped literal
    this.pos += 1;
    const raw = `\\${next}`;
    return { type: 'literal', value: next, raw, escaped: true, start, end: this.pos };
  }

  private matchBraceQuantifier(at: number): { min: number; max: number | null; raw: string } | null {
    const slice = this.input.slice(at);
    const m = slice.match(/^\{(\d+)(?:,(\d*))?\}/);
    if (!m) return null;
    const min = parseInt(m[1], 10);
    let max: number | null = min;
    if (m[0].includes(',')) {
      max = m[2] === '' ? null : parseInt(m[2], 10);
    }
    return { min, max, raw: m[0] };
  }

  private hasQuantifierAt(at: number): boolean {
    if (at >= this.len) return false;
    const ch = this.input[at];
    if (ch === '*' || ch === '+' || ch === '?') return true;
    if (ch === '{') return this.matchBraceQuantifier(at) !== null;
    return false;
  }

  private parseQuantifier(atom: AstNode): AstNode {
    if (this.pos >= this.len) return atom;
    const start = this.pos;
    const ch = this.input[this.pos];

    let min: number | null = null;
    let max: number | null = null;
    let rawQuant = '';

    if (ch === '*') {
      min = 0;
      max = null;
      rawQuant = '*';
      this.pos += 1;
    } else if (ch === '+') {
      min = 1;
      max = null;
      rawQuant = '+';
      this.pos += 1;
    } else if (ch === '?') {
      min = 0;
      max = 1;
      rawQuant = '?';
      this.pos += 1;
    } else if (ch === '{') {
      const bm = this.matchBraceQuantifier(this.pos);
      if (!bm) return atom;
      min = bm.min;
      max = bm.max;
      rawQuant = bm.raw;
      this.pos += bm.raw.length;
    } else {
      return atom;
    }

    // Validate anchor quantification (usually invalid/meaningless in Hyperscan)
    if (atom.type === 'anchor') {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_QUANT_ON_ANCHOR',
        'error',
        `Quantifier "${rawQuant}" applied to anchor "${atom.raw}"`,
        'Zero-width anchors cannot be quantified.',
        atom.start,
        this.pos,
        'Remove the quantifier from the anchor.'
      );
    }

    // Validate quantifiers with no matchable target (empty group, comment, standalone inline flag)
    const isEmptyTarget =
      atom.type === 'empty' ||
      (atom.type === 'group' && atom.body.type === 'empty');
    if (isEmptyTarget) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_QUANT_ON_CONTROL',
        'error',
        `Quantifier "${rawQuant}" has no valid target`,
        'Comments, empty groups, and standalone inline mode directives cannot be quantified.',
        atom.start,
        this.pos,
        'Attach the quantifier to a matchable character, class, or non-empty group.'
      );
    }

    // Validate bounds
    if (max !== null && max < min) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_INVALID_QUANT_BOUNDS',
        'error',
        `Invalid quantifier bounds ${rawQuant}`,
        `Upper bound (${max}) cannot be less than lower bound (${min}).`,
        start,
        this.pos,
        `Swap or adjust the bounds, e.g. {${max},${min}}.`
      );
    }

    if (min > HYPERSCAN_REPEAT_LIMIT || (max !== null && max > HYPERSCAN_REPEAT_LIMIT)) {
      this.hits.repeatLimit = true;
      this.addDiag(
        'HS_REPEAT_BOUND_LIMIT',
        'error',
        `Repeat bound ${rawQuant} exceeds Hyperscan limit`,
        `Hyperscan limits bounded repetitions to ${HYPERSCAN_REPEAT_LIMIT}.`,
        start,
        this.pos,
        `Reduce bounds below ${HYPERSCAN_REPEAT_LIMIT} or use an unbounded quantifier.`
      );
    }

    // Check possessive (+ after quantifier) or lazy (? after quantifier)
    let lazy = false;
    if (this.pos < this.len) {
      const mod = this.input[this.pos];
      if (mod === '+') {
        this.hits.possessive = true;
        this.pos += 1;
        this.addDiag(
          'HS_NO_POSSESSIVE',
          'error',
          `Possessive quantifier "${rawQuant}+" is not supported`,
          'Hyperscan uses non-backtracking automata and rejects possessive modifiers (*+, ++, ?+, {m,n}+).',
          start,
          this.pos,
          `Replace "${rawQuant}+" with "${rawQuant}".`
        );
      } else if (mod === '?') {
        lazy = true;
        this.hits.lazy = true;
        this.pos += 1;
      }
    }

    // Check stacked quantifier like a** or a++
    if (
      this.pos < this.len &&
      (this.input[this.pos] === '*' || this.input[this.pos] === '+')
    ) {
      this.hits.syntax = true;
      this.addDiag(
        'SYNTAX_STACKED_QUANTIFIER',
        'error',
        `Nested ungrouped quantifier "${rawQuant}${this.input[this.pos]}"`,
        'Multiple quantifiers cannot be stacked directly without grouping.',
        start,
        this.pos + 1,
        'Group the inner expression explicitly, e.g. (?:a*)+.'
      );
    }

    return {
      type: 'quantifier',
      min,
      max,
      lazy,
      rawQuant,
      child: atom,
      start: atom.start,
      end: this.pos,
    };
  }
}

export function serializeAst(node: AstNode): string {
  switch (node.type) {
    case 'empty':
      return '';
    case 'literal':
      return node.raw;
    case 'shorthand':
      return node.raw;
    case 'dot':
      return '.';
    case 'anchor':
      return node.raw;
    case 'charclass':
      return node.raw;
    case 'group': {
      const bodyStr = serializeAst(node.body);
      if (node.kind === 'inline-flags') {
        if (node.body.type === 'empty' && !node.scoped) return `(?${node.inlineFlags ?? ''})`;
        return `(?${node.inlineFlags ?? ''}:${bodyStr})`;
      }
      if (node.kind === 'non-capturing') return `(?:${bodyStr})`;
      if (node.kind === 'named') return `(?<${node.name ?? ''}>${bodyStr})`;
      return `(${bodyStr})`;
    }
    case 'quantifier': {
      const childStr = serializeAst(node.child);
      const needsGroup =
        node.child.type === 'sequence' ||
        node.child.type === 'alternation';
      const inner = needsGroup ? `(?:${childStr})` : childStr;
      const quantStr =
        node.min === 1 && node.max === null ? '{1,}' : node.rawQuant;
      return `${inner}${quantStr}`;
    }
    case 'sequence':
      return node.items.map(serializeAst).join('');
    case 'alternation':
      return node.branches.map(serializeAst).join('|');
  }
}

function measureNode(node: AstNode): {
  minLen: number;
  maxLen: number | null;
  canMatchEmpty: boolean;
  orCount: number;
  maxOrDepth: number;
  captureCount: number;
  lazyCount: number;
} {
  switch (node.type) {
    case 'empty':
      return { minLen: 0, maxLen: 0, canMatchEmpty: true, orCount: 0, maxOrDepth: 0, captureCount: 0, lazyCount: 0 };
    case 'anchor':
      return { minLen: 0, maxLen: 0, canMatchEmpty: true, orCount: 0, maxOrDepth: 0, captureCount: 0, lazyCount: 0 };
    case 'literal': {
      const len = node.escaped && !node.raw.startsWith('\\Q') ? 1 : node.value.length;
      return { minLen: len, maxLen: len, canMatchEmpty: len === 0, orCount: 0, maxOrDepth: 0, captureCount: 0, lazyCount: 0 };
    }
    case 'shorthand':
    case 'dot':
    case 'charclass':
      return { minLen: 1, maxLen: 1, canMatchEmpty: false, orCount: 0, maxOrDepth: 0, captureCount: 0, lazyCount: 0 };
    case 'group': {
      const m = measureNode(node.body);
      const cap = node.kind === 'capturing' || node.kind === 'named' ? 1 : 0;
      return { ...m, captureCount: m.captureCount + cap };
    }
    case 'quantifier': {
      const m = measureNode(node.child);
      const minLen = m.minLen * node.min;
      const maxLen =
        node.max === null || m.maxLen === null
          ? null
          : m.maxLen * node.max;
      return {
        minLen,
        maxLen,
        canMatchEmpty: node.min === 0 || m.canMatchEmpty,
        orCount: m.orCount,
        maxOrDepth: m.maxOrDepth,
        captureCount: m.captureCount,
        lazyCount: m.lazyCount + (node.lazy ? 1 : 0),
      };
    }
    case 'sequence': {
      let minLen = 0;
      let maxLen: number | null = 0;
      let canMatchEmpty = true;
      let orCount = 0;
      let maxOrDepth = 0;
      let captureCount = 0;
      let lazyCount = 0;
      for (const item of node.items) {
        const m = measureNode(item);
        minLen += m.minLen;
        maxLen = maxLen === null || m.maxLen === null ? null : maxLen + m.maxLen;
        if (!m.canMatchEmpty) canMatchEmpty = false;
        orCount += m.orCount;
        maxOrDepth = Math.max(maxOrDepth, m.maxOrDepth);
        captureCount += m.captureCount;
        lazyCount += m.lazyCount;
      }
      return { minLen, maxLen, canMatchEmpty, orCount, maxOrDepth, captureCount, lazyCount };
    }
    case 'alternation': {
      let minLen = Infinity;
      let maxLen: number | null = 0;
      let canMatchEmpty = false;
      let orCount = Math.max(1, node.branches.length - 1);
      let maxOrDepth = 0;
      let captureCount = 0;
      let lazyCount = 0;
      for (const b of node.branches) {
        const m = measureNode(b);
        minLen = Math.min(minLen, m.minLen);
        maxLen = maxLen === null || m.maxLen === null ? null : Math.max(maxLen, m.maxLen);
        if (m.canMatchEmpty) canMatchEmpty = true;
        orCount += m.orCount;
        maxOrDepth = Math.max(maxOrDepth, m.maxOrDepth);
        captureCount += m.captureCount;
        lazyCount += m.lazyCount;
      }
      return {
        minLen: Number.isFinite(minLen) ? minLen : 0,
        maxLen,
        canMatchEmpty,
        orCount,
        maxOrDepth: maxOrDepth + 1,
        captureCount,
        lazyCount,
      };
    }
  }
}

// Compute exact theoretical expanded branch count (capped safely)
function countTheoreticalBranches(node: AstNode, opts: ExpansionOptions): number {
  switch (node.type) {
    case 'empty':
    case 'literal':
    case 'shorthand':
    case 'dot':
    case 'anchor':
    case 'charclass':
      return 1;
    case 'group':
      if (node.kind === 'inline-flags' && node.body.type === 'empty') return 1;
      return countTheoreticalBranches(node.body, opts);
    case 'quantifier': {
      const inner = countTheoreticalBranches(node.child, opts);
      if (opts.expandOptional && node.min === 0 && node.max === 1) {
        return Math.min(MAX_SAFE_THEORETICAL + 1, 1 + inner);
      }
      if (opts.expandStarToOptional && node.min === 0 && node.max === null) {
        return Math.min(MAX_SAFE_THEORETICAL + 1, 1 + inner);
      }
      if (
        opts.expandBounded &&
        node.max !== null &&
        node.max <= opts.maxUnrollRepeat &&
        node.min <= opts.maxUnrollRepeat
      ) {
        if (node.min === node.max) {
          let total = 1;
          for (let i = 0; i < node.min; i += 1) total = safeMultiply(total, inner);
          return total;
        }
        let sum = 0;
        for (let r = node.min; r <= node.max; r += 1) {
          let p = 1;
          for (let i = 0; i < r; i += 1) p = safeMultiply(p, inner);
          sum = Math.min(MAX_SAFE_THEORETICAL + 1, sum + p);
        }
        return sum;
      }
      return 1;
    }
    case 'sequence': {
      let total = 1;
      for (const item of node.items) {
        total = safeMultiply(total, countTheoreticalBranches(item, opts));
      }
      return total;
    }
    case 'alternation': {
      let sum = 0;
      for (const b of node.branches) {
        sum = Math.min(MAX_SAFE_THEORETICAL + 1, sum + countTheoreticalBranches(b, opts));
      }
      return sum;
    }
  }
}

// Flat sequence atom used in Hyperscan DNF expansion
type FlatAtom =
  | { kind: 'literal'; text: string; escaped: boolean }
  | { kind: 'charclass'; text: string; negated: boolean }
  | { kind: 'shorthand'; text: string }
  | { kind: 'dot'; text: '.' }
  | { kind: 'anchor'; text: string }
  | { kind: 'repeat'; text: string; min: number; max: number | null; lazy: boolean; inner: AstNode }
  | { kind: 'or-group'; text: string; node: AstNode; origin: OrOrigin };

function mergeAdjacentLiterals(atoms: FlatAtom[]): FlatAtom[] {
  const out: FlatAtom[] = [];
  for (const atom of atoms) {
    const prev = out[out.length - 1];
    if (atom.kind === 'literal' && prev && prev.kind === 'literal' && !atom.escaped && !prev.escaped) {
      out[out.length - 1] = {
        kind: 'literal',
        text: prev.text + atom.text,
        escaped: false,
      };
    } else {
      out.push(atom);
    }
  }
  return out;
}

function serializeFlatBranch(atoms: FlatAtom[]): string {
  return atoms.map((a) => a.text).join('');
}

function expandToFlatBranches(
  node: AstNode,
  opts: ExpansionOptions,
  budget: number
): { branches: FlatAtom[][]; truncated: boolean } {
  const keepCompact = (): { branches: FlatAtom[][]; truncated: boolean } => {
    const text = serializeAst(node);
    return {
      branches: [
        [
          {
            kind: 'or-group',
            text,
            node,
            origin: node.type === 'quantifier' ? (node.max === 1 ? 'optional' : 'bounded') : 'alternation',
          },
        ],
      ],
      truncated: true,
    };
  };

  switch (node.type) {
    case 'empty':
      return { branches: [[]], truncated: false };
    case 'literal':
      return {
        branches: [[{ kind: 'literal', text: node.raw, escaped: node.escaped }]],
        truncated: false,
      };
    case 'shorthand':
      return { branches: [[{ kind: 'shorthand', text: node.raw }]], truncated: false };
    case 'dot':
      return { branches: [[{ kind: 'dot', text: '.' }]], truncated: false };
    case 'anchor':
      return { branches: [[{ kind: 'anchor', text: node.raw }]], truncated: false };
    case 'charclass':
      return {
        branches: [[{ kind: 'charclass', text: node.raw, negated: node.negated }]],
        truncated: false,
      };
    case 'group':
      if (node.kind === 'inline-flags' && node.body.type === 'empty' && !node.scoped) {
        return {
          branches: [[{ kind: 'literal', text: `(?${node.inlineFlags ?? ''})`, escaped: true }]],
          truncated: false,
        };
      }
      if (node.kind === 'inline-flags' && node.inlineFlags) {
        if (node.body.type === 'empty') {
          return { branches: [[]], truncated: false };
        }
        const inner = expandToFlatBranches(node.body, opts, budget);
        if (inner.branches.length === 1) {
          return {
            branches: [[{ kind: 'or-group', text: serializeAst(node), node, origin: 'alternation' }]],
            truncated: inner.truncated,
          };
        }
        return inner;
      }
      return expandToFlatBranches(node.body, opts, budget);

    case 'quantifier': {
      // Optional ? -> OR(ε, child)
      if (opts.expandOptional && node.min === 0 && node.max === 1) {
        const inner = expandToFlatBranches(node.child, opts, Math.max(1, budget - 1));
        if (1 + inner.branches.length > budget) {
          return keepCompact();
        }
        return {
          branches: [[], ...inner.branches],
          truncated: inner.truncated,
        };
      }

      // Optional star split x* -> OR(ε, x+)
      if (opts.expandStarToOptional && node.min === 0 && node.max === null) {
        const plusText = `${
          node.child.type === 'sequence' || node.child.type === 'alternation'
            ? `(?:${serializeAst(node.child)})`
            : serializeAst(node.child)
        }+${node.lazy ? '?' : ''}`;
        return {
          branches: [
            [],
            [
              {
                kind: 'repeat',
                text: plusText,
                min: 1,
                max: null,
                lazy: node.lazy,
                inner: node.child,
              },
            ],
          ],
          truncated: false,
        };
      }

      // Bounded repeat {m,n} or {n}
      if (
        opts.expandBounded &&
        node.max !== null &&
        node.max <= opts.maxUnrollRepeat &&
        node.min <= opts.maxUnrollRepeat &&
        node.max >= node.min
      ) {
        const childExp = expandToFlatBranches(node.child, opts, budget);
        const childCount = childExp.branches.length;
        const allOut: FlatAtom[][] = [];
        let truncated = childExp.truncated;

        for (let r = node.min; r <= node.max; r += 1) {
          if (r === 0) {
            allOut.push([]);
            continue;
          }
          // Compute r-fold Cartesian product safely
          let acc: FlatAtom[][] = [[]];
          let overflow = false;
          for (let step = 0; step < r; step += 1) {
            if (safeMultiply(acc.length, childCount) + allOut.length > budget) {
              overflow = true;
              break;
            }
            const nextAcc: FlatAtom[][] = [];
            for (const prefix of acc) {
              for (const piece of childExp.branches) {
                nextAcc.push(mergeAdjacentLiterals([...prefix, ...piece]));
              }
            }
            acc = nextAcc;
          }
          if (overflow) {
            truncated = true;
            return keepCompact();
          }
          allOut.push(...acc);
        }
        return { branches: allOut, truncated };
      }

      // Unbounded or large repeat stays compact non-backtracking node
      return {
        branches: [
          [
            {
              kind: 'repeat',
              text: serializeAst(node),
              min: node.min,
              max: node.max,
              lazy: node.lazy,
              inner: node.child,
            },
          ],
        ],
        truncated: false,
      };
    }

    case 'sequence': {
      let acc: FlatAtom[][] = [[]];
      let truncated = false;
      for (const item of node.items) {
        const res = expandToFlatBranches(item, opts, budget);
        if (res.truncated) truncated = true;
        if (safeMultiply(acc.length, res.branches.length) > budget) {
          truncated = true;
          const compactText = serializeAst(item);
          const compactAtom: FlatAtom = {
            kind: 'or-group',
            text: compactText,
            node: item,
            origin: 'alternation',
          };
          acc = acc.map((prefix) => mergeAdjacentLiterals([...prefix, compactAtom]));
        } else {
          const nextAcc: FlatAtom[][] = [];
          for (const prefix of acc) {
            for (const suffix of res.branches) {
              nextAcc.push(mergeAdjacentLiterals([...prefix, ...suffix]));
            }
          }
          acc = nextAcc;
        }
      }
      return { branches: acc, truncated };
    }

    case 'alternation': {
      const out: FlatAtom[][] = [];
      let truncated = false;
      for (const branch of node.branches) {
        const remaining = budget - out.length;
        if (remaining <= 0) {
          truncated = true;
          out.push([
            {
              kind: 'or-group',
              text: serializeAst(branch),
              node: branch,
              origin: 'alternation',
            },
          ]);
          continue;
        }
        const res = expandToFlatBranches(branch, opts, remaining);
        if (res.truncated) truncated = true;
        out.push(...res.branches);
      }
      return { branches: out, truncated };
    }
  }
}

function analyzeFlatBranch(atoms: FlatAtom[]): BranchMetrics {
  let minLen = 0;
  let maxLen: number | null = 0;
  let anchoredStart = false;
  let anchoredEnd = false;
  let hasWildcardOrRepeat = false;
  const literals: string[] = [];

  for (let i = 0; i < atoms.length; i += 1) {
    const a = atoms[i];
    if (a.kind === 'anchor') {
      if (i === 0 && (a.text === '^' || a.text === '\\A')) anchoredStart = true;
      if (i === atoms.length - 1 && (a.text === '$' || a.text === '\\z' || a.text === '\\Z')) {
        anchoredEnd = true;
      }
    } else if (a.kind === 'literal') {
      const len = a.escaped && !a.text.startsWith('\\Q') ? 1 : a.text.length;
      minLen += len;
      if (maxLen !== null) maxLen += len;
      if (a.text.length > 0 && !a.text.startsWith('(?')) {
        literals.push(a.text);
      }
    } else if (a.kind === 'charclass' || a.kind === 'shorthand' || a.kind === 'dot') {
      minLen += 1;
      if (maxLen !== null) maxLen += 1;
      if (a.kind === 'dot') hasWildcardOrRepeat = true;
    } else if (a.kind === 'repeat') {
      const m = measureNode(a.inner);
      minLen += m.minLen * a.min;
      if (a.max === null || m.maxLen === null) {
        maxLen = null;
      } else if (maxLen !== null) {
        maxLen += m.maxLen * a.max;
      }
      hasWildcardOrRepeat = true;
    } else if (a.kind === 'or-group') {
      const m = measureNode(a.node);
      minLen += m.minLen;
      if (m.maxLen === null) maxLen = null;
      else if (maxLen !== null) maxLen += m.maxLen;
      hasWildcardOrRepeat = true;
    }
  }

  return {
    minLen,
    maxLen,
    anchoredStart,
    anchoredEnd,
    canMatchEmpty: minLen === 0,
    hasWildcardOrRepeat,
    literals,
  };
}

function buildBranchTokens(atoms: FlatAtom[]): BranchToken[] {
  if (atoms.length === 0) {
    return [{ kind: 'epsilon', text: 'ε' }];
  }
  return atoms.map((a) => {
    if (a.kind === 'repeat') {
      return { kind: 'repeat', text: a.text, lazy: a.lazy };
    }
    return { kind: a.kind, text: a.text };
  });
}

const MAX_CHAR_CLASS_ENUM = 32;

const ESCAPE_HEX_MAP: Record<string, string> = {
  '\\0': '\\x00',
  '\\a': '\\x07',
  '\\b': '\\x08',
  '\\t': '\\x09',
  '\\n': '\\x0a',
  '\\v': '\\x0b',
  '\\f': '\\x0c',
  '\\r': '\\x0d',
  '\\e': '\\x1b',
};

export function formatPrintableStep(token: string): string {
  if (token in ESCAPE_HEX_MAP) {
    return ESCAPE_HEX_MAP[token];
  }
  if (token.length === 1) {
    const code = token.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) {
      return `\\x${code.toString(16).padStart(2, '0')}`;
    }
  }
  return token;
}

function charToStepLabel(code: number): string {
  if (code <= 0x20 || code === 0x7f) {
    return `\\x${code.toString(16).padStart(2, '0')}`;
  }
  if (code > 0xff) {
    return `\\x{${code.toString(16)}}`;
  }
  return String.fromCodePoint(code);
}

const CHAR_RANGE_LABEL_RE =
  /^(\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{1,2}|.)-(?:\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{1,2}|.)$/;

function isCharRangeLabel(label: string): boolean {
  return CHAR_RANGE_LABEL_RE.test(label);
}

const SHORTHAND_PARTS: Record<string, string[]> = {
  s: ['\\x09', '\\x0a', '\\x0b', '\\x0c', '\\x0d', '\\x20'],
  h: ['\\x09', '\\x20'],
  v: ['\\x0a', '\\x0b', '\\x0c', '\\x0d'],
  d: ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'],
  w: ['0-9', 'A-Z', 'a-z', '_'],
};

const NEGATED_SHORTHAND_MAP: Record<string, string> = {
  S: '[^\\x09\\x0a\\x0b\\x0c\\x0d\\x20]',
  H: '[^\\x09\\x20]',
  V: '[^\\x0a\\x0b\\x0c\\x0d]',
  D: '[^0-9]',
  W: '[^0-9A-Za-z_]',
};

/**
 * Parse a positive (non-negated) character class body into OR branch labels.
 * - Expands \s, \h, \v, \d, \w into their constituent parts.
 * - Respects escaped \- as a literal hyphen rather than a range operator.
 * - Supports \xHH, \xH, and \x{...} hex escapes (including ranges like \x20-\x7e).
 * - If total enumerated characters <= 32 (e.g. [12], [a-f], [0-9]), enumerates every char.
 * - Otherwise splits into its component items/ranges (e.g. [a-zA-Z0-9_-] -> a-z | A-Z | 0-9 | _ | -).
 */
function parseCharClassOrItems(body: string): string[] {
  const atoms: (
    | { kind: 'char'; code: number; raw: string; escaped?: boolean }
    | { kind: 'raw'; text: string }
  )[] = [];
  let i = 0;

  while (i < body.length) {
    const ch = body[i];

    // POSIX class [:alpha:] or [:^alpha:]
    if (ch === '[' && body[i + 1] === ':') {
      const endIdx = body.indexOf(':]', i + 2);
      if (endIdx !== -1) {
        atoms.push({ kind: 'raw', text: body.slice(i, endIdx + 2) });
        i = endIdx + 2;
        continue;
      }
    }

    if (ch === '\\' && i + 1 < body.length) {
      const next = body[i + 1];
      if (next in SHORTHAND_PARTS) {
        for (const part of SHORTHAND_PARTS[next]) {
          atoms.push({ kind: 'raw', text: part });
        }
        i += 2;
        continue;
      }
      if (next in NEGATED_SHORTHAND_MAP) {
        atoms.push({ kind: 'raw', text: NEGATED_SHORTHAND_MAP[next] });
        i += 2;
        continue;
      }
      if ((next === 'p' || next === 'P') && body[i + 2] === '{') {
        const closeIdx = body.indexOf('}', i + 3);
        if (closeIdx !== -1) {
          atoms.push({ kind: 'raw', text: body.slice(i, closeIdx + 1) });
          i = closeIdx + 1;
          continue;
        }
      }
      if (next === 'x') {
        if (body[i + 2] === '{') {
          const closeIdx = body.indexOf('}', i + 3);
          if (closeIdx !== -1) {
            const hexBody = body.slice(i + 3, closeIdx);
            if (/^[0-9a-fA-F]+$/.test(hexBody)) {
              const code = parseInt(hexBody, 16);
              if (code <= 0x10ffff) {
                const rawHex = code <= 0xff ? `\\x${code.toString(16).padStart(2, '0')}` : `\\x{${code.toString(16)}}`;
                atoms.push({ kind: 'char', code, raw: rawHex, escaped: true });
                i = closeIdx + 1;
                continue;
              }
            }
          }
        } else if (i + 3 < body.length && /^[0-9a-fA-F]{2}$/.test(body.slice(i + 2, i + 4))) {
          const code = parseInt(body.slice(i + 2, i + 4), 16);
          atoms.push({ kind: 'char', code, raw: `\\x${code.toString(16).padStart(2, '0')}`, escaped: true });
          i += 4;
          continue;
        } else if (i + 2 < body.length && /^[0-9a-fA-F]$/.test(body[i + 2])) {
          const code = parseInt(body[i + 2], 16);
          atoms.push({ kind: 'char', code, raw: `\\x${code.toString(16).padStart(2, '0')}`, escaped: true });
          i += 3;
          continue;
        }
      }
      const escPair = `\\${next}`;
      if (escPair in ESCAPE_HEX_MAP) {
        const hex = ESCAPE_HEX_MAP[escPair];
        const code = parseInt(hex.slice(2), 16);
        atoms.push({ kind: 'char', code, raw: hex, escaped: true });
      } else {
        atoms.push({ kind: 'char', code: next.charCodeAt(0), raw: next, escaped: true });
      }
      i += 2;
      continue;
    }

    atoms.push({ kind: 'char', code: ch.charCodeAt(0), raw: charToStepLabel(ch.charCodeAt(0)), escaped: false });
    i += 1;
  }

  // Group ranges a-z (only when the hyphen itself is NOT escaped)
  const grouped: ({ kind: 'range'; from: number; to: number } | { kind: 'single'; label: string })[] = [];
  let totalCount = 0;

  let idx = 0;
  while (idx < atoms.length) {
    const a = atoms[idx];
    const b = atoms[idx + 1];
    const c = atoms[idx + 2];
    if (
      a.kind === 'char' &&
      b && b.kind === 'char' && b.raw === '-' && !b.escaped &&
      c && c.kind === 'char' &&
      c.code >= a.code
    ) {
      grouped.push({ kind: 'range', from: a.code, to: c.code });
      totalCount += c.code - a.code + 1;
      idx += 3;
    } else if (a.kind === 'char') {
      grouped.push({ kind: 'single', label: a.raw });
      totalCount += 1;
      idx += 1;
    } else {
      grouped.push({ kind: 'single', label: a.text });
      totalCount += 1;
      idx += 1;
    }
  }

  const out: string[] = [];
  const seen = new Set<string>();
  const pushUnique = (val: string) => {
    if (!seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  };

  if (totalCount <= MAX_CHAR_CLASS_ENUM) {
    for (const g of grouped) {
      if (g.kind === 'range') {
        for (let code = g.from; code <= g.to; code += 1) {
          pushUnique(charToStepLabel(code));
        }
      } else {
        pushUnique(g.label);
      }
    }
  } else {
    for (const g of grouped) {
      if (g.kind === 'range') {
        pushUnique(`${charToStepLabel(g.from)}-${charToStepLabel(g.to)}`);
      } else {
        pushUnique(g.label);
      }
    }
  }

  return out;
}

export interface ExpandedClassInfo {
  marker: 'OR' | 'NOT' | 'UCP';
  isNegated: boolean;
  items: string[];
  note?: string;
}

const POSIX_CLASS_PARTS: Record<string, string[]> = {
  '[:alnum:]': ['0-9', 'A-Z', 'a-z'],
  '[:alpha:]': ['A-Z', 'a-z'],
  '[:ascii:]': ['\\x00-\\x7f'],
  '[:blank:]': ['\\x09', '\\x20'],
  '[:cntrl:]': ['\\x00-\\x1f', '\\x7f'],
  '[:digit:]': ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'],
  '[:graph:]': ['\\x21-\\x7e'],
  '[:lower:]': ['a-z'],
  '[:print:]': ['\\x20-\\x7e'],
  '[:punct:]': ['!-/', ':-@', '[-`', '{-~'],
  '[:space:]': ['\\x09', '\\x0a', '\\x0b', '\\x0c', '\\x0d', '\\x20'],
  '[:upper:]': ['A-Z'],
  '[:word:]': ['0-9', 'A-Z', 'a-z', '_'],
  '[:xdigit:]': ['0-9', 'A-F', 'a-f'],
};

const UNICODE_PROPERTY_PREVIEW: Record<string, { items: string[]; note: string }> = {
  L: { items: ['A-Z', 'a-z'], note: 'Unicode Letters (L) · ASCII subset' },
  Letter: { items: ['A-Z', 'a-z'], note: 'Unicode Letters · ASCII subset' },
  Lu: { items: ['A-Z'], note: 'Unicode Uppercase Letter (Lu) · ASCII subset' },
  Ll: { items: ['a-z'], note: 'Unicode Lowercase Letter (Ll) · ASCII subset' },
  N: { items: ['0-9'], note: 'Unicode Numbers (N) · ASCII subset' },
  Number: { items: ['0-9'], note: 'Unicode Numbers · ASCII subset' },
  Nd: { items: ['0-9'], note: 'Unicode Decimal Digit (Nd) · ASCII subset' },
  Decimal_Number: { items: ['0-9'], note: 'Unicode Decimal Digit · ASCII subset' },
  P: { items: ['!-/', ':-@', '[-`', '{-~'], note: 'Unicode Punctuation (P) · ASCII subset' },
  Punctuation: { items: ['!-/', ':-@', '[-`', '{-~'], note: 'Unicode Punctuation · ASCII subset' },
  Z: { items: ['\\x20'], note: 'Unicode Separator (Z) · ASCII subset' },
  Zs: { items: ['\\x20'], note: 'Unicode Space Separator (Zs) · ASCII subset' },
  Space_Separator: { items: ['\\x20'], note: 'Unicode Space Separator · ASCII subset' },
  C: { items: ['\\x00-\\x1f', '\\x7f'], note: 'Unicode Control/Other (C) · ASCII subset' },
  Cc: { items: ['\\x00-\\x1f', '\\x7f'], note: 'Unicode Control (Cc) · ASCII subset' },
};

function parseRangeEndpoint(token: string): number | null {
  if (/^\\x\{[0-9a-fA-F]+\}$/.test(token)) {
    const cp = parseInt(token.slice(3, -1), 16);
    return cp <= 0x10ffff ? cp : null;
  }
  if (/^\\x[0-9a-fA-F]{1,2}$/.test(token)) {
    return parseInt(token.slice(2), 16);
  }
  if (token.length === 1) {
    return token.charCodeAt(0);
  }
  return null;
}

function splitSingleRange(label: string): string[] | null {
  // Match forms like "a-z", "0-9", "\x00-\x1f", "\x20-~", "\x{41}-\x{5a}"
  const m = label.match(/^(\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{1,2}|.)-(\\x\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{1,2}|.)$/);
  if (!m) return null;
  const from = parseRangeEndpoint(m[1]);
  const to = parseRangeEndpoint(m[2]);
  if (from === null || to === null || to < from) return null;
  const count = to - from + 1;
  if (count <= 64) {
    const chars: string[] = [];
    for (let code = from; code <= to; code += 1) {
      chars.push(charToStepLabel(code));
    }
    return chars;
  }
  // Larger ranges split into 32-codepoint chunks so every chunk is further expandable
  const chunks: string[] = [];
  for (let start = from; start <= to; start += 32) {
    const end = Math.min(to, start + 31);
    chunks.push(
      start === end
        ? charToStepLabel(start)
        : `${charToStepLabel(start)}-${charToStepLabel(end)}`
    );
  }
  return chunks;
}

/**
 * Expand any CLS or Unicode property shorthand label into displayable child items.
 * Handles positive ranges (0-9, A-Z, a-z, \x00-\x7f), POSIX classes ([:alnum:]),
 * negated classes ([^0-9], \D, \W, \S, \H, \V), and Unicode properties (\p{L}, \P{L}).
 */
export function expandClassLabel(label: string, negated?: boolean): ExpandedClassInfo | null {
  if (!label) return null;

  // Negated shorthand directly (\D, \W, \S, \H, \V)
  if (label.length === 2 && label[0] === '\\' && label[1] in NEGATED_SHORTHAND_MAP) {
    const mapped = NEGATED_SHORTHAND_MAP[label[1]];
    return expandClassLabel(mapped, true);
  }

  // Positive shorthand directly (\d, \w, \s, \h, \v)
  if (label.length === 2 && label[0] === '\\' && label[1] in SHORTHAND_PARTS) {
    return {
      marker: 'OR',
      isNegated: false,
      items: SHORTHAND_PARTS[label[1]],
    };
  }

  // Unicode property \p{...} or \P{...}
  if ((label.startsWith('\\p{') || label.startsWith('\\P{')) && label.endsWith('}')) {
    const isNeg = label.startsWith('\\P{');
    const prop = label.slice(3, -1);
    const preview = UNICODE_PROPERTY_PREVIEW[prop];
    return {
      marker: isNeg ? 'NOT' : 'UCP',
      isNegated: isNeg,
      items: preview ? preview.items : [prop],
      note: preview
        ? isNeg
          ? `Excluded: ${preview.note}`
          : preview.note
        : isNeg
        ? `Excluded Unicode property ${label}`
        : `Unicode property ${label}`,
    };
  }

  // POSIX class [:alpha:], [:digit:], or negated [:^digit:]
  if (label in POSIX_CLASS_PARTS) {
    return {
      marker: 'OR',
      isNegated: false,
      items: POSIX_CLASS_PARTS[label],
      note: `POSIX class ${label}`,
    };
  }
  const negPosix = label.match(/^\[:\^([a-z]+):\]$/);
  if (negPosix) {
    const posKey = `[:${negPosix[1]}:]`;
    if (posKey in POSIX_CLASS_PARTS) {
      return {
        marker: 'NOT',
        isNegated: true,
        items: POSIX_CLASS_PARTS[posKey],
        note: `Negated POSIX class ${label}`,
      };
    }
  }

  // Negated bracket class [^...]
  if (label.startsWith('[^') && label.endsWith(']')) {
    const body = label.slice(2, -1);
    const items = parseCharClassOrItems(body);
    return {
      marker: 'NOT',
      isNegated: true,
      items: items.length > 0 ? items : [body],
      note: 'Excluded characters',
    };
  }

  // Positive bracket class [...]
  if (label.startsWith('[') && label.endsWith(']') && !label.startsWith('[:')) {
    const body = label.slice(1, -1);
    const items = parseCharClassOrItems(body);
    if (items.length > 0) {
      return {
        marker: 'OR',
        isNegated: Boolean(negated),
        items,
      };
    }
  }

  // Single character range (e.g. 0-9, A-Z, a-z, \x00-\x1f)
  const rangeItems = splitSingleRange(label);
  if (rangeItems && rangeItems.length > 0) {
    return {
      marker: negated ? 'NOT' : 'OR',
      isNegated: Boolean(negated),
      items: rangeItems,
    };
  }

  return null;
}

function collectSeqParts(node: LogicNode, caseless = false): string[] {
  const parts: string[] = [];
  for (const ch of node.children) {
    if (ch.kind === 'epsilon') continue;
    if (ch.kind === 'seq') {
      parts.push(...collectSeqParts(ch, caseless));
    } else if (ch.kind === 'literal' && !ch.label.startsWith('(?')) {
      const rawLit = decodeLiteralToChars(ch.label, Boolean(ch.quoted));
      const lit = caseless ? rawLit.toLowerCase() : rawLit;
      if (lit.length === 0) continue;
      if (parts.length > 0 && parts[parts.length - 1].startsWith('L:')) {
        parts[parts.length - 1] += lit;
      } else {
        parts.push(`L:${lit}`);
      }
    } else {
      parts.push(logicNodeSignature(ch, caseless));
    }
  }
  return parts;
}

function logicNodeSignature(node: LogicNode, caseless = false): string {
  if (node.kind === 'epsilon') {
    return 'eps';
  }
  if (node.kind === 'literal' && !node.label.startsWith('(?')) {
    const rawLit = decodeLiteralToChars(node.label, Boolean(node.quoted));
    const lit = caseless ? rawLit.toLowerCase() : rawLit;
    return lit.length === 0 ? 'eps' : `L:${lit}`;
  }
  if (node.kind === 'or') {
    const uniqueKids = Array.from(
      new Set(node.children.map((ch) => logicNodeSignature(ch, caseless)))
    ).sort();
    return uniqueKids.length === 1 ? uniqueKids[0] : `or|[${uniqueKids.join(',')}]`;
  }
  if (node.kind === 'seq') {
    const parts = collectSeqParts(node, caseless);
    if (parts.length === 0) return 'eps';
    if (parts.length === 1) return parts[0];
    return `seq|[${parts.join(',')}]`;
  }
  const innerCaseless =
    node.kind === 'flag-group' && node.inlineFlags
      ? applyInlineFlags(
          {
            caseless,
            dotall: false,
            multiline: false,
            utf8: false,
            ungreedy: false,
            allowEmpty: false,
            singleMatch: false,
          },
          node.inlineFlags
        ).caseless
      : caseless;
  const kids = node.children.map((ch) => logicNodeSignature(ch, innerCaseless)).join(',');
  return [
    node.kind,
    node.label,
    node.quoted ? 'Q' : '',
    node.negated ? 'N' : '',
    node.inlineFlags ?? '',
    node.isFlagScope ? 'F' : '',
    node.min ?? '',
    node.max ?? '',
    node.lazy ? 'L' : '',
    `[${kids}]`,
  ].join('|');
}

function getFiniteLiteralLanguage(
  node: LogicNode,
  maxSet = 64,
  caseless = false
): Set<string> | null {
  switch (node.kind) {
    case 'epsilon':
      return new Set(['']);
    case 'literal': {
      if (node.label.startsWith('(?')) return null;
      const rawLit = decodeLiteralToChars(node.label, Boolean(node.quoted));
      const lit = caseless ? rawLit.toLowerCase() : rawLit;
      if (lit.length > 64) return null;
      return new Set([lit]);
    }
    case 'or': {
      const out = new Set<string>();
      for (const ch of node.children) {
        const sub = getFiniteLiteralLanguage(ch, maxSet, caseless);
        if (!sub) return null;
        for (const s of sub) {
          out.add(s);
          if (out.size > maxSet) return null;
        }
      }
      return out;
    }
    case 'seq': {
      let acc = new Set<string>(['']);
      for (const ch of node.children) {
        const sub = getFiniteLiteralLanguage(ch, maxSet, caseless);
        if (!sub) return null;
        const next = new Set<string>();
        for (const a of acc) {
          for (const b of sub) {
            if (a.length + b.length > 64) return null;
            next.add(a + b);
            if (next.size > maxSet) return null;
          }
        }
        acc = next;
      }
      return acc;
    }
    default:
      return null;
  }
}

function dedupeLogicChildren(children: LogicNode[], caseless = false): LogicNode[] {
  // Pass 1: exact canonical structural deduplication (preserves first occurrence)
  const seen = new Set<string>();
  const unique: LogicNode[] = [];
  for (const child of children) {
    const sig = logicNodeSignature(child, caseless);
    if (seen.has(sig)) continue;
    seen.add(sig);
    unique.push(child);
  }
  if (unique.length <= 1) return unique;

  // Pass 2: finite-language equivalence / subsumption (e.g. a(b|c)|ab -> a(b|c), ab|ac|a[bc] -> a[bc])
  const langs = unique.map((c) => getFiniteLiteralLanguage(c, 64, caseless));
  const drop = new Array<boolean>(unique.length).fill(false);

  for (let i = 0; i < unique.length; i += 1) {
    if (drop[i]) continue;
    const li = langs[i];
    if (!li) continue;
    // Check if branch i is completely covered by a single other kept branch j
    for (let j = 0; j < unique.length; j += 1) {
      if (i === j || drop[j]) continue;
      const lj = langs[j];
      if (!lj || lj.size < li.size) continue;
      if (lj.size === li.size && j > i) continue;
      let covered = true;
      for (const s of li) {
        if (!lj.has(s)) {
          covered = false;
          break;
        }
      }
      if (covered) {
        drop[i] = true;
        break;
      }
    }
  }

  return unique.filter((_, idx) => !drop[idx]);
}

function countLogicNodes(node: LogicNode): number {
  let total = 1;
  for (const ch of node.children) {
    total += countLogicNodes(ch);
  }
  return total;
}

function escapeLiteralForPattern(str: string): string {
  let out = '';
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) {
      out += `\\x${code.toString(16).padStart(2, '0')}`;
    } else if ('\\.^$|?*+()[]{}'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return out;
}

function escapeCharForClass(ch: string): string {
  const code = ch.charCodeAt(0);
  if (code < 0x20 || code === 0x7f) {
    return `\\x${code.toString(16).padStart(2, '0')}`;
  }
  if ('\\[]-^'.includes(ch)) {
    return `\\${ch}`;
  }
  return ch;
}

function findCartesianSplit(
  strings: string[]
): { prefixes: string[]; suffixes: string[] } | null {
  if (strings.length < 2) return null;
  const set = new Set(strings);
  const minLen = strings.reduce((m, s) => Math.min(m, s.length), Infinity);
  const maxLen = strings.reduce((m, s) => Math.max(m, s.length), 0);
  if (maxLen < 2) return null;

  let best: { prefixes: string[]; suffixes: string[]; score: number } | null = null;

  // Test fixed-length suffix splits (e.g. {"a","b","aa","ab"} -> {"","a"} x {"a","b"})
  for (let k = 1; k <= minLen; k += 1) {
    const pSet = new Set<string>();
    const sSet = new Set<string>();
    for (const w of strings) {
      pSet.add(w.slice(0, w.length - k));
      sSet.add(w.slice(w.length - k));
    }
    if (pSet.size * sSet.size !== set.size) continue;
    if (pSet.size === 1 && pSet.has('')) continue;
    let exact = true;
    for (const p of pSet) {
      for (const s of sSet) {
        if (!set.has(p + s)) {
          exact = false;
          break;
        }
      }
      if (!exact) break;
    }
    if (exact) {
      const score = pSet.size + sSet.size;
      if (!best || score < best.score) {
        best = {
          prefixes: Array.from(pSet).sort(),
          suffixes: Array.from(sSet).sort(),
          score,
        };
      }
    }
  }

  // Test fixed-length prefix splits (e.g. {"ab","ac","ad"} -> {"a"} x {"b","c","d"})
  for (let k = 1; k <= minLen; k += 1) {
    const pSet = new Set<string>();
    const sSet = new Set<string>();
    for (const w of strings) {
      pSet.add(w.slice(0, k));
      sSet.add(w.slice(k));
    }
    if (pSet.size * sSet.size !== set.size) continue;
    if (sSet.size === 1 && sSet.has('')) continue;
    let exact = true;
    for (const p of pSet) {
      for (const s of sSet) {
        if (!set.has(p + s)) {
          exact = false;
          break;
        }
      }
      if (!exact) break;
    }
    if (exact) {
      const score = pSet.size + sSet.size;
      if (!best || score < best.score) {
        best = {
          prefixes: Array.from(pSet).sort(),
          suffixes: Array.from(sSet).sort(),
          score,
        };
      }
    }
  }

  return best ? { prefixes: best.prefixes, suffixes: best.suffixes } : null;
}

function buildCompactFiniteNode(
  strings: string[],
  idGen: () => string,
  depth = 0
): LogicNode {
  const unique = Array.from(new Set(strings)).sort();
  if (unique.length === 1) {
    const s = unique[0];
    if (s.length === 0) {
      return { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] };
    }
    const escaped = escapeLiteralForPattern(s);
    return {
      id: idGen(),
      kind: 'literal',
      label: escaped,
      pattern: escaped,
      children: [],
    };
  }

  // Exact optional form: {"", x} -> OR (OPT)(EMPTY, x)
  if (unique.length === 2 && unique[0] === '') {
    const inner = escapeLiteralForPattern(unique[1]);
    const optPat = unique[1].length > 1 ? `(?:${inner})?` : `${inner}?`;
    return {
      id: idGen(),
      kind: 'or',
      label: 'OR (OPT)',
      pattern: optPat,
      origin: 'optional',
      children: [
        { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] },
        { id: idGen(), kind: 'literal', label: inner, pattern: inner, children: [] },
      ],
    };
  }

  // All single-character alternatives -> compact [abc] OR group
  if (unique.every((s) => s.length === 1)) {
    const clsPattern = `[${unique.map(escapeCharForClass).join('')}]`;
    return {
      id: idGen(),
      kind: 'or',
      label: clsPattern,
      pattern: clsPattern,
      origin: 'alternation',
      children: unique.map((ch) => {
        const escaped = escapeLiteralForPattern(ch);
        return {
          id: idGen(),
          kind: 'literal',
          label: escaped,
          pattern: escaped,
          children: [],
        };
      }),
    };
  }

  // Exact Cartesian prefix/suffix factoring (e.g. a?[ab], (foo|bar)[12])
  if (depth < 4) {
    const split = findCartesianSplit(unique);
    if (split) {
      const pNode = buildCompactFiniteNode(split.prefixes, idGen, depth + 1);
      const sNode = buildCompactFiniteNode(split.suffixes, idGen, depth + 1);
      const pPat =
        pNode.kind === 'or' &&
        pNode.origin === 'alternation' &&
        !pNode.label.startsWith('[')
          ? `(?:${pNode.pattern})`
          : pNode.pattern;
      const sPat =
        sNode.kind === 'or' &&
        sNode.origin === 'alternation' &&
        !sNode.label.startsWith('[')
          ? `(?:${sNode.pattern})`
          : sNode.pattern;
      return {
        id: idGen(),
        kind: 'seq',
        label: 'SEQ',
        pattern: `${pPat}${sPat}`,
        children: [pNode, sNode],
      };
    }
  }

  const parts = unique.map((s) =>
    s.length === 0
      ? { id: idGen(), kind: 'epsilon' as const, label: 'EMPTY', pattern: '', children: [] }
      : (() => {
          const escaped = escapeLiteralForPattern(s);
          return {
            id: idGen(),
            kind: 'literal' as const,
            label: escaped,
            pattern: escaped,
            children: [],
          };
        })()
  );
  return {
    id: idGen(),
    kind: 'or',
    label: 'OR',
    pattern: unique.map(escapeLiteralForPattern).join('|'),
    origin: 'alternation',
    children: parts,
  };
}

function tryFactorFiniteOr(
  children: LogicNode[],
  idGen: () => string,
  caseless = false
): LogicNode[] {
  const finite: LogicNode[] = [];
  const firstFiniteIdx = children.findIndex((c) => getFiniteLiteralLanguage(c, 64, caseless) !== null);
  if (firstFiniteIdx === -1) return children;

  for (const ch of children) {
    if (getFiniteLiteralLanguage(ch, 64, caseless) !== null) {
      finite.push(ch);
    }
  }
  if (finite.length < 2) return children;

  const union = new Set<string>();
  for (const ch of finite) {
    const lang = getFiniteLiteralLanguage(ch, 64, caseless);
    if (!lang) return children;
    for (const s of lang) {
      union.add(s);
      if (union.size > 64) return children;
    }
  }

  const originalCost = finite.reduce((sum, n) => sum + countLogicNodes(n), 0);
  const candidate = buildCompactFiniteNode(Array.from(union), idGen);
  const candidateCost = countLogicNodes(candidate);

  if (candidateCost >= originalCost) {
    return children;
  }

  const out: LogicNode[] = [];
  for (let i = 0; i < children.length; i += 1) {
    if (i === firstFiniteIdx) {
      out.push(candidate);
    }
    if (getFiniteLiteralLanguage(children[i], 64, caseless) === null) {
      out.push(children[i]);
    }
  }
  return out;
}

// Convert Factored AST directly into a visual Logic Tree that splits on ORs
function astToFactoredLogicTree(
  node: AstNode,
  opts: ExpansionOptions,
  idGen: () => string,
  effFlags: HyperscanFlags
): LogicNode {
  switch (node.type) {
    case 'empty':
      return {
        id: idGen(),
        kind: 'epsilon',
        label: 'EMPTY',
        pattern: '',
        children: [],
      };
    case 'literal': {
      const isQuoted = node.raw.startsWith('\\Q');
      return {
        id: idGen(),
        kind: 'literal',
        label: isQuoted ? node.value : node.raw,
        pattern: node.raw,
        quoted: isQuoted || undefined,
        children: [],
      };
    }
    case 'shorthand': {
      const code = node.code;
      if (code in SHORTHAND_PARTS) {
        const parts = SHORTHAND_PARTS[code];
        return {
          id: idGen(),
          kind: 'or',
          label: node.raw,
          pattern: node.raw,
          origin: 'alternation',
          children: parts.map((part) => {
            const isRange = isCharRangeLabel(part);
            return {
              id: idGen(),
              kind: isRange ? 'charclass' : 'literal',
              label: part,
              pattern: part,
              children: [],
            };
          }),
        };
      }
      if (code in NEGATED_SHORTHAND_MAP) {
        const expandedNeg = NEGATED_SHORTHAND_MAP[code];
        return {
          id: idGen(),
          kind: 'charclass',
          label: expandedNeg,
          pattern: node.raw,
          negated: true,
          children: [],
        };
      }
      return {
        id: idGen(),
        kind: 'shorthand',
        label: node.raw,
        pattern: node.raw,
        children: [],
      };
    }
    case 'dot':
      return {
        id: idGen(),
        kind: 'dot',
        label: '.',
        pattern: '.',
        children: [],
      };
    case 'anchor':
      return {
        id: idGen(),
        kind: 'anchor',
        label: node.raw,
        pattern: node.raw,
        children: [],
      };
    case 'charclass': {
      if (!node.negated) {
        const items = parseCharClassOrItems(node.body);
        const buildClassItemNode = (item: string, pat: string): LogicNode => {
          const isShorthand =
            (item.startsWith('\\') && item.length === 2 && 'dDwWsShHvV'.includes(item[1])) ||
            ((item.startsWith('\\p{') || item.startsWith('\\P{')) && item.endsWith('}'));
          const isRangeOrPosix =
            item.startsWith('[:') ||
            item.startsWith('[^') ||
            isCharRangeLabel(item);
          const itemNegated =
            item.startsWith('[:^') ||
            item.startsWith('[^') ||
            item.startsWith('\\P{') ||
            undefined;
          return {
            id: idGen(),
            kind: isShorthand ? 'shorthand' : isRangeOrPosix ? 'charclass' : 'literal',
            label: item,
            pattern: pat,
            negated: itemNegated,
            children: [],
          };
        };
        if (items.length > 1) {
          const builtChildren: LogicNode[] = items.map((item) =>
            buildClassItemNode(item, item)
          );
          const finalChildren = opts.deduplicate
            ? dedupeLogicChildren(builtChildren, effFlags.caseless)
            : builtChildren;
          if (finalChildren.length === 1) {
            return { ...finalChildren[0], pattern: node.raw };
          }
          return {
            id: idGen(),
            kind: 'or',
            label: node.raw,
            pattern: node.raw,
            origin: 'alternation',
            children: finalChildren,
          };
        }
        if (items.length === 1) {
          return buildClassItemNode(items[0], node.raw);
        }
      }
      return {
        id: idGen(),
        kind: 'charclass',
        label: node.raw,
        pattern: node.raw,
        negated: node.negated,
        children: [],
      };
    }
    case 'group': {
      if (node.kind === 'inline-flags') {
        const flagChars = node.inlineFlags ?? '';
        if (node.body.type === 'empty' && !node.scoped) {
          return {
            id: idGen(),
            kind: 'flag',
            label: `(?${flagChars})`,
            pattern: `(?${flagChars})`,
            inlineFlags: flagChars,
            children: [],
          };
        }
        const scopedFlags = applyInlineFlags(effFlags, flagChars);
        const inner = astToFactoredLogicTree(node.body, opts, idGen, scopedFlags);
        return {
          id: idGen(),
          kind: 'flag-group',
          label: `(?${flagChars})`,
          pattern: serializeAst(node),
          inlineFlags: flagChars,
          children: [inner],
        };
      }
      const inner = astToFactoredLogicTree(node.body, opts, idGen, effFlags);
      if (hasDirectStandaloneFlag(inner)) {
        return {
          ...inner,
          isFlagScope: true,
        };
      }
      return inner;
    }
    case 'quantifier': {
      if (opts.expandOptional && node.min === 0 && node.max === 1) {
        return {
          id: idGen(),
          kind: 'or',
          label: 'OR (OPT)',
          pattern: serializeAst(node),
          origin: 'optional',
          children: [
            { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] },
            astToFactoredLogicTree(node.child, opts, idGen, effFlags),
          ],
        };
      }
      if (opts.expandStarToOptional && node.min === 0 && node.max === null) {
        const innerText = serializeAst(node.child);
        const plusText = `${
          node.child.type === 'sequence' || node.child.type === 'alternation'
            ? `(?:${innerText})`
            : innerText
        }{1,}`;
        return {
          id: idGen(),
          kind: 'or',
          label: 'OR (*)',
          pattern: serializeAst(node),
          origin: 'star',
          children: [
            { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] },
            {
              id: idGen(),
              kind: 'repeat',
              label: '{1,}',
              pattern: plusText,
              min: 1,
              max: null,
              lazy: node.lazy,
              children: [astToFactoredLogicTree(node.child, opts, idGen, effFlags)],
            },
          ],
        };
      }
      if (
        node.max !== null &&
        node.max <= opts.maxUnrollRepeat &&
        node.min <= opts.maxUnrollRepeat &&
        node.max >= node.min
      ) {
        const parts: LogicNode[] = [];

        // m mandatory copies
        for (let i = 0; i < node.min; i += 1) {
          parts.push(astToFactoredLogicTree(node.child, opts, idGen, effFlags));
        }

        // (n - m) optional copies: OR(EMPTY, child)
        const optCount = node.max - node.min;
        const childPattern = serializeAst(node.child);
        const optPattern = `${
          node.child.type === 'sequence' || node.child.type === 'alternation'
            ? `(?:${childPattern})`
            : childPattern
        }?`;
        for (let i = 0; i < optCount; i += 1) {
          parts.push({
            id: idGen(),
            kind: 'or',
            label: 'OR (OPT)',
            pattern: optPattern,
            origin: 'optional',
            children: [
              { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] },
              astToFactoredLogicTree(node.child, opts, idGen, effFlags),
            ],
          });
        }

        if (parts.length === 0) {
          return { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] };
        }
        if (parts.length === 1) {
          return parts[0];
        }
        return {
          id: idGen(),
          kind: 'seq',
          label: 'SEQ',
          pattern: serializeAst(node),
          children: parts,
        };
      }
      if (
        node.max === null &&
        node.min >= 2 &&
        node.min <= opts.maxUnrollRepeat
      ) {
        const parts: LogicNode[] = [];

        // x mandatory copies
        for (let i = 0; i < node.min; i += 1) {
          parts.push(astToFactoredLogicTree(node.child, opts, idGen, effFlags));
        }

        // Trailing 0+ (*) repeat node with dotted loop arrow
        const childPattern = serializeAst(node.child);
        const starPattern = `${
          node.child.type === 'sequence' || node.child.type === 'alternation'
            ? `(?:${childPattern})`
            : childPattern
        }*${node.lazy ? '?' : ''}`;
        parts.push({
          id: idGen(),
          kind: 'repeat',
          label: '*',
          pattern: starPattern,
          min: 0,
          max: null,
          lazy: node.lazy,
          children: [astToFactoredLogicTree(node.child, opts, idGen, effFlags)],
        });

        return {
          id: idGen(),
          kind: 'seq',
          label: 'SEQ',
          pattern: serializeAst(node),
          children: parts,
        };
      }
      const rangeLabel =
        node.min === 0 && node.max === null
          ? '*'
          : node.min === 1 && node.max === null
          ? '{1,}'
          : node.max === null
          ? `{${node.min},}`
          : node.min === node.max
          ? `{${node.min}}`
          : `{${node.min},${node.max}}`;
      return {
        id: idGen(),
        kind: 'repeat',
        label: rangeLabel,
        pattern: serializeAst(node),
        min: node.min,
        max: node.max,
        lazy: node.lazy,
        children: [astToFactoredLogicTree(node.child, opts, idGen, effFlags)],
      };
    }
    case 'sequence': {
      // Merge consecutive literal atoms into clean single nodes and drop comment/empty placeholders
      const merged: LogicNode[] = [];
      let runningFlags = effFlags;
      for (const item of node.items) {
        if (item.type === 'empty') continue;
        const childNode = astToFactoredLogicTree(item, opts, idGen, runningFlags);
        runningFlags = applyDirectStandaloneFlags(runningFlags, childNode);
        const prev = merged[merged.length - 1];
        if (
          childNode.kind === 'literal' &&
          !childNode.quoted &&
          !childNode.label.startsWith('\\') &&
          !childNode.label.startsWith('(?') &&
          prev &&
          prev.kind === 'literal' &&
          !prev.quoted &&
          !prev.label.startsWith('\\') &&
          !prev.label.startsWith('(?')
        ) {
          merged[merged.length - 1] = {
            ...prev,
            label: prev.label + childNode.label,
            pattern: prev.pattern + childNode.pattern,
          };
        } else {
          merged.push(childNode);
        }
      }
      if (merged.length === 0) {
        return { id: idGen(), kind: 'epsilon', label: 'EMPTY', pattern: '', children: [] };
      }
      if (merged.length === 1) return merged[0];
      return {
        id: idGen(),
        kind: 'seq',
        label: 'SEQ',
        pattern: serializeAst(node),
        children: merged,
      };
    }
    case 'alternation': {
      const flatChildren: LogicNode[] = [];
      let runningFlags = effFlags;
      let caselessConsistent = true;
      for (const b of node.branches) {
        const mapped = astToFactoredLogicTree(b, opts, idGen, runningFlags);
        const nextFlags = applyDirectStandaloneFlags(runningFlags, mapped);
        if (nextFlags.caseless !== runningFlags.caseless) {
          caselessConsistent = false;
        }
        runningFlags = nextFlags;
        if (
          mapped.kind === 'or' &&
          mapped.origin === 'alternation' &&
          !mapped.isFlagScope
        ) {
          flatChildren.push(...mapped.children);
        } else {
          flatChildren.push(mapped);
        }
      }
      const dedupedChildren =
        opts.deduplicate && caselessConsistent
          ? dedupeLogicChildren(flatChildren, effFlags.caseless)
          : flatChildren;
      const finalChildren =
        opts.deduplicate && caselessConsistent
          ? tryFactorFiniteOr(dedupedChildren, idGen, effFlags.caseless)
          : dedupedChildren;
      if (finalChildren.length === 1) {
        return finalChildren[0];
      }
      return {
        id: idGen(),
        kind: 'or',
        label: 'OR',
        pattern: serializeAst(node),
        origin: 'alternation',
        children: finalChildren,
      };
    }
  }
}

function flatAtomsToLogicNode(
  atoms: FlatAtom[],
  branchIndex: number,
  mergedCount: number,
  idGen: () => string
): LogicNode {
  if (atoms.length === 0) {
    return {
      id: `br-${branchIndex}`,
      kind: 'epsilon',
      label: 'EMPTY',
      pattern: '',
      branchIndex,
      mergedCount,
      children: [],
    };
  }
  const nodes: LogicNode[] = atoms.map((a) => {
    if (a.kind === 'or-group') {
      return {
        id: idGen(),
        kind: 'or',
        label: 'OR (CAPPED)',
        pattern: a.text,
        origin: a.origin,
        factoredDueToLimit: true,
        children: [],
      };
    }
    if (a.kind === 'repeat') {
      return {
        id: idGen(),
        kind: 'repeat',
        label: a.text,
        pattern: a.text,
        min: a.min,
        max: a.max,
        lazy: a.lazy,
        children: [],
      };
    }
    if (a.kind === 'charclass') {
      return {
        id: idGen(),
        kind: 'charclass',
        label: a.text,
        pattern: a.text,
        negated: a.negated,
        children: [],
      };
    }
    return {
      id: idGen(),
      kind: a.kind,
      label: a.text,
      pattern: a.text,
      children: [],
    };
  });

  if (nodes.length === 1) {
    return {
      ...nodes[0],
      id: `br-${branchIndex}`,
      branchIndex,
      mergedCount,
    };
  }

  return {
    id: `br-${branchIndex}`,
    kind: 'seq',
    label: `PATH #${branchIndex + 1}`,
    pattern: serializeFlatBranch(atoms),
    branchIndex,
    mergedCount,
    children: nodes,
  };
}

export function analyzeHyperscanRegex(
  rawPattern: string,
  flags: HyperscanFlags,
  opts: ExpansionOptions
): HyperscanAnalysis {
  const parser = new HyperscanParser(rawPattern, flags);
  const { ast, diagnostics, hits } = parser.parse();

  const measured = ast
    ? measureNode(ast)
    : {
        minLen: 0,
        maxLen: 0,
        canMatchEmpty: true,
        orCount: 0,
        maxOrDepth: 0,
        captureCount: 0,
        lazyCount: 0,
      };

  // Empty-match Hyperscan check
  if (rawPattern.length > 0 && measured.canMatchEmpty) {
    if (!flags.allowEmpty) {
      diagnostics.push({
        id: 'd-allowempty',
        rule: 'HS_EMPTY_MATCH',
        severity: 'error',
        title: 'Pattern can match empty buffer',
        detail:
          'Hyperscan rejects patterns capable of matching 0 bytes unless HS_FLAG_ALLOWEMPTY is enabled.',
        remediation:
          'Enable the ALLOWEMPTY flag above, or require at least 1 character (e.g. + instead of *).',
        start: 0,
        end: rawPattern.length,
        snippet: rawPattern,
      });
    } else {
      diagnostics.push({
        id: 'd-allowempty-ok',
        rule: 'HS_EMPTY_MATCH_ALLOWED',
        severity: 'info',
        title: 'Empty match permitted via HS_FLAG_ALLOWEMPTY',
        detail: 'Zero-length matches are explicitly permitted by the active compile flag.',
        start: 0,
        end: rawPattern.length,
        snippet: rawPattern,
      });
    }
  }

  if (hits.lazy) {
    diagnostics.push({
      id: 'd-lazy-note',
      rule: 'HS_LAZY_NON_BACKTRACKING',
      severity: 'info',
      title: `Lazy quantifiers normalized (${measured.lazyCount})`,
      detail:
        'Hyperscan executes via non-backtracking finite automata; lazy modifiers (*?, +?, ??) match identically without backtracking steps.',
      start: 0,
      end: rawPattern.length,
      snippet: rawPattern,
    });
  }

  if (hits.capture) {
    diagnostics.push({
      id: 'd-capture-note',
      rule: 'HS_NO_CAPTURE_OFFSETS',
      severity: 'info',
      title: `Capturing groups treated as grouping (${measured.captureCount})`,
      detail:
        'Hyperscan does not emit submatch capture groups. Parentheses are used strictly for OR precedence and quantification.',
      start: 0,
      end: rawPattern.length,
      snippet: rawPattern,
    });
  }

  const ruleChecks: ComplianceRuleCheck[] = [
    {
      id: 'backref',
      label: 'No backreferences',
      status: hits.backref ? 'fail' : 'pass',
      summary: hits.backref ? 'Found \\1 / \\k / \\g backreference' : 'None detected',
    },
    {
      id: 'lookaround',
      label: 'No lookarounds / \\K',
      status: hits.lookaround ? 'fail' : 'pass',
      summary: hits.lookaround ? 'Found lookahead, lookbehind, or \\K' : 'None detected',
    },
    {
      id: 'atomic',
      label: 'No atomic groups',
      status: hits.atomic ? 'fail' : 'pass',
      summary: hits.atomic ? 'Found (?>...) atomic group' : 'None detected',
    },
    {
      id: 'possessive',
      label: 'No possessive quantifiers',
      status: hits.possessive ? 'fail' : 'pass',
      summary: hits.possessive ? 'Found *+, ++, ?+, or {m,n}+' : 'None detected',
    },
    {
      id: 'conditional',
      label: 'No conditionals',
      status: hits.conditional ? 'fail' : 'pass',
      summary: hits.conditional ? 'Found (?(cond)...) subpattern' : 'None detected',
    },
    {
      id: 'recursion',
      label: 'No recursion / subroutines',
      status: hits.recursion ? 'fail' : 'pass',
      summary: hits.recursion ? 'Found (?R) / (?n) / (?&name)' : 'None detected',
    },
    {
      id: 'verbs',
      label: 'No control verbs / callouts',
      status: hits.verb || hits.callout ? 'fail' : 'pass',
      summary: hits.verb || hits.callout ? 'Found (*VERB) or (?C) callout' : 'None detected',
    },
    {
      id: 'escapes',
      label: 'Supported escapes only',
      status: hits.unsupportedEscape ? 'fail' : 'pass',
      summary: hits.unsupportedEscape ? 'Found \\R, \\X, \\C, or \\G' : 'All escapes supported',
    },
    {
      id: 'bounds',
      label: 'Repeat bounds <= 65535',
      status: hits.repeatLimit ? 'fail' : 'pass',
      summary: hits.repeatLimit ? 'Quantifier exceeds Hyperscan limit' : 'Within finite bounds',
    },
    {
      id: 'empty',
      label: 'Empty-match policy',
      status:
        rawPattern.length > 0 && measured.canMatchEmpty
          ? flags.allowEmpty
            ? 'note'
            : 'fail'
          : 'pass',
      summary:
        rawPattern.length === 0
          ? 'Empty input'
          : measured.canMatchEmpty
          ? flags.allowEmpty
            ? 'Allowed by HS_FLAG_ALLOWEMPTY'
            : 'Requires HS_FLAG_ALLOWEMPTY'
          : `Min length >= ${measured.minLen} byte${measured.minLen === 1 ? '' : 's'}`,
    },
    {
      id: 'syntax',
      label: 'Balanced syntax',
      status: hits.syntax ? 'fail' : 'pass',
      summary: hits.syntax ? 'Malformed delimiters or bounds' : 'AST parsed cleanly',
    },
    {
      id: 'automata',
      label: 'Non-backtracking notes',
      status: hits.lazy || hits.capture ? 'note' : 'pass',
      summary:
        hits.lazy && hits.capture
          ? 'Laziness ignored; captures unrecorded'
          : hits.lazy
          ? 'Lazy modifiers ignored by DFA/NFA'
          : hits.capture
          ? 'Captures act as grouping only'
          : 'Direct NFA/DFA mapping',
    },
  ];

  const hasErrors = diagnostics.some((d) => d.severity === 'error');
  const compliant = rawPattern.length > 0 && !hasErrors;

  if (!ast || rawPattern.length === 0) {
    return {
      rawPattern,
      flags,
      compliant: false,
      ast: null,
      diagnostics,
      ruleChecks,
      tree: null,
      branches: [],
      summary: {
        minLen: 0,
        maxLen: 0,
        anchoredStart: false,
        anchoredEnd: false,
        canMatchEmpty: true,
        orOperatorCount: 0,
        maxOrDepth: 0,
        capturingGroupCount: 0,
        lazyQuantifierCount: 0,
        totalBranches: 0,
        theoreticalBranches: 0,
        truncated: false,
        deduplicatedRemoved: 0,
      },
    };
  }

  // Expand to flat Hyperscan OR branches
  const theoreticalRaw = countTheoreticalBranches(ast, opts);
  const theoreticalBranches: number | 'overflow' =
    theoreticalRaw > MAX_SAFE_THEORETICAL ? 'overflow' : theoreticalRaw;

  const expansion = expandToFlatBranches(ast, opts, opts.maxBranches);

  // Deduplicate identical expanded branches if enabled
  const seen = new Map<string, { atoms: FlatAtom[]; count: number }>();
  const dedupedList: { atoms: FlatAtom[]; count: number; pattern: string }[] = [];
  let deduplicatedRemoved = 0;

  for (const atoms of expansion.branches) {
    const pattern = serializeFlatBranch(atoms);
    if (opts.deduplicate) {
      const existing = seen.get(pattern);
      if (existing) {
        existing.count += 1;
        deduplicatedRemoved += 1;
        continue;
      }
      const entry = { atoms, count: 1 };
      seen.set(pattern, entry);
      dedupedList.push({ atoms, count: 1, pattern });
    } else {
      dedupedList.push({ atoms, count: 1, pattern });
    }
  }

  // Keep count synced after dedup
  const finalList = opts.deduplicate
    ? dedupedList.map((entry) => ({
        ...entry,
        count: seen.get(entry.pattern)?.count ?? 1,
      }))
    : dedupedList;

  const branches: ExpandedBranch[] = finalList.map((entry, index) => ({
    id: `br-${index}`,
    index,
    pattern: entry.pattern,
    tokens: buildBranchTokens(entry.atoms),
    metrics: analyzeFlatBranch(entry.atoms),
    hasNestedOr: entry.atoms.some((a) => a.kind === 'or-group'),
    duplicateCount: entry.count,
  }));

  // Build Logic Tree based on expandMode
  let nodeCounter = 0;
  const idGen = () => `n-${++nodeCounter}`;

  let tree: LogicNode;
  if (opts.expandMode === 'factored') {
    tree = astToFactoredLogicTree(ast, opts, idGen, flags);
  } else {
    if (finalList.length === 1) {
      tree = flatAtomsToLogicNode(finalList[0].atoms, 0, finalList[0].count, idGen);
    } else {
      tree = {
        id: 'root-or',
        kind: 'or',
        label: 'OR',
        pattern: rawPattern,
        origin: 'alternation',
        children: finalList.map((entry, idx) =>
          flatAtomsToLogicNode(entry.atoms, idx, entry.count, idGen)
        ),
      };
    }
  }

  const allStartAnchored = branches.length > 0 && branches.every((b) => b.metrics.anchoredStart);
  const allEndAnchored = branches.length > 0 && branches.every((b) => b.metrics.anchoredEnd);

  return {
    rawPattern,
    flags,
    compliant,
    ast,
    diagnostics,
    ruleChecks,
    tree,
    branches,
    summary: {
      minLen: measured.minLen,
      maxLen: measured.maxLen,
      anchoredStart: allStartAnchored,
      anchoredEnd: allEndAnchored,
      canMatchEmpty: measured.canMatchEmpty,
      orOperatorCount: measured.orCount,
      maxOrDepth: measured.maxOrDepth,
      capturingGroupCount: measured.captureCount,
      lazyQuantifierCount: measured.lazyCount,
      totalBranches: branches.length,
      theoreticalBranches,
      truncated: expansion.truncated,
      deduplicatedRemoved,
    },
  };
}

export interface BranchMatchResult {
  branchId: string;
  status: 'matched' | 'no-match' | 'skipped-unsafe' | 'compile-error';
  matches: { text: string; start: number; end: number }[];
  reason?: string;
}

export interface TreeFailureInfo {
  pos: number;
  start: number;
  matchedText: string;
  gotChar: string | null;
  expected: string;
  failNodeId: string | null;
  failCharIndex: number | null;
  failEdgeId: string | null;
}

export interface TreeMatchTrace {
  matched: boolean;
  matchedNodeIds: Set<string>;
  matchedEdgeIds: Set<string>;
  loopedRepeatIds: Set<string>;
  partialLiteralChars: Map<string, number>;
  failedFrameIds: Set<string>;
  failure: TreeFailureInfo | null;
  matchSpan: { start: number; end: number; text: string } | null;
  timedOut: boolean;
}

function decodeLiteralToChars(raw: string, quoted = false): string {
  if (quoted) return raw;
  let out = '';
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'x') {
        if (raw[i + 2] === '{') {
          const closeIdx = raw.indexOf('}', i + 3);
          if (closeIdx !== -1) {
            const hexBody = raw.slice(i + 3, closeIdx);
            if (/^[0-9a-fA-F]+$/.test(hexBody)) {
              const cp = parseInt(hexBody, 16);
              if (cp <= 0x10ffff) {
                out += String.fromCodePoint(cp);
                i = closeIdx + 1;
                continue;
              }
            }
          }
        } else if (i + 3 < raw.length && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 2, i + 4))) {
          const code = parseInt(raw.slice(i + 2, i + 4), 16);
          out += String.fromCharCode(code);
          i += 4;
          continue;
        } else if (i + 2 < raw.length && /^[0-9a-fA-F]$/.test(raw[i + 2])) {
          const code = parseInt(raw[i + 2], 16);
          out += String.fromCharCode(code);
          i += 3;
          continue;
        }
      }
      if (next === 't') out += '\t';
      else if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 'f') out += '\f';
      else if (next === 'v') out += '\v';
      else if (next === 'a') out += '\x07';
      else if (next === 'b') out += '\x08';
      else if (next === 'e') out += '\x1b';
      else if (next === '0') out += '\0';
      else out += next;
      i += 2;
    } else {
      out += raw[i];
      i += 1;
    }
  }
  return out;
}

function isWordChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9_]/.test(ch);
}

function matchAnchorNode(
  label: string,
  pos: number,
  input: string,
  flags: HyperscanFlags
): boolean {
  switch (label) {
    case '^':
      return pos === 0 || (flags.multiline && input[pos - 1] === '\n');
    case '$':
      return pos === input.length || (flags.multiline && input[pos] === '\n');
    case '\\A':
      return pos === 0;
    case '\\z':
      return pos === input.length;
    case '\\Z':
      return (
        pos === input.length ||
        (pos === input.length - 1 && input[pos] === '\n')
      );
    case '\\b':
      return isWordChar(input[pos - 1]) !== isWordChar(input[pos]);
    case '\\B':
      return isWordChar(input[pos - 1]) === isWordChar(input[pos]);
    default:
      return false;
  }
}

const unicodePropCache = new Map<string, RegExp | null>();

function matchShorthandChar(code: string, ch: string, caseless = false): boolean {
  if ((code.startsWith('\\p{') || code.startsWith('\\P{')) && code.endsWith('}')) {
    const key = `${caseless ? 'i' : ''}|${code}`;
    let re = unicodePropCache.get(key);
    if (re === undefined) {
      try {
        re = new RegExp(`^${code}$`, caseless ? 'ui' : 'u');
      } catch {
        re = null;
      }
      unicodePropCache.set(key, re);
    }
    return re ? re.test(ch) : false;
  }
  switch (code) {
    case '\\d':
      return /[0-9]/.test(ch);
    case '\\D':
      return /[^0-9]/.test(ch);
    case '\\w':
      return /[A-Za-z0-9_]/.test(ch);
    case '\\W':
      return /[^A-Za-z0-9_]/.test(ch);
    case '\\s':
      return /[\t\n\v\f\r ]/.test(ch);
    case '\\S':
      return /[^\t\n\v\f\r ]/.test(ch);
    case '\\h':
      return /[\t ]/.test(ch);
    case '\\H':
      return /[^\t ]/.test(ch);
    case '\\v':
      return /[\n\v\f\r]/.test(ch);
    case '\\V':
      return /[^\n\v\f\r]/.test(ch);
    default:
      return false;
  }
}

const POSIX_CLASS_RE: Record<string, RegExp> = {
  '[:alnum:]': /^[A-Za-z0-9]$/,
  '[:alpha:]': /^[A-Za-z]$/,
  '[:ascii:]': /^[\x00-\x7f]$/,
  '[:blank:]': /^[\t ]$/,
  '[:cntrl:]': /^[\x00-\x1f\x7f]$/,
  '[:digit:]': /^[0-9]$/,
  '[:graph:]': /^[\x21-\x7e]$/,
  '[:lower:]': /^[a-z]$/,
  '[:print:]': /^[\x20-\x7e]$/,
  '[:punct:]': /^[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]$/,
  '[:space:]': /^[\t\n\v\f\r ]$/,
  '[:upper:]': /^[A-Z]$/,
  '[:word:]': /^[A-Za-z0-9_]$/,
  '[:xdigit:]': /^[0-9A-Fa-f]$/,
};

export function traceLogicTreeMatch(
  root: LogicNode | null,
  testInput: string,
  flags: HyperscanFlags
): TreeMatchTrace {
  const empty: TreeMatchTrace = {
    matched: false,
    matchedNodeIds: new Set(),
    matchedEdgeIds: new Set(),
    loopedRepeatIds: new Set(),
    partialLiteralChars: new Map(),
    failedFrameIds: new Set(),
    failure: null,
    matchSpan: null,
    timedOut: false,
  };
  if (!root || (testInput.length === 0 && !flags.allowEmpty)) {
    return empty;
  }

  const POSIX_INNER_MAP: Record<string, string> = {
    alnum: 'A-Za-z0-9',
    alpha: 'A-Za-z',
    ascii: '\\x00-\\x7f',
    blank: '\\t ',
    cntrl: '\\x00-\\x1f\\x7f',
    digit: '0-9',
    graph: '\\x21-\\x7e',
    lower: 'a-z',
    print: '\\x20-\\x7e',
    punct: '!"#$%&\'()*+,\\-./:;<=>?@[\\\\\\]^_`{|}~',
    space: '\\t\\n\\v\\f\\r ',
    upper: 'A-Z',
    word: 'A-Za-z0-9_',
    xdigit: '0-9A-Fa-f',
  };

  type CompiledClassMatcher = (ch: string) => boolean;
  const classCache = new Map<string, CompiledClassMatcher | null>();
  const compileClass = (label: string, caseless: boolean): CompiledClassMatcher | null => {
    const key = `${caseless ? 'i' : ''}|${label}`;
    if (classCache.has(key)) return classCache.get(key) ?? null;

    // Determine outer negation and inner bracket body
    let outerNeg = false;
    let body = label;
    if (label.startsWith('[:') && label.endsWith(':]')) {
      body = label;
    } else if (label.startsWith('[^') && label.endsWith(']')) {
      outerNeg = true;
      body = label.slice(2, -1);
    } else if (label.startsWith('[') && label.endsWith(']')) {
      body = label.slice(1, -1);
    }

    // Split body into positive bracket fragment + standalone negated sub-matchers
    // (for [:^name:], \H, \V which cannot be naively spliced inside a single JS [...])
    const negSubPatterns: string[] = [];
    let posBody = '';
    let hasUnicodeProp = false;
    let i = 0;

    while (i < body.length) {
      const ch = body[i];

      // POSIX class [:name:] or [:^name:]
      if (ch === '[' && body[i + 1] === ':') {
        const endIdx = body.indexOf(':]', i + 2);
        if (endIdx !== -1) {
          const tok = body.slice(i + 2, endIdx);
          const isNegPosix = tok.startsWith('^');
          const name = isNegPosix ? tok.slice(1) : tok;
          const mapped = POSIX_INNER_MAP[name];
          if (mapped !== undefined) {
            if (isNegPosix) {
              negSubPatterns.push(`[^${mapped}]`);
            } else {
              posBody += mapped;
            }
            i = endIdx + 2;
            continue;
          }
        }
      }

      if (ch === '\\' && i + 1 < body.length) {
        const next = body[i + 1];
        if (next === 'a') {
          posBody += '\\x07';
          i += 2;
          continue;
        }
        if (next === 'e') {
          posBody += '\\x1b';
          i += 2;
          continue;
        }
        if (next === 'h') {
          posBody += '\\t ';
          i += 2;
          continue;
        }
        if (next === 'H') {
          negSubPatterns.push('[^\\t ]');
          i += 2;
          continue;
        }
        if (next === 'v') {
          posBody += '\\n\\v\\f\\r';
          i += 2;
          continue;
        }
        if (next === 'V') {
          negSubPatterns.push('[^\\n\\v\\f\\r]');
          i += 2;
          continue;
        }
        if ((next === 'p' || next === 'P') && body[i + 2] === '{') {
          const closeIdx = body.indexOf('}', i + 3);
          if (closeIdx !== -1) {
            hasUnicodeProp = true;
            posBody += body.slice(i, closeIdx + 1);
            i = closeIdx + 1;
            continue;
          }
        }
        if (next === 'x' && body[i + 2] === '{') {
          const closeIdx = body.indexOf('}', i + 3);
          if (closeIdx !== -1) {
            const hexBody = body.slice(i + 3, closeIdx);
            if (/^[0-9a-fA-F]+$/.test(hexBody)) {
              const cp = parseInt(hexBody, 16);
              if (cp <= 0xff) {
                posBody += `\\x${cp.toString(16).padStart(2, '0')}`;
              } else if (cp <= 0x10ffff) {
                hasUnicodeProp = true;
                posBody += `\\u{${cp.toString(16)}}`;
              }
              i = closeIdx + 1;
              continue;
            }
          }
        }
        if (next === 'x' && i + 2 < body.length && /^[0-9a-fA-F]$/.test(body[i + 2])) {
          const hasTwo = i + 3 < body.length && /^[0-9a-fA-F]$/.test(body[i + 3]);
          if (hasTwo) {
            posBody += body.slice(i, i + 4);
            i += 4;
          } else {
            posBody += `\\x0${body[i + 2]}`;
            i += 3;
          }
          continue;
        }
        posBody += body.slice(i, i + 2);
        i += 2;
        continue;
      }

      // Escape unescaped ']' (e.g. leading literal ] in []a] or [^]a]) for JS RegExp
      if (ch === ']') {
        posBody += '\\]';
        i += 1;
        continue;
      }

      posBody += ch;
      i += 1;
    }

    const jsFlags = `${caseless ? 'i' : ''}${hasUnicodeProp ? 'u' : ''}`;
    try {
      const matchers: RegExp[] = [];
      if (posBody.length > 0) {
        // Note: in JS 'u' mode, unescaped '[' inside [...] errors; escape safely if needed
        const safePos = hasUnicodeProp ? posBody.replace(/(?<!\\)\[/g, '\\[') : posBody;
        matchers.push(new RegExp(`[${safePos}]`, jsFlags));
      }
      for (const negPat of negSubPatterns) {
        matchers.push(new RegExp(negPat, jsFlags));
      }
      if (matchers.length === 0) {
        classCache.set(key, null);
        return null;
      }
      const fn: CompiledClassMatcher = (ch: string) => {
        const hit = matchers.some((r) => r.test(ch));
        return outerNeg ? !hit : hit;
      };
      classCache.set(key, fn);
      return fn;
    } catch {
      classCache.set(key, null);
      return null;
    }
  };

  // Pre-order index of every node in the tree so ties prefer further-along constructs
  const nodeOrderMap = new Map<string, number>();
  let orderSeq = 0;
  const assignOrder = (n: LogicNode) => {
    nodeOrderMap.set(n.id, orderSeq);
    orderSeq += 1;
    for (const ch of n.children) {
      assignOrder(ch);
    }
  };
  assignOrder(root);

  let steps = 0;
  const MAX_STEPS = 40000;
  let timedOut = false;

  // Live path stack from START used to snapshot the furthest partial match on failure
  const curNodes: string[] = [];
  const curEdges: string[] = [];
  const curLoops: string[] = [];
  const curFrames: string[] = [];
  let curSpecificChars = 0;
  let attemptStart = 0;

  interface BestFailure {
    specificChars: number;
    consumed: number;
    start: number;
    distinctNodes: number;
    nodeOrder: number;
    pos: number;
    nodes: string[];
    edges: string[];
    loops: string[];
    frames: string[];
    failNodeId: string | null;
    failCharIndex: number | null;
    failEdgeId: string | null;
    expected: string;
    partialLiteralNodeId: string | null;
    partialLiteralCount: number;
  }

  let bestFailure: BestFailure | null = null;
  let bestOrAdvance = -1;

  const formatExpectedChar = (ch: string): string => {
    const code = ch.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) {
      return `\\x${code.toString(16).padStart(2, '0')}`;
    }
    return ch;
  };

  const formatExpectedNode = (node: LogicNode): string => {
    if (node.kind === 'or') {
      const raw = node.pattern || node.label || 'OR';
      return raw.length > 24 ? `${raw.slice(0, 21)}...` : raw;
    }
    if (node.kind === 'repeat') {
      return node.children[0]
        ? formatExpectedNode(node.children[0])
        : node.label;
    }
    if (node.kind === 'dot') return 'ANY';
    return node.label;
  };

  const isNegatedShorthand = (label: string): boolean =>
    label === '\\D' ||
    label === '\\W' ||
    label === '\\S' ||
    label === '\\H' ||
    label === '\\V' ||
    label.startsWith('\\P{');

  const isNegatedCharClass = (node: LogicNode): boolean =>
    Boolean(node.negated) || node.label.startsWith('[^');

  const recordFailure = (
    pos: number,
    failNodeId: string | null,
    expected: string,
    incomingEdgeId: string | null,
    failCharIndex: number | null = null,
    partialLiteralNodeId: string | null = null,
    partialLiteralCount = 0
  ) => {
    const consumed = pos - attemptStart;
    const specificChars = curSpecificChars + partialLiteralCount;
    const nodeOrder = failNodeId ? nodeOrderMap.get(failNodeId) ?? 0 : 0;
    const distinctNodes = new Set(curNodes).size;

    const isBetter =
      !bestFailure ||
      specificChars > bestFailure.specificChars ||
      (specificChars === bestFailure.specificChars &&
        consumed > bestFailure.consumed) ||
      (specificChars === bestFailure.specificChars &&
        consumed === bestFailure.consumed &&
        attemptStart < bestFailure.start) ||
      (specificChars === bestFailure.specificChars &&
        consumed === bestFailure.consumed &&
        attemptStart === bestFailure.start &&
        (partialLiteralCount > bestFailure.partialLiteralCount ||
          (partialLiteralCount === bestFailure.partialLiteralCount &&
            nodeOrder > bestFailure.nodeOrder) ||
          (partialLiteralCount === bestFailure.partialLiteralCount &&
            nodeOrder === bestFailure.nodeOrder &&
            distinctNodes > bestFailure.distinctNodes)));

    if (isBetter) {
      bestFailure = {
        specificChars,
        consumed,
        start: attemptStart,
        distinctNodes,
        nodeOrder,
        pos,
        nodes: curNodes.slice(),
        edges: curEdges.slice(),
        loops: curLoops.slice(),
        frames: curFrames.slice(),
        failNodeId,
        failCharIndex,
        failEdgeId: incomingEdgeId,
        expected,
        partialLiteralNodeId,
        partialLiteralCount,
      };
    }
  };

  interface TraceRes {
    endPos: number;
    nodes: string[];
    edges: string[];
    loops: string[];
  }

  const matchNode = (
    node: LogicNode,
    pos: number,
    incomingEdgeId: string | null,
    effFlags: HyperscanFlags,
    cont: (nextPos: number, childRes: TraceRes, nextFlags: HyperscanFlags) => TraceRes | null
  ): TraceRes | null => {
    steps += 1;
    if (steps > MAX_STEPS) {
      timedOut = true;
      return null;
    }

    if (pos > bestOrAdvance) {
      bestOrAdvance = pos;
    }

    switch (node.kind) {
      case 'epsilon': {
        curNodes.push(node.id);
        const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, effFlags);
        curNodes.pop();
        return res;
      }

      case 'flag': {
        const nextFlags = applyInlineFlags(effFlags, node.inlineFlags);
        curNodes.push(node.id);
        const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, nextFlags);
        curNodes.pop();
        return res;
      }

      case 'flag-group': {
        if (node.children.length === 0) {
          curNodes.push(node.id);
          const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, effFlags);
          curNodes.pop();
          return res;
        }
        const inner = node.children[0];
        const innerFlags = applyInlineFlags(effFlags, node.inlineFlags);
        const inEdge = `e-flg-in-${node.id}`;
        const outEdge = `e-flg-out-${node.id}`;
        curFrames.push(node.id);
        curEdges.push(inEdge);
        const res = matchNode(inner, pos, inEdge, innerFlags, (nextPos, childRes) => {
          curEdges.push(outEdge);
          curNodes.push(node.id);
          // Scoped (?flags:...) always restores outer effFlags on exit
          const after = cont(
            nextPos,
            {
              endPos: nextPos,
              nodes: [node.id, ...childRes.nodes],
              edges: [inEdge, outEdge, ...childRes.edges],
              loops: childRes.loops,
            },
            effFlags
          );
          curNodes.pop();
          curEdges.pop();
          return after;
        });
        curEdges.pop();
        curFrames.pop();
        return res;
      }

      case 'anchor': {
        if (!matchAnchorNode(node.label, pos, testInput, effFlags)) {
          recordFailure(pos, node.id, node.label, incomingEdgeId);
          return null;
        }
        curNodes.push(node.id);
        const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, effFlags);
        curNodes.pop();
        return res;
      }

      case 'dot': {
        if (pos >= testInput.length) {
          recordFailure(pos, node.id, 'ANY', incomingEdgeId);
          return null;
        }
        const ch = testInput[pos];
        if (!effFlags.dotall && (ch === '\n' || ch === '\r')) {
          recordFailure(pos, node.id, 'ANY', incomingEdgeId);
          return null;
        }
        curNodes.push(node.id);
        const res = cont(pos + 1, { endPos: pos + 1, nodes: [node.id], edges: [], loops: [] }, effFlags);
        curNodes.pop();
        return res;
      }

      case 'shorthand': {
        if (
          pos >= testInput.length ||
          !matchShorthandChar(node.label, testInput[pos], effFlags.caseless)
        ) {
          recordFailure(pos, node.id, node.label, incomingEdgeId);
          return null;
        }
        const weight = isNegatedShorthand(node.label) ? 0 : 1;
        curNodes.push(node.id);
        curSpecificChars += weight;
        const res = cont(pos + 1, { endPos: pos + 1, nodes: [node.id], edges: [], loops: [] }, effFlags);
        curSpecificChars -= weight;
        curNodes.pop();
        return res;
      }

      case 'charclass': {
        if (pos >= testInput.length) {
          recordFailure(pos, node.id, node.label, incomingEdgeId);
          return null;
        }
        const ch = testInput[pos];
        const posix = POSIX_CLASS_RE[node.label];
        if (posix) {
          const ok =
            posix.test(ch) ||
            (effFlags.caseless &&
              (posix.test(ch.toLowerCase()) || posix.test(ch.toUpperCase())));
          if (!ok) {
            recordFailure(pos, node.id, node.label, incomingEdgeId);
            return null;
          }
        } else {
          const matcher = compileClass(node.label, effFlags.caseless);
          if (!matcher || !matcher(ch)) {
            recordFailure(pos, node.id, node.label, incomingEdgeId);
            return null;
          }
        }
        const weight = isNegatedCharClass(node) ? 0 : 1;
        curNodes.push(node.id);
        curSpecificChars += weight;
        const res = cont(pos + 1, { endPos: pos + 1, nodes: [node.id], edges: [], loops: [] }, effFlags);
        curSpecificChars -= weight;
        curNodes.pop();
        return res;
      }

      case 'literal': {
        if (node.label.startsWith('(?')) {
          const modMatch = node.label.match(/^\(\?(\^?[imsUxJ]*(?:-[imsUxJ]*)?)\)$/);
          const nextFlags = modMatch ? applyInlineFlags(effFlags, modMatch[1]) : effFlags;
          curNodes.push(node.id);
          const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, nextFlags);
          curNodes.pop();
          return res;
        }
        const decoded = decodeLiteralToChars(node.label, Boolean(node.quoted));
        if (decoded.length === 0) {
          curNodes.push(node.id);
          const res = cont(pos, { endPos: pos, nodes: [node.id], edges: [], loops: [] }, effFlags);
          curNodes.pop();
          return res;
        }
        let matchedCount = 0;
        while (matchedCount < decoded.length) {
          const inpIdx = pos + matchedCount;
          if (inpIdx >= testInput.length) break;
          const a = testInput[inpIdx];
          const b = decoded[matchedCount];
          const eq = effFlags.caseless
            ? a.toLowerCase() === b.toLowerCase()
            : a === b;
          if (!eq) break;
          matchedCount += 1;
        }
        if (matchedCount < decoded.length) {
          if (pos + matchedCount > bestOrAdvance) {
            bestOrAdvance = pos + matchedCount;
          }
          const failEdge =
            matchedCount > 0 ? `e-char-${node.id}-${matchedCount}` : incomingEdgeId;
          recordFailure(
            pos + matchedCount,
            node.id,
            formatExpectedChar(decoded[matchedCount]),
            failEdge,
            matchedCount,
            matchedCount > 0 ? node.id : null,
            matchedCount
          );
          return null;
        }
        curNodes.push(node.id);
        curSpecificChars += decoded.length;
        const res = cont(
          pos + decoded.length,
          {
            endPos: pos + decoded.length,
            nodes: [node.id],
            edges: [],
            loops: [],
          },
          effFlags
        );
        curSpecificChars -= decoded.length;
        curNodes.pop();
        return res;
      }

      case 'seq': {
        const entryFlags = effFlags;
        const runSeq = (idx: number, curPos: number, curFlags: HyperscanFlags): TraceRes | null => {
          if (idx >= node.children.length) {
            curNodes.push(node.id);
            const exitFlags = node.isFlagScope ? entryFlags : curFlags;
            const res = cont(curPos, { endPos: curPos, nodes: [node.id], edges: [], loops: [] }, exitFlags);
            curNodes.pop();
            return res;
          }
          const child = node.children[idx];
          const seqEdge = idx > 0 ? `e-seq-${node.id}-${idx}` : incomingEdgeId;
          if (idx > 0) curEdges.push(seqEdge!);
          const res = matchNode(child, curPos, seqEdge, curFlags, (nextPos, tailRes, nextFlags) => {
            const rest = runSeq(idx + 1, nextPos, nextFlags);
            if (!rest) return null;
            const edges =
              idx > 0
                ? [`e-seq-${node.id}-${idx}`, ...tailRes.edges, ...rest.edges]
                : [...tailRes.edges, ...rest.edges];
            return {
              endPos: rest.endPos,
              nodes: [...tailRes.nodes, ...rest.nodes],
              edges,
              loops: [...tailRes.loops, ...rest.loops],
            };
          });
          if (idx > 0) curEdges.pop();
          return res;
        };
        return runSeq(0, pos, effFlags);
      }

      case 'or': {
        const entryFlags = effFlags;
        const isOptionalLike =
          node.origin === 'optional' ||
          node.origin === 'star' ||
          node.origin === 'bounded';
        const indices = node.children.map((_, idx) => idx);
        if (isOptionalLike) {
          indices.sort((a, b) => {
            const aEps = node.children[a].kind === 'epsilon' ? 1 : 0;
            const bEps = node.children[b].kind === 'epsilon' ? 1 : 0;
            return effFlags.ungreedy ? bEps - aEps : aEps - bEps;
          });
        }

        // In PCRE2/Hyperscan, standalone inline flags inside an earlier alternation branch
        // propagate to subsequent branches of the same enclosing group.
        const prevBestAdvance = bestOrAdvance;
        bestOrAdvance = pos;
        curFrames.push(node.id);
        let resOut: TraceRes | null = null;
        let runningBranchFlags = effFlags;

        for (const i of indices) {
          const ch = node.children[i];
          const branchFlags = isOptionalLike ? effFlags : runningBranchFlags;
          const isBypass = ch.kind === 'epsilon';
          const forkEdge = isBypass
            ? `e-bypass-${node.id}-${i}`
            : `e-fork-${node.id}-${i}`;
          const mergeEdge = isBypass ? null : `e-merge-${node.id}-${i}`;
          const orEdges = mergeEdge ? [forkEdge, mergeEdge] : [forkEdge];

          curEdges.push(forkEdge);
          const res = matchNode(ch, pos, forkEdge, branchFlags, (nextPos, childRes, nextFlags) => {
            if (mergeEdge) curEdges.push(mergeEdge);
            curNodes.push(node.id);
            const exitFlags = node.isFlagScope ? entryFlags : nextFlags;
            const after = cont(
              nextPos,
              {
                endPos: nextPos,
                nodes: [node.id, ...childRes.nodes],
                edges: [...orEdges, ...childRes.edges],
                loops: childRes.loops,
              },
              exitFlags
            );
            curNodes.pop();
            if (mergeEdge) curEdges.pop();
            return after;
          });
          curEdges.pop();

          if (res) {
            resOut = res;
            break;
          }
          if (!isOptionalLike) {
            runningBranchFlags = applyDirectStandaloneFlags(runningBranchFlags, ch);
          }
        }

        const childAdvanced = bestOrAdvance > pos;
        bestOrAdvance = Math.max(prevBestAdvance, bestOrAdvance);

        if (!resOut && !childAdvanced) {
          const curConsumed = pos - attemptStart;
          const orOrder = nodeOrderMap.get(node.id) ?? 0;
          if (
            !bestFailure ||
            curSpecificChars > bestFailure.specificChars ||
            (curSpecificChars === bestFailure.specificChars &&
              curConsumed > bestFailure.consumed) ||
            (curSpecificChars === bestFailure.specificChars &&
              curConsumed === bestFailure.consumed &&
              attemptStart < bestFailure.start)
          ) {
            recordFailure(
              pos,
              node.id,
              formatExpectedNode(node),
              incomingEdgeId
            );
          } else if (
            bestFailure &&
            bestFailure.specificChars === curSpecificChars &&
            bestFailure.pos === pos &&
            bestFailure.start === attemptStart &&
            bestFailure.partialLiteralNodeId === null &&
            orOrder >= bestFailure.nodeOrder
          ) {
            bestFailure = {
              ...bestFailure,
              nodeOrder: orOrder,
              distinctNodes: new Set(curNodes).size,
              nodes: curNodes.slice(),
              edges: curEdges.slice(),
              loops: curLoops.slice(),
              frames: curFrames.slice(),
              failNodeId: node.id,
              failCharIndex: null,
              failEdgeId: incomingEdgeId,
              expected: formatExpectedNode(node),
              partialLiteralNodeId: null,
              partialLiteralCount: 0,
            };
          }
        }

        curFrames.pop();
        return resOut;
      }

      case 'repeat': {
        if (node.children.length === 0) return null;
        const inner = node.children[0];
        const min = node.min ?? 0;
        const max = node.max ?? null;
        const isLazy = effFlags.ungreedy ? !node.lazy : Boolean(node.lazy);
        const failed = new Set<string>();
        const repInEdge = `e-rep-in-${node.id}`;
        const repOutEdge = `e-rep-out-${node.id}`;

        curFrames.push(node.id);

        const runRep = (count: number, curPos: number, curFlags: HyperscanFlags): TraceRes | null => {
          const memoCount =
            max === null ? Math.min(count, Math.max(min, 2)) : count;
          const key = `${memoCount}@${curPos}@${curFlags.caseless ? 1 : 0}${curFlags.dotall ? 1 : 0}${curFlags.multiline ? 1 : 0}${curFlags.ungreedy ? 1 : 0}`;
          if (failed.has(key)) return null;

          const tryExit = (): TraceRes | null => {
            if (count < min) return null;
            const addedLoop = count >= 2;
            curNodes.push(node.id);
            curEdges.push(repInEdge, repOutEdge);
            if (addedLoop) curLoops.push(node.id);
            const res = cont(
              curPos,
              {
                endPos: curPos,
                nodes: [node.id],
                edges: [repInEdge, repOutEdge],
                loops: addedLoop ? [node.id] : [],
              },
              curFlags
            );
            if (addedLoop) curLoops.pop();
            curEdges.pop();
            curEdges.pop();
            curNodes.pop();
            return res;
          };

          const tryMore = (): TraceRes | null => {
            if (max !== null && count >= max) return null;
            const addedIn = count === 0;
            const addedLoop = count >= 1;
            if (addedIn) curEdges.push(repInEdge);
            if (addedLoop) curLoops.push(node.id);
            const res = matchNode(
              inner,
              curPos,
              addedIn ? repInEdge : `e-rep-loop-${node.id}`,
              curFlags,
              (nextPos, innerRes, nextFlags) => {
                if (nextPos === curPos && count >= min) return null;
                const nextRes = runRep(count + 1, nextPos, nextFlags);
                if (!nextRes) return null;
                return {
                  endPos: nextRes.endPos,
                  nodes: [...innerRes.nodes, ...nextRes.nodes],
                  edges: [...innerRes.edges, ...nextRes.edges],
                  loops: [...innerRes.loops, ...nextRes.loops],
                };
              }
            );
            if (addedLoop) curLoops.pop();
            if (addedIn) curEdges.pop();
            return res;
          };

          const res = isLazy
            ? tryExit() ?? tryMore()
            : tryMore() ?? tryExit();
          if (!res) {
            failed.add(key);
          }
          return res;
        };

        const out = runRep(0, pos, effFlags);
        curFrames.pop();
        return out;
      }
    }
  };

  for (let start = 0; start <= testInput.length; start += 1) {
    if (timedOut) break;
    attemptStart = start;
    bestOrAdvance = start;
    const found = matchNode(root, start, 'e-dag-start', flags, (endPos, res) => ({
      ...res,
      endPos,
    }));
    if (found) {
      const matchedNodeIds = new Set(found.nodes);
      const matchedEdgeIds = new Set(found.edges);
      const loopedRepeatIds = new Set(found.loops);
      return {
        matched: true,
        matchedNodeIds,
        matchedEdgeIds,
        loopedRepeatIds,
        partialLiteralChars: new Map(),
        failedFrameIds: new Set(),
        failure: null,
        matchSpan: {
          start,
          end: found.endPos,
          text: testInput.slice(start, found.endPos),
        },
        timedOut,
      };
    }
  }

  if (bestFailure) {
    const f = bestFailure as BestFailure;
    const matchedNodeIds = new Set(f.nodes);
    const matchedEdgeIds = new Set(f.edges);
    const loopedRepeatIds = new Set(f.loops);
    const failedFrameIds = new Set(f.frames);
    const partialLiteralChars = new Map<string, number>();
    if (f.partialLiteralNodeId && f.partialLiteralCount > 0) {
      partialLiteralChars.set(f.partialLiteralNodeId, f.partialLiteralCount);
    }
    const matchedText = testInput.slice(f.start, f.pos);
    return {
      matched: false,
      matchedNodeIds,
      matchedEdgeIds,
      loopedRepeatIds,
      partialLiteralChars,
      failedFrameIds,
      failure: {
        pos: f.pos,
        start: f.start,
        matchedText,
        gotChar: f.pos < testInput.length ? testInput[f.pos] : null,
        expected: f.expected,
        failNodeId: f.failNodeId,
        failCharIndex: f.failCharIndex,
        failEdgeId: f.failEdgeId,
      },
      matchSpan:
        matchedText.length > 0
          ? { start: f.start, end: f.pos, text: matchedText }
          : null,
      timedOut,
    };
  }

  return {
    ...empty,
    timedOut,
  };
}

function hasDirectStandaloneFlag(node: LogicNode): boolean {
  if (node.kind === 'flag') return true;
  if (node.kind === 'flag-group' || node.isFlagScope) return false;
  if (node.kind === 'seq' || node.kind === 'or') {
    return node.children.some((ch) => hasDirectStandaloneFlag(ch));
  }
  return false;
}

function applyDirectStandaloneFlags(
  flags: HyperscanFlags,
  node: LogicNode
): HyperscanFlags {
  if (node.kind === 'flag') {
    return applyInlineFlags(flags, node.inlineFlags);
  }
  if (node.kind === 'flag-group' || node.isFlagScope) {
    return flags;
  }
  if (node.kind === 'seq') {
    let cur = flags;
    for (const ch of node.children) {
      cur = applyDirectStandaloneFlags(cur, ch);
    }
    return cur;
  }
  return flags;
}

