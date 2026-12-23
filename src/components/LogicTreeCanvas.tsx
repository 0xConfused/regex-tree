// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useMemo, useState, useRef, useCallback, useEffect } from 'react';
import { Maximize2, ChevronLeft, ChevronRight, X } from 'lucide-react';
import {
  BranchMatchResult,
  HyperscanFlags,
  LogicNode,
  describeInlineFlags,
  expandClassLabel,
  formatPrintableStep,
  traceLogicTreeMatch,
} from '../utils/hyperscanRegex';
import { CopyButton } from './CopyButton';

interface LogicTreeCanvasProps {
  tree: LogicNode | null;
  flags: HyperscanFlags;
  expandMode: 'expanded' | 'factored';
  compliant: boolean;
  hasInput: boolean;
  testInput: string;
  onTestInputChange: (val: string) => void;
  testPlaceholder?: string;
}

interface PositionedBox {
  id: string;
  node: LogicNode;
  x: number;
  y: number;
  w: number;
  h: number;
  midY: number;
  branchId: string | null;
  ownerOrId: string | null; // Clicking contents collapses/expands this OR group
  originNodeId?: string; // Real AST LogicNode ID for synthetic expanded CLS children
  expandableClsId?: string; // Clicking expands this CLS/range/POSIX/UCP group
  clsTooltip?: string;
  kindOverride?:
    | 'char'
    | 'hex'
    | 'bypass-label'
    | 'collapsed-or'
    | 'repeat-frame'
    | 'flag-frame'
    | 'cls-frame'
    | 'or-frame'
    | 'start'
    | 'match';
  displayText?: string;
  isMatched?: boolean;
  hiddenCount?: number;
  colorOverride?: string;
  charIndex?: number;
}

interface LayoutEdge {
  id: string;
  d: string;
  color: string;
  branchId: string | null;
  ownerNodeId?: string;
  originNodeId?: string;
  charIndex?: number;
  isSplit?: boolean;
  isDashed?: boolean;
  isDotted?: boolean;
  hasArrow?: boolean;
  isLoop?: boolean;
}

interface LayoutResult {
  w: number;
  h: number;
  inY: number;
  outY: number;
  boxes: PositionedBox[];
  edges: LayoutEdge[];
}

const H_GAP = 16;
const CHAR_GAP = 10;
const V_GAP = 14;
const FORK_RAIL_W = 24;
const MERGE_RAIL_W = 24;
const NODE_HEIGHT = 30;
const CHAR_BOX_H = 28;
const CHAR_BOX_W = 26;
const CHAR_PX = 7.4;
const MAX_DISPLAY_LEN = 30;
const BRANCH_PAGE_SIZE = 40;
const MAX_CHAR_SPLIT = 28;

const MIN_FIT_FLOOR = 0.05;
const MAX_ZOOM = 2.5;

function clampZoom(z: number, minZoom = MIN_FIT_FLOOR): number {
  return Math.min(MAX_ZOOM, Math.max(minZoom, Number(z.toFixed(3))));
}

function isUnboundedRepeatNode(node: LogicNode): boolean {
  if (node.kind !== 'repeat') return false;
  if (node.max === null) return true;
  const lbl = node.label.trim();
  return lbl === '*' || lbl === '+' || /^\{\d+,\}\??$/.test(lbl);
}

function getRepeatFrameMarker(node: LogicNode): string {
  if (typeof node.min === 'number' && node.max === null) {
    if (node.min === 0) return '*';
    if (node.min === 1) return '+';
    return `{${node.min},}`;
  }
  if (typeof node.min === 'number' && typeof node.max === 'number') {
    return node.min === node.max ? `{${node.min}}` : `{${node.min},${node.max}}`;
  }
  const lbl = node.label.trim();
  if (lbl === '{0,}') return '*';
  if (lbl === '{1,}') return '+';
  return lbl || 'REP';
}

function getOrFrameMarker(node: LogicNode): string {
  if (node.origin === 'star') return '*';
  if (node.origin === 'optional') return '?';
  if (node.origin === 'bounded') {
    return node.label && node.label !== 'OR' ? node.label : '{m,n}';
  }
  return 'OR';
}

function truncateLabel(text: string, maxLen = MAX_DISPLAY_LEN): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}

function measureTextWidth(text: string, minW = 44): number {
  const display = truncateLabel(text);
  return Math.max(minW, Math.round(display.length * CHAR_PX + 20));
}

function translateSvgPath(d: string, dx: number, dy: number): string {
  return d.replace(
    /([ML])\s*(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)/g,
    (_m, cmd, xStr, yStr) => {
      const x = parseFloat(xStr) + dx;
      const y = parseFloat(yStr) + dy;
      return `${cmd} ${x.toFixed(1)} ${y.toFixed(1)}`;
    }
  );
}

/**
 * Split literal strings into atomic character steps for graph display.
 * Unescapes printable literal escapes (\[ -> [, \. -> .) while keeping
 * non-printable bytes as \xXX (\x20, \x09, \x0a, etc.).
 */
function tokenizeLiteralSteps(raw: string, quoted = false): { text: string; isHex: boolean }[] {
  const tokens: { text: string; isHex: boolean }[] = [];
  if (quoted) {
    for (let i = 0; i < raw.length; i += 1) {
      const formatted = formatPrintableStep(raw[i]);
      tokens.push({ text: formatted, isHex: formatted.startsWith('\\x') });
    }
    return tokens;
  }
  let i = 0;
  while (i < raw.length) {
    if (raw[i] === '\\' && i + 1 < raw.length) {
      if (raw[i + 1] === 'x') {
        if (raw[i + 2] === '{') {
          const closeIdx = raw.indexOf('}', i + 3);
          if (closeIdx !== -1) {
            const hex = raw.slice(i, closeIdx + 1).toLowerCase();
            tokens.push({ text: hex, isHex: true });
            i = closeIdx + 1;
            continue;
          }
        }
        if (i + 3 < raw.length && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 2, i + 4))) {
          const hex = raw.slice(i, i + 4).toLowerCase();
          tokens.push({ text: hex, isHex: true });
          i += 4;
          continue;
        }
        if (i + 2 < raw.length && /^[0-9a-fA-F]$/.test(raw[i + 2])) {
          const hex = raw.slice(i, i + 3).toLowerCase();
          tokens.push({ text: hex, isHex: true });
          i += 3;
          continue;
        }
      }
      const pair = raw.slice(i, i + 2);
      const mapped = formatPrintableStep(pair);
      if (mapped !== pair) {
        tokens.push({ text: mapped, isHex: mapped.startsWith('\\x') });
      } else {
        const chFormatted = formatPrintableStep(raw[i + 1]);
        tokens.push({ text: chFormatted, isHex: chFormatted.startsWith('\\x') });
      }
      i += 2;
    } else {
      const ch = raw[i];
      const formatted = formatPrintableStep(ch);
      tokens.push({ text: formatted, isHex: formatted.startsWith('\\x') });
      i += 1;
    }
  }
  return tokens;
}

function formatWordLiteral(raw: string, quoted = false): string {
  return tokenizeLiteralSteps(raw, quoted)
    .map((t) => t.text)
    .join('');
}

function getKindMeta(
  kind: LogicNode['kind'],
  origin?: LogicNode['origin']
): {
  tag: string;
  border: string;
  bg: string;
  tagColor: string;
} {
  switch (kind) {
    case 'or':
      if (
        origin === 'optional' ||
        origin === 'bounded' ||
        origin === 'star'
      ) {
        return { tag: 'OR', border: '#c300bb', bg: '#1a1019', tagColor: '#c300bb' };
      }
      return { tag: 'OR', border: '#c30800', bg: '#1f1010', tagColor: '#c30800' };
    case 'literal':
      return { tag: 'LIT', border: '#383838', bg: '#1a1a1a', tagColor: '#8c8c8c' };
    case 'charclass':
      return { tag: 'CLS', border: '#c300bb', bg: '#171318', tagColor: '#c300bb' };
    case 'shorthand':
      return { tag: 'SHD', border: '#6b665a', bg: '#181715', tagColor: '#bbc300' };
    case 'dot':
      return { tag: 'ANY', border: '#c36a00', bg: '#1c1610', tagColor: '#c36a00' };
    case 'anchor':
      return { tag: 'POS', border: '#bbc300', bg: '#181910', tagColor: '#bbc300' };
    case 'repeat':
      return { tag: 'REP', border: '#c36a00', bg: '#1b1510', tagColor: '#c36a00' };
    case 'flag':
    case 'flag-group':
      return { tag: 'FLG', border: '#c300bb', bg: '#171118', tagColor: '#c300bb' };
    case 'epsilon':
      return { tag: 'EPS', border: '#383838', bg: '#141414', tagColor: '#737373' };
    default:
      return { tag: 'SEQ', border: '#383838', bg: '#1a1a1a', tagColor: '#8c8c8c' };
  }
}

const ASCII_CTRL_NAMES: Record<number, string> = {
  0x00: 'NUL (null byte)',
  0x01: 'SOH (start of heading)',
  0x02: 'STX (start of text)',
  0x03: 'ETX (end of text)',
  0x04: 'EOT (end of transmission)',
  0x05: 'ENQ (enquiry)',
  0x06: 'ACK (acknowledge)',
  0x07: 'BEL (bell, \\a)',
  0x08: 'BS (backspace, \\b)',
  0x09: 'HT (horizontal tab, \\t)',
  0x0a: 'LF (line feed / newline, \\n)',
  0x0b: 'VT (vertical tab, \\v)',
  0x0c: 'FF (form feed, \\f)',
  0x0d: 'CR (carriage return, \\r)',
  0x0e: 'SO (shift out)',
  0x0f: 'SI (shift in)',
  0x10: 'DLE (data link escape)',
  0x11: 'DC1 (device control 1)',
  0x12: 'DC2 (device control 2)',
  0x13: 'DC3 (device control 3)',
  0x14: 'DC4 (device control 4)',
  0x15: 'NAK (negative acknowledge)',
  0x16: 'SYN (synchronous idle)',
  0x17: 'ETB (end of transmission block)',
  0x18: 'CAN (cancel)',
  0x19: 'EM (end of medium)',
  0x1a: 'SUB (substitute)',
  0x1b: 'ESC (escape, \\e)',
  0x1c: 'FS (file separator)',
  0x1d: 'GS (group separator)',
  0x1e: 'RS (record separator)',
  0x1f: 'US (unit separator)',
  0x20: "SP (space ' ')",
  0x7f: 'DEL (delete)',
};

function describeByteCode(code: number): string {
  const hex = `0x${code.toString(16).padStart(2, '0')}`;
  if (code in ASCII_CTRL_NAMES) {
    return `${hex} (dec ${code}): ${ASCII_CTRL_NAMES[code]}`;
  }
  if (code >= 0x21 && code <= 0x7e) {
    return `${hex} (dec ${code}): printable '${String.fromCharCode(code)}'`;
  }
  return `${hex} (dec ${code}): extended byte`;
}

function describeHexEscape(text: string): string | null {
  const single = text.match(/^\\x([0-9a-fA-F]{2})$/);
  if (single) {
    return `Hex ${describeByteCode(parseInt(single[1], 16))}`;
  }
  const range = text.match(/^\\x([0-9a-fA-F]{2})-\\x([0-9a-fA-F]{2})$/);
  if (range) {
    const a = parseInt(range[1], 16);
    const b = parseInt(range[2], 16);
    const nameA = ASCII_CTRL_NAMES[a]?.split(' ')[0] ?? `'${String.fromCharCode(a)}'`;
    const nameB = ASCII_CTRL_NAMES[b]?.split(' ')[0] ?? `'${String.fromCharCode(b)}'`;
    return `Byte range 0x${range[1].toLowerCase()} (${nameA}, dec ${a}) to 0x${range[2].toLowerCase()} (${nameB}, dec ${b})`;
  }
  const braced = text.match(/^\\x\{([0-9a-fA-F]+)\}$/);
  if (braced) {
    const code = parseInt(braced[1], 16);
    if (!Number.isNaN(code)) {
      return `Hex U+${braced[1].toUpperCase()} (dec ${code})`;
    }
  }
  return null;
}

function describeTagAbbreviation(tag: string, node?: LogicNode): string {
  switch (tag) {
    case 'LIT':
      return node?.quoted
        ? 'LIT (Literal): quoted verbatim characters via \\Q...\\E (escapes disabled)'
        : 'LIT (Literal): exact characters to match in sequence';
    case 'CLS':
      return 'CLS (Character Class): matches one character from a defined set or range';
    case 'SHD':
      return node && (node.label.startsWith('\\p{') || node.label.startsWith('\\P{'))
        ? 'SHD (Shorthand / Unicode Property): matches a Unicode character category'
        : 'SHD (Shorthand Class): abbreviated built-in character set';
    case 'ANY':
      return 'ANY (Wildcard dot .): matches any single character (includes newlines with s flag)';
    case 'POS':
      return 'POS (Position Anchor): zero-width boundary check (consumes no characters)';
    case 'REP':
      return 'REP (Repeat): quantifier specifying minimum and maximum match counts';
    case 'FLG':
      return 'FLG (Inline Flag): modifies matching flags for following or scoped subpattern';
    case 'EPS':
      return 'EPS (Epsilon / Empty): zero-length transition matching no characters';
    case 'SEQ':
      return 'SEQ (Sequence): items matched strictly in left-to-right order';
    case 'OR':
      return 'OR (Alternation): matches one of the parallel branches';
    case 'OPT':
      return 'OPT (Optional): branch may match 0 or 1 times';
    case 'NOT':
      return 'NOT (Negated Class): matches any single character not listed inside';
    case 'UCP':
      return 'UCP (Unicode Property): matches a character belonging to the Unicode category';
    default:
      return tag;
  }
}

function describeAnchor(label: string): string {
  switch (label) {
    case '^':
      return 'POS (Anchor) ^: start of input (or start of line with m flag)';
    case '$':
      return 'POS (Anchor) $: end of input (or end of line with m flag)';
    case '\\A':
      return 'POS (Anchor) \\A: absolute start of input (ignores m flag)';
    case '\\z':
      return 'POS (Anchor) \\z: absolute end of input (ignores m flag)';
    case '\\Z':
      return 'POS (Anchor) \\Z: end of input or right before a trailing newline';
    case '\\b':
      return 'POS (Anchor) \\b: word boundary between \\w and non-\\w';
    case '\\B':
      return 'POS (Anchor) \\B: non-word boundary';
    default:
      return `POS (Anchor): ${label}`;
  }
}

function describeShorthand(label: string): string {
  switch (label) {
    case '\\d':
      return 'SHD \\d: ASCII digit (0-9)';
    case '\\D':
      return 'SHD \\D: non-digit ([^0-9])';
    case '\\w':
      return 'SHD \\w: word character (0-9, A-Z, a-z, _)';
    case '\\W':
      return 'SHD \\W: non-word character ([^0-9A-Za-z_])';
    case '\\s':
      return 'SHD \\s: whitespace (\\t, \\n, \\v, \\f, \\r, space)';
    case '\\S':
      return 'SHD \\S: non-whitespace';
    case '\\h':
      return 'SHD \\h: horizontal whitespace (\\t or space)';
    case '\\H':
      return 'SHD \\H: non-horizontal whitespace';
    case '\\v':
      return 'SHD \\v: vertical whitespace (\\n, \\v, \\f, \\r)';
    case '\\V':
      return 'SHD \\V: non-vertical whitespace';
    default:
      if (label.startsWith('\\p{')) return `UCP ${label}: Unicode character property`;
      if (label.startsWith('\\P{')) return `NOT ${label}: excluded Unicode character property`;
      return `SHD: ${label}`;
  }
}

function describeOrMarker(marker: string): string {
  if (marker === '*') return '* (Zero or more — optional repeat)';
  if (marker === '?') return '? (Optional — 0 or 1 times)';
  if (marker === 'OR') return 'OR (Alternation — match one branch)';
  return `Repeat (${marker})`;
}

function describeRepeatMarker(marker: string): string {
  if (marker === '*') return 'REP *: zero or more times (loops back)';
  if (marker === '+') return 'REP +: one or more times (loops back)';
  if (marker === '?') return 'REP ?: zero or one time';
  const unbounded = marker.match(/^\{(\d+),\}$/);
  if (unbounded) return `REP ${marker}: at least ${unbounded[1]} times (loops back)`;
  const exact = marker.match(/^\{(\d+)\}$/);
  if (exact) return `REP ${marker}: exactly ${exact[1]} times`;
  const range = marker.match(/^\{(\d+),(\d+)\}$/);
  if (range) return `REP ${marker}: between ${range[1]} and ${range[2]} times`;
  return `REP: ${marker}`;
}

function shiftLayout(
  layout: LayoutResult,
  dx: number,
  dy: number,
  outBoxes: PositionedBox[],
  outEdges: LayoutEdge[]
) {
  for (const b of layout.boxes) {
    outBoxes.push({
      ...b,
      x: b.x + dx,
      y: b.y + dy,
      midY: b.midY + dy,
    });
  }
  for (const e of layout.edges) {
    outEdges.push({
      ...e,
      d: translateSvgPath(e.d, dx, dy),
    });
  }
}

/**
 * Forward-only Fork-Join DAG layout engine without dedicated OR/OPT/JOIN squares.
 * Rails split straight off the incoming spine and merge straight back onto the outgoing spine.
 * Clicking any branch's contents collapses/expands its enclosing OR group.
 */
function layoutForkJoinNode(
  node: LogicNode,
  collapsedIds: Set<string>,
  expandedClsIds: Set<string>,
  charStep: boolean,
  currentBranchId: string | null,
  ownerOrId: string | null,
  matchResults: Map<string, BranchMatchResult>,
  originNodeId?: string
): LayoutResult {
  const effectiveBranchId =
    node.branchIndex !== undefined ? `br-${node.branchIndex}` : currentBranchId;
  const isMatchedBranch =
    effectiveBranchId !== null &&
    matchResults.get(effectiveBranchId)?.status === 'matched';

  // OR Node: direct orthogonal fork rail -> parallel lanes -> direct merge rail
  if (node.kind === 'or') {
    const isCollapsed = collapsedIds.has(node.id);
    const childCount = node.factoredDueToLimit ? 0 : node.children.length;
    const isOptionalLike =
      node.origin === 'optional' ||
      node.origin === 'bounded' ||
      node.origin === 'star';
    const railColor = isOptionalLike ? '#c300bb' : '#c30800';

    if (isCollapsed || childCount === 0) {
      const labelText = node.factoredDueToLimit
        ? truncateLabel(node.pattern, 22)
        : truncateLabel(node.pattern || `(${childCount} paths)`, 24);
      const w = measureTextWidth(labelText, 76) + 28;
      const h = NODE_HEIGHT;
      return {
        w,
        h,
        inY: h / 2,
        outY: h / 2,
        boxes: [
          {
            id: node.id,
            node,
            x: 0,
            y: 0,
            w,
            h,
            midY: h / 2,
            branchId: effectiveBranchId,
            ownerOrId: node.id,
            kindOverride: 'collapsed-or',
            displayText: labelText,
            hiddenCount: node.children.length,
            colorOverride: railColor,
          },
        ],
        edges: [],
      };
    }

    const childLayouts = node.children.map((ch) => ({
      child: ch,
      isBypass: ch.kind === 'epsilon',
      layout: layoutForkJoinNode(
        ch,
        collapsedIds,
        expandedClsIds,
        charStep,
        effectiveBranchId,
        node.id,
        matchResults,
        originNodeId
      ),
    }));

    const maxChildW = Math.max(
      ...childLayouts.map((cl) => (cl.isBypass ? 64 : cl.layout.w)),
      64
    );

    const branchStartX = FORK_RAIL_W;
    const totalW = FORK_RAIL_W + maxChildW + MERGE_RAIL_W;

    const totalChildrenH =
      childLayouts.reduce((sum, cl) => sum + (cl.isBypass ? 20 : cl.layout.h), 0) +
      V_GAP * (childLayouts.length - 1);

    const orPadTop = 20;
    const orPadBottom = 10;
    const totalH = Math.max(NODE_HEIGHT, totalChildrenH) + orPadTop + orPadBottom;
    const midY = orPadTop + totalChildrenH / 2;
    const frameMarker = getOrFrameMarker(node);

    const boxes: PositionedBox[] = [
      {
        id: `or-frame-${node.id}`,
        node,
        x: 2,
        y: 0,
        w: totalW - 4,
        h: totalH,
        midY,
        branchId: effectiveBranchId,
        ownerOrId: node.id,
        kindOverride: 'or-frame',
        displayText: frameMarker,
        hiddenCount: childCount,
        colorOverride: railColor,
      },
    ];
    const edges: LayoutEdge[] = [];

    const forkRailX = FORK_RAIL_W / 2;
    const mergeRailX = FORK_RAIL_W + maxChildW + MERGE_RAIL_W / 2;

    let cursorY = orPadTop;
    for (let i = 0; i < childLayouts.length; i += 1) {
      const cl = childLayouts[i];
      const laneH = cl.isBypass ? 20 : cl.layout.h;
      const laneBranchId =
        cl.child.branchIndex !== undefined
          ? `br-${cl.child.branchIndex}`
          : effectiveBranchId;

      if (cl.isBypass) {
        const y = cursorY + laneH / 2;
        const dBypass =
          Math.abs(midY - y) < 0.5
            ? `M 0 ${midY} L ${totalW} ${y}`
            : `M 0 ${midY} L ${forkRailX} ${midY} L ${forkRailX} ${y} L ${mergeRailX} ${y} L ${mergeRailX} ${midY} L ${totalW} ${midY}`;

        edges.push({
          id: `e-bypass-${node.id}-${i}`,
          d: dBypass,
          color: '#737373',
          branchId: laneBranchId,
          isDashed: true,
        });

        boxes.push({
          id: `bypass-${node.id}-${i}`,
          node: cl.child,
          x: branchStartX + maxChildW / 2 - 22,
          y: y - 9,
          w: 44,
          h: 18,
          midY: y,
          branchId: laneBranchId,
          ownerOrId: node.id,
          kindOverride: 'bypass-label',
          displayText: 'SKIP',
        });
      } else {
        const childY = cursorY;
        const childInY = childY + cl.layout.inY;
        const childOutY = childY + cl.layout.outY;

        const childOffsetX = branchStartX + Math.round((maxChildW - cl.layout.w) / 2);
        shiftLayout(cl.layout, childOffsetX, childY, boxes, edges);

        const dIn =
          Math.abs(midY - childInY) < 0.5
            ? `M 0 ${midY} L ${childOffsetX} ${childInY}`
            : `M 0 ${midY} L ${forkRailX} ${midY} L ${forkRailX} ${childInY} L ${childOffsetX} ${childInY}`;

        edges.push({
          id: `e-fork-${node.id}-${i}`,
          d: dIn,
          color: railColor,
          branchId: laneBranchId,
          isSplit: true,
        });

        const branchEndX = childOffsetX + cl.layout.w;
        const dOut =
          Math.abs(midY - childOutY) < 0.5
            ? `M ${branchEndX} ${childOutY} L ${totalW} ${midY}`
            : `M ${branchEndX} ${childOutY} L ${mergeRailX} ${childOutY} L ${mergeRailX} ${midY} L ${totalW} ${midY}`;

        edges.push({
          id: `e-merge-${node.id}-${i}`,
          d: dOut,
          color: railColor,
          branchId: laneBranchId,
          isSplit: true,
        });
      }

      cursorY += laneH + V_GAP;
    }

    return {
      w: totalW,
      h: totalH,
      inY: midY,
      outY: midY,
      boxes,
      edges,
    };
  }

  // Repeat container node ({1,}, {0,}, {m,}, {m,n}) wrapping its expanded child
  if (node.kind === 'repeat' && node.children.length > 0) {
    const inner = layoutForkJoinNode(
      node.children[0],
      collapsedIds,
      expandedClsIds,
      charStep,
      effectiveBranchId,
      ownerOrId,
      matchResults,
      originNodeId
    );
    const hasLoopArrow = isUnboundedRepeatNode(node);
    const frameMarker = getRepeatFrameMarker(node);
    const padX = hasLoopArrow ? 18 : 12;
    const padTop = 20;
    const padBottom = hasLoopArrow ? 20 : 10;
    const minFrameW = Math.max(hasLoopArrow ? 60 : 48, frameMarker.length * 7.5 + 22);
    const frameW = Math.max(inner.w + padX * 2, minFrameW);
    const frameH = inner.h + padTop + padBottom;
    const innerOffsetX = Math.round((frameW - inner.w) / 2);
    const innerInY = padTop + inner.inY;
    const innerOutY = padTop + inner.outY;

    const boxes: PositionedBox[] = [
      {
        id: `frame-${node.id}`,
        node,
        x: 0,
        y: 0,
        w: frameW,
        h: frameH,
        midY: innerInY,
        branchId: effectiveBranchId,
        ownerOrId: null,
        kindOverride: 'repeat-frame',
        displayText: frameMarker,
        isMatched: isMatchedBranch,
      },
    ];
    const edges: LayoutEdge[] = [
      {
        id: `e-rep-in-${node.id}`,
        d: `M 0 ${innerInY} L ${innerOffsetX} ${innerInY}`,
        color: isMatchedBranch ? '#bbc300' : '#c36a00',
        branchId: effectiveBranchId,
        hasArrow: false,
      },
      {
        id: `e-rep-out-${node.id}`,
        d: `M ${innerOffsetX + inner.w} ${innerOutY} L ${frameW} ${innerOutY}`,
        color: isMatchedBranch ? '#bbc300' : '#c36a00',
        branchId: effectiveBranchId,
        hasArrow: false,
      },
    ];

    if (hasLoopArrow) {
      const loopLeftX = Math.max(6, innerOffsetX - 9);
      const loopRightX = Math.min(frameW - 6, innerOffsetX + inner.w + 9);
      const loopY = padTop + inner.h + 10;
      const isStarRepeat = frameMarker === '*';
      edges.push({
        id: `e-rep-loop-${node.id}`,
        d: `M ${loopRightX} ${innerOutY} L ${loopRightX} ${loopY} L ${loopLeftX} ${loopY} L ${loopLeftX} ${innerInY + 1}`,
        color: isMatchedBranch ? '#bbc300' : '#c36a00',
        branchId: effectiveBranchId,
        ownerNodeId: node.id,
        isLoop: true,
        isDotted: isStarRepeat,
      });
    }

    shiftLayout(inner, innerOffsetX, padTop, boxes, edges);

    return {
      w: frameW,
      h: frameH,
      inY: innerInY,
      outY: innerOutY,
      boxes,
      edges,
    };
  }

  // Scoped inline flag group (?i:...), (?-s:...), (?im-U:...)
  if (node.kind === 'flag-group' && node.children.length > 0) {
    const inner = layoutForkJoinNode(
      node.children[0],
      collapsedIds,
      expandedClsIds,
      charStep,
      effectiveBranchId,
      ownerOrId,
      matchResults,
      originNodeId
    );
    const frameMarker = node.label || `(?${node.inlineFlags ?? ''})`;
    const padX = 12;
    const padTop = 20;
    const padBottom = 10;
    const minFrameW = Math.max(54, Math.round(frameMarker.length * 7.2 + 20));
    const frameW = Math.max(inner.w + padX * 2, minFrameW);
    const frameH = inner.h + padTop + padBottom;
    const innerOffsetX = Math.round((frameW - inner.w) / 2);
    const innerInY = padTop + inner.inY;
    const innerOutY = padTop + inner.outY;

    const boxes: PositionedBox[] = [
      {
        id: `flag-frame-${node.id}`,
        node,
        x: 0,
        y: 0,
        w: frameW,
        h: frameH,
        midY: innerInY,
        branchId: effectiveBranchId,
        ownerOrId: null,
        kindOverride: 'flag-frame',
        displayText: frameMarker,
        isMatched: isMatchedBranch,
        colorOverride: '#c300bb',
      },
    ];
    const edges: LayoutEdge[] = [
      {
        id: `e-flg-in-${node.id}`,
        d: `M 0 ${innerInY} L ${innerOffsetX} ${innerInY}`,
        color: isMatchedBranch ? '#bbc300' : '#c300bb',
        branchId: effectiveBranchId,
      },
      {
        id: `e-flg-out-${node.id}`,
        d: `M ${innerOffsetX + inner.w} ${innerOutY} L ${frameW} ${innerOutY}`,
        color: isMatchedBranch ? '#bbc300' : '#c300bb',
        branchId: effectiveBranchId,
      },
    ];

    shiftLayout(inner, innerOffsetX, padTop, boxes, edges);

    return {
      w: frameW,
      h: frameH,
      inY: innerInY,
      outY: innerOutY,
      boxes,
      edges,
    };
  }

  // Sequential chain aligned along shared midline
  if (node.kind === 'seq') {
    const childLayouts = node.children.map((ch) =>
      layoutForkJoinNode(
        ch,
        collapsedIds,
        expandedClsIds,
        charStep,
        effectiveBranchId,
        ownerOrId,
        matchResults,
        originNodeId
      )
    );

    const maxAbove = Math.max(...childLayouts.map((l) => l.inY), NODE_HEIGHT / 2);
    const maxBelow = Math.max(
      ...childLayouts.map((l) => l.h - l.inY),
      NODE_HEIGHT / 2
    );
    const totalH = maxAbove + maxBelow;
    const midY = maxAbove;

    const boxes: PositionedBox[] = [];
    const edges: LayoutEdge[] = [];
    let cursorX = 0;

    for (let i = 0; i < childLayouts.length; i += 1) {
      const cl = childLayouts[i];
      const childY = midY - cl.inY;
      shiftLayout(cl, cursorX, childY, boxes, edges);

      if (i > 0) {
        const prev = childLayouts[i - 1];
        const prevOutY = midY - prev.inY + prev.outY;
        const currInY = midY;
        edges.push({
          id: `e-seq-${node.id}-${i}`,
          d: `M ${cursorX - H_GAP} ${prevOutY} L ${cursorX} ${currInY}`,
          color: isMatchedBranch ? '#bbc300' : '#6b665a',
          branchId: effectiveBranchId,
          hasArrow: true,
        });
      }

      cursorX += cl.w + H_GAP;
    }

    return {
      w: Math.max(0, cursorX - H_GAP),
      h: totalH,
      inY: midY,
      outY: midY,
      boxes,
      edges,
    };
  }

  // Literal string expanded into char-by-char state steps (e.g. G -> E -> T, \x20)
  if (node.kind === 'literal' && charStep && !node.label.startsWith('(?')) {
    const steps = tokenizeLiteralSteps(node.label, Boolean(node.quoted));
    if (steps.length > 0 && steps.length <= MAX_CHAR_SPLIT) {
      const boxes: PositionedBox[] = [];
      const edges: LayoutEdge[] = [];
      let cursorX = 0;

      for (let i = 0; i < steps.length; i += 1) {
        const step = steps[i];
        const w =
          step.isHex || step.text.length > 1
            ? Math.max(34, Math.round(step.text.length * 7.6 + 14))
            : CHAR_BOX_W;

        boxes.push({
          id: `${node.id}-c${i}`,
          node,
          x: cursorX,
          y: 0,
          w,
          h: CHAR_BOX_H,
          midY: CHAR_BOX_H / 2,
          branchId: effectiveBranchId,
          ownerOrId: originNodeId ? null : ownerOrId,
          originNodeId,
          kindOverride: step.isHex ? 'hex' : 'char',
          displayText: step.text,
          isMatched: isMatchedBranch,
          charIndex: i,
        });

        if (i > 0) {
          edges.push({
            id: `e-char-${node.id}-${i}`,
            d: `M ${cursorX - CHAR_GAP} ${CHAR_BOX_H / 2} L ${cursorX} ${CHAR_BOX_H / 2}`,
            color: isMatchedBranch ? '#bbc300' : '#525252',
            branchId: effectiveBranchId,
            ownerNodeId: node.id,
            originNodeId,
            charIndex: i,
            hasArrow: true,
          });
        }

        cursorX += w + CHAR_GAP;
      }

      return {
        w: Math.max(0, cursorX - CHAR_GAP),
        h: CHAR_BOX_H,
        inY: CHAR_BOX_H / 2,
        outY: CHAR_BOX_H / 2,
        boxes,
        edges,
      };
    }
  }

  // Anchor node (^, $, \b, \A, \z)
  if (node.kind === 'anchor') {
    const w = Math.max(34, Math.round(node.label.length * 8 + 20));
    const h = NODE_HEIGHT;
    return {
      w,
      h,
      inY: h / 2,
      outY: h / 2,
      boxes: [
        {
          id: node.id,
          node,
          x: 0,
          y: 0,
          w,
          h,
          midY: h / 2,
          branchId: effectiveBranchId,
          ownerOrId,
          displayText: node.label,
          isMatched: isMatchedBranch,
        },
      ],
      edges: [],
    };
  }

  // Expandable CLS (ranges, POSIX, negated classes) and Unicode property (\p{...}/\P{...})
  const isClsOrUcp =
    node.kind === 'charclass' ||
    (node.kind === 'shorthand' &&
      (node.label.startsWith('\\p{') || node.label.startsWith('\\P{')));
  const clsInfo = isClsOrUcp ? expandClassLabel(node.label, node.negated) : null;
  const clsOriginId = originNodeId ?? node.id;

  if (clsInfo && expandedClsIds.has(node.id)) {
    const railColor = clsInfo.isNegated ? '#c3005a' : '#c300bb';
    const subNodes: LogicNode[] = clsInfo.items.map((item, idx) => {
      const subId = `${node.id}::sub-${idx}`;
      const isShorthand =
        (item.length === 2 && item[0] === '\\' && 'dDwWsShHvV'.includes(item[1])) ||
        ((item.startsWith('\\p{') || item.startsWith('\\P{')) && item.endsWith('}'));
      const canSubExpand = expandClassLabel(item) !== null;
      return {
        id: subId,
        kind: isShorthand ? 'shorthand' : canSubExpand ? 'charclass' : 'literal',
        label: item,
        pattern: item,
        negated: item.startsWith('[^') || item.startsWith('\\P{') ? true : false,
        children: [],
      };
    });

    const childLayouts = subNodes.map((sn) =>
      layoutForkJoinNode(
        sn,
        collapsedIds,
        expandedClsIds,
        false, // Keep expanded class items compact (e.g. \x09, a-z, A-Z)
        effectiveBranchId,
        null,
        matchResults,
        clsOriginId
      )
    );

    const maxChildW = Math.max(...childLayouts.map((cl) => cl.w), 48);
    const padLeft = 18;
    const padRight = 18;
    const padTop = 20;
    const padBottom = 10;
    const markerText = `${clsInfo.marker} ${truncateLabel(node.label, 14)}`;
    const minFrameW = Math.max(88, Math.round(markerText.length * 6.8 + 26));
    const innerContentW = maxChildW + padLeft + padRight;
    const frameW = Math.max(innerContentW, minFrameW);
    const childAreaStartX = Math.round((frameW - maxChildW) / 2);
    const forkRailX = Math.max(8, childAreaStartX - 8);
    const mergeRailX = Math.min(frameW - 8, childAreaStartX + maxChildW + 8);
    const totalChildrenH =
      childLayouts.reduce((sum, cl) => sum + cl.h, 0) +
      Math.max(0, childLayouts.length - 1) * 8;
    const frameH = totalChildrenH + padTop + padBottom;
    const midY = padTop + totalChildrenH / 2;

    const boxes: PositionedBox[] = [
      {
        id: `cls-frame-${node.id}`,
        node,
        x: 0,
        y: 0,
        w: frameW,
        h: frameH,
        midY,
        branchId: effectiveBranchId,
        ownerOrId: null,
        originNodeId,
        expandableClsId: node.id,
        kindOverride: 'cls-frame',
        displayText: markerText,
        colorOverride: railColor,
        hiddenCount: clsInfo.items.length,
        clsTooltip: `Click to collapse ${node.label}${clsInfo.note ? ` (${clsInfo.note})` : ''}`,
      },
    ];
    const edges: LayoutEdge[] = [];

    let cursorY = padTop;
    for (let i = 0; i < childLayouts.length; i += 1) {
      const cl = childLayouts[i];
      const childOffsetX = Math.round(childAreaStartX + (maxChildW - cl.w) / 2);
      const childInY = cursorY + cl.inY;
      const childOutY = cursorY + cl.outY;

      shiftLayout(cl, childOffsetX, cursorY, boxes, edges);

      edges.push({
        id: `e-cls-in-${node.id}-${i}`,
        d:
          Math.abs(midY - childInY) < 0.5
            ? `M 0 ${midY} L ${childOffsetX} ${childInY}`
            : `M 0 ${midY} L ${forkRailX} ${midY} L ${forkRailX} ${childInY} L ${childOffsetX} ${childInY}`,
        color: railColor,
        branchId: effectiveBranchId,
        originNodeId: clsOriginId,
        isSplit: true,
      });
      edges.push({
        id: `e-cls-out-${node.id}-${i}`,
        d:
          Math.abs(midY - childOutY) < 0.5
            ? `M ${childOffsetX + cl.w} ${childOutY} L ${frameW} ${midY}`
            : `M ${childOffsetX + cl.w} ${childOutY} L ${mergeRailX} ${childOutY} L ${mergeRailX} ${midY} L ${frameW} ${midY}`,
        color: railColor,
        branchId: effectiveBranchId,
        originNodeId: clsOriginId,
        isSplit: true,
      });

      cursorY += cl.h + 8;
    }

    return { w: frameW, h: frameH, inY: midY, outY: midY, boxes, edges };
  }

  // Non-negated range/POSIX items (e.g. 0-9, A-Z, a-z inside \w) match char/hex step box style
  if (node.kind === 'charclass' && !node.negated) {
    const display = truncateLabel(node.label);
    const plusCapW = clsInfo ? 16 : 0;
    const w = Math.max(34, Math.round(display.length * 7.6 + 14)) + plusCapW;
    const h = CHAR_BOX_H;
    return {
      w,
      h,
      inY: h / 2,
      outY: h / 2,
      boxes: [
        {
          id: node.id,
          node,
          x: 0,
          y: 0,
          w,
          h,
          midY: h / 2,
          branchId: effectiveBranchId,
          ownerOrId: clsInfo ? null : originNodeId ? null : ownerOrId,
          originNodeId,
          expandableClsId: clsInfo ? node.id : undefined,
          clsTooltip: clsInfo
            ? `Click to expand ${node.label} (${clsInfo.items.length} items${clsInfo.note ? ` · ${clsInfo.note}` : ''})`
            : undefined,
          kindOverride: 'char',
          displayText: display,
          isMatched: isMatchedBranch,
        },
      ],
      edges: [],
    };
  }

  // Standard compact leaf node (negated charclass, shorthand, dot, repeat, epsilon, word literal)
  const display =
    node.kind === 'epsilon'
      ? 'EMPTY'
      : node.kind === 'literal'
      ? truncateLabel(formatWordLiteral(node.label, Boolean(node.quoted)))
      : truncateLabel(node.label);
  const plusCapW = clsInfo ? 16 : 0;
  const w = measureTextWidth(display, node.kind === 'epsilon' ? 60 : 44) + 28 + plusCapW;
  const h = NODE_HEIGHT;

  // Leaf unbounded repeat ({x,}, *, +) in Expanded DNF mode gets a loop-around return arrow
  if (isUnboundedRepeatNode(node)) {
    const padX = 14;
    const padBottom = 14;
    const totalW = w + padX * 2;
    const totalH = h + padBottom;
    const midY = h / 2;
    const loopLeftX = 6;
    const loopRightX = totalW - 6;
    const loopY = h + 8;
    const loopColor = isMatchedBranch ? '#bbc300' : '#c36a00';

    return {
      w: totalW,
      h: totalH,
      inY: midY,
      outY: midY,
      boxes: [
        {
          id: node.id,
          node,
          x: padX,
          y: 0,
          w,
          h,
          midY,
          branchId: effectiveBranchId,
          ownerOrId,
          displayText: display,
          isMatched: isMatchedBranch,
        },
      ],
      edges: [
        {
          id: `e-leaf-in-${node.id}`,
          d: `M 0 ${midY} L ${padX} ${midY}`,
          color: loopColor,
          branchId: effectiveBranchId,
        },
        {
          id: `e-leaf-out-${node.id}`,
          d: `M ${padX + w} ${midY} L ${totalW} ${midY}`,
          color: loopColor,
          branchId: effectiveBranchId,
        },
        {
          id: `e-leaf-loop-${node.id}`,
          d: `M ${loopRightX} ${midY} L ${loopRightX} ${loopY} L ${loopLeftX} ${loopY} L ${loopLeftX} ${midY + 1}`,
          color: loopColor,
          branchId: effectiveBranchId,
          ownerNodeId: node.id,
          isLoop: true,
          isDotted:
            (node.min === 0 && node.max === null) || node.label.trim() === '*',
        },
      ],
    };
  }

  return {
    w,
    h,
    inY: h / 2,
    outY: h / 2,
    boxes: [
      {
        id: node.id,
        node,
        x: 0,
        y: 0,
        w,
        h,
        midY: h / 2,
        branchId: effectiveBranchId,
        ownerOrId: clsInfo ? null : originNodeId ? null : ownerOrId,
        originNodeId,
        expandableClsId: clsInfo ? node.id : undefined,
        clsTooltip: clsInfo
          ? `Click to expand ${node.label} (${clsInfo.items.length} items${clsInfo.note ? ` · ${clsInfo.note}` : ''})`
          : undefined,
        displayText: display,
        isMatched: isMatchedBranch,
      },
    ],
    edges: [],
  };
}

/**
 * Expanded DNF Lanes layout: root split fans straight out without a dedicated OR box,
 * and without START or MATCH terminal boxes.
 */
function layoutExpandedDNF(
  tree: LogicNode,
  collapsedIds: Set<string>,
  expandedClsIds: Set<string>,
  charStep: boolean,
  matchResults: Map<string, BranchMatchResult>
): LayoutResult {
  const topNodes = tree.kind === 'or' ? tree.children : [tree];
  if (tree.kind === 'or' && collapsedIds.has(tree.id)) {
    const labelText = `(${topNodes.length} paths)`;
    const w = measureTextWidth(labelText, 92) + 28;
    const h = NODE_HEIGHT;
    return {
      w,
      h,
      inY: h / 2,
      outY: h / 2,
      boxes: [
        {
          id: tree.id,
          node: tree,
          x: 0,
          y: 0,
          w,
          h,
          midY: h / 2,
          branchId: null,
          ownerOrId: tree.id,
          kindOverride: 'collapsed-or',
          displayText: labelText,
          hiddenCount: topNodes.length,
          colorOverride: '#c30800',
        },
      ],
      edges: [],
    };
  }

  const branchLayouts = topNodes.map((branchNode) => {
    const brId =
      branchNode.branchIndex !== undefined ? `br-${branchNode.branchIndex}` : 'br-0';
    const base = layoutForkJoinNode(
      branchNode,
      collapsedIds,
      expandedClsIds,
      charStep,
      brId,
      tree.id,
      matchResults
    );
    const matchRes = matchResults.get(brId);
    const isMatched = matchRes?.status === 'matched';
    const numStr =
      branchNode.branchIndex !== undefined ? `#${branchNode.branchIndex + 1}` : '#1';
    const termLabel = isMatched ? `MATCH ${numStr}` : `PATH ${numStr}`;
    const termW = Math.max(76, Math.round(termLabel.length * 7 + 16));
    const termX = base.w + H_GAP;

    const boxes = [...base.boxes];
    const edges = [...base.edges];

    edges.push({
      id: `e-term-${brId}`,
      d: `M ${base.w} ${base.outY} L ${termX} ${base.outY}`,
      color: isMatched ? '#bbc300' : '#525252',
      branchId: brId,
    });

    boxes.push({
      id: `term-${brId}`,
      node: branchNode,
      x: termX,
      y: base.outY - 13,
      w: termW,
      h: 26,
      midY: base.outY,
      branchId: brId,
      ownerOrId: null,
      kindOverride: 'match',
      displayText: termLabel,
      isMatched,
    });

    return {
      brId,
      isMatched,
      layout: {
        w: termX + termW,
        h: Math.max(base.h, 28),
        inY: base.inY,
        outY: base.outY,
        boxes,
        edges,
      },
    };
  });

  if (branchLayouts.length === 1) {
    return branchLayouts[0].layout;
  }

  const orPadTop = 20;
  const orPadBottom = 10;
  const totalChildrenH =
    branchLayouts.reduce((sum, b) => sum + b.layout.h, 0) +
    V_GAP * (branchLayouts.length - 1);
  const totalH = Math.max(NODE_HEIGHT, totalChildrenH) + orPadTop + orPadBottom;
  const midY = orPadTop + totalChildrenH / 2;
  const forkRailX = FORK_RAIL_W / 2;

  let maxW = 0;
  for (const item of branchLayouts) {
    maxW = Math.max(maxW, FORK_RAIL_W + item.layout.w + 10);
  }

  const boxes: PositionedBox[] = [
    {
      id: `or-frame-${tree.id}`,
      node: tree,
      x: 2,
      y: 0,
      w: maxW - 4,
      h: totalH,
      midY,
      branchId: null,
      ownerOrId: tree.id,
      kindOverride: 'or-frame',
      displayText: getOrFrameMarker(tree),
      hiddenCount: topNodes.length,
      colorOverride: '#c30800',
    },
  ];
  const edges: LayoutEdge[] = [];

  let cursorY = orPadTop;

  for (const item of branchLayouts) {
    const childInY = cursorY + item.layout.inY;
    shiftLayout(item.layout, FORK_RAIL_W, cursorY, boxes, edges);

    const d =
      Math.abs(midY - childInY) < 0.5
        ? `M 0 ${midY} L ${FORK_RAIL_W} ${childInY}`
        : `M 0 ${midY} L ${forkRailX} ${midY} L ${forkRailX} ${childInY} L ${FORK_RAIL_W} ${childInY}`;

    edges.push({
      id: `e-dnf-${item.brId}`,
      d,
      color: item.isMatched ? '#bbc300' : '#c30800',
      branchId: item.brId,
      isSplit: true,
    });

    cursorY += item.layout.h + V_GAP;
  }

  return {
    w: maxW,
    h: totalH,
    inY: midY,
    outY: midY,
    boxes,
    edges,
  };
}

export const LogicTreeCanvas: React.FC<LogicTreeCanvasProps> = ({
  tree,
  flags,
  expandMode,
  compliant,
  hasInput,
  testInput,
  onTestInputChange,
  testPlaceholder = '',
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(() => new Set());
  const [expandedClsIds, setExpandedClsIds] = useState<Set<string>>(() => new Set());
  const [charStep, setCharStep] = useState<boolean>(true);
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 24, y: 24 });
  const [page, setPage] = useState<number>(0);
  const [inspectedNode, setInspectedNode] = useState<LogicNode | null>(null);

  const emptyMatchResults = useMemo(() => new Map<string, BranchMatchResult>(), []);

  const zoomRef = useRef(zoom);
  const panRef = useRef(pan);
  useEffect(() => {
    zoomRef.current = zoom;
  }, [zoom]);
  useEffect(() => {
    panRef.current = pan;
  }, [pan]);

  const isPanningRef = useRef(false);
  const panOriginRef = useRef<{ x: number; y: number; startPanX: number; startPanY: number }>({
    x: 0,
    y: 0,
    startPanX: 0,
    startPanY: 0,
  });

  // Always start completely expanded whenever expression or mode changes
  useEffect(() => {
    setPage(0);
    setCollapsedIds(new Set());
    setExpandedClsIds(new Set());
    setInspectedNode(null);
  }, [tree?.pattern, expandMode]);

  const totalTopBranches =
    expandMode === 'expanded' && tree?.kind === 'or' ? tree.children.length : 1;
  const totalPages =
    expandMode === 'expanded' && tree?.kind === 'or'
      ? Math.max(1, Math.ceil(tree.children.length / BRANCH_PAGE_SIZE))
      : 1;
  const safePage = Math.min(page, totalPages - 1);

  const pagedTree = useMemo<LogicNode | null>(() => {
    if (!tree) return null;
    if (
      expandMode === 'expanded' &&
      tree.kind === 'or' &&
      tree.children.length > BRANCH_PAGE_SIZE
    ) {
      const start = safePage * BRANCH_PAGE_SIZE;
      return {
        ...tree,
        id: `root-or-p${safePage}`,
        children: tree.children.slice(start, start + BRANCH_PAGE_SIZE),
      };
    }
    return tree;
  }, [tree, expandMode, safePage]);

  const hasTestValue = testInput.length > 0 && hasInput && !!tree;

  const trace = useMemo(
    () => (hasTestValue ? traceLogicTreeMatch(tree, testInput, flags) : null),
    [hasTestValue, tree, testInput, flags]
  );

  const showNoMatch = Boolean(trace && !trace.matched);
  const showMatch = Boolean(trace && trace.matched);

  const layout = useMemo<LayoutResult | null>(() => {
    if (!pagedTree) return null;

    if (expandMode === 'expanded') {
      const core = layoutExpandedDNF(
        pagedTree,
        collapsedIds,
        expandedClsIds,
        charStep,
        emptyMatchResults
      );
      const startW = 54;
      const startX = startW + H_GAP;
      const midY = core.inY;

      const boxes: PositionedBox[] = [
        {
          id: 'dnf-start',
          node: pagedTree,
          x: 0,
          y: midY - 13,
          w: startW,
          h: 26,
          midY,
          branchId: null,
          ownerOrId: null,
          kindOverride: 'start',
          displayText: 'START',
        },
      ];
      const edges: LayoutEdge[] = [
        {
          id: 'e-dnf-start',
          d: `M ${startW} ${midY} L ${startX} ${midY}`,
          color: '#6b665a',
          branchId: null,
        },
      ];
      shiftLayout(core, startX, 0, boxes, edges);
      return { w: startX + core.w, h: core.h, inY: midY, outY: core.outY, boxes, edges };
    }

    // Fork-Join Flow wrapped in START -- [graph] -- MATCH / [NO MATCH]
    const core = layoutForkJoinNode(
      pagedTree,
      collapsedIds,
      expandedClsIds,
      charStep,
      null,
      null,
      emptyMatchResults
    );
    const startW = 54;
    const matchW = showNoMatch ? 86 : 58;
    const startX = startW + H_GAP;
    const matchX = startX + core.w + H_GAP;
    const midY = core.inY;

    const boxes: PositionedBox[] = [
      {
        id: 'dag-start',
        node: pagedTree,
        x: 0,
        y: midY - 13,
        w: startW,
        h: 26,
        midY,
        branchId: null,
        ownerOrId: null,
        kindOverride: 'start',
        displayText: 'START',
      },
    ];
    const edges: LayoutEdge[] = [
      {
        id: 'e-dag-start',
        d: `M ${startW} ${midY} L ${startX} ${midY}`,
        color: '#6b665a',
        branchId: null,
      },
    ];

    shiftLayout(core, startX, 0, boxes, edges);

    edges.push({
      id: 'e-dag-end',
      d: `M ${startX + core.w} ${core.outY} L ${matchX} ${core.outY}`,
      color: '#6b665a',
      branchId: null,
    });

    boxes.push({
      id: 'dag-match',
      node: pagedTree,
      x: matchX,
      y: core.outY - 13,
      w: matchW,
      h: 26,
      midY: core.outY,
      branchId: null,
      ownerOrId: null,
      kindOverride: 'match',
      displayText: showNoMatch ? '[NO MATCH]' : 'MATCH',
      isMatched: showMatch,
    });

    return { w: matchX + matchW, h: core.h, inY: midY, outY: core.outY, boxes, edges };
  }, [pagedTree, collapsedIds, expandedClsIds, charStep, expandMode, emptyMatchResults, showNoMatch, showMatch]);

  const padding = 32;
  const svgWidth = layout ? layout.w + padding * 2 : 600;
  const svgHeight = layout ? layout.h + padding * 2 : 240;

  const svgSizeRef = useRef<{ w: number; h: number }>({ w: svgWidth, h: svgHeight });
  svgSizeRef.current = { w: svgWidth, h: svgHeight };

  const getFitZoom = useCallback((): number => {
    const el = containerRef.current;
    if (!el) return MIN_FIT_FLOOR;
    const rect = el.getBoundingClientRect();
    const { w, h } = svgSizeRef.current;
    if (rect.width <= 0 || rect.height <= 0 || w <= 0 || h <= 0) return MIN_FIT_FLOOR;
    const fitW = (rect.width - 36) / w;
    const fitH = (rect.height - 36) / h;
    const rawFit = Math.min(1.05, Math.min(fitW, fitH));
    return Math.min(MAX_ZOOM, Math.max(MIN_FIT_FLOOR, Number(rawFit.toFixed(3))));
  }, []);

  const handleFit = useCallback(() => {
    if (!containerRef.current || !layout) return;
    const rect = containerRef.current.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const nextZoom = getFitZoom();
    setZoom(nextZoom);
    setPan({
      x: Math.max(16, (rect.width - svgWidth * nextZoom) / 2),
      y: Math.max(16, (rect.height - svgHeight * nextZoom) / 2),
    });
  }, [layout, svgWidth, svgHeight, getFitZoom]);

  // Fit only on expression / mode / char-step changes (not when collapsing/expanding!)
  const hasAutoFittedRef = useRef<string>('');
  useEffect(() => {
    if (!layout) return;
    const key = `${tree?.pattern ?? ''}|${expandMode}|${charStep}`;
    if (hasAutoFittedRef.current === key) return;
    hasAutoFittedRef.current = key;
    const raf = requestAnimationFrame(() => handleFit());
    return () => cancelAnimationFrame(raf);
  }, [tree?.pattern, expandMode, charStep, handleFit, layout]);

  // Never allow current zoom to remain smaller than the fit zoom when layout/container changes
  useEffect(() => {
    if (!layout || !containerRef.current) return;
    const minZoom = getFitZoom();
    if (zoomRef.current < minZoom) {
      handleFit();
    }
  }, [layout, svgWidth, svgHeight, getFitZoom, handleFit]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      if (!layout) return;
      const minZoom = getFitZoom();
      if (zoomRef.current < minZoom) {
        handleFit();
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [layout, getFitZoom, handleFit]);

  // Native non-passive scroll zoom centered around cursor position, floored at fit zoom
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const cursorX = e.clientX - rect.left;
      const cursorY = e.clientY - rect.top;

      const minZoom = getFitZoom();
      const prevZoom = zoomRef.current;
      const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      const nextZoom = clampZoom(prevZoom * factor, minZoom);
      if (Math.abs(nextZoom - prevZoom) < 0.0005) return;

      const prevPan = panRef.current;
      const worldX = (cursorX - prevPan.x) / prevZoom;
      const worldY = (cursorY - prevPan.y) / prevZoom;

      setZoom(nextZoom);
      setPan({
        x: cursorX - worldX * nextZoom,
        y: cursorY - worldY * nextZoom,
      });
    };

    el.addEventListener('wheel', handleWheel, { passive: false });
    return () => el.removeEventListener('wheel', handleWheel);
  }, [getFitZoom]);

  const toggleCollapse = useCallback((id: string) => {
    setCollapsedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const toggleClsExpand = useCallback((id: string) => {
    setExpandedClsIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest('button, [data-node-interactive="true"]')) return;
    isPanningRef.current = true;
    panOriginRef.current = {
      x: e.clientX,
      y: e.clientY,
      startPanX: pan.x,
      startPanY: pan.y,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!isPanningRef.current) return;
    setPan({
      x: panOriginRef.current.startPanX + (e.clientX - panOriginRef.current.x),
      y: panOriginRef.current.startPanY + (e.clientY - panOriginRef.current.y),
    });
  };

  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    isPanningRef.current = false;
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore release error
    }
  };

  const hasPartialProgress = Boolean(
    trace &&
      !trace.matched &&
      (trace.matchedNodeIds.size > 0 || trace.partialLiteralChars.size > 0)
  );

  const getEdgeStatus = useCallback(
    (edge: LayoutEdge): 'idle' | 'matched' | 'stop' | 'dim' => {
      if (!trace) return 'idle';
      if (edge.id === 'e-dag-end') {
        return trace.matched ? 'matched' : 'dim';
      }
      if (edge.id === 'e-dag-start' || edge.id === 'e-dnf-start') {
        if (trace.matched || hasPartialProgress) return 'matched';
        if (trace.failure?.failEdgeId === edge.id) return 'stop';
        return 'dim';
      }
      if (trace.failure?.failEdgeId === edge.id) {
        return 'stop';
      }
      if (edge.isLoop) {
        return edge.ownerNodeId && trace.loopedRepeatIds.has(edge.ownerNodeId)
          ? 'matched'
          : 'dim';
      }
      if (edge.id.startsWith('e-char-') && edge.ownerNodeId) {
        if (trace.matchedNodeIds.has(edge.ownerNodeId)) return 'matched';
        const partial = trace.partialLiteralChars.get(edge.ownerNodeId);
        if (partial !== undefined && edge.charIndex !== undefined) {
          if (edge.charIndex < partial) return 'matched';
          if (
            edge.charIndex === partial &&
            trace.failure?.failNodeId === edge.ownerNodeId
          ) {
            return 'stop';
          }
        }
        return 'dim';
      }
      if (edge.originNodeId) {
        if (trace.matchedNodeIds.has(edge.originNodeId)) return 'matched';
        if (trace.failure?.failNodeId === edge.originNodeId) return 'stop';
        return 'dim';
      }
      return trace.matchedEdgeIds.has(edge.id) ? 'matched' : 'dim';
    },
    [trace, hasPartialProgress]
  );

  const getBoxStatus = useCallback(
    (box: PositionedBox): 'idle' | 'matched' | 'stop' | 'frame-stop' | 'dim' => {
      if (!trace) return 'idle';
      if (box.kindOverride === 'start') {
        return trace.matched || hasPartialProgress ? 'matched' : 'stop';
      }
      if (box.kindOverride === 'match') {
        if (trace.matched) return 'matched';
        return box.id === 'dag-match' ? 'stop' : 'dim';
      }
      const failure = trace.failure;
      if (
        box.kindOverride === 'or-frame' ||
        box.kindOverride === 'repeat-frame' ||
        box.kindOverride === 'flag-frame'
      ) {
        if (failure && failure.failNodeId === box.node.id) {
          return 'stop';
        }
        if (trace.matchedNodeIds.has(box.node.id)) return 'matched';
        if (trace.failedFrameIds.has(box.node.id)) return 'frame-stop';
        return 'dim';
      }
      if (box.kindOverride === 'collapsed-or') {
        if (failure && failure.failNodeId === box.node.id) return 'stop';
        if (trace.matchedNodeIds.has(box.node.id)) return 'matched';
        if (trace.failedFrameIds.has(box.node.id)) return 'stop';
        return 'dim';
      }
      if (
        (box.kindOverride === 'char' || box.kindOverride === 'hex') &&
        box.charIndex !== undefined
      ) {
        if (trace.matchedNodeIds.has(box.node.id)) return 'matched';
        const partial = trace.partialLiteralChars.get(box.node.id);
        if (failure && failure.failNodeId === box.node.id && failure.failCharIndex === box.charIndex) {
          return 'stop';
        }
        if (partial !== undefined && box.charIndex < partial) {
          return 'matched';
        }
        return 'dim';
      }
      if (box.kindOverride === 'cls-frame') {
        const lookupId = box.originNodeId ?? box.node.id;
        if (failure && failure.failNodeId === lookupId) {
          return box.originNodeId ? 'frame-stop' : 'stop';
        }
        if (trace.matchedNodeIds.has(lookupId)) return 'matched';
        return 'dim';
      }
      if (box.originNodeId) {
        if (trace.matchedNodeIds.has(box.originNodeId)) return 'matched';
        if (failure && failure.failNodeId === box.originNodeId) return 'frame-stop';
        return 'dim';
      }
      if (failure && failure.failNodeId === box.node.id) {
        return 'stop';
      }
      return trace.matchedNodeIds.has(box.node.id) ? 'matched' : 'dim';
    },
    [trace, hasPartialProgress]
  );

  const stopTooltip = useMemo(() => {
    if (!trace?.failure) return '';
    let got = 'EOF';
    if (trace.failure.gotChar !== null) {
      const code = trace.failure.gotChar.charCodeAt(0);
      if (code <= 0x20 || code === 0x7f) {
        const name = ASCII_CTRL_NAMES[code]?.split(' ')[0] ?? 'CTRL';
        got = `'\\x${code.toString(16).padStart(2, '0')}' (${name})`;
      } else {
        got = `'${trace.failure.gotChar}'`;
      }
    }
    return `Stopped at index ${trace.failure.pos}: got ${got}, expected ${trace.failure.expected}`;
  }, [trace]);

  const formatStopGotChar = (ch: string | null): string => {
    if (ch === null) return 'EOF';
    const code = ch.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) {
      return `'\\x${code.toString(16).padStart(2, '0')}'`;
    }
    return `'${ch}'`;
  };

  return (
    <section
      id="tree"
      aria-labelledby="tree-heading"
      className="border border-[#383838] bg-[#141414] rounded-none shadow-md relative overflow-hidden scroll-mt-20"
    >
      <div className="h-[2px] w-full bg-gradient-to-r from-[#c30800] via-[#c300bb] to-[#bbc300]" />

      {/* Section Header */}
      <div className="px-4 py-2.5 backdrop-blur-sm bg-gradient-to-r from-[#c30800]/10 via-transparent to-transparent border-b border-[#383838] bg-[#141414] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <h2
            id="tree-heading"
            className="font-mono text-xs font-bold uppercase tracking-[0.12em] text-[#f0f0f0] truncate"
          >
            Logic Tree
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {collapsedIds.size > 0 && (
            <button
              type="button"
              onClick={() => setCollapsedIds(new Set())}
              title="Re-expand all collapsed OR branch groups"
              className="px-2.5 py-1 min-h-[28px] rounded-none font-mono text-[10px] font-bold uppercase tracking-wider border border-[#c30800] bg-[#262626] text-[#f0f0f0] hover:border-[#f60a00] cursor-pointer whitespace-nowrap"
            >
              EXPAND ALL ({collapsedIds.size})
            </button>
          )}

          <button
            type="button"
            onClick={() => setCharStep((v) => !v)}
            className={`px-2.5 py-1 min-h-[28px] rounded-none font-mono text-[10px] font-bold uppercase tracking-wider border transition-colors cursor-pointer whitespace-nowrap ${
              charStep
                ? 'bg-[#262626] border-[#c30800] text-[#f0f0f0]'
                : 'bg-[#1a1a1a] border-[#383838] text-[#8c8c8c] hover:text-[#f0f0f0] hover:bg-[#262626]'
            }`}
            title="Expand literal strings into character-by-character state transitions (e.g. G -> E -> T)"
          >
            {charStep ? 'CHAR-STEP: ON' : 'CHAR-STEP: OFF'}
          </button>

          {totalPages > 1 && (
            <div className="flex items-center gap-1 border border-[#383838] bg-[#0d0d0d] px-1 min-h-[28px]">
              <button
                type="button"
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={safePage === 0}
                title="Show previous page of expanded branches"
                className="p-0.5 text-[#8c8c8c] hover:text-[#f0f0f0] disabled:opacity-30 cursor-pointer"
                aria-label="Previous branch page"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="font-mono text-[10px] text-[#f0f0f0] tabular-nums px-1.5 whitespace-nowrap">
                {safePage * BRANCH_PAGE_SIZE + 1}-
                {Math.min((safePage + 1) * BRANCH_PAGE_SIZE, totalTopBranches)} / {totalTopBranches}
              </span>
              <button
                type="button"
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                disabled={safePage >= totalPages - 1}
                title="Show next page of expanded branches"
                className="p-0.5 text-[#8c8c8c] hover:text-[#f0f0f0] disabled:opacity-30 cursor-pointer"
                aria-label="Next branch page"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={handleFit}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 min-h-[28px] rounded-none font-mono text-[10px] font-bold uppercase tracking-wider border border-[#383838] hover:border-[#c30800] bg-[#141414] hover:bg-[#262626] text-[#f0f0f0] transition-colors cursor-pointer whitespace-nowrap"
            title="Fit tree to viewport"
          >
            <Maximize2 className="w-3 h-3" aria-hidden="true" />
            <span>FIT</span>
          </button>
        </div>
      </div>

      {/* Inline Test Value Bar */}
      <div className="px-4 py-2 border-b border-[#383838] bg-[#0d0d0d] flex flex-wrap items-center gap-2.5">
        <label
          htmlFor="tree-test-input"
          title="Enter sample input to trace step-by-step matching across the logic tree"
          className="font-mono text-[10px] font-bold uppercase tracking-widest text-[#8c8c8c] shrink-0"
        >
          TEST
        </label>
        <div className="flex-1 min-w-[200px] flex items-center bg-[#1a1a1a] border border-[#383838] focus-within:border-[#c30800] transition-colors">
          <input
            id="tree-test-input"
            type="text"
            value={testInput}
            onChange={(e) => onTestInputChange(e.target.value)}
            placeholder={testPlaceholder || 'Input test value'}
            title="Test string traced step-by-step through the logic tree; shows where matching stops on mismatch"
            spellCheck={false}
            autoComplete="off"
            aria-label="Test value for logic tree matching"
            className="w-full px-2.5 py-1 min-h-[28px] bg-transparent font-mono text-xs text-[#f0f0f0] placeholder:text-[#737373] focus:outline-none"
          />
          {testInput.length > 0 && (
            <button
              type="button"
              onClick={() => onTestInputChange('')}
              aria-label="Clear test value"
              title="Clear test value"
              className="px-2 h-[28px] flex items-center justify-center text-[#8c8c8c] hover:text-[#f0f0f0] border-l border-[#2e2e2e] hover:bg-[#262626] transition-colors cursor-pointer"
            >
              <X className="w-3 h-3" aria-hidden="true" />
            </button>
          )}
        </div>
        {trace && (
          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] shrink-0 max-w-full">
            {trace.matched && trace.matchSpan ? (
              <>
                <span className="w-1.5 h-1.5 bg-[#bbc300]" aria-hidden="true" />
                <span className="font-bold text-[#bbc300]">[MATCH]</span>
                <span className="text-[#737373] tabular-nums">
                  [{trace.matchSpan.start}:{trace.matchSpan.end}]
                </span>
                {trace.matchSpan.text.length > 0 && (
                  <code className="text-[#bbc300] bg-[#1c1f0a] border border-[#bbc300]/50 px-1.5 py-0.5 max-w-[240px] truncate">
                    {trace.matchSpan.text}
                  </code>
                )}
              </>
            ) : (
              <>
                <span className="w-1.5 h-1.5 bg-[#c3005a]" aria-hidden="true" />
                <span className="font-bold text-[#c3005a]">[NO MATCH]</span>
                {trace.failure && (
                  <>
                    {trace.failure.matchedText.length > 0 && (
                      <code className="text-[#bbc300] bg-[#1c1f0a] border border-[#bbc300]/40 px-1.5 py-0.5 max-w-[180px] truncate">
                        {trace.failure.matchedText}
                      </code>
                    )}
                    <span className="text-[#c3005a] tabular-nums">
                      STOP [{trace.failure.pos}]: {formatStopGotChar(trace.failure.gotChar)}
                    </span>
                    <span className="text-[#8c8c8c] max-w-[180px] truncate">
                      EXP: {trace.failure.expected}
                    </span>
                  </>
                )}
              </>
            )}
            {trace.timedOut && (
              <span className="text-[#c36a00] uppercase">STEP LIMIT</span>
            )}
          </div>
        )}
      </div>

      {/* Interactive SVG Viewport */}
      <div
        ref={containerRef}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        className="tree-canvas-grid relative w-full overflow-hidden select-none cursor-grab active:cursor-grabbing"
        style={{ height: '480px' }}
      >
        {!hasInput ? (
          <div className="h-full flex flex-col items-center justify-center text-center px-6">
            <div className="font-mono text-xs font-bold uppercase tracking-wider text-[#737373]">
              NO EXPRESSION
            </div>
          </div>
        ) : !layout ? null : (
          <div
            style={{
              transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
              transformOrigin: '0 0',
              width: svgWidth,
              height: svgHeight,
              willChange: 'transform',
            }}
          >
            <svg
              width={svgWidth}
              height={svgHeight}
              viewBox={`0 0 ${svgWidth} ${svgHeight}`}
              className="overflow-visible"
              role="img"
              aria-label="Hyperscan fork-join OR logic tree"
            >
              <defs>
                <marker
                  id="loop-arrow-amber"
                  viewBox="0 0 8 8"
                  refX="7"
                  refY="4"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto"
                >
                  <path d="M 0 0 L 8 4 L 0 8 z" fill="#c36a00" />
                </marker>
                <marker
                  id="loop-arrow-match"
                  viewBox="0 0 8 8"
                  refX="7"
                  refY="4"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto"
                >
                  <path d="M 0 0 L 8 4 L 0 8 z" fill="#bbc300" />
                </marker>
                <marker
                  id="loop-arrow-active"
                  viewBox="0 0 8 8"
                  refX="7"
                  refY="4"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto"
                >
                  <path d="M 0 0 L 8 4 L 0 8 z" fill="#f60a00" />
                </marker>
                <marker
                  id="loop-arrow-stop"
                  viewBox="0 0 8 8"
                  refX="7"
                  refY="4"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto"
                >
                  <path d="M 0 0 L 8 4 L 0 8 z" fill="#c3005a" />
                </marker>
              </defs>
              <g transform={`translate(${padding}, ${padding})`}>
                {/* Layer 1: Dotted OR frames, repeat frames, CLS frames & scoped flag frames */}
                {layout.boxes
                  .filter(
                    (b) =>
                      b.kindOverride === 'or-frame' ||
                      b.kindOverride === 'repeat-frame' ||
                      b.kindOverride === 'flag-frame' ||
                      b.kindOverride === 'cls-frame'
                  )
                  .map((box) => {
                    const status = getBoxStatus(box);
                    const isMatched = status === 'matched';
                    const isStop = status === 'stop';
                    const isFrameStop = status === 'frame-stop';
                    const dimmed = status === 'dim';

                    if (box.kindOverride === 'or-frame') {
                      const baseAccent = box.colorOverride ?? '#c30800';
                      const accent = isMatched
                        ? '#bbc300'
                        : isStop || isFrameStop
                        ? '#c3005a'
                        : baseAccent;
                      const markerLabel = box.displayText ?? 'OR';
                      const tagW = Math.max(22, Math.round(markerLabel.length * 7 + 10));
                      const fillTint = isMatched
                        ? 'rgba(187, 195, 0, 0.05)'
                        : isStop || isFrameStop
                        ? 'rgba(195, 0, 90, 0.06)'
                        : baseAccent === '#c300bb'
                        ? 'rgba(195, 0, 187, 0.03)'
                        : 'rgba(195, 8, 0, 0.03)';
                      return (
                        <g
                          key={box.id}
                          transform={`translate(${box.x}, ${box.y})`}
                          opacity={dimmed ? 0.2 : 1}
                          style={{ pointerEvents: 'none' }}
                        >
                          <rect
                            width={box.w}
                            height={box.h}
                            fill={fillTint}
                            stroke={accent}
                            strokeWidth={isMatched || isStop || isFrameStop ? 1.5 : 1.2}
                            strokeDasharray="3 3"
                            style={{ pointerEvents: 'none' }}
                          />
                          <g
                            data-node-interactive="true"
                            className="cursor-pointer"
                            style={{ pointerEvents: 'all' }}
                            onClick={(e) => {
                              e.stopPropagation();
                              if (box.ownerOrId) toggleCollapse(box.ownerOrId);
                              setInspectedNode(box.node);
                            }}
                          >
                            <rect
                              x={0}
                              y={0}
                              width={tagW}
                              height={14}
                              fill="#0d0d0d"
                              stroke={accent}
                              strokeWidth={1}
                            />
                            <text
                              x={tagW / 2}
                              y={10.5}
                              textAnchor="middle"
                              fontFamily="'Fira Code', monospace"
                              fontSize="9.5"
                              fontWeight="700"
                              fill={accent}
                              style={{ pointerEvents: 'none' }}
                            >
                              {markerLabel}
                            </text>
                            <title>
                              {isStop
                                ? `${stopTooltip} · Click to collapse (${box.hiddenCount} branches)`
                                : `${describeOrMarker(markerLabel)} — click to collapse (${box.hiddenCount} branches)`}
                            </title>
                          </g>
                          {isStop && (
                            <g transform={`translate(${tagW}, 0)`} style={{ pointerEvents: 'all' }}>
                              <rect
                                x={0}
                                y={0}
                                width={34}
                                height={14}
                                fill="#c3005a"
                              />
                              <text
                                x={17}
                                y={10.5}
                                textAnchor="middle"
                                fontFamily="'Fira Code', monospace"
                                fontSize="8.5"
                                fontWeight="700"
                                fill="#f3f3f7"
                                style={{ pointerEvents: 'none' }}
                              >
                                STOP
                              </text>
                              <title>{stopTooltip}</title>
                            </g>
                          )}
                        </g>
                      );
                    }

                    if (box.kindOverride === 'cls-frame') {
                      const baseAccent = box.colorOverride ?? '#c300bb';
                      const accent = isMatched
                        ? '#bbc300'
                        : isStop || isFrameStop
                        ? '#c3005a'
                        : baseAccent;
                      const markerLabel = box.displayText ?? 'CLS';
                      const tagW = Math.max(26, Math.round(markerLabel.length * 6.8 + 10));
                      const fillTint = isMatched
                        ? 'rgba(187, 195, 0, 0.05)'
                        : isStop || isFrameStop
                        ? 'rgba(195, 0, 90, 0.06)'
                        : baseAccent === '#c3005a'
                        ? 'rgba(195, 0, 90, 0.04)'
                        : 'rgba(195, 0, 187, 0.04)';
                      const clsPrefix = markerLabel.split(' ')[0];
                      const clsPrefixDesc = describeTagAbbreviation(clsPrefix, box.node);
                      return (
                        <g
                          key={box.id}
                          transform={`translate(${box.x}, ${box.y})`}
                          opacity={dimmed ? 0.2 : 1}
                          style={{ pointerEvents: 'none' }}
                        >
                          <rect
                            width={box.w}
                            height={box.h}
                            fill={fillTint}
                            stroke={accent}
                            strokeWidth={isMatched || isStop || isFrameStop ? 1.5 : 1.2}
                            strokeDasharray="3 3"
                            style={{ pointerEvents: 'none' }}
                          />
                          <g
                            data-node-interactive="true"
                            className="cursor-pointer"
                            style={{ pointerEvents: 'all' }}
                            onClick={(e) => {
                              e.stopPropagation();
                              if (box.expandableClsId) toggleClsExpand(box.expandableClsId);
                              setInspectedNode(box.node);
                            }}
                          >
                            <rect
                              x={0}
                              y={0}
                              width={tagW}
                              height={14}
                              fill="#0d0d0d"
                              stroke={accent}
                              strokeWidth={1}
                            />
                            <text
                              x={tagW / 2}
                              y={10.5}
                              textAnchor="middle"
                              fontFamily="'Fira Code', monospace"
                              fontSize="9"
                              fontWeight="700"
                              fill={accent}
                              style={{ pointerEvents: 'none' }}
                            >
                              {markerLabel}
                            </text>
                            <title>
                              {isStop
                                ? `${stopTooltip} · Click to collapse ${box.node.label}`
                                : `${clsPrefixDesc} — ${box.clsTooltip ?? `Click to collapse ${box.node.label}`}`}
                            </title>
                          </g>
                          {isStop && (
                            <g transform={`translate(${tagW}, 0)`} style={{ pointerEvents: 'all' }}>
                              <rect x={0} y={0} width={34} height={14} fill="#c3005a" />
                              <text
                                x={17}
                                y={10.5}
                                textAnchor="middle"
                                fontFamily="'Fira Code', monospace"
                                fontSize="8.5"
                                fontWeight="700"
                                fill="#f3f3f7"
                                style={{ pointerEvents: 'none' }}
                              >
                                STOP
                              </text>
                              <title>{stopTooltip}</title>
                            </g>
                          )}
                        </g>
                      );
                    }

                    const isFlagFrame = box.kindOverride === 'flag-frame';
                    const frameBase = isFlagFrame ? '#c300bb' : '#c36a00';
                    const frameColor = isMatched
                      ? '#bbc300'
                      : isStop || isFrameStop
                      ? '#c3005a'
                      : frameBase;
                    const markerLabel = box.displayText ?? (isFlagFrame ? 'FLG' : 'REP');
                    const tagW = Math.max(22, Math.round(markerLabel.length * 7 + 10));
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={dimmed ? 0.2 : 1}
                        style={{ pointerEvents: 'none' }}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={
                            isMatched
                              ? 'rgba(187, 195, 0, 0.05)'
                              : isStop || isFrameStop
                              ? 'rgba(195, 0, 90, 0.06)'
                              : isFlagFrame
                              ? 'rgba(195, 0, 187, 0.035)'
                              : 'rgba(195, 106, 0, 0.04)'
                          }
                          stroke={frameColor}
                          strokeWidth={isMatched || isStop || isFrameStop ? 1.5 : 1.25}
                          strokeDasharray="4 3"
                        />
                        <g style={{ pointerEvents: 'all' }}>
                          <rect
                            x={0}
                            y={0}
                            width={tagW}
                            height={14}
                            fill="#0d0d0d"
                            stroke={frameColor}
                            strokeWidth={1}
                          />
                          <text
                            x={tagW / 2}
                            y={10.5}
                            textAnchor="middle"
                            fontFamily="'Fira Code', monospace"
                            fontSize="9.5"
                            fontWeight="700"
                            fill={frameColor}
                            style={{ pointerEvents: 'none' }}
                          >
                            {markerLabel}
                          </text>
                          <title>
                            {isFlagFrame && box.node.inlineFlags
                              ? `FLG (Scoped inline flags): ${describeInlineFlags(box.node.inlineFlags)}`
                              : describeRepeatMarker(markerLabel)}
                          </title>
                        </g>
                        {isStop && (
                          <g transform={`translate(${tagW}, 0)`} style={{ pointerEvents: 'all' }}>
                            <rect x={0} y={0} width={34} height={14} fill="#c3005a" />
                            <text
                              x={17}
                              y={10.5}
                              textAnchor="middle"
                              fontFamily="'Fira Code', monospace"
                              fontSize="8.5"
                              fontWeight="700"
                              fill="#f3f3f7"
                              style={{ pointerEvents: 'none' }}
                            >
                              STOP
                            </text>
                            <title>{stopTooltip}</title>
                          </g>
                        )}
                      </g>
                    );
                  })}

                {/* Layer 2: Orthogonal lines (arrows on unbounded repeat loops only) */}
                {layout.edges.map((edge) => {
                  const status = getEdgeStatus(edge);
                  const isMatched = status === 'matched';
                  const isStop = status === 'stop';
                  const dimmed = status === 'dim';
                  const isTerminal =
                    edge.id === 'e-dag-start' ||
                    edge.id === 'e-dag-end' ||
                    edge.id === 'e-dnf-start';

                  const strokeColor = isMatched
                    ? '#bbc300'
                    : isStop
                    ? '#c3005a'
                    : showNoMatch && isTerminal
                    ? '#383838'
                    : edge.color;
                  const markerEnd = edge.isLoop
                    ? isMatched
                      ? 'url(#loop-arrow-match)'
                      : isStop
                      ? 'url(#loop-arrow-stop)'
                      : 'url(#loop-arrow-amber)'
                    : undefined;

                  return (
                    <path
                      key={edge.id}
                      d={edge.d}
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth={isMatched || isStop ? 2 : edge.isSplit ? 1.5 : 1.25}
                      strokeDasharray={
                        edge.isDotted ? '2 3' : edge.isDashed ? '4 3' : undefined
                      }
                      strokeOpacity={
                        dimmed ? (showNoMatch && isTerminal ? 0.4 : 0.16) : 1
                      }
                      markerEnd={markerEnd}
                      style={{ pointerEvents: 'none' }}
                    />
                  );
                })}

                {/* Layer 3: Sharp Industrial State Nodes */}
                {layout.boxes
                  .filter(
                    (b) =>
                      b.kindOverride !== 'or-frame' &&
                      b.kindOverride !== 'repeat-frame' &&
                      b.kindOverride !== 'flag-frame' &&
                      b.kindOverride !== 'cls-frame'
                  )
                  .map((box) => {
                  const status = getBoxStatus(box);
                  const isMatched = status === 'matched';
                  const isStop = status === 'stop';
                  const isFrameStop = status === 'frame-stop';
                  const dimmed = status === 'dim';

                  const handleNodeClick = () => {
                    if (box.expandableClsId) {
                      toggleClsExpand(box.expandableClsId);
                    }
                    setInspectedNode(box.node);
                  };

                  const renderStopMarker = (boxW: number) =>
                    isStop ? (
                      <g
                        transform={`translate(${Math.round((boxW - 32) / 2)}, -13)`}
                        style={{ pointerEvents: 'none' }}
                      >
                        <rect width={32} height={12} fill="#c3005a" />
                        <text
                          x={16}
                          y={9}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="8"
                          fontWeight="700"
                          fill="#f3f3f7"
                        >
                          STOP
                        </text>
                      </g>
                    ) : null;

                  // START node
                  if (box.kindOverride === 'start') {
                    const startStroke = isStop ? '#c3005a' : '#bbc300';
                    const startText = isStop ? '#c3005a' : '#bbc300';
                    const startFill = isMatched
                      ? '#1c1f0a'
                      : isStop
                      ? '#1f0e15'
                      : '#141414';
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={startFill}
                          stroke={startStroke}
                          strokeWidth={1.5}
                        />
                        <text
                          x={box.w / 2}
                          y={box.h / 2 + 4}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="10"
                          fontWeight="700"
                          fill={startText}
                        >
                          {box.displayText}
                        </text>
                        <title>START: entry point for matching</title>
                      </g>
                    );
                  }

                  // MATCH / [NO MATCH] terminal node
                  if (box.kindOverride === 'match') {
                    const isNoMatchBox = showNoMatch && box.id === 'dag-match';
                    const fillColor = isNoMatchBox
                      ? '#1f0e15'
                      : isMatched
                      ? '#1c1f0a'
                      : '#141414';
                    const strokeColor = isNoMatchBox
                      ? '#c3005a'
                      : isMatched
                      ? '#bbc300'
                      : '#383838';
                    const textColor = isNoMatchBox
                      ? '#c3005a'
                      : isMatched
                      ? '#bbc300'
                      : '#8c8c8c';
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={isNoMatchBox ? 1 : dimmed ? 0.25 : 1}
                        data-node-interactive="true"
                        className="cursor-pointer"
                        onClick={() => setInspectedNode(box.node)}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={fillColor}
                          stroke={strokeColor}
                          strokeWidth={isNoMatchBox || isMatched ? 1.5 : 1}
                        />
                        <text
                          x={box.w / 2}
                          y={box.h / 2 + 4}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="10"
                          fontWeight="700"
                          fill={textColor}
                        >
                          {box.displayText}
                        </text>
                        <title>
                          {isNoMatchBox && stopTooltip
                            ? stopTooltip
                            : isMatched
                            ? 'MATCH: expression matched the test input'
                            : `${box.displayText}: end state (pattern accepted)`}
                        </title>
                      </g>
                    );
                  }

                  // Collapsed OR group placeholder (click to re-expand)
                  if (box.kindOverride === 'collapsed-or') {
                    const accent = isMatched
                      ? '#bbc300'
                      : isStop
                      ? '#c3005a'
                      : box.colorOverride ?? '#c30800';
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={dimmed ? 0.22 : 1}
                        data-node-interactive="true"
                        className="cursor-pointer"
                        onClick={() => {
                          if (box.ownerOrId) toggleCollapse(box.ownerOrId);
                          setInspectedNode(box.node);
                        }}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={isMatched ? '#1c1f0a' : isStop ? '#1f0e15' : '#1a1010'}
                          stroke={accent}
                          strokeWidth={isStop ? 2 : 1.5}
                          strokeDasharray="3 2"
                        />
                        <rect x={0} y={0} width={24} height={box.h} fill="#0d0d0d" stroke={accent} strokeWidth={1} />
                        <text
                          x={12}
                          y={box.h / 2 + 4}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="12"
                          fontWeight="700"
                          fill={accent}
                        >
                          +
                        </text>
                        <text
                          x={32}
                          y={box.h / 2 + 4}
                          fontFamily="'Fira Code', monospace"
                          fontSize="11"
                          fontWeight="600"
                          fill={isStop ? '#c3005a' : '#f0f0f0'}
                        >
                          {box.displayText}
                        </text>
                        {renderStopMarker(box.w)}
                        <title>
                          {isStop
                            ? stopTooltip
                            : `Click to expand (${box.hiddenCount} branches)`}
                        </title>
                      </g>
                    );
                  }

                  // Bypass (SKIP) label on dashed epsilon lane (click to collapse optional group)
                  if (box.kindOverride === 'bypass-label') {
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={dimmed ? 0.2 : 1}
                        data-node-interactive="true"
                        className="cursor-pointer"
                        onClick={handleNodeClick}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={isMatched ? '#1c1f0a' : isStop ? '#1f0e15' : '#0d0d0d'}
                          stroke={isMatched ? '#bbc300' : isStop ? '#c3005a' : '#383838'}
                          strokeWidth={isMatched || isStop ? 1.5 : 1}
                        />
                        <text
                          x={box.w / 2}
                          y={box.h / 2 + 3.5}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="9"
                          fontWeight="700"
                          fill={isMatched ? '#bbc300' : isStop ? '#c3005a' : '#8c8c8c'}
                        >
                          {box.displayText}
                        </text>
                        <title>
                          {isStop
                            ? stopTooltip
                            : 'SKIP (Optional bypass): matches empty string (0 characters)'}
                        </title>
                      </g>
                    );
                  }

                  // Uniform step node for literal chars (G, E, T, _), hex bytes (\x09..\x20), and ranges (0-9, A-Z, a-z)
                  if (box.kindOverride === 'char' || box.kindOverride === 'hex') {
                    const isExpandable = Boolean(box.expandableClsId);
                    const borderColor = isMatched
                      ? '#bbc300'
                      : isStop || isFrameStop
                      ? '#c3005a'
                      : isExpandable
                      ? '#c300bb'
                      : '#383838';
                    const textCenterX = isExpandable ? (box.w - 16) / 2 : box.w / 2;
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={dimmed ? 0.22 : 1}
                        data-node-interactive="true"
                        className="cursor-pointer"
                        onClick={handleNodeClick}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={isMatched ? '#1c1f0a' : isStop || isFrameStop ? '#1f0e15' : '#1a1a1a'}
                          stroke={borderColor}
                          strokeWidth={isStop ? 2 : isMatched || isFrameStop ? 1.5 : 1}
                        />
                        <text
                          x={textCenterX}
                          y={box.h / 2 + 4}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="11.5"
                          fontWeight="600"
                          fill={isMatched ? '#bbc300' : isStop || isFrameStop ? '#c3005a' : '#f0f0f0'}
                        >
                          {box.displayText}
                        </text>
                        {isExpandable && (
                          <>
                            <rect
                              x={box.w - 16}
                              y={0}
                              width={16}
                              height={box.h}
                              fill="#0d0d0d"
                              stroke={borderColor}
                              strokeWidth={1}
                            />
                            <text
                              x={box.w - 8}
                              y={box.h / 2 + 4}
                              textAnchor="middle"
                              fontFamily="'Fira Code', monospace"
                              fontSize="11"
                              fontWeight="700"
                              fill={isMatched ? '#bbc300' : isStop || isFrameStop ? '#c3005a' : '#c300bb'}
                            >
                              +
                            </text>
                          </>
                        )}
                        {renderStopMarker(box.w)}
                        <title>
                          {(() => {
                            const hexDesc = box.displayText
                              ? describeHexEscape(box.displayText)
                              : null;
                            if (isStop) {
                              return hexDesc ? `${stopTooltip} · ${hexDesc}` : stopTooltip;
                            }
                            if (box.clsTooltip) {
                              return hexDesc ? `${hexDesc} · ${box.clsTooltip}` : box.clsTooltip;
                            }
                            if (hexDesc) return hexDesc;
                            if (box.node.quoted) {
                              return `Quoted literal (\\Q...\\E): '${box.displayText}'`;
                            }
                            return `LIT (Literal character): '${box.displayText}'`;
                          })()}
                        </title>
                      </g>
                    );
                  }

                  // Anchor node (^, $, \b, \A, \z)
                  if (box.node.kind === 'anchor') {
                    return (
                      <g
                        key={box.id}
                        transform={`translate(${box.x}, ${box.y})`}
                        opacity={dimmed ? 0.22 : 1}
                        data-node-interactive="true"
                        className="cursor-pointer"
                        onClick={handleNodeClick}
                      >
                        <rect
                          width={box.w}
                          height={box.h}
                          fill={isMatched ? '#1c1f0a' : isStop ? '#1f0e15' : '#181910'}
                          stroke={isStop ? '#c3005a' : '#bbc300'}
                          strokeWidth={isStop ? 2 : 1.5}
                        />
                        <text
                          x={box.w / 2}
                          y={box.h / 2 + 4.5}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="13"
                          fontWeight="700"
                          fill={isStop ? '#c3005a' : '#bbc300'}
                        >
                          {box.displayText}
                        </text>
                        {renderStopMarker(box.w)}
                        <title>{isStop ? stopTooltip : describeAnchor(box.node.label)}</title>
                      </g>
                    );
                  }

                  // Typed token node (CLS, SHD, ANY, REP, EPS, LIT)
                  const meta = getKindMeta(box.node.kind, box.node.origin);
                  const display = box.displayText ?? truncateLabel(box.node.label);
                  const isExpandable = Boolean(box.expandableClsId);
                  const borderColor = isMatched
                    ? '#bbc300'
                    : isStop || isFrameStop
                    ? '#c3005a'
                    : meta.border;

                  return (
                    <g
                      key={box.id}
                      transform={`translate(${box.x}, ${box.y})`}
                      opacity={dimmed ? 0.22 : 1}
                      data-node-interactive="true"
                      className="cursor-pointer"
                      onClick={handleNodeClick}
                    >
                      <rect
                        width={box.w}
                        height={box.h}
                        fill={isMatched ? '#1c1f0a' : isStop || isFrameStop ? '#1f0e15' : meta.bg}
                        stroke={borderColor}
                        strokeWidth={isStop ? 2 : isMatched || isFrameStop ? 1.5 : 1}
                      />
                      <g>
                        <rect
                          x={0}
                          y={0}
                          width={28}
                          height={box.h}
                          fill="#0d0d0d"
                          stroke={isMatched ? '#bbc300' : isStop || isFrameStop ? '#c3005a' : '#2e2e2e'}
                          strokeWidth={1}
                        />
                        <text
                          x={14}
                          y={box.h / 2 + 3.5}
                          textAnchor="middle"
                          fontFamily="'Fira Code', monospace"
                          fontSize="8.5"
                          fontWeight="700"
                          fill={isMatched ? '#bbc300' : isStop || isFrameStop ? '#c3005a' : meta.tagColor}
                          style={{ pointerEvents: 'none' }}
                        >
                          {meta.tag}
                        </text>
                        <title>{describeTagAbbreviation(meta.tag, box.node)}</title>
                      </g>
                      <text
                        x={37}
                        y={box.h / 2 + 4}
                        fontFamily="'Fira Code', monospace"
                        fontSize="11.5"
                        fontWeight="600"
                        fill={
                          isMatched
                            ? '#bbc300'
                            : isStop || isFrameStop
                            ? '#c3005a'
                            : box.node.kind === 'epsilon'
                            ? '#737373'
                            : '#f0f0f0'
                        }
                      >
                        {display}
                      </text>
                      {isExpandable && (
                        <>
                          <rect
                            x={box.w - 16}
                            y={0}
                            width={16}
                            height={box.h}
                            fill="#0d0d0d"
                            stroke={borderColor}
                            strokeWidth={1}
                          />
                          <text
                            x={box.w - 8}
                            y={box.h / 2 + 4}
                            textAnchor="middle"
                            fontFamily="'Fira Code', monospace"
                            fontSize="11"
                            fontWeight="700"
                            fill={isMatched ? '#bbc300' : isStop || isFrameStop ? '#c3005a' : meta.tagColor}
                          >
                            +
                          </text>
                        </>
                      )}
                      {renderStopMarker(box.w)}
                      <title>
                        {(() => {
                          if (isStop) return stopTooltip;
                          if (box.clsTooltip) {
                            const hexDesc = describeHexEscape(box.node.label);
                            return hexDesc ? `${hexDesc} · ${box.clsTooltip}` : box.clsTooltip;
                          }
                          if (box.node.kind === 'flag' && box.node.inlineFlags) {
                            return `FLG (Inline mode flag): ${describeInlineFlags(box.node.inlineFlags)}`;
                          }
                          if (box.node.kind === 'shorthand') {
                            return describeShorthand(box.node.label);
                          }
                          if (box.node.kind === 'dot') {
                            return 'ANY (Dot .): matches any single character (includes \\n and \\r when s / HS_FLAG_DOTALL is enabled)';
                          }
                          if (box.node.kind === 'epsilon') {
                            return 'EPS (Empty / epsilon): matches zero characters';
                          }
                          if (box.node.kind === 'repeat') {
                            return describeRepeatMarker(box.node.label);
                          }
                          if (box.node.kind === 'literal') {
                            const hexDesc = describeHexEscape(box.node.label);
                            if (hexDesc) return hexDesc;
                            if (box.node.quoted) {
                              return `LIT (Quoted literal via \\Q...\\E): ${box.node.label}`;
                            }
                            const embeddedHex = box.node.label.match(/\\x[0-9a-fA-F]{2}/g);
                            if (embeddedHex) {
                              const details = Array.from(new Set<string>(embeddedHex))
                                .map((tok) => describeHexEscape(tok))
                                .filter(Boolean)
                                .join('; ');
                              return `LIT (Literal): ${box.node.label} (${details})`;
                            }
                            return `LIT (Literal): ${box.node.label}`;
                          }
                          return `${describeTagAbbreviation(meta.tag, box.node)}: ${display}`;
                        })()}
                      </title>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>
        )}

        {hasInput && !compliant && (
          <div className="absolute top-3 left-3 px-2.5 py-1 border border-[#c3005a] bg-[#0d0d0d]/95 font-mono text-[10.5px] font-bold uppercase tracking-wider text-[#c3005a]">
            Preview of non-compliant pattern · resolve errors above
          </div>
        )}
      </div>

      {/* Sharp Legend & Inspector */}
      <div className="border-t border-[#383838] bg-[#141414] px-4 py-2 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px] uppercase tracking-wider text-[#8c8c8c]">
          <span
            title="OR: Alternation — parallel branches where any one path may match"
            className="inline-flex items-center gap-1.5"
          >
            <span className="w-2 h-2 bg-[#c30800]" aria-hidden="true" />
            OR
          </span>
          <span
            title="OPT (Optional branch), CLS (Character class), and FLG (Inline mode flag)"
            className="inline-flex items-center gap-1.5"
          >
            <span className="w-2 h-2 bg-[#c300bb]" aria-hidden="true" />
            OPT / CLS
          </span>
          <span
            title="REP (Repeat quantifier) and ANY (wildcard dot .)"
            className="inline-flex items-center gap-1.5"
          >
            <span className="w-2 h-2 bg-[#c36a00]" aria-hidden="true" />
            REP / ANY
          </span>
          <span
            title="POS (Position anchor ^, $, \\A, \\z, \\b) and matched path highlight"
            className="inline-flex items-center gap-1.5"
          >
            <span className="w-2 h-2 bg-[#bbc300]" aria-hidden="true" />
            POS / MATCH
          </span>
          <span
            title="STOP: exact node or character where stepped test matching failed (or negated NOT class)"
            className="inline-flex items-center gap-1.5"
          >
            <span className="w-2 h-2 bg-[#c3005a]" aria-hidden="true" />
            STOP
          </span>
        </div>

        {inspectedNode && (
          <div className="flex items-center gap-2.5 font-mono text-[10px] min-w-0">
            <span className="text-[#8c8c8c] uppercase tracking-wider shrink-0">
              {inspectedNode.kind}
            </span>
            <code className="text-[#f0f0f0] truncate max-w-[260px]">
              {inspectedNode.pattern || '(empty)'}
            </code>
            <CopyButton text={inspectedNode.pattern} label="COPY" />
          </div>
        )}
      </div>
    </section>
  );
};
