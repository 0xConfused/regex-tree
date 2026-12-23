// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import {
  AlertTriangle,
  XCircle,
} from 'lucide-react';
import {
  ComplianceDiagnostic,
  ExpansionOptions,
  HyperscanAnalysis,
  HyperscanFlags,
  formatFlagsString,
} from '../utils/hyperscanRegex';

interface RegexInputPanelProps {
  pattern: string;
  onPatternChange: (val: string) => void;
  flags: HyperscanFlags;
  onToggleFlag: (key: keyof HyperscanFlags) => void;
  options: ExpansionOptions;
  onOptionsChange: (next: ExpansionOptions) => void;
  analysis: HyperscanAnalysis;
}

const FLAG_DEFS: {
  key: keyof HyperscanFlags;
  short: string;
  constant: string;
  description: string;
}[] = [
  {
    key: 'caseless',
    short: 'i',
    constant: 'HS_FLAG_CASELESS',
    description: 'Case-insensitive matching (equates uppercase and lowercase).',
  },
  {
    key: 'dotall',
    short: 's',
    constant: 'HS_FLAG_DOTALL',
    description: 'Allow "." to match newline characters (\\n and \\r).',
  },
  {
    key: 'multiline',
    short: 'm',
    constant: 'HS_FLAG_MULTILINE',
    description: 'Anchors ^ and $ match at line boundaries in addition to start/end of input.',
  },
  {
    key: 'utf8',
    short: '8',
    constant: 'HS_FLAG_UTF8',
    description: 'Interpret pattern and input as UTF-8 code points (needed for \\p{...} properties).',
  },
  {
    key: 'ungreedy',
    short: 'U',
    constant: 'HS_FLAG_UNGREEDY',
    description: 'Invert default quantifier greediness (make unannotated repeats lazy).',
  },
  {
    key: 'singleMatch',
    short: 'W',
    constant: 'HS_FLAG_SINGLEMATCH',
    description: 'Report at most one match per expression per stream or block scan.',
  },
  {
    key: 'allowEmpty',
    short: 'ALLOWEMPTY',
    constant: 'HS_FLAG_ALLOWEMPTY',
    description: 'Allow expressions that can match zero-length empty strings.',
  },
];

function renderHighlightedPattern(pattern: string, diagnostics: ComplianceDiagnostic[]) {
  const errors = diagnostics.filter((d) => d.severity === 'error');
  if (errors.length === 0 || pattern.length === 0) return null;

  const errorMask = new Array<boolean>(pattern.length).fill(false);
  for (const err of errors) {
    const start = Math.max(0, Math.min(err.start, pattern.length));
    const end = Math.max(start + 1, Math.min(err.end, pattern.length));
    for (let i = start; i < end; i += 1) {
      errorMask[i] = true;
    }
  }

  const segments: { text: string; isError: boolean }[] = [];
  let curErr = errorMask[0];
  let curStart = 0;
  for (let i = 1; i < pattern.length; i += 1) {
    if (errorMask[i] !== curErr) {
      segments.push({ text: pattern.slice(curStart, i), isError: curErr });
      curErr = errorMask[i];
      curStart = i;
    }
  }
  segments.push({ text: pattern.slice(curStart), isError: curErr });

  return (
    <div
      className="px-4 py-2 bg-[#0d0d0d] border-t border-[#2e2e2e] font-mono text-xs overflow-x-auto whitespace-pre"
      aria-label="Error span"
    >
      {segments.map((seg, idx) =>
        seg.isError ? (
          <mark
            key={idx}
            className="bg-[#c3005a]/30 text-[#f0f0f0] border-b-2 border-[#c3005a] font-semibold"
          >
            {seg.text}
          </mark>
        ) : (
          <span key={idx} className="text-[#8c8c8c]">
            {seg.text}
          </span>
        )
      )}
    </div>
  );
}

export const RegexInputPanel: React.FC<RegexInputPanelProps> = ({
  pattern,
  onPatternChange,
  flags,
  onToggleFlag,
  options,
  onOptionsChange,
  analysis,
}) => {

  const activeDiagnostics = analysis.diagnostics.filter(
    (d) => d.severity === 'error' || d.severity === 'warning'
  );
  const flagsStr = formatFlagsString(flags);
  const { summary } = analysis;

  return (
    <section
      id="input"
      aria-label="Parser"
      className="border border-[#383838] bg-[#141414] rounded-none shadow-md relative overflow-hidden scroll-mt-20"
    >
      <div className="p-4 space-y-3">
        {/* Main Regex Input Field + Integrated Collapsible Options Drawer */}
        <div className="border border-[#383838] bg-[#0d0d0d] focus-within:border-[#c30800] transition-colors">
          <div className="flex items-center justify-between gap-3 px-3 py-1.5 border-b border-[#2e2e2e] bg-[#1a1a1a]">
            <label
              htmlFor="regex-input"
              className="font-mono text-[10px] font-bold uppercase tracking-widest text-[#8c8c8c]"
            >
              Expression
            </label>
          </div>

          <div className="flex items-stretch bg-[#0d0d0d]">
            <span
              aria-hidden="true"
              className="flex items-center px-3 font-mono text-xs text-[#737373] border-r border-[#2e2e2e] select-none"
            >
              /
            </span>
            <input
              id="regex-input"
              type="text"
              value={pattern}
              onChange={(e) => onPatternChange(e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              placeholder="^(GET|POST) /api/v[12]/(auth|token)(/refresh)?$"
              className="flex-1 min-w-0 bg-transparent px-3 py-2 font-mono text-xs sm:text-sm text-[#f0f0f0] focus:outline-none"
            />
            <span
              aria-hidden="true"
              className="flex items-center px-3 font-mono text-xs text-[#c300bb] border-l border-[#2e2e2e] select-none whitespace-nowrap"
            >
              /{flagsStr || '-'}
            </span>
          </div>

          {renderHighlightedPattern(pattern, analysis.diagnostics)}

          {/* Parser Options */}
          <div
            id="parser-options-panel"
            role="region"
            aria-label="Parser options"
            className="border-t border-[#383838] bg-[#141414] divide-y divide-[#2e2e2e]"
          >
              {/* Row 1: Flags, Branch Cap */}
              <div className="px-3.5 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
                <div className="lg:col-span-10 space-y-1.5">
                  <div className="font-mono text-[10px] font-bold uppercase tracking-widest text-[#8c8c8c]">
                    Flags
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {FLAG_DEFS.map((f) => {
                      const active = flags[f.key];
                      return (
                        <button
                          key={f.key}
                          type="button"
                          title={`${f.constant}: ${f.description}`}
                          aria-pressed={active}
                          onClick={() => onToggleFlag(f.key)}
                          className={`px-2.5 py-1 min-h-[28px] rounded-none font-mono text-[10px] font-bold uppercase tracking-wider border transition-colors cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#c30800] ${
                            active
                              ? 'bg-[#262626] border-[#c30800] text-[#f0f0f0]'
                              : 'bg-[#1a1a1a] border-[#383838] text-[#8c8c8c] hover:text-[#f0f0f0] hover:bg-[#262626]'
                          }`}
                        >
                          {f.short}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="lg:col-span-2 space-y-1.5">
                  <label
                    htmlFor="branch-cap"
                    title="Maximum number of expanded OR paths generated during analysis"
                    className="block font-mono text-[10px] font-bold uppercase tracking-widest text-[#8c8c8c]"
                  >
                    Branch Cap
                  </label>
                  <select
                    id="branch-cap"
                    title="Maximum number of expanded OR paths generated during analysis"
                    value={options.maxBranches}
                    onChange={(e) =>
                      onOptionsChange({
                        ...options,
                        maxBranches: Number(e.target.value),
                      })
                    }
                    className="w-full min-h-[28px] rounded-none bg-[#1a1a1a] border border-[#383838] text-[#f0f0f0] px-2 py-1 font-mono text-[10px] font-bold tabular-nums cursor-pointer focus:outline-none focus:border-[#c30800]"
                  >
                    <option value={64}>64</option>
                    <option value={128}>128</option>
                    <option value={256}>256</option>
                    <option value={512}>512</option>
                  </select>
                </div>
              </div>
            </div>
        </div>

        {/* Truncation Notice */}
        {summary.truncated && (
          <div className="flex items-start gap-2.5 px-3 py-2 border border-[#c36a00]/60 bg-[#c36a00]/10 font-mono text-[11px] text-[#f0f0f0]">
            <AlertTriangle className="w-3.5 h-3.5 text-[#c36a00] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <span className="font-bold text-[#c36a00]">CAPPED:</span>{' '}
              {summary.theoreticalBranches === 'overflow'
                ? '>1e9'
                : summary.theoreticalBranches.toLocaleString()}{' '}
              paths exceed limit ({options.maxBranches}).
            </div>
          </div>
        )}

        {/* Active Diagnostics (Errors / Warnings) */}
        {activeDiagnostics.length > 0 && (
          <div className="space-y-1.5">
            {activeDiagnostics.map((diag) => {
              const isErr = diag.severity === 'error';
              const borderCol = isErr
                ? 'border-[#c3005a]/70 bg-[#c3005a]/10'
                : 'border-[#c36a00]/70 bg-[#c36a00]/10';
              const textCol = isErr ? 'text-[#c3005a]' : 'text-[#c36a00]';

              return (
                <div
                  key={diag.id}
                  className={`flex items-start gap-2.5 px-3 py-2 border text-[11px] ${borderCol}`}
                >
                  {isErr ? (
                    <XCircle className="w-3.5 h-3.5 text-[#c3005a] shrink-0 mt-0.5" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 text-[#c36a00] shrink-0 mt-0.5" aria-hidden="true" />
                  )}
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <span className={`font-bold uppercase tracking-wider text-[10px] ${textCol}`}>
                        {diag.rule}
                      </span>
                      <span className="text-[#f0f0f0] font-semibold">{diag.title}</span>
                      {isErr && (
                        <span className="text-[#737373] text-[10px] tabular-nums">
                          [{diag.start}:{diag.end}]
                        </span>
                      )}
                    </div>
                    {diag.remediation && (
                      <p className="font-mono text-[10px] text-[#8c8c8c]">
                        {diag.remediation}
                      </p>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
};
