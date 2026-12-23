// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useMemo, useState, useCallback } from 'react';
import { ToolHeader } from './components/ToolHeader';
import { RegexInputPanel } from './components/RegexInputPanel';
import { LogicTreeCanvas } from './components/LogicTreeCanvas';
import { ToolFooter } from './components/ToolFooter';
import {
  ExpansionOptions,
  HyperscanFlags,
  analyzeHyperscanRegex,
} from './utils/hyperscanRegex';
const INITIAL_PATTERN = '^(GET|POST|DELETE) /api/v[12]/(auth|token|session)(/refresh)?$';
const INITIAL_SAMPLE = 'POST /api/v2/token/refresh';

const DEFAULT_FLAGS: HyperscanFlags = {
  caseless: false,
  dotall: true,
  multiline: false,
  utf8: false,
  ungreedy: false,
  allowEmpty: false,
  singleMatch: false,
};

const DEFAULT_OPTIONS: ExpansionOptions = {
  expandMode: 'factored',
  expandOptional: true,
  expandBounded: true,
  expandStarToOptional: false,
  deduplicate: true,
  maxBranches: 256,
  maxUnrollRepeat: 8,
};

export default function App() {
  const [pattern, setPattern] = useState<string>(INITIAL_PATTERN);
  const [flags, setFlags] = useState<HyperscanFlags>({ ...DEFAULT_FLAGS });
  const [options, setOptions] = useState<ExpansionOptions>(DEFAULT_OPTIONS);
  const [testInput, setTestInput] = useState<string>('');
  const testPlaceholder = INITIAL_SAMPLE;

  const analysis = useMemo(
    () => analyzeHyperscanRegex(pattern, flags, options),
    [pattern, flags, options]
  );

  const handleToggleFlag = useCallback((key: keyof HyperscanFlags) => {
    setFlags((prev) => ({ ...prev, [key]: !prev[key] }));
  }, []);

  return (
    <div className="relative min-h-screen flex flex-col bg-[#0d0d0d] text-[#f0f0f0]">
      {/* Subtle ambient zenith radial diffusion (<= 6% opacity) */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-[55vh] z-0 zenith-ambient"
      />

      {/* Signature 0xCONFUSED fixed right-side skull watermark at low atmospheric opacity */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 overflow-hidden z-0"
      >
        <div
          className="absolute top-1/2 left-1/2 w-[100vh] h-[100vh] -ml-[50vh] -mt-[50vh]"
          style={{ transform: 'translateX(44vw)' }}
        >
          <div className="hero-logo-inner w-full h-full drop-shadow-[0_0_28px_rgba(195,8,0,0.14)]">
            <img
              src="./10x10kpx.png"
              alt=""
              referrerPolicy="no-referrer"
              className="hero-logo-scanlines w-full h-full object-contain select-none"
              loading="eager"
            />
            <div
              className="skull-sweep-layer opacity-40"
              style={{
                WebkitMaskImage: 'url(./10x10kpx.png)',
                maskImage: 'url(./10x10kpx.png)',
                WebkitMaskSize: 'contain',
                maskSize: 'contain',
                WebkitMaskRepeat: 'no-repeat',
                maskRepeat: 'no-repeat',
                WebkitMaskPosition: 'center',
                maskPosition: 'center',
              }}
            >
              <div className="skull-sweep-beam" />
            </div>
          </div>
        </div>
      </div>

      <ToolHeader />

      <main className="relative z-10 flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 py-8 space-y-8">
        <RegexInputPanel
          pattern={pattern}
          onPatternChange={setPattern}
          flags={flags}
          onToggleFlag={handleToggleFlag}
          options={options}
          onOptionsChange={setOptions}
          analysis={analysis}
        />

        <LogicTreeCanvas
          tree={analysis.tree}
          flags={flags}
          expandMode={options.expandMode}
          compliant={analysis.compliant}
          hasInput={pattern.length > 0}
          testInput={testInput}
          onTestInputChange={setTestInput}
          testPlaceholder={testPlaceholder}
        />
      </main>

      <ToolFooter />
    </div>
  );
}
