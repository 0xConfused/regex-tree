// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { SkullLogo } from './SkullLogo';
import { ScrambleBrand } from './ScrambleBrand';

export const ToolHeader: React.FC = () => {
  return (
    <header id="tool-header" className="topbar">
      <div className="topbar-inner">
        <div className="brand text-left whitespace-nowrap shrink-0">
          <a
            href="https://www.0xconfused.com/"
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-3 cursor-pointer text-left whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#c30800]"
            aria-label="0xCONFUSED"
            title="https://www.0xconfused.com/"
          >
            <span className="brand-logo-slot">
              <span className="hero-logo-inner" aria-hidden="true">
                <SkullLogo
                  size={64}
                  className="w-16 h-16 object-contain opacity-100"
                />
                <span
                  className="skull-scanline-layer"
                  style={{
                    WebkitMaskImage: 'url(./skull-logo.png)',
                    maskImage: 'url(./skull-logo.png)',
                    WebkitMaskSize: 'contain',
                    maskSize: 'contain',
                    WebkitMaskRepeat: 'no-repeat',
                    maskRepeat: 'no-repeat',
                    WebkitMaskPosition: 'center',
                    maskPosition: 'center',
                  }}
                />
                <span
                  className="skull-sweep-layer"
                  style={{
                    WebkitMaskImage: 'url(./skull-logo.png)',
                    maskImage: 'url(./skull-logo.png)',
                    WebkitMaskSize: 'contain',
                    maskSize: 'contain',
                    WebkitMaskRepeat: 'no-repeat',
                    maskRepeat: 'no-repeat',
                    WebkitMaskPosition: 'center',
                    maskPosition: 'center',
                  }}
                >
                  <span className="skull-sweep-beam" />
                </span>
              </span>
            </span>

            <span className="brand-text-wrap">
              <span className="brand-title-row">
                <span className="inline-flex items-center shrink-0">
                  <ScrambleBrand
                    as="span"
                    className="brand-glitch-text whitespace-nowrap shrink-0"
                  />
                </span>
              </span>
            </span>
          </a>

          <span className="brand-mod font-mono whitespace-nowrap shrink-0 self-center pt-1 select-none">
            ./regex-tree
          </span>
        </div>
      </div>
    </header>
  );
};
