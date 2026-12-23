// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';

export const ToolFooter: React.FC = () => {
  return (
    <footer
      id="site-footer"
      className="relative z-10 w-full border-t border-[#383838] bg-[#090909] text-[#8c8c8c] font-mono text-xs"
    >
      <div className="footer-wrap">
        <div className="footer-primary-row">
          <div className="footer-identity font-mono">
            <a
              href="https://www.0xconfused.com/"
              target="_blank"
              rel="noopener noreferrer"
              className="footer-handle font-glitch font-normal cursor-pointer bg-transparent border-0 p-0 no-underline"
              title="https://www.0xconfused.com/"
              aria-label="0xCONFUSED - https://www.0xconfused.com/"
            >
              <span>0xCONFUSED</span>
            </a>
            <span aria-hidden="true" className="footer-sep">/</span>
            <span className="footer-name font-mono text-[#f0f0f0]">./regex-tree</span>
            <span aria-hidden="true" className="footer-sep">//</span>
            <span className="footer-role">0xconfused.com</span>
          </div>

          <div className="footer-links font-mono flex items-center gap-2">
            <span
              className="footer-spec hover:text-[#8c8c8c] transition-colors cursor-default"
              title="SPDX-License-Identifier: AGPL-3.0-or-later"
            >
              AGPL-3.0-or-later
            </span>
          </div>
        </div>
      </div>
    </footer>
  );
};
