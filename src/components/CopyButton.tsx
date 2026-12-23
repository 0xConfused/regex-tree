// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useState, useCallback, useEffect, useRef } from 'react';
import { Copy, Check } from 'lucide-react';

interface CopyButtonProps {
  text: string;
  label?: string;
  title?: string;
  className?: string;
  disabled?: boolean;
  onCopied?: () => void;
}

export const CopyButton: React.FC<CopyButtonProps> = ({
  text,
  label = 'COPY',
  title,
  className = '',
  disabled = false,
  onCopied,
}) => {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handleCopy = useCallback(async () => {
    if (disabled) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        document.execCommand('copy');
      } catch {
        // Ignore fallback error
      }
      document.body.removeChild(textarea);
    }
    setCopied(true);
    onCopied?.();
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setCopied(false), 1600);
  }, [text, disabled, onCopied]);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  return (
    <button
      type="button"
      onClick={handleCopy}
      disabled={disabled}
      title={title ?? (copied ? 'Copied to clipboard' : `Copy ${label}`)}
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 min-h-[30px] rounded-none font-mono text-[11px] font-bold tracking-wider uppercase border bg-[#141414] hover:bg-[#262626] transition-colors cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#c30800] ${
        copied
          ? 'border-[#bbc300] text-[#bbc300]'
          : 'border-[#383838] hover:border-[#c30800] text-[#f0f0f0]'
      } ${className}`}
      aria-label={copied ? 'Copied to clipboard' : `Copy ${label}`}
    >
      {copied ? (
        <Check className="w-3 h-3 shrink-0" aria-hidden="true" />
      ) : (
        <Copy className="w-3 h-3 shrink-0" aria-hidden="true" />
      )}
      <span>{copied ? 'COPIED' : label}</span>
    </button>
  );
};
