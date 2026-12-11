"use client";

import { useState } from "react";
import { HelpCircle } from "lucide-react";

interface TechTooltipProps {
  term: string;
  definition: string;
}

export function TechTooltip({ term, definition }: TechTooltipProps) {
  const [open, setOpen] = useState(false);

  return (
    <span
      className="relative inline-flex items-center gap-1 align-middle"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <span className="border-b border-dotted border-strong">{term}</span>
      <button
        type="button"
        aria-label={`Explain ${term}`}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((v) => !v)}
        className="inline-flex text-muted hover:text-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-steel rounded-full"
      >
        <HelpCircle className="h-3 w-3" />
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute bottom-full left-1/2 z-40 mb-2 w-60 -translate-x-1/2 rounded-md border border-strong bg-chrome px-3 py-2 text-left font-sans text-[11px] font-normal normal-case leading-relaxed tracking-normal text-primary shadow-xl"
        >
          {definition}
        </span>
      )}
    </span>
  );
}
