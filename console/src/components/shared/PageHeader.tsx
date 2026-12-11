import React from "react";

interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: PageHeaderProps) {
  return (
    <div className="mb-7 flex flex-col justify-between gap-5 border-b border-subtle pb-6 sm:flex-row sm:items-end">
      <div>
        {eyebrow && (
          <div className="font-mono text-xs font-medium uppercase tracking-[0.1em] text-steel">
            {eyebrow}
          </div>
        )}
        <h1 className="mt-1 text-3xl font-medium leading-tight tracking-[-0.025em] text-primary sm:text-4xl">
          {title}
        </h1>
        {description && (
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-secondary">
            {description}
          </p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      )}
    </div>
  );
}
