import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded px-2 py-0.5 font-mono text-[11px] font-medium tracking-tight border",
  {
    variants: {
      variant: {
        neutral: "border-strong bg-elevated text-secondary",
        outline: "border-subtle bg-transparent text-secondary",
        critical: "border-critical/35 bg-critical/12 text-critical-soft",
        high: "border-warning/35 bg-warning/12 text-warning-soft",
        medium: "border-steel/35 bg-steel/12 text-steel-soft",
        low: "border-strong bg-elevated text-secondary",
        clean: "border-clean/35 bg-clean/12 text-clean-soft",
        mock: "border-warning/30 bg-warning/10 text-warning-soft",
      },
    },
    defaultVariants: {
      variant: "neutral",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}
