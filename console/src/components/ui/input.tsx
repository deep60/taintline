import * as React from "react";
import { cn } from "@/lib/utils";

export type InputProps = React.InputHTMLAttributes<HTMLInputElement>;

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        "flex h-8.5 w-full rounded-md border border-subtle bg-chrome px-3 py-1.5 text-xs text-primary placeholder:text-muted focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-steel disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    />
  )
);
Input.displayName = "Input";

export type SelectProps = React.SelectHTMLAttributes<HTMLSelectElement>;

export const Select = React.forwardRef<HTMLSelectElement, SelectProps>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        "flex h-8.5 rounded-md border border-subtle bg-chrome px-2.5 py-1.5 text-xs text-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-steel disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    />
  )
);
Select.displayName = "Select";
