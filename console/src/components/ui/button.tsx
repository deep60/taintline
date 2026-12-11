import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-steel/60 disabled:pointer-events-none disabled:opacity-40 cursor-pointer",
  {
    variants: {
      variant: {
        primary: "bg-critical text-surface hover:bg-[#a9360a] font-semibold shadow-sm",
        secondary:
          "bg-elevated text-primary border border-strong hover:bg-surface hover:border-strong",
        ghost: "text-secondary hover:bg-elevated hover:text-primary",
        destructive:
          "bg-critical/15 text-critical-soft border border-critical/35 hover:bg-critical/25",
        outline:
          "border border-subtle bg-transparent text-secondary hover:bg-elevated hover:text-primary",
      },
      size: {
        sm: "h-8 px-3 text-xs",
        md: "h-8.5 px-3.5 text-xs",
        lg: "h-10 px-4 text-sm",
        icon: "h-8 w-8 p-0",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "md",
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  )
);
Button.displayName = "Button";
