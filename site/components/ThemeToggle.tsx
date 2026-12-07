"use client";

import { Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";

export function ThemeToggle() {
  const { resolvedTheme, setTheme } = useTheme();
  return (
    <button
      type="button"
      aria-label="Switch between the light and dark theme"
      onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}
      className="inline-flex h-8 w-8 items-center justify-center rounded-md text-secondary transition-colors hover:bg-surface-sunken hover:text-primary"
    >
      <Sun className="hidden h-4 w-4 [[data-theme=dark]_&]:block" aria-hidden />
      <Moon className="h-4 w-4 [[data-theme=dark]_&]:hidden" aria-hidden />
    </button>
  );
}
