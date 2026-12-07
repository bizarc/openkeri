import { createHighlighter, type Highlighter } from "shiki";

let highlighterPromise: Promise<Highlighter> | null = null;

export function getHighlighter(): Promise<Highlighter> {
  if (!highlighterPromise) {
    highlighterPromise = createHighlighter({
      themes: ["github-light", "github-dark-default"],
      langs: ["bash", "json", "toml", "rust", "javascript", "html"],
    });
  }
  return highlighterPromise;
}

export const SHIKI_OPTIONS = {
  themes: { light: "github-light", dark: "github-dark-default" },
  defaultColor: false as const,
  cssVariablePrefix: "--shiki-",
};

/** Dual-theme HTML: both palettes ride along as CSS variables and `globals.css` picks one. */
export async function highlight(code: string, lang: string): Promise<string> {
  const highlighter = await getHighlighter();
  const language = highlighter.getLoadedLanguages().includes(lang) ? lang : "text";
  return highlighter.codeToHtml(code.trimEnd(), { lang: language, ...SHIKI_OPTIONS });
}
