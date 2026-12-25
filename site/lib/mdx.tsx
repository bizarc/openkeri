import { compileMDX } from "next-mdx-remote/rsc";
import rehypeShikiFromHighlighter from "@shikijs/rehype/core";
import rehypeSlug from "rehype-slug";
import remarkGfm from "remark-gfm";

import { mdxComponents } from "@/components/docs/mdx-components";
import { Run } from "@/components/run/Run";
import { Sample } from "@/components/docs/Sample";
import { Session } from "@/components/docs/Session";
import { Note } from "@/components/docs/Note";
import { File, Install } from "@/components/docs/File";
import { SHIKI_OPTIONS, getHighlighter } from "@/lib/shiki";
import { OPENKERI_VERSION } from "@/scripts/openkeri-version.mjs";

/** The release whose WebAssembly build the pages run, for a sentence that says what that build does. */
const Release = () => OPENKERI_VERSION;

/**
 * Renders a page's source. `mdx` is a page of this site, which may embed
 * <Sample/> and <Run/>. `md` is a file of the repository (the roadmap, a
 * conformance table), rendered as plain Markdown exactly as it stands.
 */
export async function render(source: string, format: "mdx" | "md") {
  const highlighter = await getHighlighter();
  const { content } = await compileMDX({
    source,
    components: { ...mdxComponents, Sample, Session, Run, Note, File, Install, Release },
    options: {
      mdxOptions: {
        format,
        remarkPlugins: [remarkGfm],
        rehypePlugins: [
          rehypeSlug,
          [rehypeShikiFromHighlighter, highlighter, { ...SHIKI_OPTIONS, fallbackLanguage: "text" }],
        ],
      },
    },
  });
  return content;
}
