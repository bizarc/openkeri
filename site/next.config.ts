import type { NextConfig } from "next";

// The whole site is static: every page is rendered at build time from the MDX
// in content/, the samples in samples/, and the crate's own README.md,
// ROADMAP.md, CONFORMANCE.md and conformance/*.md one directory up. The
// browser steps run the released WebAssembly build from public/openkeri/.
// `next build` writes plain files to out/, which any static host serves.
const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
};

export default nextConfig;
