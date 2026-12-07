/**
 * The released WebAssembly build of openkeri, loaded once per page from
 * /openkeri/, where scripts/fetch-openkeri.mjs put it after it checked the
 * archive against the release's SHA256SUMS.txt. It exports one function.
 */
export type Call = (operation: string, args: string) => string;

let loading: Promise<Call> | null = null;

export function loadOpenkeri(): Promise<Call> {
  if (!loading) {
    loading = (async () => {
      // The module is a static file of the site, not a part of the bundle.
      const url = "/openkeri/openkeri.js";
      const wasm = await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ url);
      await wasm.default({ module_or_path: "/openkeri/openkeri_bg.wasm" });
      return wasm.call as Call;
    })();
    loading.catch(() => {
      loading = null;
    });
  }
  return loading;
}
