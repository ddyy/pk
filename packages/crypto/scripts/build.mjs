import { build } from "esbuild";
import { mkdir, copyFile, rm } from "node:fs/promises";

const dist = new URL("../dist/", import.meta.url);
await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

const common = {
  entryPoints: [new URL("../src/index.js", import.meta.url).pathname],
  bundle: true,
  sourcemap: true,
  legalComments: "linked",
  packages: "external",
  target: ["es2020"],
};

await Promise.all([
  build({ ...common, format: "esm", platform: "browser", outfile: new URL("../dist/index.js", import.meta.url).pathname }),
  build({ ...common, format: "cjs", platform: "node", outfile: new URL("../dist/index.cjs", import.meta.url).pathname }),
  copyFile(new URL("../src/index.d.ts", import.meta.url), new URL("../dist/index.d.ts", import.meta.url)),
  copyFile(new URL("../../../spec/SPEC-FILE.md", import.meta.url), new URL("../dist/SPEC-FILE.md", import.meta.url)),
]);

await build({
  entryPoints: [new URL("../test/mobile/runner.js", import.meta.url).pathname],
  bundle: true,
  format: "esm",
  legalComments: "linked",
  platform: "browser",
  target: ["es2020"],
  outfile: new URL("../test/mobile/runner.bundle.js", import.meta.url).pathname,
});
