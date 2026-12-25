import { build } from "esbuild";
import { readFile, writeFile } from "node:fs/promises";
await build({
  entryPoints: { app: "src/console.js", tools: "src/shell.js" },
  outdir: ".",
  bundle: true,
  minify: true,
  supported: { "template-literal": false },
  legalComments: "inline",
  target: "es2020",
  loader: { ".jpg": "dataurl", ".wav": "dataurl" },
});
const notices = await Promise.all(
  ["three", "motion", "framer-motion", "motion-dom", "motion-utils"].map(async (pkg) => {
    const base = "node_modules/" + pkg + "/";
    const license = await readFile(base + "LICENSE", "utf8").catch(() =>
      readFile(base + "LICENSE.md", "utf8"),
    );
    return pkg + "\n" + license;
  }),
);
await writeFile("THIRD_PARTY.txt", notices.join("\n\n") + "\n\nMoon texture: Solar System Scope, https://www.solarsystemscope.com/textures/ (CC BY 4.0 https://creativecommons.org/licenses/by/4.0/). Recolored and lit in the globe shader.\n");
await writeFile(
  "styles.css",
  (
    await Promise.all(
      ["base", "experience", "studio", "glass", "assets"].map((key) => readFile("src/" + key + ".css", "utf8")),
    )
  )
    .join("\n")
    .trimEnd() + "\n",
);
