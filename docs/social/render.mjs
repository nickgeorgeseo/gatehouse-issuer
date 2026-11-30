// Render explainer.html to explainer.mp4 (1920x1080), explainer.gif (960x540)
// and architecture.png (3200x1800, the diagram on its own); with --page simple,
// simple.html (the 17-second version) to simple.mp4 and simple.gif.
//
//     node docs/social/render.mjs FONT_DIR [OUT_DIR] [--page simple]
//     node docs/social/render.mjs FONT_DIR OUT_DIR --stills 2,9,14    # PNGs at those seconds only
//
// FONT_DIR holds space-grotesk-latin.woff2 and jetbrains-mono-latin.woff2
// (Space Grotesk and JetBrains Mono, both on Google Fonts under the OFL);
// OUT_DIR defaults to this folder. Needs Google Chrome ($CHROME_PATH),
// ffmpeg, and puppeteer-core, found from the current folder or from
// $PUPPETEER_FROM (a package.json whose node_modules has it).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const stillsAt = args.includes("--stills") ? args[args.indexOf("--stills") + 1].split(",").map(Number) : null;
const PAGE = args.includes("--page") ? args[args.indexOf("--page") + 1] : "explainer";
const pos = args.filter((a, i) => !a.startsWith("--") && !["--stills", "--page"].includes(args[i - 1]));
if (!pos[0]) { console.error("usage: node docs/social/render.mjs FONT_DIR [OUT_DIR] [--page simple]"); process.exit(2); }
const FONT_DIR = pos[0];
const OUT = path.resolve(pos[1] ?? here);
const FPS = 30;

const require = createRequire(process.env.PUPPETEER_FROM ?? path.join(process.cwd(), "package.json"));
const puppeteer = require("puppeteer-core");
const CHROME = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

const b64 = f => fs.readFileSync(path.join(FONT_DIR, f)).toString("base64");
const fontCss =
  `@font-face{font-family:'SG';src:url(data:font/woff2;base64,${b64("space-grotesk-latin.woff2")}) format('woff2');font-weight:300 700}` +
  `@font-face{font-family:'JB';src:url(data:font/woff2;base64,${b64("jetbrains-mono-latin.woff2")}) format('woff2');font-weight:400 700}`;

const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ["--hide-scrollbars", "--no-first-run"] });
const page = await browser.newPage();
await page.setViewport({ width: 1600, height: 900, deviceScaleFactor: 1.2 });
await page.goto("file://" + path.join(here, `${PAGE}.html`));
await page.addStyleTag({ content: fontCss });
await page.evaluate(async () => {
  for (const f of ["500 40px SG", "700 40px SG", "400 40px JB", "700 40px JB"]) await document.fonts.load(f);
  await document.fonts.ready;
});
const total = await page.evaluate(() => window.TOTAL);
fs.mkdirSync(OUT, { recursive: true });

if (stillsAt) {
  for (const t of stillsAt) {
    await page.evaluate(t => window.render(t), t);
    await page.screenshot({ path: path.join(OUT, `still-${t}.png`) });
  }
  if (await page.evaluate(() => !!window.renderStatic)) {
    await page.evaluate(() => window.renderStatic());
    await page.screenshot({ path: path.join(OUT, "still-static.png") });
  }
  await browser.close();
  process.exit(0);
}

const frames = path.join(OUT, "frames");
fs.rmSync(frames, { recursive: true, force: true });
fs.mkdirSync(frames);
const n = Math.round(total * FPS);
for (let i = 0; i < n; i++) {
  await page.evaluate(t => window.render(t), i / FPS);
  await page.screenshot({ path: path.join(frames, `${String(i).padStart(4, "0")}.png`), optimizeForSpeed: true });
}

if (await page.evaluate(() => !!window.renderStatic)) {
  await page.setViewport({ width: 1600, height: 900, deviceScaleFactor: 2 });
  await page.evaluate(() => window.renderStatic());
  await page.screenshot({ path: path.join(OUT, "architecture.png") });
}
await browser.close();
console.log(`${n} frames, ${total.toFixed(1)} s`);

const input = ["-v", "error", "-y", "-framerate", String(FPS), "-i", path.join(frames, "%04d.png")];
execFileSync("ffmpeg", [...input, "-c:v", "libx264", "-preset", "slow", "-crf", "18", "-pix_fmt", "yuv420p",
  "-movflags", "+faststart", path.join(OUT, `${PAGE}.mp4`)], { stdio: "inherit" });
execFileSync("ffmpeg", [...input, "-vf",
  "fps=15,scale=960:540:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=full[p];[b][p]paletteuse=dither=none",
  "-loop", "0", path.join(OUT, `${PAGE}.gif`)], { stdio: "inherit" });
fs.rmSync(frames, { recursive: true, force: true });
