import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

function stripModuleBoilerplate(code) {
  return code
    .replace(/^import\s+.*?from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/^export\s+\{[^}]*\};?\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/gm, "");
}

const files = [
  "src/yaml-parser.js",
  "src/rules.js",
  "src/analyzer.js",
  "worker/handler.js",
];

const banner = `// Auto-generated single-file Cloudflare Worker bundle from src/ + worker/handler.js\n// Run: node scripts/build-worker.js\n\n`;
const body = files
  .map((f) => {
    const raw = fs.readFileSync(path.join(root, f), "utf8");
    return `// === ${f} ===\n${stripModuleBoilerplate(raw).trim()}\n`;
  })
  .join("\n");

const outPath = path.join(root, "worker/index.js");
fs.writeFileSync(outPath, banner + body, "utf8");
console.log(`Built ${outPath} (${(banner.length + body.length)} bytes)`);
