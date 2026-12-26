import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(extRoot, "..", "..");
const outDir = path.join(extRoot, "pkg");
const wasmPath = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "agentlint_wasm.wasm"
);

console.log("[agentlint-vscode] Building agentlint-wasm (wasm32-unknown-unknown, release)...");
execFileSync(
  "cargo",
  ["build", "-p", "agentlint-wasm", "--target", "wasm32-unknown-unknown", "--release"],
  { cwd: repoRoot, stdio: "inherit" }
);

fs.mkdirSync(outDir, { recursive: true });

console.log("[agentlint-vscode] Generating Node.js wasm-bindgen bindings...");
execFileSync(
  "wasm-bindgen",
  ["--target", "nodejs", "--out-dir", outDir, wasmPath],
  { cwd: repoRoot, stdio: "inherit" }
);

console.log(`[agentlint-vscode] Generated bindings in ${outDir}`);
