import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { basename, join, relative } from "node:path";

// Match Codex's codex-plugin-bundle-v1 fingerprint. Codex stores this value as
// trusted_content_hash when a plugin's hooks are approved. Comparing it here is
// what distinguishes a current approval from a stale record left by an older
// plugin version.
export function pluginContentHash(root) {
  const hash = createHash("sha256");
  hash.update("codex-plugin-bundle-v1");
  const pending = [root];
  while (pending.length) {
    const path = pending.pop();
    const relativePath = relative(root, path);
    const base = basename(path);
    if (base === "__pycache__" || base === ".venv" || base.endsWith(".pyc") || base.endsWith(".egg-info")) {
      continue;
    }
    const name = Buffer.from(relativePath, "utf8");
    const nameLength = Buffer.alloc(8);
    nameLength.writeBigUInt64LE(BigInt(name.length));
    hash.update(nameLength);
    hash.update(name);
    const stat = lstatSync(path);
    if (stat.isDirectory()) {
      hash.update("directory");
      const entries = readdirSync(path).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
      for (let i = entries.length - 1; i >= 0; i -= 1) pending.push(join(path, entries[i]));
    } else if (stat.isFile()) {
      hash.update("file");
      const bytes = readFileSync(path);
      const contentLength = Buffer.alloc(8);
      contentLength.writeBigUInt64LE(BigInt(bytes.length));
      hash.update(contentLength);
      hash.update(bytes);
    } else {
      throw new Error(`unsupported plugin entry type: ${path}`);
    }
  }
  return `sha256:${hash.digest("hex")}`;
}
