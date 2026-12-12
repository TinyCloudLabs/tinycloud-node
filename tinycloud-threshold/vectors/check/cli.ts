// Checks every committed `vectors/v2/` document, or the paths given.
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { FILES, checkDocument } from "./checks.ts";

const here = dirname(fileURLToPath(import.meta.url));
export const V2 = join(here, "..", "v2");

export function load(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
}

export function run(paths: string[]): number {
  let failures = 0;
  for (const path of paths) {
    const name = basename(path);
    try {
      const records = checkDocument(name, load(path), (other) => load(join(dirname(path), other)));
      console.log(`ok   ${name}: ${records} records`);
    } catch (e) {
      failures++;
      console.error(`FAIL ${name}: ${(e as Error).message}`);
    }
  }
  return failures;
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const paths = args.length > 0 ? args : FILES.map((f) => join(V2, f));
  process.exit(run(paths) === 0 ? 0 : 1);
}
