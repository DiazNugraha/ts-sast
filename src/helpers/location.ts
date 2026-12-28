import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const supportHyperlinks =
  Boolean(process.stdout.isTTY) &&
  !process.env.NO_COLOR &&
  process.env.TERM !== "dumb" &&
  process.env.TERM_PROGRAM !== "Apple_Terminal";

export function formatClickableLocation(
  filePath: string,
  line?: number,
  targetRoot?: string,
) {
  const absFile = safeRealPath(path.resolve(filePath));

  const labelRoot = targetRoot ? path.resolve(targetRoot) : undefined;
  const relFile = labelRoot ? path.relative(labelRoot, absFile) : absFile;
  const displayFile =
    relFile && !relFile.startsWith("..") && !path.isAbsolute(relFile)
      ? relFile
      : absFile;

  const suffix = line !== undefined ? `:${line}` : "";

  const label = `${displayFile}${suffix}`;

  if (!supportHyperlinks) {
    return label;
  }

  const uri = pathToFileURL(absFile).href;
  return `\x1b]8;;${uri}\x07${label}\x1b]8;;\x07`;
}

function safeRealPath(p: string): string {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return p;
  }
}
