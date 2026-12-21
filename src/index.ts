import { Project, SourceFile } from "ts-morph";
import path from "path";
import { EngineService } from "./services";
import fs from "node:fs";

const DEFAULT_IGNORE = [
  "**/node_modules/**",
  "**/dist/**",
  "**/build/**",
  "**/.git/**",
  "**/*.d.ts",
];

async function main(): Promise<void> {
  const args = process.argv.slice(2);

  const rawTarget = args.find((arg) => !arg.startsWith("-"));

  if (!rawTarget) {
    console.error("Usage: npm run start -- <target-path>");
    process.exitCode = 0;
    return;
  }

  const absTarget = path.resolve(rawTarget);

  if (!fs.existsSync(absTarget)) {
    console.error(`Target path does not exist: ${absTarget}`);
    process.exitCode = 0;
    return;
  }

  const project = createTargetProject(absTarget);
  const targetFiles = getTargetFiles(project, absTarget);

  if (targetFiles.length === 0) {
    console.warn(
      `No TypeScript/JavaScript source files found under: ${absTarget}`,
    );
    process.exitCode = 0;
    return;
  }

  const engine = new EngineService();
  engine.scanFiles(targetFiles);
}

function createTargetProject(absTarget: string): Project {
  const targetTsConfig = path.join(absTarget, "tsconfig.json");
  const hasConfig = fs.existsSync(targetTsConfig);

  const project = new Project({
    ...(hasConfig ? { tsConfigFilePath: targetTsConfig } : {}),
    skipAddingFilesFromTsConfig: true,
    compilerOptions: {
      allowJs: true,
    },
  });

  const isFile = fs.statSync(absTarget).isFile();

  if (isFile) {
    project.addSourceFileAtPath(absTarget);
    return project;
  }

  project.addSourceFilesAtPaths([
    path.join(absTarget, "**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"),
    ...DEFAULT_IGNORE.map((ign) => `!${path.join(absTarget, ign)}`),
  ]);

  return project;
}

function getTargetFiles(project: Project, absTarget: string): SourceFile[] {
  const normalizedRoot = path.resolve(absTarget);

  return project.getSourceFiles().filter((sourceFile) => {
    const filePath = path.resolve(sourceFile.getFilePath());
    const relative = path.relative(normalizedRoot, filePath);
    return (
      relative === "" ||
      (!relative.startsWith("..") && !path.isAbsolute(relative))
    );
  });
}

main().catch((err: unknown) => {
  console.error("Scan failed: ", err);
  process.exitCode = 2;
});
