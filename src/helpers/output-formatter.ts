import { formatClickableLocation } from "./location";

const useColor =
  process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== "dumb";

const paint = (code: string, text: string) => {
  return useColor ? `\x1b[${code}m${text}\x1b[0m` : text;
};

export const style = {
  bold: (s: string) => paint("1", s),
  dim: (s: string) => paint("2", s),
  red: (s: string) => paint("31", s),
  yellow: (s: string) => paint("33", s),
  cyan: (s: string) => paint("36", s),
  gray: (s: string) => paint("90", s),
  badgeRed: (s: string) => paint("41;97;1", ` ${s} `),
};

export const cweColor: Record<string, (s: string) => string> = {
  "CWE-78": style.red,
  "CWE-89": style.red,
  "CWE-95": style.red,
  "CWE-22": style.yellow,
  "CWE-328": style.yellow,
  "CWE-798": style.yellow,
};

export const formatText = (vuln: IVulnerability): string => {
  const cweTag =
    vuln.severity === "HIGH"
      ? style.badgeRed(vuln.cwe)
      : vuln.severity === "MEDIUM"
        ? style.red(style.bold(`[${vuln.cwe}]`))
        : style.yellow(style.bold(`[${vuln.cwe}]`));

  const location = formatClickableLocation(vuln.file, vuln.line);

  return [
    `${cweTag} ${style.bold(vuln.ruleId)}`,
    `  ${style.dim("File:")} ${style.cyan(location)}`,
    `  ${style.dim("Msg :")} ${vuln.message}`,
  ].join("\n");
};
