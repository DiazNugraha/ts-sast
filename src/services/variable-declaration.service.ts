import { Node, VariableDeclaration } from "ts-morph";
import {
  checkCWE798HardcodedCredential,
  checkCWE89SqlInjectionInputs,
  checkCWE89SqlInjectionText,
  hasEmbeddedCredentialsInUri,
  isSensitiveVariableName,
} from "../rules";
import { getLiteralStringValue } from "../helpers";

export class VariableDeclarationService {
  constructor() {}

  analyze(node: VariableDeclaration): IVulnerability[] {
    const initializer = node.getInitializer()?.getText() ?? "";

    const vulns: IVulnerability[] = [];

    if (checkCWE89SqlInjectionText(initializer)) {
      const res = this.checkCWE89SqlInjection(node);
      if (res) vulns.push(res);
    }

    if (checkCWE798HardcodedCredential(initializer)) {
      const res = this.checkCWE798HardcodedCredential(node);
      if (res) vulns.push(res);
    }

    return vulns;
  }

  private checkCWE89SqlInjection(
    node: VariableDeclaration,
  ): IVulnerability | null {
    const initializer = node.getInitializer();

    if (!initializer) return null;

    if (Node.isTemplateExpression(initializer)) {
      const spans = initializer.getTemplateSpans();

      const taintedSpan = checkCWE89SqlInjectionInputs(spans);
      if (taintedSpan) {
        return {
          file: node.getSourceFile().getFilePath(),
          ruleId: "javascript-lang-sqli-taint",
          cwe: "CWE-89",
          message: `Potential SQL Injection detected. Untrusted input flows into execution sink '${taintedSpan}'.`,
          line: node.getStartLineNumber(),
          severity: "MEDIUM",
        };
      }
    }

    return null;
  }

  private checkCWE798HardcodedCredential(
    node: VariableDeclaration,
  ): IVulnerability | null {
    const name = node.getName();

    const initializer = node.getInitializer();
    if (!initializer) return null;

    if (Node.isStringLiteral(initializer)) {
      const literalValue = getLiteralStringValue(initializer);
      if (literalValue !== null && isSensitiveVariableName(name)) {
        return {
          file: node.getSourceFile().getFilePath(),
          ruleId: "cwe-798-hardcoded-credential",
          cwe: "CWE-798",
          message: `Potential hardcoded credential assigned to '${name}'. Load secrets from environment variables or a secret manager instead.`,
          line: node.getStartLineNumber(),
          severity: "LOW",
        };
      }

      if (literalValue !== null && hasEmbeddedCredentialsInUri(literalValue)) {
        return {
          file: node.getSourceFile().getFilePath(),
          ruleId: "cwe-798-hardcoded-credential",
          cwe: "CWE-798",
          message: `Potential Embedded credentials in connection string assigned to '${name}'`,
          line: node.getStartLineNumber(),
          severity: "LOW",
        };
      }
    }

    if (Node.isObjectLiteralExpression(initializer)) {
      const taintedVars: string[] = [];
      for (const prop of initializer.getProperties()) {
        if (!Node.isPropertyAssignment(prop)) continue;

        const init = prop.getInitializer();
        if (!init) continue;

        const rawName = prop.getName();
        const cleanName = rawName.replace(/^['"]|['"]$/g, "");

        if (isSensitiveVariableName(cleanName) && Node.isStringLiteral(init)) {
          taintedVars.push(cleanName);
        }
      }

      if (taintedVars.length > 0) {
        return {
          file: node.getSourceFile().getFilePath(),
          ruleId: "cwe-798-hardcoded-credential",
          cwe: "CWE-798",
          message: `Potential hardcoded credentials in object '${name}' for properties: ${taintedVars.map((tv) => `'${tv}'`).join(",")}`,
          line: node.getStartLineNumber(),
          severity: "MEDIUM",
        };
      }
    }

    return null;
  }
}
