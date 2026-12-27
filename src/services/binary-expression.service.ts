import { BinaryExpression, Node, SyntaxKind } from "ts-morph";
import { getElementAccessKeyName, getLiteralStringValue } from "../helpers";
import {
  checkCWE798HardcodedCredential,
  isSensitiveVariableName,
} from "../rules";

export class BinaryExpressionService {
  constructor() {}

  analyze(node: BinaryExpression): IVulnerability[] {
    const vulns: IVulnerability[] = [];
    const right = node.getRight();

    // Check for EqualsToken operator
    if (node.getOperatorToken().getKind() === SyntaxKind.EqualsToken) {
      if (checkCWE798HardcodedCredential(right.getText())) {
        const res = this.checkCWE798HardcodedCredential(node);
        if (res) vulns.push(res);
      }
    }

    // Check for EqualsEqualsToken / EqualsEqualsEqualsToken operator
    if (
      node.getOperatorToken().getKind() ===
        SyntaxKind.EqualsEqualsEqualsToken ||
      node.getOperatorToken().getKind() === SyntaxKind.EqualsEqualsToken
    ) {
      if (checkCWE798HardcodedCredential(right.getText())) {
        const res = this.checkCWE798HardcodedCredential(node);
        if (res) vulns.push(res);
      }
    }

    return vulns;
  }

  private checkCWE798HardcodedCredential(
    node: BinaryExpression,
  ): IVulnerability | null {
    const left = node.getLeft();
    const right = node.getRight();

    const literalValue = getLiteralStringValue(right);
    if (literalValue === null) return null;

    let targetName: string | null = null;
    if (Node.isIdentifier(left)) {
      targetName = left.getText();
    } else if (Node.isPropertyAccessExpression(left)) {
      targetName = left.getName();
    } else if (Node.isElementAccessExpression(left)) {
      targetName = getElementAccessKeyName(left);
    }

    if (targetName && isSensitiveVariableName(targetName)) {
      return {
        file: node.getSourceFile().getFilePath(),
        ruleId: "cwe-798-hardcoded-credential",
        cwe: "CWE-798",
        message: `Potential hardcoded credential assigned to '${targetName}'`,
        line: node.getStartLineNumber(),
        severity: "MEDIUM",
      };
    }

    return null;
  }
}
