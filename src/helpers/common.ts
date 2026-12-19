import { BinaryExpression, Node, SyntaxKind, ts } from "ts-morph";

export const getLiteralStringValue = (node: Node): string | null => {
  if (
    Node.isStringLiteral(node) ||
    Node.isNoSubstitutionTemplateLiteral(node)
  ) {
    return node.getLiteralValue();
  }

  return null;
};

export const getElementAccessKeyName = (node: Node): string | null => {
  if (!Node.isElementAccessExpression(node)) {
    return null;
  }

  const arg = node.getArgumentExpression();
  if (!arg) {
    return null;
  }

  const unwrapped = unwrapParens(arg);

  if (
    Node.isStringLiteral(unwrapped) ||
    Node.isNoSubstitutionTemplateLiteral(unwrapped)
  ) {
    return unwrapped.getLiteralValue();
  }

  return null;
};

export const unwrapParens = (node: Node): Node => {
  let current = node;
  while (true) {
    const paren = current.asKind(SyntaxKind.ParenthesizedExpression);
    if (!paren) return current;
    current = paren.getExpression();
  }
};

export function collectOrBranches(expr: Node): BinaryExpression[] {
  const current = unwrapParens(expr);

  if (
    Node.isBinaryExpression(current) &&
    (current.getOperatorToken().getKind() === SyntaxKind.BarBarToken ||
      current.getOperatorToken().getKind() ===
        SyntaxKind.AmpersandAmpersandToken)
  ) {
    return [
      ...collectOrBranches(current.getLeft()),
      ...collectOrBranches(current.getRight()),
    ];
  }

  return Node.isBinaryExpression(current) ? [current] : [];
}

export function inspectEqualityChain(expressionNode: Node): BinaryExpression[] {
  const branches = collectOrBranches(expressionNode);

  const results: BinaryExpression[] = [];

  for (const branch of branches) {
    const opKind = branch.getOperatorToken().getKind();
    if (
      opKind === SyntaxKind.EqualsEqualsToken ||
      opKind === SyntaxKind.EqualsEqualsEqualsToken
    ) {
      results.push(branch);
    }
  }

  return results;
}
