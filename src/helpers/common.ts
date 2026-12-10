import { Node, SyntaxKind } from "ts-morph";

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
