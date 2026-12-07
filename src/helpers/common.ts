import { Node } from "ts-morph";

export const getLiteralStringValue = (node: Node): string | null => {
  if (
    Node.isStringLiteral(node) ||
    Node.isNoSubstitutionTemplateLiteral(node)
  ) {
    return node.getLiteralValue();
  }

  return null;
};
