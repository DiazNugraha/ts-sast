import {
  BinaryExpression,
  CallExpression,
  ExpressionStatement,
  FunctionDeclaration,
  IfStatement,
  NewExpression,
  Node,
  ReturnStatement,
  SourceFile,
  SyntaxKind,
  ts,
  VariableDeclaration,
  VariableStatement,
} from "ts-morph";
import {
  BinaryExpressionService,
  CallExpressionService,
  VariableDeclarationService,
} from "../services";
import { NewExpressionService } from "../services/new-expression.service";
import { inspectEqualityChain } from "../helpers";

export class EngineService {
  constructor() {}

  private readonly callExpressionService: CallExpressionService =
    new CallExpressionService();
  private readonly newExpressionService: NewExpressionService =
    new NewExpressionService();
  private readonly variableDeclarationService: VariableDeclarationService =
    new VariableDeclarationService();
  private readonly binaryExpressionService: BinaryExpressionService =
    new BinaryExpressionService();

  analyze(sourceFile: SourceFile): IVulnerability[] {
    const vulns: IVulnerability[] = [];

    sourceFile.getStatements().map((node) => {
      const res = this.nodeHandler(node);
      if (Array.isArray(res)) {
        vulns.push(...res);
      } else if (res !== null) {
        vulns.push(res);
      }
    });

    return vulns;
  }

  private nodeHandler(
    node: Node<ts.Node>,
  ): IVulnerability | IVulnerability[] | null {
    // Check Variable Declaration
    if (Node.isVariableDeclaration(node)) {
      return this.handleVariableDeclaration(node);
    }

    // Check Variable Statement
    else if (Node.isVariableStatement(node)) {
      return this.handleVariableStatement(node);
    }

    // Check Assignment Statements
    else if (
      Node.isBinaryExpression(node) &&
      node.getOperatorToken().getKind() == SyntaxKind.EqualsToken
    ) {
      return this.handleAssigmentStatement(node);
    }

    // Check Expression Statement
    else if (Node.isExpressionStatement(node)) {
      return this.handleExpressionStatement(node);
    }

    // Check Function Declaration
    else if (Node.isFunctionDeclaration(node)) {
      return this.handleFunctionDeclaration(node);
    }

    // Check Return Statement
    else if (Node.isReturnStatement(node)) {
      return this.handleReturnStatement(node);
    }

    // Check If Statement
    else if (Node.isIfStatement(node)) {
      return this.handleIfStatement(node);
    }

    return null;
  }

  private handleFunctionDeclaration(
    node: FunctionDeclaration,
  ): IVulnerability[] {
    // const params = node
    //   .getParameters()
    //   .map((e) => `${e.getName()}: ${e.getType().getText()}`)
    //   .join(", ");
    //
    // console.log(
    //   `[FunctionDeclaration] Found declaration: ${node.getName()}(${params})`,
    // );

    const vulns: IVulnerability[] = [];

    node.forEachChild((nd) => {
      if (Node.isNode(nd)) {
        nd.forEachDescendant((n) => {
          const res = this.nodeHandler(n);
          if (Array.isArray(res)) {
            vulns.push(...res);
          } else if (res !== null) {
            vulns.push(res);
          }
        });
      }
    });

    return vulns;
  }

  private handleVariableStatement(node: VariableStatement): IVulnerability[] {
    const vulns: IVulnerability[] = [];

    node.getDeclarations().map((n) => {
      const res = this.handleVariableDeclaration(n);
      if (res) vulns.push(...res);
    });

    return vulns;
  }

  private handleExpressionStatement(
    node: ExpressionStatement,
  ): IVulnerability[] {
    const vulns: IVulnerability[] = [];

    node.forEachChild((n) => {
      if (Node.isBinaryExpression(n)) {
        const res = this.handleBinaryExpression(n);
        if (res.length > 0) vulns.push(...res);
      }
      if (Node.isCallExpression(n)) {
        const res = this.handleCallExpression(n);
        if (res.length > 0) vulns.push(...res);
      }
    });

    return vulns;
  }

  private handleVariableDeclaration(
    node: VariableDeclaration,
  ): IVulnerability[] {
    // console.log(
    //   `[VariableDeclaration] Found var: ${node.getName()} = ${node.getInitializer()?.getText()}`,
    // );
    const varName = node.getName();

    const initializer = node.getInitializer();

    if (!initializer) {
      console.log(`[Variable] ${varName} has no initializer.`);
      return [];
    }

    // Check if the right-hand side is an Arrow Function or Function Expression
    if (
      Node.isArrowFunction(initializer) ||
      Node.isFunctionExpression(initializer)
    ) {
      // console.log(`[Function Assigned] '${varName}' is assigned a function.`);
      // Inspect parameters or body of the assigned function
      // const paramCount = initializer.getParameters().length;
      // console.log(`  -> Parameters count: ${paramCount}`);
    }

    // Check if the right-hand side is a Function Call (e.g., `const user = getUser();`)
    else if (Node.isCallExpression(initializer)) {
      // console.log(
      //   `[Function Call Assigned] '${varName}' is assigned the result of: ${initializer.getExpression().getText()}`,
      // );

      return this.handleCallExpression(initializer);
    }

    // Check if the right-hand side is a Static Literal Value (e.g., string, number, boolean)
    else if (Node.isLiteralExpression(initializer)) {
      // console.log(
      //   `[Static Value Assigned] '${varName}' = ${initializer.getText()}`,
      // );
      return this.variableDeclarationService.analyze(node);
    }

    // Check if the right-hand side is a new Function assignment
    else if (Node.isNewExpression(initializer)) {
      return this.handleNewExpression(initializer);
    }
    // Fallback for other expressions (Binary expressions like `a + b`, object literals `{...}`, etc.)
    else {
      return this.variableDeclarationService.analyze(node);
    }

    return [];
  }

  private handleAssigmentStatement(
    node: BinaryExpression,
  ): IVulnerability | null {
    // console.log(
    //   `[AssignmentStatement] Found assignment: ${node.getLeft().getText()} = ${node.getRight().getText()}`,
    // );

    return null;
  }

  private handleBinaryExpression(node: BinaryExpression): IVulnerability[] {
    return this.binaryExpressionService.analyze(node);
  }

  private handleCallExpression(node: CallExpression): IVulnerability[] {
    return this.callExpressionService.analyze(node);
  }

  private handleNewExpression(node: NewExpression): IVulnerability[] {
    return this.newExpressionService.analyze(node);
  }

  private handleReturnStatement(node: ReturnStatement): IVulnerability | null {
    // console.log(`[ReturnStatement] Found return on: ${node.getText()}`);
    return null;
  }

  private handleIfStatement(node: IfStatement): IVulnerability[] {
    const expressionNode = node.getExpression();
    const vulns: IVulnerability[] = [];

    if (Node.isBinaryExpression(expressionNode)) {
      const branches = inspectEqualityChain(expressionNode);
      if (branches.length > 0) {
        branches.map((br) => {
          const branchResults = this.binaryExpressionService.analyze(br);
          vulns.push(...branchResults);
        });
      }
    }

    let elseStatement = node.getElseStatement();
    while (elseStatement) {
      if (!Node.isIfStatement(elseStatement)) break;
      const elseStatementExp = elseStatement.getExpression();

      if (Node.isBinaryExpression(elseStatementExp)) {
        const branches = inspectEqualityChain(elseStatementExp);
        if (branches.length > 0) {
          branches.map((br) => {
            const branchResults = this.binaryExpressionService.analyze(br);
            vulns.push(...branchResults);
          });
        }
      }

      elseStatement = elseStatement.getElseStatement();
    }

    return vulns;
  }
}
