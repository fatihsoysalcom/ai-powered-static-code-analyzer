import ast
import sys

class InvisiScanAnalyzer(ast.NodeVisitor):
    """
    Simulates InvisiScan's AI-assisted static code analysis concept.
    Inspects the Abstract Syntax Tree (AST) for common anti-patterns and security risks.
    """
    def __init__(self):
        self.issues = []

    def visit_Call(self, node):
        # Check for dangerous function usage (e.g., eval or exec)
        if isinstance(node.func, ast.Name) and node.func.id in ('eval', 'exec'):
            self.issues.append({
                'line': node.lineno,
                'severity': 'HIGH',
                'message': f"Use of '{node.func.id}' detected. This poses a severe security vulnerability."
            })
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        # Check for missing docstrings in functions (code quality metric)
        if not ast.get_docstring(node):
            self.issues.append({
                'line': node.lineno,
                'severity': 'LOW',
                'message': f"Function '{node.name}' lacks a documentation string."
            })
        self.generic_visit(node)

def analyze_code(source_code):
    print("[InvisiScan] Scanning codebase using AI-driven heuristic rules...")
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return [{'line': e.lineno, 'severity': 'CRITICAL', 'message': f'Syntax error: {e.msg}'}]
    
    analyzer = InvisiScanAnalyzer()
    analyzer.visit(tree)
    return analyzer.issues

if __name__ == '__main__':
    # Sample code snippet containing intentional issues for InvisiScan to catch
    sample_code = '''
def calculate_total(price, tax):
    return price * (1 + tax)

def unsafe_eval_handler(user_input):
    # AI-assisted detector should flag the eval usage below
    return eval(user_input)
'''

    issues = analyze_code(sample_code)
    
    if issues:
        print(f"\n[InvisiScan] Scan complete. Found {len(issues)} issue(s):\n")
        for issue in issues:
            print(f"  Line {issue['line']} [{issue['severity']}] - {issue['message']}")
        sys.exit(1)
    else:
        print("\n[InvisiScan] Code is clean! No issues found.")
        sys.exit(0)
