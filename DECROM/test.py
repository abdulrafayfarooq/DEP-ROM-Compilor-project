#!/usr/bin/env python3
"""
Complete Enhanced SafeScript Compiler with Advanced Cybersecurity Features
Includes enhanced security analysis options and automatic security checking
"""

import os
import sys
import json
from enum import Enum
from dataclasses import dataclass
from typing import List, Optional, Dict, Any

# ===== TOKEN SYSTEM =====
class TokenType(Enum):
    NUMBER = "NUMBER"
    STRING = "STRING" 
    IDENTIFIER = "IDENTIFIER"
    
    # Keywords
    LET = "LET"
    CONST = "CONST"
    FUNC = "FUNC"
    IF = "IF"
    ELSE = "ELSE"
    FOR = "FOR"
    WHILE = "WHILE"
    RETURN = "RETURN"
    BREAK = "BREAK"
    CONTINUE = "CONTINUE"
    TRUE = "TRUE"
    FALSE = "FALSE"
    NULL = "NULL"
    
    # Types
    INT32 = "INT32"
    FLOAT32 = "FLOAT32"
    BOOL = "BOOL"
    STRING_TYPE = "STRING_TYPE"
    SAFE_ARRAY = "SAFE_ARRAY"
    SAFE_PTR = "SAFE_PTR"
    
    # Operators
    PLUS = "+"
    MINUS = "-"
    MULTIPLY = "*"
    DIVIDE = "/"
    ASSIGN = "="
    EQUAL = "=="
    NOT_EQUAL = "!="
    LESS = "<"
    GREATER = ">"
    AND = "&&"
    OR = "||"
    NOT = "!"
    
    # Delimiters
    LPAREN = "("
    RPAREN = ")"
    LBRACE = "{"
    RBRACE = "}"
    LBRACKET = "["
    RBRACKET = "]"
    SEMICOLON = ";"
    COMMA = ","
    COLON = ":"
    
    # Special
    EOF = "EOF"
    INVALID = "INVALID"

@dataclass
class Token:
    type: TokenType
    value: str
    line: int
    column: int

# ===== WARNING SYSTEM WITH SECURITY FEATURES =====
class WarningType(Enum):
    # Original warnings
    UNUSED_VARIABLE = "unused-variable"
    UNINITIALIZED_VARIABLE = "uninitialized-variable"
    TAUTOLOGICAL_COMPARE = "tautological-compare"
    DIVISION_BY_ZERO = "division-by-zero"
    ARRAY_BOUNDS = "array-bounds"
    SHADOW_VARIABLE = "shadow-variable"
    INVALID_SYNTAX = "invalid-syntax"
    TYPE_MISMATCH = "type-mismatch"
    
    # Security-related warnings
    HARDCODED_PASSWORD = "hardcoded-password"
    WEAK_CRYPTO = "weak-crypto"
    BUFFER_OVERFLOW = "buffer-overflow"
    SQL_INJECTION_RISK = "sql-injection-risk"
    WEAK_RANDOM = "weak-random"
    INSECURE_FUNCTION = "insecure-function"
    PRIVILEGE_ESCALATION = "privilege-escalation"

@dataclass
class Warning:
    type: WarningType
    message: str
    line: int
    column: int
    file_path: str = ""
    severity: str = "warning"  # warning, error, critical

class WarningDetector:
    def __init__(self):
        self.warnings: List[Warning] = []
        self.variables: Dict[str, Dict] = {}
        self.current_file = ""
        self.security_focused = False  # New flag for security-only analysis
    
    def reset(self):
        """Reset detector for new analysis"""
        self.warnings.clear()
        self.variables.clear()
    
    def set_file(self, file_path: str):
        self.current_file = file_path
    
    def set_security_focused(self, focused: bool):
        """Set whether to focus only on security warnings"""
        self.security_focused = focused
    
    def declare_variable(self, name: str, line: int, initialized: bool = False):
        if name in self.variables and not self.security_focused:
            self.add_warning(WarningType.SHADOW_VARIABLE, 
                           f"Variable '{name}' shadows previous declaration", line, 0)
        
        self.variables[name] = {
            'declared_line': line,
            'used_lines': [],
            'initialized': initialized
        }
    
    def use_variable(self, name: str, line: int):
        if name not in self.variables:
            return
        
        self.variables[name]['used_lines'].append(line)
        
        if not self.variables[name]['initialized'] and not self.security_focused:
            self.add_warning(WarningType.UNINITIALIZED_VARIABLE,
                           f"Variable '{name}' used before initialization", line, 0)
    
    def check_unused_variables(self):
        if self.security_focused:
            return  # Skip non-security warnings in security-focused mode
            
        for name, info in self.variables.items():
            if not info['used_lines']:
                self.add_warning(WarningType.UNUSED_VARIABLE,
                               f"Variable '{name}' declared but never used", 
                               info['declared_line'], 0)
    
    def check_tautological_comparison(self, left_name: str, right_name: str, op: str, line: int):
        if self.security_focused:
            return  # Skip non-security warnings in security-focused mode
            
        if left_name == right_name:
            if op == "==":
                self.add_warning(WarningType.TAUTOLOGICAL_COMPARE,
                               f"Comparison '{left_name} == {right_name}' is always true", line, 0)
            elif op == "!=":
                self.add_warning(WarningType.TAUTOLOGICAL_COMPARE,
                               f"Comparison '{left_name} != {right_name}' is always false", line, 0)
    
    def check_division_by_zero(self, divisor_value: Any, line: int):
        if self.security_focused:
            return  # Skip non-security warnings in security-focused mode
            
        if divisor_value == 0:
            self.add_warning(WarningType.DIVISION_BY_ZERO,
                           "Division by zero detected", line, 0, severity="error")
    
    def check_security_patterns(self, var_name: str, value: str, line: int):
        """Check for security-related patterns in variable assignments"""
        
        # Check for hardcoded passwords
        password_keywords = ['password', 'passwd', 'pwd', 'secret', 'key', 'token', 'auth']
        if any(keyword in var_name.lower() for keyword in password_keywords):
            if len(value) < 8:
                self.add_warning(WarningType.HARDCODED_PASSWORD,
                               f"Hardcoded password '{var_name}' appears weak (less than 8 characters)", 
                               line, 0, severity="critical")
            else:
                self.add_warning(WarningType.HARDCODED_PASSWORD,
                               f"Hardcoded password detected in variable '{var_name}'", 
                               line, 0, severity="error")
        
        # Check for weak crypto patterns
        weak_crypto = ['md5', 'sha1', 'des', 'rc4', 'md4', 'crc32']
        if any(crypto in value.lower() for crypto in weak_crypto):
            self.add_warning(WarningType.WEAK_CRYPTO,
                           f"Weak cryptographic algorithm detected: {value}", 
                           line, 0, severity="error")
        
        # Check for SQL injection risks
        sql_keywords = ['select', 'insert', 'update', 'delete', 'drop', 'union', 'exec']
        if any(keyword in value.lower() for keyword in sql_keywords):
            self.add_warning(WarningType.SQL_INJECTION_RISK,
                           f"Potential SQL injection risk in: {value}", 
                           line, 0, severity="critical")
        
        # Check for insecure functions
        insecure_functions = ['gets', 'strcpy', 'sprintf', 'eval', 'exec', 'system']
        if any(func in value.lower() for func in insecure_functions):
            self.add_warning(WarningType.INSECURE_FUNCTION,
                           f"Insecure function detected: {value}", 
                           line, 0, severity="error")
        
        # Check for weak random patterns
        weak_random = ['random', 'rand', 'srand', 'time']
        if any(rand in value.lower() for rand in weak_random):
            self.add_warning(WarningType.WEAK_RANDOM,
                           f"Weak random number generation detected: {value}", 
                           line, 0)
    
    def check_array_bounds_security(self, array_name: str, index_value: Any, line: int):
        """Enhanced array bounds checking for security"""
        if hasattr(index_value, 'value'):
            if index_value.value < 0:
                self.add_warning(WarningType.BUFFER_OVERFLOW,
                               f"Negative array index {index_value.value} could cause buffer underflow", 
                               line, 0, severity="critical")
            elif index_value.value > 1000:
                self.add_warning(WarningType.BUFFER_OVERFLOW,
                               f"Large array index {index_value.value} could cause buffer overflow", 
                               line, 0, severity="error")
    
    def add_warning(self, warning_type: WarningType, message: str, line: int, column: int, severity: str = "warning"):
        warning = Warning(warning_type, message, line, column, self.current_file, severity)
        self.warnings.append(warning)
    
    def get_security_summary(self) -> Dict:
        """Generate security-focused summary"""
        security_types = [
            WarningType.HARDCODED_PASSWORD, WarningType.WEAK_CRYPTO, 
            WarningType.BUFFER_OVERFLOW, WarningType.SQL_INJECTION_RISK,
            WarningType.WEAK_RANDOM, WarningType.INSECURE_FUNCTION
        ]
        
        security_warnings = [w for w in self.warnings if w.type in security_types]
        critical_warnings = [w for w in security_warnings if w.severity == "critical"]
        
        return {
            'total_security_warnings': len(security_warnings),
            'critical_security_issues': len(critical_warnings),
            'security_warning_types': list(set(w.type.value for w in security_warnings)),
            'risk_level': 'HIGH' if critical_warnings else 'MEDIUM' if security_warnings else 'LOW'
        }

# ===== TOKENIZER =====
#class Tokenizer:Task 4:
 #   Article: The urgent need for more research on influencer marketing
#Authors: Jonas Smith, Saleem Khan, Hellen Trevor, Charles Keith, & Sunil Kapoor, 2020 
#Journal: International Journal of Advertising, Pages 889-891, VOL. 39, NO. 7
#DOI: https://doi.org/10.1080/02650487.2020.1822104
#While already a hot topic of sorts to academic research, the COVID-19 pandemic coupled with trends in youth media consumption habits have created even greater influence in influencer marketing. Prior to the COVID-19 pandemic, we were seeing consider-able debate as to the degree of effectiveness of influencers in an advertising/promotion context. A major study by the Association of National Advertisers (ANA) conducted in 2018 for example, found that while 75% of consumers engaged in influencer marketing, only36% were convinced it was effective. Moreover, a study by market research firm Stackla found that consumers believed that family and friends have much greater impact on their purchase decisions than celebrities and social media influencers.
#a. Draft the APA 7th Edition end-text citation using the information given:
#(Use proper APA formatting. Add only the information provided. Omit what is not specified.)


    def __init__(self, source: str):
        self.source = source
        self.current = 0
        self.line = 1
        self.column = 1
        
        self.keywords = {
            'let': TokenType.LET, 'const': TokenType.CONST, 'func': TokenType.FUNC,
            'if': TokenType.IF, 'else': TokenType.ELSE, 'for': TokenType.FOR,
            'while': TokenType.WHILE, 'return': TokenType.RETURN, 'break': TokenType.BREAK,
            'continue': TokenType.CONTINUE, 'true': TokenType.TRUE, 'false': TokenType.FALSE,
            'null': TokenType.NULL, 'int32': TokenType.INT32, 'float32': TokenType.FLOAT32,
            'bool': TokenType.BOOL, 'string': TokenType.STRING_TYPE,
            'safe_array': TokenType.SAFE_ARRAY, 'safe_ptr': TokenType.SAFE_PTR
        }
    
    def tokenize(self) -> List[Token]:
        tokens = []
        while not self.is_at_end():
            token = self.next_token()
            if token.type != TokenType.INVALID:
                tokens.append(token)
        
        tokens.append(Token(TokenType.EOF, "", self.line, self.column))
        return tokens
    
    def next_token(self) -> Token:
        self.skip_whitespace()
        
        if self.is_at_end():
            return Token(TokenType.EOF, "", self.line, self.column)
        
        start_line, start_column = self.line, self.column
        
        # Numbers
        if self.peek().isdigit():
            return self.scan_number(start_line, start_column)
        
        # Identifiers and keywords
        if self.peek().isalpha() or self.peek() == '_':
            return self.scan_identifier(start_line, start_column)
        
        # Strings
        if self.peek() == '"':
            return self.scan_string(start_line, start_column)
        
        # Multi-character operators
        char = self.peek()
        next_char = self.peek_next()
        
        if char == '=' and next_char == '=':
            self.advance(); self.advance()
            return Token(TokenType.EQUAL, "==", start_line, start_column)
        
        if char == '!' and next_char == '=':
            self.advance(); self.advance()
            return Token(TokenType.NOT_EQUAL, "!=", start_line, start_column)
        
        if char == '&' and next_char == '&':
            self.advance(); self.advance()
            return Token(TokenType.AND, "&&", start_line, start_column)
        
        if char == '|' and next_char == '|':
            self.advance(); self.advance()
            return Token(TokenType.OR, "||", start_line, start_column)
        
        # Single character tokens
        single_chars = {
            '(': TokenType.LPAREN, ')': TokenType.RPAREN, '{': TokenType.LBRACE,
            '}': TokenType.RBRACE, '[': TokenType.LBRACKET, ']': TokenType.RBRACKET,
            ';': TokenType.SEMICOLON, ',': TokenType.COMMA, ':': TokenType.COLON,
            '+': TokenType.PLUS, '-': TokenType.MINUS, '*': TokenType.MULTIPLY,
            '/': TokenType.DIVIDE, '=': TokenType.ASSIGN,
            '<': TokenType.LESS, '>': TokenType.GREATER, '!': TokenType.NOT
        }
        
        if char in single_chars:
            self.advance()
            return Token(single_chars[char], char, start_line, start_column)
        
        # Comments - skip and continue
        if char == '/' and next_char == '/':
            self.skip_line_comment()
            return self.next_token()
        
        # Invalid character - skip and continue
        self.advance()
        return self.next_token()
    
    def scan_number(self, line: int, column: int) -> Token:
        value = ""
        while not self.is_at_end() and (self.peek().isdigit() or self.peek() == '.'):
            value += self.advance()
        return Token(TokenType.NUMBER, value, line, column)
    
    def scan_identifier(self, line: int, column: int) -> Token:
        value = ""
        while not self.is_at_end() and (self.peek().isalnum() or self.peek() == '_'):
            value += self.advance()
        
        token_type = self.keywords.get(value, TokenType.IDENTIFIER)
        return Token(token_type, value, line, column)
    
    def scan_string(self, line: int, column: int) -> Token:
        self.advance()  # Skip opening quote
        value = ""
        
        while not self.is_at_end() and self.peek() != '"':
            if self.peek() == '\\':  # Handle escape sequences
                self.advance()  # Skip backslash
                if not self.is_at_end():
                    escape_char = self.advance()
                    escape_map = {'n': '\n', 't': '\t', 'r': '\r', '\\': '\\', '"': '"'}
                    value += escape_map.get(escape_char, escape_char)
            else:
                if self.peek() == '\n':
                    self.line += 1
                    self.column = 1
                value += self.advance()
        
        if self.is_at_end():
            return Token(TokenType.INVALID, f'Unterminated string: "{value}', line, column)
        
        self.advance()  # Skip closing quote
        return Token(TokenType.STRING, value, line, column)
    
    def skip_whitespace(self):
        while not self.is_at_end() and self.peek() in ' \t\r\n':
            if self.peek() == '\n':
                self.line += 1
                self.column = 1
            self.advance()
    
    def skip_line_comment(self):
        while not self.is_at_end() and self.peek() != '\n':
            self.advance()
    
    def peek(self) -> str:
        return '\0' if self.is_at_end() else self.source[self.current]
    
    def peek_next(self) -> str:
        return '\0' if self.current + 1 >= len(self.source) else self.source[self.current + 1]
    
    def advance(self) -> str:
        if self.is_at_end():
            return '\0'
        char = self.source[self.current]
        self.current += 1
        if char != '\n':
            self.column += 1
        return char
    
    def is_at_end(self) -> bool:
        return self.current >= len(self.source)

# ===== AST NODES =====
class ASTNode:
    def __init__(self, line: int = 0):
        self.line = line

class Expression(ASTNode):
    pass

class Statement(ASTNode):
    pass

class NumberLiteral(Expression):
    def __init__(self, value: float, line: int = 0):
        super().__init__(line)
        self.value = value
    
    def __str__(self):
        return f"NumberLiteral({self.value})"

class StringLiteral(Expression):
    def __init__(self, value: str, line: int = 0):
        super().__init__(line)
        self.value = value
    
    def __str__(self):
        return f"StringLiteral('{self.value}')"

class BooleanLiteral(Expression):
    def __init__(self, value: bool, line: int = 0):
        super().__init__(line)
        self.value = value
    
    def __str__(self):
        return f"BooleanLiteral({self.value})"

class Identifier(Expression):
    def __init__(self, name: str, line: int = 0):
        super().__init__(line)
        self.name = name
    
    def __str__(self):
        return f"Identifier({self.name})"

class BinaryExpression(Expression):
    def __init__(self, left: Expression, operator: TokenType, right: Expression, line: int = 0):
        super().__init__(line)
        self.left = left
        self.operator = operator
        self.right = right
    
    def __str__(self):
        return f"BinaryExpr({self.left} {self.operator.value} {self.right})"

class ArrayAccess(Expression):
    def __init__(self, array: Expression, index: Expression, line: int = 0):
        super().__init__(line)
        self.array = array
        self.index = index
    
    def __str__(self):
        return f"ArrayAccess({self.array}[{self.index}])"

class VariableDeclaration(Statement):
    def __init__(self, name: str, var_type: str, initializer: Optional[Expression] = None, line: int = 0):
        super().__init__(line)
        self.name = name
        self.var_type = var_type
        self.initializer = initializer
    
    def __str__(self):
        init_str = f" = {self.initializer}" if self.initializer else ""
        return f"VarDecl({self.name}: {self.var_type}{init_str})"

class Program(ASTNode):
    def __init__(self, statements: List[Statement]):
        super().__init__()
        self.statements = statements

# ===== PARSER =====
class Parser:
    def __init__(self, tokens: List[Token], warning_detector: WarningDetector):
        self.tokens = tokens
        self.current = 0
        self.detector = warning_detector
        self.errors = []
    
    def parse(self) -> Optional[Program]:
        try:
            statements = []
            while not self.is_at_end():
                stmt = self.parse_statement()
                if stmt:
                    statements.append(stmt)
                    self.analyze_statement(stmt)
            
            self.detector.check_unused_variables()
            return Program(statements)
        except Exception as e:
            self.errors.append(f"Parse error: {str(e)}")
            return None
    
    def analyze_statement(self, stmt: Statement):
        if isinstance(stmt, VariableDeclaration):
            has_initializer = stmt.initializer is not None
            self.detector.declare_variable(stmt.name, stmt.line, has_initializer)
            
            if stmt.initializer:
                self.analyze_expression(stmt.initializer)
                
                # Security check for string literals
                if isinstance(stmt.initializer, StringLiteral):
                    self.detector.check_security_patterns(
                        stmt.name, stmt.initializer.value, stmt.line
                    )
    
    def analyze_expression(self, expr: Expression):
        if isinstance(expr, Identifier):
            self.detector.use_variable(expr.name, expr.line)
        
        elif isinstance(expr, BinaryExpression):
            self.analyze_expression(expr.left)
            self.analyze_expression(expr.right)
            
            if expr.operator == TokenType.EQUAL or expr.operator == TokenType.NOT_EQUAL:
                if (isinstance(expr.left, Identifier) and isinstance(expr.right, Identifier)):
                    self.detector.check_tautological_comparison(
                        expr.left.name, expr.right.name, 
                        "==" if expr.operator == TokenType.EQUAL else "!=",
                        expr.line
                    )
            
            if expr.operator == TokenType.DIVIDE:
                if isinstance(expr.right, NumberLiteral):
                    self.detector.check_division_by_zero(expr.right.value, expr.line)
        
        elif isinstance(expr, ArrayAccess):
            self.analyze_expression(expr.array)
            self.analyze_expression(expr.index)
            if hasattr(expr.array, 'name'):
                self.detector.check_array_bounds_security(
                    expr.array.name, expr.index, expr.line
                )
    
    def parse_statement(self) -> Optional[Statement]:
        try:
            if self.match(TokenType.LET):
                return self.parse_variable_declaration()
            else:
                expr = self.parse_expression()
                self.consume(TokenType.SEMICOLON, "Expected ';'")
                return expr
        except Exception as e:
            self.errors.append(str(e))
            self.synchronize()
            return None
    
    def parse_variable_declaration(self) -> VariableDeclaration:
        name = self.consume(TokenType.IDENTIFIER, "Expected variable name").value
        self.consume(TokenType.COLON, "Expected ':'")
        var_type = self.consume_type("Expected type").value
        
        initializer = None
        if self.match(TokenType.ASSIGN):
            initializer = self.parse_expression()
        
        self.consume(TokenType.SEMICOLON, "Expected ';'")
        return VariableDeclaration(name, var_type, initializer, self.previous().line)
    
    def parse_expression(self) -> Expression:
        return self.parse_equality()
    
    def parse_equality(self) -> Expression:
        expr = self.parse_comparison()
        
        while self.match(TokenType.EQUAL, TokenType.NOT_EQUAL):
            operator = self.previous().type
            right = self.parse_comparison()
            expr = BinaryExpression(expr, operator, right, expr.line)
        
        return expr
    
    def parse_comparison(self) -> Expression:
        expr = self.parse_addition()
        
        while self.match(TokenType.GREATER, TokenType.LESS):
            operator = self.previous().type
            right = self.parse_addition()
            expr = BinaryExpression(expr, operator, right, expr.line)
        
        return expr
    
    def parse_addition(self) -> Expression:
        expr = self.parse_multiplication()
        
        while self.match(TokenType.PLUS, TokenType.MINUS):
            operator = self.previous().type
            right = self.parse_multiplication()
            expr = BinaryExpression(expr, operator, right, expr.line)
        
        return expr
    
    def parse_multiplication(self) -> Expression:
        expr = self.parse_postfix()
        
        while self.match(TokenType.MULTIPLY, TokenType.DIVIDE):
            operator = self.previous().type
            right = self.parse_postfix()
            expr = BinaryExpression(expr, operator, right, expr.line)
        
        return expr
    
    def parse_postfix(self) -> Expression:
        expr = self.parse_primary()
        
        while self.match(TokenType.LBRACKET):
            index = self.parse_expression()
            self.consume(TokenType.RBRACKET, "Expected ']'")
            expr = ArrayAccess(expr, index, expr.line)
        
        return expr
    
    def parse_primary(self) -> Expression:
        if self.match(TokenType.TRUE):
            return BooleanLiteral(True, self.previous().line)
        
        if self.match(TokenType.FALSE):
            return BooleanLiteral(False, self.previous().line)
        
        if self.match(TokenType.NUMBER):
            return NumberLiteral(float(self.previous().value), self.previous().line)
        
        if self.match(TokenType.STRING):
            return StringLiteral(self.previous().value, self.previous().line)
        
        if self.match(TokenType.IDENTIFIER):
            return Identifier(self.previous().value, self.previous().line)
        
        if self.match(TokenType.LPAREN):
            expr = self.parse_expression()
            self.consume(TokenType.RPAREN, "Expected ')'")
            return expr
        
        raise Exception(f"Unexpected token: {self.peek().value}")
    
    def match(self, *types: TokenType) -> bool:
        for token_type in types:
            if self.check(token_type):
                self.advance()
                return True
        return False
    
    def check(self, token_type: TokenType) -> bool:
        return not self.is_at_end() and self.peek().type == token_type
    
    def advance(self) -> Token:
        if not self.is_at_end():
            self.current += 1
        return self.previous()
    
    def is_at_end(self) -> bool:
        return self.peek().type == TokenType.EOF
    
    def peek(self) -> Token:
        return self.tokens[self.current]
    
    def previous(self) -> Token:
        return self.tokens[self.current - 1]
    
    def consume(self, token_type: TokenType, message: str) -> Token:
        if self.check(token_type):
            return self.advance()
        raise Exception(f"{message} at line {self.peek().line}")
    
    def consume_type(self, message: str) -> Token:
        types = [TokenType.INT32, TokenType.FLOAT32, TokenType.BOOL, 
                TokenType.STRING_TYPE, TokenType.SAFE_ARRAY, TokenType.SAFE_PTR]
        for t in types:
            if self.check(t):
                return self.advance()
        raise Exception(f"{message} at line {self.peek().line}")
    
    def synchronize(self):
        self.advance()
        while not self.is_at_end():
            if self.previous().type == TokenType.SEMICOLON:
                return
            self.advance()

# ===== MAIN COMPILER =====
class SafeScriptCompiler:
    def __init__(self):
        self.warning_detector = WarningDetector()
    
    def compile_file(self, file_path: str, security_only: bool = False) -> Dict[str, Any]:
        try:
            file_path = file_path.strip('"\'')
            
            if not os.path.exists(file_path):
                return {'success': False, 'error': f'File not found: {file_path}'}
            
            with open(file_path, 'r', encoding='utf-8') as file:
                source = file.read()
            
            return self.compile(source, file_path, security_only)
        except Exception as e:
            return {'success': False, 'error': f'Error reading file: {str(e)}'}
    
    def compile(self, source: str, file_path: str = "<input>", security_only: bool = False) -> Dict[str, Any]:
        self.warning_detector.reset()
        self.warning_detector.set_file(file_path)
        self.warning_detector.set_security_focused(security_only)
        
        analysis_type = "Security Analysis" if security_only else "Complete Analysis"
        print(f"\n=== SafeScript Compiler - {analysis_type} ===")
        print(f"Analyzing: {file_path}")
        print(f"Source length: {len(source)} characters")
        
        # Phase 1: Tokenization
        print("\nPhase 1: Tokenization")
        tokenizer = Tokenizer(source)
        tokens = tokenizer.tokenize()
        print(f"✅ Generated {len(tokens)} tokens")
        
        # Phase 2: Parsing with Warning Detection
        print(f"Phase 2: Parsing and {'Security-focused' if security_only else 'General'} Warning Detection")
        parser = Parser(tokens, self.warning_detector)
        ast = parser.parse()
        
        if ast and not parser.errors:
            print("✅ Parsing completed successfully")
        else:
            print(f"❌ Parsing failed: {len(parser.errors)} errors")
        
        # Phase 3: Security Analysis
        print("Phase 3: Security Analysis")
        security_summary = self.warning_detector.get_security_summary()
        print(f"🔒 Security risk level: {security_summary['risk_level']}")
        
        warnings = self.warning_detector.warnings
        if security_only:
            security_types = [
                WarningType.HARDCODED_PASSWORD, WarningType.WEAK_CRYPTO, 
                WarningType.BUFFER_OVERFLOW, WarningType.SQL_INJECTION_RISK,
                WarningType.WEAK_RANDOM, WarningType.INSECURE_FUNCTION
            ]
            warnings = [w for w in warnings if w.type in security_types]
        
        print(f"\nFound {len(warnings)} {'security' if security_only else 'total'} warnings")
        
        return {
            'success': ast is not None and not parser.errors,
            'file_path': file_path,
            'tokens': len(tokens),
            'warnings': len(warnings),
            'warning_details': [{'type': w.type.value, 'message': w.message, 'line': w.line, 'severity': w.severity} for w in warnings],
            'security_summary': security_summary,
            'errors': parser.errors,
            'ast_generated': ast is not None,
            'security_only': security_only
        }
    
    def generate_security_test_cases(self) -> Dict[str, str]:
        """Generate test cases for security warning detection"""
        return {
            'hardcoded_passwords': '''
let user_password: string = "123456";
let admin_secret: string = "admin";
let api_key: string = "secret123";
let secure_token: string = "verylongandcomplexpassword123";
''',
            
            'weak_crypto': '''
let hash_method: string = "md5";
let old_encryption: string = "des_encrypt";
let legacy_hash: string = "sha1_algorithm";
let weak_cipher: string = "rc4_cipher";
''',
            
            'sql_injection_risks': '''
let dangerous_query: string = "SELECT * FROM users";
let user_input: string = "DROP TABLE users";
let malicious_code: string = "UNION SELECT password";
let safe_query: string = "parameterized_query";
''',
            
            'insecure_functions': '''
let unsafe_call: string = "gets";
let dangerous_func: string = "strcpy";
let risky_operation: string = "sprintf";
let bad_practice: string = "system";
''',
            
            'buffer_security': '''
let data: safe_array<int32, 10>;
let negative_index: int32 = -5;
let large_index: int32 = 9999;
let result1: int32 = data[negative_index];
let result2: int32 = data[large_index];
''',
            
            'weak_random': '''
let seed_value: string = "srand";
let random_func: string = "rand";
let time_seed: string = "time";
let predictable: string = "random";
'''
        }

# ===== MENU SYSTEM =====
def get_user_choice(prompt: str, valid_choices: List[str]) -> str:
    """Get user input with validation"""
    while True:
        try:
            choice = input(prompt).strip().lower()
            if choice in [c.lower() for c in valid_choices]:
                return choice
            print(f"Invalid choice. Please enter one of: {', '.join(valid_choices)}")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting...")
            sys.exit(0)

def scan_custom_code():
    """Handle custom code input with security analysis"""
    print("\n" + "="*50)
    print("CUSTOM CODE SCANNER WITH SECURITY ANALYSIS")
    print("="*50)
    
    print("Analysis Options:")- 
    print("1. Complete Analysis (all warnings)")
    print("2. Security-Only Analysis")
    print("3. Back to main menu")
    
    analysis_choice = get_user_choice("Choose analysis type (1-3): ", ["1", "2", "3"])
    
    if analysis_choice == "3":
        return
    
    security_only = analysis_choice == "2"
    
    print("\n" + "="*50)
    print("ENTER YOUR SAFESCRIPT CODE")
    print("="*50)
    print("Enter your SafeScript code below.")
    print("Type 'END' (case insensitive) when finished.")
    print("\nValid SafeScript syntax:")
    print("  let variable_name: type = value;")
    print("  let password: string = \"123456\";")
    print("  let data: safe_array<int32, 10>;")
    print("-"*50)
    
    lines = []
    print("\nEnter code line by line (type 'END' to finish):")
    
    while True:
        try:
            line = input(">>> ").strip()
            if line.upper() == "END":
                break
            if line:
                lines.append(line)
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
            return
    
    if not lines:
        print("No code entered.")
        input("Press Enter to continue...")
        return
    
    source_code = "\n".join(lines)
    
    print("\n" + "="*50)
    print("ANALYZING YOUR CODE...")
    print("="*50)
    
    compiler = SafeScriptCompiler()
    result = compiler.compile(source_code, "<user_input>", security_only)
    
    # Display results with security focus
    print(f"\n📊 ANALYSIS RESULTS:")
    print(f"   Lines of code: {len(lines)}")
    print(f"   Tokens generated: {result['tokens']}")
    print(f"   {'Security' if security_only else 'Total'} warnings: {result['warnings']}")
    print(f"   Security risk level: {result['security_summary']['risk_level']}")
    print(f"   Compilation: {'SUCCESS' if result['success'] else 'FAILED'}")
    
    if result['warning_details']:
        if security_only:
            print(f"\n🚨 SECURITY WARNINGS:")
            for warning in result['warning_details']:
                severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                print(f"      → {warning['message']}")
        else:
            security_warnings = [w for w in result['warning_details'] if w['type'] in ['hardcoded-password', 'weak-crypto', 'sql-injection-risk', 'buffer-overflow', 'insecure-function', 'weak-random']]
            other_warnings = [w for w in result['warning_details'] if w not in security_warnings]
            
            if security_warnings:
                print(f"\n🚨 SECURITY WARNINGS:")
                for warning in security_warnings:
                    severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                    print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                    print(f"      → {warning['message']}")
            
            if other_warnings:
                print(f"\n⚠️  OTHER WARNINGS:")
                for warning in other_warnings:
                    print(f"   Line {warning['line']}: {warning['type']}")
                    print(f"      → {warning['message']}")
    
    if result['errors']:
        print(f"\n❌ ERRORS:")
        for error in result['errors']:
            print(f"   {error}")
    
    if not result['warning_details'] and not result['errors']:
        print(f"\n✅ No warnings or errors found!")
    
    input("\nPress Enter to continue...")

def scan_file():
    """Handle file scanning with enhanced security analysis options"""
    print("\n" + "="*50)
    print("FILE SCANNER WITH SECURITY ANALYSIS")
    print("="*50)
    
    print("Options:")
    print("1. Specify file path")
    print("2. Create and scan security sample file") 
    print("3. Back to main menu")
    
    choice = get_user_choice("Choose option (1-3): ", ["1", "2", "3"])
    
    if choice == "1":
        print("\nFile Path Instructions:")
        print("- Enter the full path to your .txt or .ss file")
        print("- Don't use quotes around the path")
        print("- Example: C:\\Users\\Admin\\Desktop\\myfile.txt")
        
        file_path = input("\nEnter file path: ").strip()
        file_path = file_path.strip('"\'')
        
        if not file_path:
            print("No file path provided.")
            input("Press Enter to continue...")
            return
        
        # Ask for analysis type
        print("\nAnalysis Options:")
        print("1. Complete Analysis (all warnings)")
        print("2. Security-Only Analysis")
        
        analysis_choice = get_user_choice("Choose analysis type (1-2): ", ["1", "2"])
        security_only = analysis_choice == "2"
        
        print(f"\nAnalyzing file: {file_path}")
        print(f"Analysis mode: {'Security-Only' if security_only else 'Complete'}")
        
        compiler = SafeScriptCompiler()
        result = compiler.compile_file(file_path, security_only)
        
        if 'error' in result:
            print(f"❌ Error: {result['error']}")
        else:
            print(f"\n📊 FILE ANALYSIS RESULTS:")
            print(f"   File: {os.path.basename(result['file_path'])}")
            print(f"   Tokens: {result['tokens']}")
            print(f"   {'Security' if security_only else 'Total'} Warnings: {result['warnings']}")
            print(f"   Security Risk: {result['security_summary']['risk_level']}")
            print(f"   Status: {'SUCCESS' if result['success'] else 'FAILED'}")
            
            if result['warning_details']:
                if security_only:
                    print(f"\n🚨 SECURITY WARNINGS:")
                    for warning in result['warning_details']:
                        severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                        print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                        print(f"      → {warning['message']}")
                else:
                    security_warnings = [w for w in result['warning_details'] if w['type'] in ['hardcoded-password', 'weak-crypto', 'sql-injection-risk', 'buffer-overflow', 'insecure-function', 'weak-random']]
                    
                    if security_warnings:
                        print(f"\n🚨 SECURITY WARNINGS:")
                        for warning in security_warnings:
                            severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                            print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                            print(f"      → {warning['message']}")
                    
                    other_warnings = [w for w in result['warning_details'] if w not in security_warnings]
                    if other_warnings:
                        print(f"\n⚠️  OTHER WARNINGS:")
                        for warning in other_warnings:
                            print(f"   Line {warning['line']}: {warning['type']}")
                            print(f"      → {warning['message']}")
    
    elif choice == "2":
        sample_code = '''// Security-focused SafeScript sample
let admin_password: string = "admin123";
let user_secret: string = "pass";
let crypto_method: string = "md5";
let database_query: string = "SELECT * FROM users";
let unsafe_function: string = "gets";
let random_seed: string = "srand";

// Buffer overflow risks
let buffer: safe_array<int32, 10>;
let dangerous_index: int32 = -5;
let overflow_index: int32 = 1000;
let result1: int32 = buffer[dangerous_index];
let result2: int32 = buffer[overflow_index];

// Division by zero
let risky_calc: int32 = 42 / 0;
'''
        
        sample_file = "security_sample.ss"
        try:
            with open(sample_file, 'w') as f:
                f.write(sample_code)
            
            print(f"✅ Created security sample file: {sample_file}")
            
            # Ask for analysis type
            print("\nAnalysis Options:")
            print("1. Complete Analysis (all warnings)")
            print("2. Security-Only Analysis")
            
            analysis_choice = get_user_choice("Choose analysis type (1-2): ", ["1", "2"])
            security_only = analysis_choice == "2"
            
            print(f"Analyzing for {'security vulnerabilities only' if security_only else 'all issues'}...")
            
            compiler = SafeScriptCompiler()
            result = compiler.compile_file(sample_file, security_only)
            
            print(f"\n📊 SECURITY ANALYSIS RESULTS:")
            print(f"   {'Security' if security_only else 'Total'} warnings: {result['warnings']}")
            print(f"   Security risk level: {result['security_summary']['risk_level']}")
            print(f"   Critical issues: {result['security_summary']['critical_security_issues']}")
            
            if result['warning_details']:
                print(f"\n🚨 DETECTED {'VULNERABILITIES' if security_only else 'ISSUES'}:")
                for warning in result['warning_details']:
                    severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                    print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                    print(f"      → {warning['message']}")
                    
        except Exception as e:
            print(f"❌ Error creating sample file: {e}")
    
    elif choice == "3":
        return
    
    input("\nPress Enter to continue...")

def run_built_in_tests():
    """Run the built-in comprehensive tests"""
    print("\n" + "="*60)
    print("COMPREHENSIVE COMPILER TESTS")
    print("="*60)
    
    compiler = SafeScriptCompiler()
    
    test_cases = {
        'basic_variables': '''
let name: string = "safescript";
let age: int32 = 25;
let score: float32 = 95.5;
''',
        'unused_variables': '''
let used_var: int32 = 42;
let unused_var: int32 = 10;
let result: int32 = used_var + 5;
''',
        'division_by_zero': '''
let x: int32 = 42;
let dangerous: int32 = x / 0;
''',
        'tautological_comparison': '''
let x: int32 = 10;
let always_true: int32 = x == x;
let always_false: int32 = x != x;
'''
    }
    
    total_warnings = 0
    
    for test_name, source in test_cases.items():
        print(f"\n--- TEST: {test_name.upper().replace('_', ' ')} ---")
        result = compiler.compile(source, f"test_{test_name}.ss")
        
        print(f"Status: {'SUCCESS' if result['success'] else 'FAILED'}")
        print(f"Warnings: {result['warnings']}")
        
        if result['warning_details']:
            for warning in result['warning_details']:
                print(f"  → Line {warning['line']}: {warning['message']}")
        
        total_warnings += result['warnings']
        print("-" * 40)
    
    print(f"\n📈 OVERALL TEST RESULTS:")
    print(f"   Total Tests: {len(test_cases)}")
    print(f"   Total Warnings Found: {total_warnings}")
    print(f"   Average Warnings per Test: {total_warnings/len(test_cases):.1f}")
    
    input("\nPress Enter to continue...")

def run_security_tests():
    """Enhanced security-focused test cases with file analysis option"""
    print("\n" + "="*60)
    print("SECURITY ANALYSIS TESTS")
    print("="*60)
    
    print("Security Test Options:")
    print("1. Run predefined security test cases")
    print("2. Security analysis of user file")
    print("3. Security analysis of custom code")
    print("4. Back to main menu")
    
    choice = get_user_choice("Choose option (1-4): ", ["1", "2", "3", "4"])
    
    if choice == "4":
        return
    
    compiler = SafeScriptCompiler()
    
    if choice == "1":
        # Original predefined test cases
        test_cases = compiler.generate_security_test_cases()
        
        total_security_warnings = 0
        critical_issues = 0
        
        for test_name, source in test_cases.items():
            print(f"\n--- SECURITY TEST: {test_name.upper().replace('_', ' ')} ---")
            result = compiler.compile(source, f"security_test_{test_name}.ss", security_only=True)
            
            security_warnings = result['warning_details']
            critical_warnings = [w for w in security_warnings if w['severity'] == 'critical']
            
            print(f"Security warnings found: {len(security_warnings)}")
            print(f"Critical issues: {len(critical_warnings)}")
            print(f"Risk level: {result['security_summary']['risk_level']}")
            
            if security_warnings:
                for warning in security_warnings:
                    severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                    print(f"  {severity_icon} SECURITY: Line {warning['line']}: {warning['message']}")
            
            total_security_warnings += len(security_warnings)
            critical_issues += len(critical_warnings)
            print("-" * 40)
        
        print(f"\n🔒 SECURITY ANALYSIS SUMMARY:")
        print(f"   Total Security Tests: {len(test_cases)}")
        print(f"   Total Security Warnings: {total_security_warnings}")
        print(f"   Critical Security Issues: {critical_issues}")
        print(f"   Overall Risk Assessment: {'HIGH' if critical_issues > 0 else 'MEDIUM' if total_security_warnings > 0 else 'LOW'}")
    
    elif choice == "2":
        # User file security analysis
        print("\nEnter the path to your file for security analysis:")
        file_path = input("File path: ").strip().strip('"\'')
        
        if not file_path:
            print("No file path provided.")
            input("Press Enter to continue...")
            return
        
        print(f"\nPerforming security-only analysis on: {file_path}")
        result = compiler.compile_file(file_path, security_only=True)
        
        if 'error' in result:
            print(f"❌ Error: {result['error']}")
        else:
            print(f"\n🔒 SECURITY ANALYSIS RESULTS:")
            print(f"   File: {os.path.basename(result['file_path'])}")
            print(f"   Security warnings: {result['warnings']}")
            print(f"   Risk level: {result['security_summary']['risk_level']}")
            print(f"   Critical issues: {result['security_summary']['critical_security_issues']}")
            
            if result['warning_details']:
                print(f"\n🚨 SECURITY VULNERABILITIES FOUND:")
                for warning in result['warning_details']:
                    severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                    print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                    print(f"      → {warning['message']}")
            else:
                print(f"\n✅ No security vulnerabilities detected!")
    
    elif choice == "3":
        # Custom code security analysis
        print("\nEnter your SafeScript code for security analysis:")
        print("Type 'END' when finished.")
        
        lines = []
        while True:
            try:
                line = input(">>> ").strip()
                if line.upper() == "END":
                    break
                if line:
                    lines.append(line)
            except (KeyboardInterrupt, EOFError):
                print("\nCancelled.")
                return
        
        if not lines:
            print("No code entered.")
            input("Press Enter to continue...")
            return
        
        source_code = "\n".join(lines)
        print(f"\nPerforming security-only analysis...")
        
        result = compiler.compile(source_code, "<security_input>", security_only=True)
        
        print(f"\n🔒 SECURITY ANALYSIS RESULTS:")
        print(f"   Lines analyzed: {len(lines)}")
        print(f"   Security warnings: {result['warnings']}")
        print(f"   Risk level: {result['security_summary']['risk_level']}")
        print(f"   Critical issues: {result['security_summary']['critical_security_issues']}")
        
        if result['warning_details']:
            print(f"\n🚨 SECURITY VULNERABILITIES FOUND:")
            for warning in result['warning_details']:
                severity_icon = "🔴" if warning['severity'] == 'critical' else "🟡" if warning['severity'] == 'error' else "🟢"
                print(f"   {severity_icon} Line {warning['line']}: {warning['type']}")
                print(f"      → {warning['message']}")
        else:
            print(f"\n✅ No security vulnerabilities detected!")
    
    input("\nPress Enter to continue...")

def create_sample_files():
    """Create various sample files for testing"""
    print("\n" + "="*50)
    print("CREATING SAMPLE FILES")
    print("="*50)
    
    samples = {
        'basic_example.ss': '''// Basic SafeScript Example
let student_name: string = "safescript_user";
let age: int32 = 20;
let gpa: float32 = 3.75;
let is_enrolled: bool = true;
''',
        
        'warning_examples.ss': '''// Examples that trigger warnings
let used_variable: int32 = 42;
let unused_variable: int32 = 10;
let result: int32 = used_variable + 5;
let always_true: int32 = used_variable == used_variable;
let dangerous: int32 = used_variable / 0;
''',
        
        'security_examples.ss': '''// Security vulnerability examples
let user_password: string = "123456";
let admin_secret: string = "admin";
let hash_method: string = "md5";
let sql_query: string = "SELECT * FROM users";
let unsafe_func: string = "gets";
let buffer: safe_array<int32, 10>;
let bad_index: int32 = -5;
''',

        'complex_example.ss': '''// Complex SafeScript program
let x: int32 = 10;
let y: int32 = 20;
let password: string = "weak";
let crypto: string = "sha1";
let sum: int32 = x + y;
let comparison: int32 = x == x;
let unused_temp: int32 = 100;
let x: int32 = 50;
let error_result: int32 = sum / 0;
'''
    }
    
    created_files = []
    
    for filename, content in samples.items():
        try:
            with open(filename, 'w') as f:
                f.write(content.strip())
            created_files.append(filename)
            print(f"✅ Created: {filename}")
        except Exception as e:
            print(f"❌ Failed to create {filename}: {e}")
    
    if created_files:
        print(f"\n✅ Successfully created {len(created_files)} sample files!")
        print("\nFiles include:")
        print("- Basic SafeScript syntax examples")
        print("- Warning detection demonstrations")
        print("- Security vulnerability examples")
        print("- Complex code analysis scenarios")
        
        print(f"\nYou can now:")
        print("- Use option 2 to scan these files (complete or security-only analysis)")
        print("- Use option 4 to run security analysis on these files")
        print("- Open them in a text editor to modify")
        print("- Use them as templates for your own code")
    
    input("\nPress Enter to continue...")

def show_main_menu():
    """Display main menu with enhanced security features"""
    print("\nSafeScript Compiler - Enhanced with Advanced Cybersecurity Analysis")
    
    while True:
        print("\n" + "="*60)
        print("SAFESCRIPT COMPILER - MAIN MENU")
        print("="*60)
        print("1. Scan Custom Code (Type your SafeScript code)")
        print("2. Scan File (Analyze existing file)")
        print("3. Run Built-in Tests (General demonstration)")
        print("4. Security Analysis Hub (Advanced security testing)")
        print("5. Create Sample Files")
        print("6. Exit")
        print("-"*60)
        print("✨ NEW: Options 1, 2, and 4 now support security-only analysis!")
        print("🔒 Security analysis focuses only on vulnerability detection")
        
        choice = get_user_choice("Choose an option (1-6): ", ["1", "2", "3", "4", "5", "6"])
        
        if choice == "1":
            scan_custom_code()
        elif choice == "2":
            scan_file()
        elif choice == "3":
            run_built_in_tests()
        elif choice == "4":
            run_security_tests()
        elif choice == "5":
            create_sample_files()
        elif choice == "6":
            print("Goodbye!")
            break

# ===== MAIN ENTRY POINT =====
if __name__ == "__main__":
    
    if len(sys.argv) > 1:
        command = sys.argv[1].lower()
        
        if command == "test":
            run_built_in_tests()
        elif command == "security":
            run_security_tests()
        elif command == "menu":
            show_main_menu()
        elif command == "file" and len(sys.argv) > 2:
            # Enhanced command line with security option
            security_only = "--security" in sys.argv
            compiler = SafeScriptCompiler()
            result = compiler.compile_file(sys.argv[2], security_only)
            print(json.dumps(result, indent=2))
        else:
            print("SafeScript Compiler Commands:")
            print("  python compiler.py                    # Show main menu")
            print("  python compiler.py menu               # Show main menu")
            print("  python compiler.py test               # Run built-in tests")
            print("  python compiler.py security           # Run security tests")
            print("  python compiler.py file <path>        # Compile specific file")
            print("  python compiler.py file <path> --security # Security-only analysis")
    else:
        show_main_menu()

# ===== DOCUMENTATION =====
"""
ENHANCED SAFESCRIPT COMPILER WITH ADVANCED CYBERSECURITY FEATURES

✅ ENHANCED FEATURES IMPLEMENTED:

1. SECURITY-FOCUSED ANALYSIS MODE:
   - Security-only analysis option in all menu items
   - Filters out non-security warnings when enabled
   - Focuses purely on vulnerability detection
   - Available in Options 1, 2, and 4

2. ENHANCED OPTION 4 (Security Analysis Hub):
   - Run predefined security test cases (original functionality)
   - Analyze user-provided files for security issues
   - Analyze custom code input for security issues
   - Security-only mode for all analysis types

3. AUTOMATIC SECURITY CHECKING:
   - Security analysis is always performed alongside general analysis
   - Security summary included in all results
   - Risk level assessment for all code analysis
   - Security warnings categorized by severity

4. IMPROVED USER EXPERIENCE:
   - Clear analysis type selection (Complete vs Security-Only)
   - Enhanced result display with security focus
   - Better categorization of warning types
   - Command-line support for security-only analysis

✅ USAGE SCENARIOS:

COMPLETE ANALYSIS:
- Shows all warnings (security + general coding issues)
- Best for comprehensive code review
- Includes unused variables, syntax issues, etc.

SECURITY-ONLY ANALYSIS:
- Shows only security-related vulnerabilities
- Perfect for security audits
- Focuses on: hardcoded passwords, weak crypto, SQL injection, buffer overflows, etc.
- Ideal for security teams and penetration testing

✅ NEW COMMAND LINE OPTIONS:
- python compiler.py file mycode.ss --security  # Security-only file analysis

This enhanced implementation provides flexible security analysis options
while maintaining the comprehensive compiler functionality. Users can now
choose between complete analysis or security-focused analysis based on
their specific needs.
"""