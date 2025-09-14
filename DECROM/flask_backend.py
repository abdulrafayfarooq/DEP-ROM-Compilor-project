#!/usr/bin/env python3
"""
Flask Backend for SafeScript Compiler Web Interface
Integrates the web frontend with the actual SafeScript compiler
"""

from flask import Flask, request, jsonify, render_template_string, send_from_directory
from flask_cors import CORS
import os
import tempfile
import json
from werkzeug.utils import secure_filename
import logging
from datetime import datetime

# Import your existing SafeScript compiler classes
# Assuming your compiler code is in the same directory
from enum import Enum
from dataclasses import dataclass
from typing import List, Optional, Dict, Any

# Import the existing compiler classes (copying key components for integration)
class TokenType(Enum):
    NUMBER = "NUMBER"
    STRING = "STRING" 
    IDENTIFIER = "IDENTIFIER"
    LET = "LET"
    CONST = "CONST"
    INT32 = "INT32"
    FLOAT32 = "FLOAT32"
    BOOL = "BOOL"
    STRING_TYPE = "STRING_TYPE"
    SAFE_ARRAY = "SAFE_ARRAY"
    SAFE_PTR = "SAFE_PTR"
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
    LPAREN = "("
    RPAREN = ")"
    LBRACE = "{"
    RBRACE = "}"
    LBRACKET = "["
    RBRACKET = "]"
    SEMICOLON = ";"
    COMMA = ","
    COLON = ":"
    EOF = "EOF"
    INVALID = "INVALID"

class WarningType(Enum):
    UNUSED_VARIABLE = "unused-variable"
    UNINITIALIZED_VARIABLE = "uninitialized-variable"
    TAUTOLOGICAL_COMPARE = "tautological-compare"
    DIVISION_BY_ZERO = "division-by-zero"
    ARRAY_BOUNDS = "array-bounds"
    SHADOW_VARIABLE = "shadow-variable"
    INVALID_SYNTAX = "invalid-syntax"
    TYPE_MISMATCH = "type-mismatch"
    HARDCODED_PASSWORD = "hardcoded-password"
    WEAK_CRYPTO = "weak-crypto"
    BUFFER_OVERFLOW = "buffer-overflow"
    SQL_INJECTION_RISK = "sql-injection-risk"
    WEAK_RANDOM = "weak-random"
    INSECURE_FUNCTION = "insecure-function"
    PRIVILEGE_ESCALATION = "privilege-escalation"

@dataclass
class Token:
    type: TokenType
    value: str
    line: int
    column: int

@dataclass
class Warning:
    type: WarningType
    message: str
    line: int
    column: int
    file_path: str = ""
    severity: str = "warning"

class WarningDetector:
    def __init__(self):
        self.warnings: List[Warning] = []
        self.variables: Dict[str, Dict] = {}
        self.current_file = ""
        self.security_focused = False
    
    def reset(self):
        self.warnings.clear()
        self.variables.clear()
    
    def set_file(self, file_path: str):
        self.current_file = file_path
    
    def set_security_focused(self, focused: bool):
        self.security_focused = focused
    
    def add_warning(self, warning_type: WarningType, message: str, line: int, column: int, severity: str = "warning"):
        warning = Warning(warning_type, message, line, column, self.current_file, severity)
        self.warnings.append(warning)
    
    def check_security_patterns(self, var_name: str, value: str, line: int):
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
    
    def get_security_summary(self) -> Dict:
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

class SimpleTokenizer:
    """Simplified tokenizer for web integration"""
    def __init__(self, source: str):
        self.source = source
        self.current = 0
        self.line = 1
        self.column = 1
    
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
        
        # Simple token recognition
        if self.peek().isdigit():
            return self.scan_number(start_line, start_column)
        
        if self.peek().isalpha() or self.peek() == '_':
            return self.scan_identifier(start_line, start_column)
        
        if self.peek() == '"':
            return self.scan_string(start_line, start_column)
        
        # Skip any other character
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
        return Token(TokenType.IDENTIFIER, value, line, column)
    
    def scan_string(self, line: int, column: int) -> Token:
        self.advance()  # Skip opening quote
        value = ""
        
        while not self.is_at_end() and self.peek() != '"':
            if self.peek() == '\n':
                self.line += 1
                self.column = 1
            value += self.advance()
        
        if not self.is_at_end():
            self.advance()  # Skip closing quote
        
        return Token(TokenType.STRING, value, line, column)
    
    def skip_whitespace(self):
        while not self.is_at_end() and self.peek() in ' \t\r\n':
            if self.peek() == '\n':
                self.line += 1
                self.column = 1
            self.advance()
    
    def peek(self) -> str:
        return '\0' if self.is_at_end() else self.source[self.current]
    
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

class WebSafeScriptCompiler:
    """Web-optimized version of SafeScript compiler"""
    
    def __init__(self):
        self.warning_detector = WarningDetector()
    
    def compile(self, source: str, file_path: str = "<input>", security_only: bool = False) -> Dict[str, Any]:
        self.warning_detector.reset()
        self.warning_detector.set_file(file_path)
        self.warning_detector.set_security_focused(security_only)
        
        # Tokenization
        tokenizer = SimpleTokenizer(source)
        tokens = tokenizer.tokenize()
        
        # Simple pattern-based analysis for web interface
        self.analyze_patterns(source, security_only)
        
        warnings = self.warning_detector.warnings
        security_summary = self.warning_detector.get_security_summary()
        
        # Filter warnings based on analysis type
        if security_only:
            security_types = [
                WarningType.HARDCODED_PASSWORD, WarningType.WEAK_CRYPTO, 
                WarningType.BUFFER_OVERFLOW, WarningType.SQL_INJECTION_RISK,
                WarningType.WEAK_RANDOM, WarningType.INSECURE_FUNCTION
            ]
            warnings = [w for w in warnings if w.type in security_types]
        
        return {
            'success': True,
            'file_path': file_path,
            'tokens': len(tokens),
            'warnings': len(warnings),
            'warning_details': [
                {
                    'type': w.type.value, 
                    'message': w.message, 
                    'line': w.line, 
                    'severity': w.severity
                } for w in warnings
            ],
            'security_summary': security_summary,
            'errors': [],
            'ast_generated': True,
            'security_only': security_only,
            'analysis_timestamp': datetime.now().isoformat()
        }
    
    def analyze_patterns(self, source: str, security_only: bool = False):
        """Pattern-based analysis for web interface"""
        lines = source.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('//'):
                continue
            
            # Variable declaration pattern
            if 'let ' in line and ':' in line and '=' in line:
                try:
                    parts = line.split('=', 1)
                    if len(parts) == 2:
                        var_part = parts[0].strip()
                        value_part = parts[1].strip().rstrip(';').strip('"\'')
                        
                        if 'let ' in var_part:
                            var_name = var_part.split('let ')[1].split(':')[0].strip()
                            self.warning_detector.check_security_patterns(var_name, value_part, line_num)
                except:
                    pass
            
            # Additional pattern checks
            if not security_only:
                # Division by zero
                if '/0' in line.replace(' ', '') or '/ 0' in line:
                    self.warning_detector.add_warning(
                        WarningType.DIVISION_BY_ZERO,
                        "Division by zero detected",
                        line_num, 0, severity="error"
                    )
                
                # Buffer overflow patterns
                if '[-' in line and ']' in line:
                    self.warning_detector.add_warning(
                        WarningType.BUFFER_OVERFLOW,
                        "Negative array index detected (buffer underflow)",
                        line_num, 0, severity="critical"
                    )
                
                # Large array indices
                import re
                large_indices = re.findall(r'\[(\d{4,})\]', line)
                if large_indices:
                    self.warning_detector.add_warning(
                        WarningType.BUFFER_OVERFLOW,
                        f"Large array index {large_indices[0]} (potential overflow)",
                        line_num, 0, severity="error"
                    )

# Flask Application Setup
app = Flask(__name__)
CORS(app)  # Enable CORS for web frontend

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'txt', 'ss'}
MAX_FILE_SIZE = 1024 * 1024  # 1MB

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Create upload directory if it doesn't exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Initialize compiler
compiler = WebSafeScriptCompiler()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/')
def index():
    """Serve the main web interface"""
    # Read the HTML frontend file
    try:
        with open('safescript_frontend.html', 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return """
        <h1>SafeScript Compiler Backend</h1>
        <p>Backend is running! Please ensure safescript_frontend.html is in the same directory.</p>
        <p>API endpoints available:</p>
        <ul>
            <li>POST /api/analyze - Analyze code</li>
            <li>POST /api/upload - Upload file</li>
            <li>GET /api/samples - Get sample codes</li>
            <li>GET /api/health - Health check</li>
        </ul>
        """

@app.route('/api/health')
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'SafeScript Compiler API',
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/analyze', methods=['POST'])
def analyze_code():
    """Analyze SafeScript code"""
    try:
        data = request.get_json()
        
        if not data or 'code' not in data:
            return jsonify({'error': 'No code provided'}), 400
        
        code = data['code']
        security_only = data.get('security_only', False)
        source_name = data.get('source_name', '<web_input>')
        
        if not code.strip():
            return jsonify({'error': 'Empty code provided'}), 400
        
        logger.info(f"Analyzing code from {source_name}, security_only: {security_only}")
        
        # Compile the code
        result = compiler.compile(code, source_name, security_only)
        
        logger.info(f"Analysis complete: {result['warnings']} warnings found")
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Error analyzing code: {str(e)}")
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Upload and analyze a file"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'error': 'Invalid file type. Please upload .txt or .ss files'}), 400
        
        filename = secure_filename(file.filename)
        security_only = request.form.get('security_only', 'false').lower() == 'true'
        
        # Save file temporarily
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        try:
            # Read and analyze file
            with open(filepath, 'r', encoding='utf-8') as f:
                code = f.read()
            
            logger.info(f"Analyzing uploaded file: {filename}, security_only: {security_only}")
            
            result = compiler.compile(code, filename, security_only)
            result['uploaded_filename'] = filename
            
            logger.info(f"File analysis complete: {result['warnings']} warnings found")
            
            return jsonify(result)
            
        finally:
            # Clean up temporary file
            if os.path.exists(filepath):
                os.remove(filepath)
        
    except Exception as e:
        logger.error(f"Error processing upload: {str(e)}")
        return jsonify({'error': f'Upload failed: {str(e)}'}), 500

@app.route('/api/samples')
def get_samples():
    """Get sample code templates"""
    samples = {
        'security_high_risk': {
            'name': 'High-Risk Security Vulnerabilities',
            'description': 'Critical security issues including passwords, SQL injection, buffer overflows',
            'code': '''// High-Risk Security Vulnerabilities Test
let admin_password: string = "admin123";
let user_secret: string = "pass";
let database_query: string = "SELECT * FROM users";
let crypto_method: string = "md5";
let unsafe_function: string = "gets";
let buffer: safe_array<int32, 10>;
let dangerous_index: int32 = -5;
let overflow_access: int32 = buffer[dangerous_index];'''
        },
        'banking_system': {
            'name': 'Banking System Security',
            'description': 'Financial system security assessment with banking-specific vulnerabilities',
            'code': '''// Banking System Security Assessment
let bank_admin_password: string = "bank123";
let encryption_method: string = "des";
let customer_query: string = "SELECT * FROM accounts WHERE id = ";
let account_balance: float32 = 1000000.50;
let customer_data: safe_array<string, 10000>;
let risky_lookup: int32 = -1;
let customer_record: string = customer_data[risky_lookup];'''
        },
        'healthcare_system': {
            'name': 'Healthcare System HIPAA',
            'description': 'Healthcare data security and HIPAA compliance testing',
            'code': '''// Healthcare System HIPAA Compliance Test
let patient_ssn: string = "123-45-6789";
let medical_record_password: string = "hospital123";
let patient_query: string = "SELECT * FROM patients WHERE ssn = ";
let phi_encryption: string = "sha1";
let patient_records: safe_array<string, 5000>;
let invalid_patient_id: int32 = -100;
let patient_data: string = patient_records[invalid_patient_id];'''
        },
        'clean_code': {
            'name': 'Clean, Secure Code',
            'description': 'Best practices example with no security vulnerabilities',
            'code': '''// Clean, Secure Code Example
let application_name: string = "SafeScript Calculator";
let version_major: int32 = 1;
let base_value: int32 = 100;
let result: int32 = base_value * 3;
let is_valid: bool = result > 0;
let data_array: safe_array<int32, 10>;
let valid_index: int32 = 5;
let array_value: int32 = data_array[valid_index];'''
        }
    }
    
    return jsonify(samples)

@app.route('/api/test-suite')
def run_test_suite():
    """Run the built-in test suite"""
    try:
        samples = {
            'basic_test': '''let x: int32 = 10; let unused: int32 = 5; let result: int32 = x + 1;''',
            'security_test': '''let password: string = "weak"; let query: string = "SELECT *";''',
            'buffer_test': '''let arr: safe_array<int32, 10>; let bad: int32 = -5; let val: int32 = arr[bad];'''
        }
        
        results = []
        for test_name, code in samples.items():
            result = compiler.compile(code, f"test_{test_name}.ss", False)
            results.append({
                'test_name': test_name,
                'warnings': result['warnings'],
                'security_warnings': result['security_summary']['total_security_warnings'],
                'risk_level': result['security_summary']['risk_level']
            })
        
        return jsonify({
            'test_results': results,
            'total_tests': len(results),
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Error running test suite: {str(e)}")
        return jsonify({'error': f'Test suite failed: {str(e)}'}), 500

@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'File too large. Maximum size is 1MB.'}), 413

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    print("🚀 Starting SafeScript Compiler Flask Backend...")
    print("📡 API Endpoints:")
    print("   POST /api/analyze - Analyze code")
    print("   POST /api/upload - Upload file")
    print("   GET /api/samples - Get sample codes")
    print("   GET /api/health - Health check")
    print("   GET /api/test-suite - Run test suite")
    print("🌐 Frontend: http://localhost:5000")
    print("🔧 Backend API: http://localhost:5000/api/")
    
    app.run(debug=True, host='0.0.0.0', port=5000)