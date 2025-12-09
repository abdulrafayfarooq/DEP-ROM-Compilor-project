# SafeScript Compiler

A cybersecurity-focused static analysis tool that detects security vulnerabilities and code quality issues in real-time.

## Features

- **Security Vulnerability Detection**: SQL injection, buffer overflows, weak cryptography, hardcoded passwords
- **Dual Analysis Modes**: Complete analysis or security-only scanning
- **Web Interface**: Modern UI with code editor and file upload
- **Real-time Feedback**: Instant analysis with severity levels (CRITICAL, ERROR, WARNING)
- **Risk Assessment**: Automatic risk level calculation (LOW, MEDIUM, HIGH)

## Security Checks

1. Hardcoded passwords and secrets
2. SQL injection risks
3. Weak cryptography (MD5, SHA1, DES)
4. Insecure functions (gets, strcpy, sprintf)
5. Buffer overflow vulnerabilities
6. Weak random number generation

## Tech Stack

**Frontend**: HTML5, CSS3, JavaScript  
**Backend**: Python 3.7+, Flask, Flask-CORS  
**Deployment**: Netlify (Frontend), Python server (Backend)

## Quick Start

### Frontend (Static)
1. Open `index.html` in browser, or
2. Deploy to Netlify/Vercel

### Backend (Flask API)
```bash
cd DECROM
pip install -r requirements.txt
python flask_backend.py
