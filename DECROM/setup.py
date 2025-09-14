#!/usr/bin/env python3
"""
Setup script for SafeScript Compiler Web Application
This script helps set up and run the complete web application
"""

import os
import sys
import subprocess
import webbrowser
import time
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 7):
        print("Python 3.7 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    print(f"Python version: {sys.version}")
    return True

def install_requirements():
    """Install required packages"""
    requirements = [
        'flask',
        'flask-cors',
        'werkzeug'
    ]
    
    print("Installing required packages...")
    for package in requirements:
        try:
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', package])
            print(f"Installed {package}")
        except subprocess.CalledProcessError:
            print(f"Failed to install {package}")
            return False
    return True

def create_project_structure():
    """Create necessary directories and files"""
    print("Creating project structure...")
    
    # Create directories
    os.makedirs('uploads', exist_ok=True)
    os.makedirs('logs', exist_ok=True)
    
    # Create requirements.txt
    requirements_content = """flask>=2.0.0
flask-cors>=3.0.0
werkzeug>=2.0.0
"""
    
    with open('requirements.txt', 'w', encoding='utf-8') as f:
        f.write(requirements_content)
    
    print("Project structure created")
    return True

def create_run_script():
    """Create a convenient run script"""
    run_script_content = """#!/usr/bin/env python3
\"\"\"
Quick start script for SafeScript Compiler
\"\"\"

import subprocess
import sys
import webbrowser
import time
import threading

def open_browser():
    \"\"\"Open browser after a delay\"\"\"
    time.sleep(2)
    webbrowser.open('http://localhost:5000')

def main():
    print("Starting SafeScript Compiler Web Application...")
    print("Opening browser at http://localhost:5000")
    
    # Start browser in background
    browser_thread = threading.Thread(target=open_browser)
    browser_thread.daemon = True
    browser_thread.start()
    
    # Run Flask app
    try:
        subprocess.run([sys.executable, 'flask_backend.py'])
    except KeyboardInterrupt:
        print("\\nSafeScript Compiler stopped")

if __name__ == '__main__':
    main()
"""
    
    with open('run_safescript.py', 'w', encoding='utf-8') as f:
        f.write(run_script_content)
    
    # Make executable on Unix systems
    if os.name != 'nt':
        os.chmod('run_safescript.py', 0o755)
    
    print("Run script created: run_safescript.py")

def check_files():
    """Check if all required files exist"""
    required_files = [
        'flask_backend.py',
        'safescript_frontend.html'
    ]
    
    missing_files = []
    for file in required_files:
        if not os.path.exists(file):
            missing_files.append(file)
    
    if missing_files:
        print(f"Missing required files: {', '.join(missing_files)}")
        print("Please ensure you have saved the Flask backend and HTML frontend files")
        return False
    
    print("All required files present")
    return True

def create_sample_files():
    """Create sample SafeScript files for testing"""
    samples = {
        'basic_example.ss': '''// Basic SafeScript Example
let student_name: string = "safescript_user";
let age: int32 = 20;
let gpa: float32 = 3.75;
let is_enrolled: bool = true;
''',
        'security_example.ss': '''// Security Vulnerability Example
let user_password: string = "123456";
let admin_secret: string = "admin";
let hash_method: string = "md5";
let sql_query: string = "SELECT * FROM users";
let unsafe_func: string = "gets";
let buffer: safe_array<int32, 10>;
let bad_index: int32 = -5;
let result: int32 = buffer[bad_index];
''',
        'clean_code.ss': '''// Clean Code Example
let application_name: string = "SafeScript Calculator";
let version_major: int32 = 1;
let base_value: int32 = 100;
let result: int32 = base_value * 3;
let is_valid: bool = result > 0;
let data_array: safe_array<int32, 10>;
let valid_index: int32 = 5;
let array_value: int32 = data_array[valid_index];
'''
    }
    
    print("Creating sample files...")
    for filename, content in samples.items():
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(content.strip())
        print(f"Created {filename}")

def show_usage_instructions():
    """Display usage instructions"""
    print("\n" + "="*60)
    print("SAFESCRIPT COMPILER WEB APP SETUP COMPLETE!")
    print("="*60)
    print("\nHOW TO USE:")
    print("\n1. START THE APPLICATION:")
    print("   python run_safescript.py")
    print("   (or)")
    print("   python flask_backend.py")
    
    print("\n2. OPEN YOUR BROWSER:")
    print("   http://localhost:5000")
    
    print("\n3. ANALYZE CODE:")
    print("   • Type code directly in the editor")
    print("   • Upload .ss or .txt files") 
    print("   • Use provided sample files")
    print("   • Run security tests")
    
    print("\n4. VIEW RESULTS:")
    print("   • Complete analysis (all warnings)")
    print("   • Security-only analysis (vulnerabilities)")
    print("   • Risk level assessment")
    print("   • Detailed recommendations")
    
    print("\nTROUBLESHOOTING:")
    print("   • Ensure Python 3.7+ is installed")
    print("   • Install required packages: pip install flask flask-cors")
    print("   • Check that port 5000 is available")
    print("   • Make sure all files are in the same directory")
    
    print("\nPROJECT STRUCTURE:")
    print("   ├── flask_backend.py          # Flask server")
    print("   ├── safescript_frontend.html  # Web interface")
    print("   ├── run_safescript.py         # Quick start script")
    print("   ├── uploads/                  # File upload directory")
    print("   ├── *.ss                      # Sample SafeScript files")
    print("   └── requirements.txt          # Python dependencies")
    
    print("\nFEATURES:")
    print("   + Real-time code analysis")
    print("   + Security vulnerability detection")
    print("   + File upload support")
    print("   + Sample code templates")
    print("   + Risk assessment")
    print("   + Professional reporting")
    
    print("\nREADY TO START!")
    print("Run: python run_safescript.py")
    print("="*60)

def main():
    """Main setup function"""
    print("SafeScript Compiler Web App Setup")
    print("="*50)
    
    # Check Python version
    if not check_python_version():
        return False
    
    # Install requirements
    if not install_requirements():
        print("Failed to install requirements")
        return False
    
    # Create project structure
    if not create_project_structure():
        return False
    
    # Check required files
    if not check_files():
        print("\nNEXT STEPS:")
        print("1. Save the Flask backend code as 'flask_backend.py'")
        print("2. Save the HTML frontend code as 'safescript_frontend.html'")
        print("3. Run this setup script again")
        return False
    
    # Create run script
    create_run_script()
    
    # Create sample files
    create_sample_files()
    
    # Show instructions
    show_usage_instructions()
    
    return True

if __name__ == '__main__':
    success = main()
    if success:
        print("\nSetup completed successfully!")
        
        # Ask if user wants to start the app
        response = input("\nWould you like to start the application now? (y/n): ")
        if response.lower() in ['y', 'yes']:
            print("\nStarting SafeScript Compiler...")
            try:
                import subprocess
                subprocess.run([sys.executable, 'run_safescript.py'])
            except KeyboardInterrupt:
                print("\nSetup completed. You can start the app later with: python run_safescript.py")
    else:
        print("\nSetup failed. Please check the errors above.")
        sys.exit(1)