#!/usr/bin/env python3
"""
Quick start script for SafeScript Compiler
"""

import subprocess
import sys
import webbrowser
import time
import threading

def open_browser():
    """Open browser after a delay"""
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
        print("\nSafeScript Compiler stopped")

if __name__ == '__main__':
    main()
