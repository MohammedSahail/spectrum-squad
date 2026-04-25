"""
Startup script for AI Fraud Shield
Run: python run.py
"""
import os
import sys

# ==============================
# SET YOUR ANTHROPIC API KEY HERE
# ==============================
os.environ["ANTHROPIC_API_KEY"] = "YOUR_API_KEY_HERE"
# Get your key from: https://console.anthropic.com/

from app import app

if __name__ == "__main__":
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key or key == "YOUR_API_KEY_HERE":
        print("WARNING: ANTHROPIC_API_KEY not set!")
        print("   Edit run.py and add your key from https://console.anthropic.com/")
        print("   The chatbot will use fallback responses until key is added.")
    else:
        print("Anthropic API Key loaded")
    
    print("Starting AI Fraud Shield on http://localhost:5000")
    app.run(debug=True)
