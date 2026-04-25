=== AI FRAUD SHIELD — SETUP GUIDE ===

1. INSTALL DEPENDENCIES
   pip install flask googletrans==4.0.0rc1

2. SET YOUR ANTHROPIC API KEY (for AI chatbot)
   Open run.py and replace YOUR_API_KEY_HERE with your actual key
   Get your free key from: https://console.anthropic.com/

3. RUN THE APP
   python run.py
   Then open: http://localhost:5000

=== WHAT EACH FILE DOES ===
app.py          → Flask backend, fraud detection engine, Claude API call
run.py          → Startup script (set API key here)
templates/      → HTML dashboard
static/         → CSS, JS, audio files

=== CHATBOT ===
The AI chatbot uses Claude (claude-sonnet-4-20250514).
Without an API key it uses smart fallback keyword responses.
With API key it answers ANY question in ANY Indian language.
