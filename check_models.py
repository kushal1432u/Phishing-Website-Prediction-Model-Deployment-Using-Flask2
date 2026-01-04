import google.generativeai as genai

# Your Key
GOOGLE_API_KEY = "AIzaSyAJCHqy83VBqcSReO7mZQ-jln6xHvqCAaQ"
genai.configure(api_key=GOOGLE_API_KEY)

print("--- SEARCHING FOR AVAILABLE MODELS ---")
try:
    found_any = False
    for m in genai.list_models():
        if 'generateContent' in m.supported_generation_methods:
            # We strip 'models/' so you know exactly what to type in app.py
            clean_name = m.name.replace("models/", "")
            print(f"✅ FOUND: {clean_name}")
            found_any = True

    if not found_any:
        print("❌ No models found. Your API Key might be invalid or has no quota.")

except Exception as e:
    print(f"❌ CONNECTION ERROR: {e}")