from flask import Flask, render_template, request
import requests
import json

app = Flask(__name__)

# ---------------------------
# Replace with your Google Safe Browsing API key
API_KEY = "AIzaSyAZ5MVfAbifhCezCCgBIw09lCKfCS0VsFw"
SAFE_BROWSING_URL = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"
# ---------------------------

def run_scan(url):
    """
    Checks the given URL against Google Safe Browsing API.
    Returns a warning if unsafe, otherwise confirms safe.
    """
    payload = {
        "client": {
            "clientId": "my-url-checker",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(SAFE_BROWSING_URL, data=json.dumps(payload))
        result = response.json()

        if result.get("matches"):
            threat = result['matches'][0]['threatType']
            return f"""⚠️ UNSAFE URL detected: {url}
Threat type: {threat}"""
        else:
            return f"✔ This URL appears safe: {url}"

    except Exception as e:
        return f"❌ Error checking URL: {e}"


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        url = request.form.get("url")  # Input field name in HTML
        if url:
            result = run_scan(url)
        else:
            result = "Please enter a URL to scan."
    return render_template("index.html", result=result)


if __name__ == "__main__":
    app.run(debug=True)
