
from flask import Flask, jsonify

# Initialize the Flask application
app = Flask(__name__)


# Homepage route
@app.route("/")
def home():
    return jsonify({
        "application": "Sentinel",
        "description": "AI Honeypot and Prompt Injection Detection Lab",
        "status": "running"
    })


# Health check route
@app.route("/health")
def health():
    return jsonify({
        "status": "healthy"
    })


# Start the development server
if __name__ == "__main__":
    app.run(debug=True)
