
from flask import Flask, jsonify, request, render_template
from detection.detector import analyze_prompt
from news.news_fetcher import fetch_news
from database.db import initialize_database, log_security_event


# Initialize the Flask application
app = Flask(__name__)


# Initialize the database and create its tables
initialize_database()


# Homepage route
@app.route("/")
def home():

    # Retrieve the latest news articles
    articles = fetch_news()

    # Send the articles to our homepage
    return render_template("index.html", articles=articles)


# Health check route
@app.route("/health")
def health():
    return jsonify({
        "status": "healthy"
    })


# Prompt analysis API endpoint
@app.route("/analyze", methods=["POST"])
def analyze():

    # Get the JSON data sent by the user
    data = request.get_json(silent=True)

    # Check that the request contains a valid prompt
    if not data or not isinstance(data.get("prompt"), str) or not data["prompt"].strip():
        return jsonify({
            "error": "A valid prompt is required."
        }), 400

    # Store the submitted prompt
    prompt = data["prompt"]

    # Analyze the submitted prompt
    result = analyze_prompt(prompt)

    # Save the analysis results to SQLite
    log_security_event(
        prompt,
        result["classification"],
        result["detected_attacks"]
    )

    # Return the detector's results as JSON
    return jsonify(result)


# Start the development server
if __name__ == "__main__":
    app.run(debug=True)
