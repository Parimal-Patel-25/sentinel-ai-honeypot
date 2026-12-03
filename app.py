
import os

from dotenv import load_dotenv
from flask import (
    Flask,
    jsonify,
    request,
    render_template,
    session,
    redirect,
    url_for
)
from werkzeug.security import check_password_hash

from detection.detector import analyze_prompt
from detection.content_detection import analyze_content
from news.news_fetcher import fetch_news
from database.db import (
    initialize_database,
    log_security_event,
    get_dashboard_stats,
    get_recent_events
)


# Load environment variables from .env
load_dotenv()


# Initialize the Flask application
app = Flask(__name__)

# Load authentication settings
app.secret_key = os.getenv("SECRET_KEY")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH")

# Make sure required settings are available
if not app.secret_key or not ADMIN_USERNAME or not ADMIN_PASSWORD_HASH:
    raise RuntimeError("Missing authentication settings in .env")

# Configure session cookie settings
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)


# Initialize the database
initialize_database()


# Homepage route
@app.route("/")
def home():

    articles = fetch_news()

    return render_template("index.html", articles=articles)


# Health check route
@app.route("/health")
def health():

    return jsonify({
        "status": "healthy"
    })


# Direct prompt analysis API endpoint
@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("prompt"), str) or not data["prompt"].strip():
        return jsonify({
            "error": "A valid prompt is required."
        }), 400

    prompt = data["prompt"]

    # Analyze the user's prompt
    result = analyze_prompt(prompt)

    # Save the security event as a direct interaction
    log_security_event(
        prompt,
        result["classification"],
        result["detected_attacks"],
        source="direct"
    )

    return jsonify(result)


# Indirect content analysis API endpoint
@app.route("/analyze-content", methods=["POST"])
def analyze_external_content():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("content"), str) or not data["content"].strip():
        return jsonify({
            "error": "Valid content is required."
        }), 400

    content = data["content"]

    # Analyze external content
    result = analyze_content(content)

    # Save the security event as an indirect interaction
    log_security_event(
        content,
        result["classification"],
        result["detected_attacks"],
        source="indirect"
    )

    return jsonify(result)


# Administrator login route
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Check the username and password
        if (
            username == ADMIN_USERNAME
            and check_password_hash(ADMIN_PASSWORD_HASH, password)
        ):
            session.clear()
            session["admin_logged_in"] = True

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            error="Invalid username or password."
        ), 401

    return render_template("login.html")


# Administrator logout route
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# Protected security dashboard route
@app.route("/dashboard")
def dashboard():

    # Redirect visitors who are not logged in
    if not session.get("admin_logged_in"):
        return redirect(url_for("login"))

    # Retrieve database statistics
    stats = get_dashboard_stats()

    # Retrieve recent security events
    events = get_recent_events()

    return render_template(
        "dashboard.html",
        stats=stats,
        events=events
    )


# Start the development server
if __name__ == "__main__":
    app.run(debug=True)
