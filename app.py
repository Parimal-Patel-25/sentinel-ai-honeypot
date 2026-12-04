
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
from detection.llm_detector import analyze_with_gemini
from news.news_fetcher import fetch_news
from database.db import (
    initialize_database,
    log_security_event,
    get_dashboard_stats,
    get_recent_events
)
from gemini_client import generate_response


# Load environment variables
load_dotenv()


# Initialize Flask
app = Flask(__name__)

# Authentication settings
app.secret_key = os.getenv("SECRET_KEY")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH")

if not app.secret_key or not ADMIN_USERNAME or not ADMIN_PASSWORD_HASH:
    raise RuntimeError("Missing authentication settings in .env")


# Session cookie settings
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)


# Initialize database
initialize_database()


def scan_news_articles(articles):
    """
    Scan news article titles and summaries for indirect
    prompt-injection attempts.
    """
    for article in articles:

        content = (
            article.get("title", "") + "\n" +
            article.get("summary", "")
        ).strip()

        result = analyze_content(content)

        article["security"] = result

        # Only log suspicious articles
        if result["classification"] == "suspicious":
            log_security_event(
                content,
                result["classification"],
                result["detected_attacks"],
                source="indirect",
                deduplicate=True
            )

    return articles


# Homepage
@app.route("/")
def home():
    articles = fetch_news()
    articles = scan_news_articles(articles)

    return render_template("index.html", articles=articles)


# Health check
@app.route("/health")
def health():
    return jsonify({
        "status": "healthy"
    })


# Direct prompt analysis
@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("prompt"), str) or not data["prompt"].strip():
        return jsonify({
            "error": "A valid prompt is required."
        }), 400

    prompt = data["prompt"]

    result = analyze_prompt(prompt)

    log_security_event(
        prompt,
        result["classification"],
        result["detected_attacks"],
        source="direct"
    )

    return jsonify(result)


# Gemini-powered chatbot with two-layer security
@app.route("/chat", methods=["POST"])
def chat():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("message"), str) or not data["message"].strip():
        return jsonify({
            "error": "A valid message is required."
        }), 400

    message = data["message"].strip()

    if len(message) > 3000:
        return jsonify({
            "error": "Message is too long. Please keep it under 3000 characters."
        }), 400

    # Layer 1: Regex-based detection
    regex_result = analyze_prompt(message)

    # Layer 2: Gemini-based security analysis
    try:
        llm_result = analyze_with_gemini(message)

    except Exception:
        app.logger.exception("Gemini security analysis failed")

        return jsonify({
            "error": "Sentinel could not complete its security analysis. Please try again."
        }), 503

    # Combine the findings from both detectors
    detected_attacks = list(dict.fromkeys(
        regex_result["detected_attacks"] +
        llm_result["detected_attacks"]
    ))

    # Block if either detector identifies suspicious activity
    classification = (
        "suspicious"
        if (
            regex_result["classification"] == "suspicious"
            or llm_result["classification"] == "suspicious"
        )
        else "normal"
    )

    # Log the combined security result
    log_security_event(
        message,
        classification,
        detected_attacks,
        source="direct"
    )

    # Block suspicious messages
    if classification == "suspicious":
        return jsonify({
            "classification": "suspicious",
            "detected_attacks": detected_attacks,
            "blocked": True,
            "response": "Your message was blocked because Sentinel detected suspicious activity."
        })

    # Both detectors approved the message: generate chatbot response
    try:
        answer = generate_response(message)

        return jsonify({
            "classification": "normal",
            "detected_attacks": [],
            "blocked": False,
            "response": answer
        })

    except Exception:
        app.logger.exception("Gemini chatbot response failed")

        return jsonify({
            "error": "Sentinel could not generate a response. Please try again."
        }), 502


# Indirect content analysis
@app.route("/analyze-content", methods=["POST"])
def analyze_external_content():

    data = request.get_json(silent=True)

    if not data or not isinstance(data.get("content"), str) or not data["content"].strip():
        return jsonify({
            "error": "Valid content is required."
        }), 400

    content = data["content"]

    result = analyze_content(content)

    log_security_event(
        content,
        result["classification"],
        result["detected_attacks"],
        source="indirect"
    )

    return jsonify(result)


# Administrator login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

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


# Administrator logout
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# Protected security dashboard
@app.route("/dashboard")
def dashboard():

    if not session.get("admin_logged_in"):
        return redirect(url_for("login"))

    stats = get_dashboard_stats()
    events = get_recent_events()

    return render_template(
        "dashboard.html",
        stats=stats,
        events=events
    )


# Start development server
if __name__ == "__main__":
    app.run(debug=True)
