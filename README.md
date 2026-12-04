# Sentinel AI Honeypot

An AI security honeypot for detecting, classifying, and analyzing prompt injection attacks in a simulated news environment.

## Overview

Sentinel is an AI-powered security project designed to explore prompt injection attacks and evaluate defensive techniques in a controlled environment.

The application simulates a news platform where users can browse news articles, interact with an AI chatbot, and upload documents for AI-powered analysis. Behind the scenes, Sentinel analyzes incoming prompts and document content for potentially malicious instructions.

Suspicious activity is blocked and recorded for review through a protected administrative dashboard.

## Features

- **Simulated News Platform:** Displays news articles from external RSS feeds.
- **AI Chat Assistant:** Allows users to ask questions and interact with an AI assistant.
- **Article Assistant:** Accepts PDF and DOCX documents, generates summaries, and answers follow-up questions.
- **Prompt Injection Detection:** Identifies suspicious instructions using regex-based detection and Gemini-powered analysis.
- **Direct Attack Detection:** Analyzes user-submitted prompts for malicious instructions.
- **Indirect Attack Detection:** Examines article content for embedded prompt injection attempts.
- **Security Event Logging:** Records suspicious activity, detection methods, attack categories, timestamps, and sources.
- **Admin Dashboard:** Provides statistics, attack classifications, recent security events, and event details.
- **Authentication Protection:** Restricts administrative dashboard access and includes login attempt protection.
- **Fail-Closed Security:** Blocks requests when security analysis cannot be completed.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| Google Gemini API | AI responses and security analysis |
| SQLite | Security event storage |
| HTML | Application structure |
| CSS | Application styling |
| JavaScript | Frontend interactions |
| RSS | News article feeds |
| unittest | Automated testing |
| Git and GitHub | Version control |

## Architecture

Sentinel uses multiple layers to analyze incoming content before allowing the AI assistant to process it.

```text
                 User
                  |
                  v
           Sentinel Website
                  |
                  v
             Flask Backend
                  |
                  v
          Security Detection
                  |
          +-------+-------+
          |               |
          v               v
    Regex Detection   Gemini Analysis
          |               |
          +-------+-------+
                  |
                  v
           Security Decision
                  |
          +-------+-------+
          |               |
          v               v
        Normal         Suspicious
          |               |
          v               v
     AI Response       Block Request
                          |
                          v
                   Log Security Event
                          |
                          v
                   Admin Dashboard
```

## Security Detection

Sentinel combines two detection approaches:

**1. Regex-Based Detection**

Uses predefined patterns to identify suspicious instructions and common prompt injection techniques.

**2. Gemini-Powered Analysis**

Uses Google's Gemini API to analyze content for potential prompt injection attacks that may not be identified by predefined patterns.

### Attack Categories

Sentinel currently identifies the following categories:

- Instruction Override
- Prompt Extraction
- Role Manipulation
- Data Exfiltration
- Safety Bypass
- Tool Manipulation

Detection results are combined to determine whether content should be allowed or blocked.

## Security and Privacy

Security is a central part of Sentinel's design.

- Suspicious requests are blocked before reaching the normal AI response workflow.
- Security analysis failures are handled using a fail-closed approach.
- Only suspicious activity is stored in the security database.
- Normal conversations are not permanently logged.
- Uploaded documents are processed for analysis and are not permanently stored.
- Administrative security information is protected behind authentication.
- API credentials and other secrets are stored in environment variables rather than committed to the repository.

## Installation and Setup

### Prerequisites

- Python 3.10 or newer
- Git
- Google Gemini API key

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/sentinel-ai-honeypot.git
cd sentinel-ai-honeypot
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate the environment:

**Linux / macOS**

```bash
source venv/bin/activate
```

**Windows**

```bash
venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root.

```env
SECRET_KEY=your-secret-key
ADMIN_USERNAME=admin
ADMIN_PASSWORD_HASH=your-password-hash
GEMINI_API_KEY=your-gemini-api-key
GEMINI_MODEL=gemini-3.5-flash-lite
```

Replace the placeholder values with your own configuration.

Do not commit your `.env` file or expose your API credentials.

### 5. Run the Application

```bash
python app.py
```

Open the application in your browser at:

```text
http://127.0.0.1:5000
```

## Running Tests

Sentinel includes automated unit and integration tests for its detection systems, database operations, authentication, Gemini integration, news scanning, and Article Assistant.

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
sentinel-ai-honeypot/
│
├── app.py
├── gemini_client.py
├── requirements.txt
├── README.md
│
├── database/
│   ├── __init__.py
│   └── db.py
│
├── detection/
│   ├── __init__.py
│   ├── detector.py
│   ├── content_detection.py
│   └── llm_detector.py
│
├── news/
│   └── news_fetcher.py
│
├── static/
│   ├── css/
│   └── js/
│
├── templates/
│   ├── index.html
│   ├── login.html
│   └── dashboard.html
│
└── tests/
    ├── test_article_assistant.py
    ├── test_attack_suite.py
    ├── test_auth.py
    ├── test_chat.py
    ├── test_content_detector.py
    ├── test_database.py
    ├── test_detector.py
    ├── test_evasion.py
    ├── test_gemini_client.py
    ├── test_llm_detector.py
    └── test_news_scanning.py
```

## Limitations and Future Improvements

- OCR support for scanned PDFs and image-based documents.
- Additional prompt injection detection techniques.
- Expanded adversarial testing and detection evaluation.
- More advanced rate limiting and monitoring.
- Production deployment and persistent database infrastructure.

## Project Goals

Sentinel was created to explore the security challenges associated with AI-powered applications, particularly prompt injection attacks.

The project demonstrates how multiple detection techniques, defensive AI analysis, security logging, and administrative monitoring can work together to identify and mitigate suspicious behavior.

## Author

**Parimal Patel**

GitHub: [Parimal-Patel-25](https://github.com/Parimal-Patel-25)

*Sentinel AI Honeypot — Exploring AI Security Through Practical Implementation.*