# 🛡️ ScamTrace AI
### AI-Powered Digital Scam Detection & Threat Intelligence

ScamTrace AI is an intelligent web application designed to help users identify, understand, and protect themselves from potential digital scams, phishing messages, and suspicious URLs.

It combines rule-based analysis with AI-powered investigation to detect warning signs, explain potential threats, and recommend practical safety measures.

## 🚀 Key Features

- **Scam Detection:** Analyzes suspicious messages, emails, and URLs.
- **Risk Assessment:** Provides a risk score and identifies suspicious indicators.
- **AI-Powered Investigation:** Uses Groq AI with Google Gemini as a fallback provider.
- **Threat Explanation:** Explains warning signs and possible impersonation attempts.
- **Attack Reconstruction:** Describes how a potential scam may work.
- **Protection Recommendations:** Provides actionable safety advice.
- **Interactive Dashboard:** Presents investigation results through a user-friendly interface.

## 🧠 How It Works

1. The user pastes a suspicious message, email, or URL into the application.
2. The Python-based analyzer checks for suspicious patterns and indicators.
3. The application generates a risk assessment.
4. The AI engine investigates the submitted content.
5. The dashboard displays the findings, threat explanation, and recommended actions.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| HTML5 | Frontend structure |
| CSS3 | Dashboard styling |
| JavaScript | Interactive functionality |
| Groq API | Primary AI analysis |
| Google Gemini API | Fallback AI analysis |
| Git & GitHub | Version control |

## 📂 Project Structure

```text
ScamTraceAI/
│
├── services/
│   ├── analyzer.py
│   └── ai_engine.py
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
│
├── templates/
│   └── index.html
│
├── app.py
├── requirements.txt
├── .gitignore
└── README.md
```

## ⚙️ Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/younus-knows-code/scamtrace-ai-test.git
```

### 2. Navigate into the project

```bash
cd scamtrace-ai-test
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the virtual environment

**Windows:**

```powershell
.venv\Scripts\activate
```

### 5. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Configure API keys

Create a `.env` file in the project root directory:

```env
GROQ_API_KEY=your_groq_api_key
GEMINI_API_KEY=your_gemini_api_key
```

Groq is the primary AI provider. Gemini is configured as a fallback.

Never upload your `.env` file or expose your API keys publicly.

### 7. Run the application

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

## 🔐 Security & Limitations

- ScamTrace AI is an assistance tool, not a guarantee of scam detection.
- Risk scores are heuristic assessments, not statistically calibrated probabilities.
- AI-generated findings may occasionally be inaccurate.
- Submitted URLs are analyzed as text; the application does not independently verify website ownership.
- Users should never share passwords, OTPs, banking credentials, or other sensitive information.
- The current version analyzes content pasted by the user and does not automatically access Gmail or other inboxes.

## 🎯 Project Objective

The objective of ScamTrace AI is to make digital safety more accessible by helping users recognize suspicious communication, understand common scam techniques, and make informed decisions before interacting with potentially dangerous content.

## 👨‍💻 Developed By

**Mohammed Younus Ahmed Ansari**

B.Tech Student | AI & Cybersecurity Project

---

*ScamTrace AI — Detect. Explain. Prevent.*
