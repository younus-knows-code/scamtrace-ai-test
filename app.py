from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from uuid import uuid4
from time import time as now

from flask import Flask, jsonify, render_template, request

from services.analyzer import analyze_content
from services.ai_engine import investigate_scam

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024

# Background AI workers. Rule-based analysis never waits for Gemini.
AI_EXECUTOR = ThreadPoolExecutor(max_workers=4)
AI_JOBS = {}
AI_JOBS_LOCK = Lock()
AI_JOB_TTL_SECONDS = 15 * 60


def run_ai_job(job_id, content, content_type):
    try:
        result = investigate_scam(content, content_type)
    except Exception:
        app.logger.exception("Background AI investigation failed")
        result = {
            "success": False,
            "error": "AI investigation is temporarily unavailable."
        }

    with AI_JOBS_LOCK:
        AI_JOBS[job_id] = {
            "status": "completed",
            "result": result,
            "updated_at": now()
        }


def remove_expired_jobs():
    cutoff = now() - AI_JOB_TTL_SECONDS
    with AI_JOBS_LOCK:
        expired = [
            job_id for job_id, job in AI_JOBS.items()
            if job.get("updated_at", 0) < cutoff
        ]
        for job_id in expired:
            AI_JOBS.pop(job_id, None)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    content = data.get("content", "")
    content_type = data.get("content_type", "message")

    if not isinstance(content, str):
        return jsonify({"success": False, "error": "Content must be text."}), 400

    content = content.strip()
    if not content:
        return jsonify({
            "success": False,
            "error": "Please enter content to investigate."
        }), 400

    if len(content) > 10000:
        return jsonify({
            "success": False,
            "error": "Content exceeds the 10,000 character limit."
        }), 400

    if content_type not in {"message", "email", "url"}:
        return jsonify({
            "success": False,
            "error": "Unsupported content type."
        }), 400

    try:
        # Fast local analysis: return this without waiting for Gemini.
        evidence = analyze_content(content)

        job_id = str(uuid4())
        remove_expired_jobs()
        with AI_JOBS_LOCK:
            AI_JOBS[job_id] = {
                "status": "processing",
                "result": None,
                "updated_at": now()
            }

        AI_EXECUTOR.submit(run_ai_job, job_id, content, content_type)

        return jsonify({
            "success": True,
            "evidence": evidence,
            "ai_job_id": job_id,
            "ai_status": "processing"
        })

    except Exception:
        app.logger.exception("Analysis failed")
        return jsonify({
            "success": False,
            "error": "An unexpected error occurred."
        }), 500


@app.route("/ai-status/<job_id>", methods=["GET"])
def ai_status(job_id):
    with AI_JOBS_LOCK:
        job = AI_JOBS.get(job_id)

    if not job:
        return jsonify({
            "success": False,
            "error": "This AI investigation has expired. Please run the analysis again."
        }), 404

    if job["status"] == "processing":
        return jsonify({"success": True, "status": "processing"})

    return jsonify({
        "success": True,
        "status": "completed",
        "ai": job["result"]
    })


if __name__ == "__main__":
    # Threaded server supports simultaneous polling requests during AI work.
    app.run(debug=False, threaded=True)
