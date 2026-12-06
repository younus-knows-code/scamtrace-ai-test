const contentInput = document.getElementById("content");
const analyzeBtn = document.getElementById("analyzeBtn");
const resultArea = document.getElementById("resultArea");
const tabs = document.querySelectorAll(".tab");

let selectedType = "message";
let activePollController = null;

tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
        tabs.forEach((item) => item.classList.remove("active"));
        tab.classList.add("active");
        selectedType = tab.dataset.type;

        const placeholders = {
            message: "Paste suspicious messages here...",
            email: "Paste suspicious email content here...",
            url: "Paste a suspicious website URL here..."
        };
        contentInput.placeholder = placeholders[selectedType];
    });
});

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;",
        '"': "&quot;", "'": "&#039;"
    })[character]);
}

function renderMarkdown(text) {
    if (!text) return "No AI analysis available.";

    const lines = String(text).split("\n");
    let html = "";
    let listType = null;

    function closeList() {
        if (listType) {
            html += `</${listType}>`;
            listType = null;
        }
    }

    function formatInline(value) {
        return escapeHTML(value)
            .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
            .replace(/\*(.*?)\*/g, "<em>$1</em>")
            .replace(/`(.*?)`/g, "<code>$1</code>");
    }

    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || /^---+$/.test(line)) {
            closeList();
            continue;
        }
        if (line.startsWith("### ")) {
            closeList();
            html += `<h4>${formatInline(line.slice(4))}</h4>`;
        } else if (line.startsWith("## ")) {
            closeList();
            html += `<h3>${formatInline(line.slice(3))}</h3>`;
        } else if (line.startsWith("# ")) {
            closeList();
            html += `<h2>${formatInline(line.slice(2))}</h2>`;
        } else if (/^[-*]\s+/.test(line)) {
            if (listType !== "ul") {
                closeList();
                html += "<ul>";
                listType = "ul";
            }
            html += `<li>${formatInline(line.replace(/^[-*]\s+/, ""))}</li>`;
        } else if (/^\d+[.)]\s+/.test(line)) {
            if (listType !== "ol") {
                closeList();
                html += "<ol>";
                listType = "ol";
            }
            html += `<li>${formatInline(line.replace(/^\d+[.)]\s+/, ""))}</li>`;
        } else {
            closeList();
            html += `<p>${formatInline(line)}</p>`;
        }
    }
    closeList();
    return html;
}

function buildEvidenceHTML(evidence) {
    const score = Number(evidence.risk_score ?? evidence.score ?? 0);
    const risk = evidence.risk_level || "UNKNOWN";
    const riskColor = { HIGH: "#ef4444", MEDIUM: "#f59e0b", LOW: "#22c55e" };
    const color = riskColor[risk] || "#94a3b8";
    const findings = Array.isArray(evidence.findings) ? evidence.findings : [];
    const urls = Array.isArray(evidence.url_analysis) ? evidence.url_analysis : [];

    const findingsHTML = findings.length
        ? findings.map(item => `
            <li style="margin-bottom:14px;">
                <strong style="color:#38bdf8;">${escapeHTML(item.category)}</strong>
                <ul style="padding-left:20px;margin-top:6px;">
                    ${(item.evidence || []).map(value => `<li>${escapeHTML(value)}</li>`).join("")}
                </ul>
            </li>`).join("")
        : "<li>No specific warning indicators identified.</li>";

    const urlsHTML = urls.length
        ? urls.map(item => `
            <li style="margin-bottom:14px;">
                <strong>${escapeHTML(item.domain || item.url)}</strong>
                <ul style="padding-left:20px;margin-top:6px;">
                    ${(item.indicators || []).map(indicator => `
                        <li><strong>${escapeHTML(indicator.name)}</strong>:
                        ${escapeHTML(indicator.detail)}</li>`).join("")}
                </ul>
            </li>`).join("")
        : "<li>No URL indicators identified.</li>";

    return `
        <div style="background:#0d1727;border:1px solid #26344b;border-radius:12px;padding:22px;margin-bottom:18px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap;">
                <div><span style="color:#8b9bb3;font-size:11px;">OVERALL RISK ASSESSMENT</span>
                    <h2 style="color:${color};margin-top:8px;">${escapeHTML(risk)} RISK</h2></div>
                <div style="text-align:right;"><h2 style="font-size:32px;color:${color};">${escapeHTML(score)}/100</h2>
                    <span style="color:#8b9bb3;font-size:11px;">Evidence score</span></div>
            </div>
            <div style="height:8px;background:#26344b;border-radius:10px;margin-top:20px;overflow:hidden;">
                <div style="width:${Math.min(100, Math.max(0, score))}%;height:100%;background:${color};border-radius:10px;"></div>
            </div>
        </div>
        <div style="background:#0d1727;border:1px solid #26344b;border-radius:12px;padding:22px;margin-bottom:18px;">
            <h3 style="margin-bottom:15px;">Evidence &amp; Warning Indicators</h3>
            <ul style="padding-left:20px;color:#b8c6d9;font-size:13px;line-height:2;">${findingsHTML}</ul>
        </div>
        <div style="background:#0d1727;border:1px solid #26344b;border-radius:12px;padding:22px;margin-bottom:18px;">
            <h3 style="margin-bottom:15px;">URL Investigation</h3>
            <ul style="padding-left:20px;color:#b8c6d9;font-size:13px;line-height:2;">${urlsHTML}</ul>
        </div>
        <div style="background:#0d1727;border:1px solid #26344b;border-radius:12px;padding:22px;">
            <h3 style="margin-bottom:15px;">AI Threat Intelligence Analysis</h3>
            <div id="aiReport" style="color:#b8c6d9;font-size:13px;line-height:1.9;overflow-wrap:anywhere;">
                <p>⚡ Evidence assessment is ready. AI investigation is running in the background...</p>
            </div>
        </div>
        <p style="color:#8b9bb3;font-size:11px;margin-top:15px;">
            This assessment identifies potential warning signs. It does not guarantee that content is safe or fraudulent.
        </p>`;
}

function updateAIReport(ai) {
    const report = document.getElementById("aiReport");
    if (!report) return;

    if (ai && ai.success) {
        report.innerHTML = renderMarkdown(ai.analysis);
    } else {
        report.innerHTML = `<p>AI analysis unavailable: ${escapeHTML(ai?.error || "Unknown error")}</p>
            <p>You can still use the evidence assessment above.</p>`;
    }
}

function displayResults(evidence) {
    resultArea.className = "result-content";
    resultArea.innerHTML = buildEvidenceHTML(evidence);
}

async function pollAIResult(jobId) {
    const report = document.getElementById("aiReport");
    if (!report) return;

    const maxAttempts = 240;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
        if (activePollController?.signal.aborted) return;

        try {
            const response = await fetch(`/ai-status/${encodeURIComponent(jobId)}`, {
                cache: "no-store",
                signal: activePollController?.signal
            });
            const data = await response.json();

            if (!response.ok || !data.success) {
                updateAIReport({ success: false, error: data.error || "Unable to retrieve AI report." });
                return;
            }
            if (data.status === "completed") {
                updateAIReport(data.ai);
                return;
            }
        } catch (error) {
            if (error.name === "AbortError") return;
            // Brief network hiccups are retried on the next poll.
        }

        await new Promise(resolve => setTimeout(resolve, 1000));
    }

    updateAIReport({
        success: false,
        error: "AI has not responded within four minutes. The evidence assessment above is still available; you can try again."
    });
}

analyzeBtn.addEventListener("click", async () => {
    const content = contentInput.value.trim();
    if (!content) {
        alert("Please enter suspicious content before investigating.");
        contentInput.focus();
        return;
    }

    if (activePollController) activePollController.abort();
    activePollController = new AbortController();

    analyzeBtn.disabled = true;
    analyzeBtn.textContent = "Checking...";
    resultArea.className = "result-placeholder";
    resultArea.innerHTML = `
        <div class="placeholder-icon">⌕</div>
        <h3>Checking evidence...</h3>
        <p>Your initial risk assessment is being prepared.</p>`;

    try {
        const response = await fetch("/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ content, content_type: selectedType })
        });
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Investigation failed.");
        }

        // Show local evidence immediately; Gemini no longer blocks this response.
        displayResults(data.evidence);
        analyzeBtn.textContent = "AI Investigating...";

        if (data.ai_job_id) {
            pollAIResult(data.ai_job_id).finally(() => {
                analyzeBtn.disabled = false;
                analyzeBtn.textContent = "Investigate Threat →";
            });
        } else {
            updateAIReport({ success: false, error: "AI investigation could not be started." });
            analyzeBtn.disabled = false;
            analyzeBtn.textContent = "Investigate Threat →";
        }
    } catch (error) {
        resultArea.className = "result-placeholder";
        resultArea.innerHTML = `
            <div class="placeholder-icon">⚠</div>
            <h3>Investigation Failed</h3>
            <p>${escapeHTML(error.message)}</p>
            <p style="margin-top:10px;">Check whether the Flask server is running.</p>`;
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = "Investigate Threat →";
    }
});
