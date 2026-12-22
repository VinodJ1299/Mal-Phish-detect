const API_BASE = window.location.protocol === "file:" ? "http://127.0.0.1:8000" : "";

const scanForm = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const scanBtnText = document.getElementById("scan-btn-text");
const scanSpinner = document.getElementById("scan-spinner");
const validationMsg = document.getElementById("validation-msg");

const apiStatusPill = document.getElementById("api-status-pill");
const apiStatusText = document.getElementById("api-status-text");

const resultSection = document.getElementById("result-section");
const resultBadge = document.getElementById("result-badge");
const resUrl = document.getElementById("res-url");
const resScore = document.getElementById("res-score");
const resConfidence = document.getElementById("res-confidence");
const resTimestamp = document.getElementById("res-timestamp");
const resScoreBar = document.getElementById("res-score-bar");
const characteristicsGrid = document.getElementById("characteristics-grid");

const statTotal = document.getElementById("stat-total");
const statPhishing = document.getElementById("stat-phishing");
const statLegit = document.getElementById("stat-legit");
const statPhishingPct = document.getElementById("stat-phishing-pct");
const statLegitPct = document.getElementById("stat-legit-pct");

const historyTbody = document.getElementById("history-tbody");
const clearHistoryBtn = document.getElementById("clear-history-btn");
const modelMetricsBox = document.getElementById("model-metrics-box");

let detectionChart = null;

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function showValidationError(message) {
  validationMsg.textContent = message;
  validationMsg.classList.remove("hidden");
}

function clearValidationError() {
  validationMsg.textContent = "";
  validationMsg.classList.add("hidden");
}

function setLoading(isLoading) {
  scanBtn.disabled = isLoading;
  scanBtnText.classList.toggle("hidden", isLoading);
  scanSpinner.classList.toggle("hidden", !isLoading);
}

function validateUrlClient(rawUrl) {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return "Please enter a URL to analyze.";
  }
  if (/\s/.test(trimmed)) {
    return "URL must not contain spaces.";
  }
  if (!/^https?:\/\/.+/i.test(trimmed)) {
    return "URL must start with http:// or https://";
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname) {
      return "URL must include a valid domain name.";
    }
  } catch {
    return "Please enter a valid URL format (e.g., https://example.com).";
  }
  return null;
}

async function checkHealth() {
  try {
    const res = await fetch(`${API_BASE}/health`);
    if (!res.ok) throw new Error("Health check failed");
    const data = await res.json();

    if (data.status === "healthy") {
      apiStatusPill.className = "pill pill-healthy";
      apiStatusText.textContent = "API & 1D CNN Ready";
    } else {
      apiStatusPill.className = "pill pill-error";
      apiStatusText.textContent = "Backend Degraded";
    }

    if (data.model_info && data.model_info.test_metrics) {
      const m = data.model_info.test_metrics;
      modelMetricsBox.innerHTML = `
        <div class="metric-chip"><span>Accuracy</span><strong>${(m.accuracy * 100).toFixed(2)}%</strong></div>
        <div class="metric-chip"><span>Precision</span><strong>${(m.precision * 100).toFixed(2)}%</strong></div>
        <div class="metric-chip"><span>Recall</span><strong>${(m.recall * 100).toFixed(2)}%</strong></div>
        <div class="metric-chip"><span>F1-Score</span><strong>${(m.f1_score * 100).toFixed(2)}%</strong></div>
        <div class="metric-chip"><span>ROC-AUC</span><strong>${m.roc_auc.toFixed(4)}</strong></div>
        <div class="metric-chip"><span>Test Samples</span><strong>${data.model_info.test_samples.toLocaleString()}</strong></div>
      `;
    }
  } catch {
    apiStatusPill.className = "pill pill-error";
    apiStatusText.textContent = "API Disconnected";
  }
}

function renderAnalysisResult(data) {
  resultSection.classList.remove("hidden");
  const isPhishing = data.prediction === "Phishing";

  resultBadge.textContent = isPhishing ? "PHISHING DETECTED" : "LEGITIMATE";
  resultBadge.className = `result-badge ${isPhishing ? "phishing" : "safe"}`;

  resUrl.textContent = data.url;
  resScore.textContent = data.model_score.toFixed(4);
  resConfidence.textContent = `${(data.confidence * 100).toFixed(2)}%`;
  resTimestamp.textContent = new Date(data.timestamp).toLocaleString();
  updatePeakSparkline("res-score-line", "res-score-area", data.model_score);
  updatePeakSparkline("res-conf-line", "res-conf-area", data.confidence);

  const pct = Math.max(2, Math.round(data.model_score * 100));
  resScoreBar.style.width = `${pct}%`;
  resScoreBar.style.background = isPhishing
    ? "linear-gradient(90deg, #f59e0b, #ef4444)"
    : "linear-gradient(90deg, #10b981, #00e5ff)";

  const c = data.characteristics || {};
  const charEntries = [
    ["URL Length", c.url_length],
    ["Domain", c.domain || "N/A"],
    ["Uses HTTPS", c.uses_https ? "Yes" : "No"],
    ["IP in Domain", c.has_ip_address ? "Yes" : "No"],
    ["Subdomains", c.subdomain_count],
    ["Dots (.)", c.num_dots],
    ["Hyphens (-)", c.num_hyphens],
    ["Digits", c.num_digits],
    ["Special Chars", c.num_special_chars],
    ["Has '@' Symbol", c.has_at_symbol ? "Yes" : "No"],
  ];

  characteristicsGrid.innerHTML = charEntries
    .map(
      ([label, val]) => `
        <div class="char-item">
          <span>${escapeHtml(String(label))}</span>
          <strong>${escapeHtml(String(val))}</strong>
        </div>
      `
    )
    .join("");
}

function updateChart(phishingCount, legitimateCount) {
  const ctx = document.getElementById("detection-chart").getContext("2d");
  const hasData = phishingCount + legitimateCount > 0;
  const chartData = hasData ? [legitimateCount, phishingCount] : [1, 0];
  const chartLabels = hasData ? ["Legitimate", "Phishing"] : ["No Scans Yet", "Phishing"];
  const chartColors = hasData
    ? ["rgba(16, 185, 129, 0.85)", "rgba(239, 68, 68, 0.85)"]
    : ["rgba(100, 116, 139, 0.35)", "rgba(239, 68, 68, 0.2)"];

  if (detectionChart) {
    detectionChart.data.labels = chartLabels;
    detectionChart.data.datasets[0].data = chartData;
    detectionChart.data.datasets[0].backgroundColor = chartColors;
    detectionChart.update();
    return;
  }

  detectionChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: chartLabels,
      datasets: [
        {
          data: chartData,
          backgroundColor: chartColors,
          borderColor: "#0b132b",
          borderWidth: 3,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "65%",
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: "#e6f1ff",
            padding: 18,
            font: { size: 13 },
          },
        },
      },
    },
  });
}

async function loadHistory() {
  try {
    const res = await fetch(`${API_BASE}/history`);
    if (!res.ok) throw new Error("Failed to load history");
    const data = await res.json();

    const { total_scans, phishing_count, legitimate_count } = data.stats;
    statTotal.textContent = total_scans;
    statPhishing.textContent = phishing_count;
    statLegit.textContent = legitimate_count;

    const phishPct = total_scans ? ((phishing_count / total_scans) * 100).toFixed(1) : "0.0";
    const legitPct = total_scans ? ((legitimate_count / total_scans) * 100).toFixed(1) : "0.0";
    statPhishingPct.textContent = `${phishPct}% of scans`;
    statLegitPct.textContent = `${legitPct}% of scans`;

    updateChart(phishing_count, legitimate_count);

    if (!data.history.length) {
      historyTbody.innerHTML = `
        <tr>
          <td colspan="5" class="empty-state">No scans recorded yet. Submit a URL above to begin.</td>
        </tr>
      `;
      return;
    }

    historyTbody.innerHTML = data.history
      .map((item) => {
        const isPhish = item.prediction === "Phishing";
        const badgeClass = isPhish ? "phishing" : "safe";
        const timeStr = new Date(item.timestamp).toLocaleString();
        return `
          <tr>
            <td>#${item.id}</td>
            <td class="url-cell" title="${escapeHtml(item.url)}">${escapeHtml(item.url)}</td>
            <td><span class="result-badge ${badgeClass}">${escapeHtml(item.prediction)}</span></td>
            <td><code>${item.model_score.toFixed(4)}</code></td>
            <td class="muted">${escapeHtml(timeStr)}</td>
          </tr>
        `;
      })
      .join("");
  } catch {
    historyTbody.innerHTML = `
      <tr>
        <td colspan="5" class="empty-state">Unable to load scan history from backend.</td>
      </tr>
    `;
  }
}

scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearValidationError();

  const url = urlInput.value.trim();
  const clientError = validateUrlClient(url);
  if (clientError) {
    showValidationError(clientError);
    return;
  }

  setLoading(true);
  try {
    const res = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();
    if (!res.ok) {
      const detail =
        Array.isArray(data.detail) && data.detail[0]?.msg
          ? data.detail[0].msg
          : data.detail || "Invalid URL request.";
      showValidationError(detail);
      return;
    }

    renderAnalysisResult(data);
    await loadHistory();
  } catch {
    showValidationError("Could not reach the PhishGuard backend. Make sure FastAPI is running.");
  } finally {
    setLoading(false);
  }
});

document.querySelectorAll(".sample-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    urlInput.value = btn.dataset.url;
    clearValidationError();
  });
});

clearHistoryBtn.addEventListener("click", async () => {
  try {
    const res = await fetch(`${API_BASE}/history`, { method: "DELETE" });
    if (res.ok) {
      await loadHistory();
    }
  } catch {
    showValidationError("Failed to clear scan history.");
  }
});

// Initial load
checkHealth();
loadHistory();

// =========================================================
// File Malware Analyzer Module (ClamAV + EMBER v2 PE 1D CNN)
// =========================================================
const MAX_PE_BYTES = 50 * 1024 * 1024;

const phishingSection = document.getElementById("phishing-section");
const malwareSection = document.getElementById("malware-section");
const navTabs = document.querySelectorAll(".nav-tab");

const malwareStatusPill = document.getElementById("malware-status-pill");
const malwareStatusText = document.getElementById("malware-status-text");
const clamavStatusPill = document.getElementById("clamav-status-pill");
const clamavStatusText = document.getElementById("clamav-status-text");
const clamavSetupBanner = document.getElementById("clamav-setup-banner");
const clamavSetupTitle = document.getElementById("clamav-setup-title");
const clamavSetupDetail = document.getElementById("clamav-setup-detail");
const malwareForm = document.getElementById("malware-form");
const dropZone = document.getElementById("drop-zone");
const peFileInput = document.getElementById("pe-file-input");
const browseFileBtn = document.getElementById("browse-file-btn");
const selectedFileBar = document.getElementById("selected-file-bar");
const selectedFileName = document.getElementById("selected-file-name");
const selectedFileSize = document.getElementById("selected-file-size");
const malwareScanBtn = document.getElementById("malware-scan-btn");
const malwareScanBtnText = document.getElementById("malware-scan-btn-text");
const malwareScanSpinner = document.getElementById("malware-scan-spinner");
const uploadProgressWrap = document.getElementById("upload-progress-wrap");
const uploadProgressLabel = document.getElementById("upload-progress-label");
const uploadProgressPct = document.getElementById("upload-progress-pct");
const uploadProgressFill = document.getElementById("upload-progress-fill");
const malwareValidationMsg = document.getElementById("malware-validation-msg");

const malwareResultSection = document.getElementById("malware-result-section");
const malResultBadge = document.getElementById("mal-result-badge");
const malResMethod = document.getElementById("mal-res-method");
const malResFile = document.getElementById("mal-res-file");
const malResSha256 = document.getElementById("mal-res-sha256");
const clamResPill = document.getElementById("clam-res-pill");
const clamResVerdict = document.getElementById("clam-res-verdict");
const clamResCompleted = document.getElementById("clam-res-completed");
const clamResDetail = document.getElementById("clam-res-detail");
const fileMismatchPill = document.getElementById("file-mismatch-pill");
const malResMime = document.getElementById("mal-res-mime");
const fileTypeNote = document.getElementById("file-type-note");
const peScorePanel = document.getElementById("pe-score-panel");
const peErrorNote = document.getElementById("pe-error-note");
const malResProb = document.getElementById("mal-res-prob");
const malResThreshold = document.getElementById("mal-res-threshold");
const malResSizeType = document.getElementById("mal-res-size-type");
const malResProbBar = document.getElementById("mal-res-prob-bar");
const detailsPanelHeading = document.getElementById("details-panel-heading");
const peMetadataGrid = document.getElementById("pe-metadata-grid");
const downloadReportBtn = document.getElementById("download-report-btn");

const malStatTotal = document.getElementById("mal-stat-total");
const malStatBenign = document.getElementById("mal-stat-benign");
const malStatMalicious = document.getElementById("mal-stat-malicious");
const malStatInconclusive = document.getElementById("mal-stat-inconclusive");
const malwareHistoryTbody = document.getElementById("malware-history-tbody");
const clearMalwareHistoryBtn = document.getElementById("clear-malware-history-btn");
const malwareModelInfoBox = document.getElementById("malware-model-info-box");

let selectedPeFile = null;
let lastMalwareReport = null;

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function showMalwareError(msg) {
  malwareValidationMsg.textContent = msg;
  malwareValidationMsg.classList.remove("hidden");
}

function clearMalwareError() {
  malwareValidationMsg.textContent = "";
  malwareValidationMsg.classList.add("hidden");
}

function setMalwareLoading(isLoading) {
  malwareScanBtn.disabled = isLoading;
  malwareScanBtnText.textContent = isLoading ? "Analyzing..." : "Scan File";
  malwareScanSpinner.classList.toggle("hidden", !isLoading);
}

function switchTab(tabName) {
  const target = tabName === "malware" ? "malware" : "phishing";
  navTabs.forEach((t) => t.classList.toggle("active", t.dataset.tab === target));
  phishingSection.classList.toggle("hidden", target !== "phishing");
  malwareSection.classList.toggle("hidden", target !== "malware");
  if (window.location.hash !== `#${target}`) {
    history.replaceState(null, "", `#${target}`);
  }
}

navTabs.forEach((tab) => {
  tab.addEventListener("click", () => switchTab(tab.dataset.tab));
});

// Respect URL hash on initial load (e.g., /dashboard#malware)
if (window.location.hash === "#malware") {
  switchTab("malware");
}

function handlePeFileSelection(file) {
  clearMalwareError();
  if (!file) return;

  if (file.size === 0) {
    selectedPeFile = null;
    selectedFileBar.classList.add("hidden");
    showMalwareError("Selected file is empty (0 bytes).");
    return;
  }

  if (file.size > MAX_PE_BYTES) {
    selectedPeFile = null;
    selectedFileBar.classList.add("hidden");
    showMalwareError(`File exceeds maximum 50 MB limit (${formatBytes(file.size)}).`);
    return;
  }

  selectedPeFile = file;
  selectedFileName.textContent = file.name;
  selectedFileSize.textContent = `(${formatBytes(file.size)})`;
  selectedFileBar.classList.remove("hidden");
}

browseFileBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  peFileInput.click();
});

dropZone.addEventListener("click", () => peFileInput.click());
dropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    peFileInput.click();
  }
});

peFileInput.addEventListener("change", () => {
  if (peFileInput.files.length > 0) {
    handlePeFileSelection(peFileInput.files[0]);
  }
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag-over");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("drag-over");
});

dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag-over");
  if (e.dataTransfer.files.length > 0) {
    handlePeFileSelection(e.dataTransfer.files[0]);
  }
});

async function checkMalwareHealthAndInfo() {
  try {
    const [hRes, infoRes] = await Promise.all([
      fetch(`${API_BASE}/api/malware/health`),
      fetch(`${API_BASE}/api/malware/model-info`),
    ]);
    if (!hRes.ok) throw new Error("Malware health failed");
    const h = await hRes.json();

    if (h.pe_model_ready || (h.model_loaded && h.scaler_loaded && h.config_loaded)) {
      malwareStatusPill.className = "pill pill-healthy";
      malwareStatusText.textContent = "PE 1D CNN Ready";
    } else {
      malwareStatusPill.className = "pill pill-error";
      malwareStatusText.textContent = "PE 1D CNN Degraded";
    }

    const clam = h.clamav || {};
    if (clam.available && clam.db_ready && (clam.self_check_ok || clam.self_check)) {
      clamavStatusPill.className = "pill pill-healthy";
      clamavStatusText.textContent = "ClamAV Ready";
      if (clamavSetupBanner) clamavSetupBanner.classList.add("hidden");
    } else if (clam.status === "database_missing" || clam.status === "signatures_missing") {
      clamavStatusPill.className = "pill pill-checking";
      clamavStatusText.textContent = "ClamAV Database Missing";
      if (clamavSetupBanner) {
        clamavSetupTitle.textContent = "ClamAV Database Missing — ";
        clamavSetupDetail.textContent =
          "ClamAV is not ready. Run ./setup_clamav.sh, then restart PhishGuard.";
        clamavSetupBanner.classList.remove("hidden");
      }
    } else if (clam.status === "self_check_failed") {
      clamavStatusPill.className = "pill pill-error";
      clamavStatusText.textContent = "ClamAV Self-Check Failed";
      if (clamavSetupBanner) {
        clamavSetupTitle.textContent = "ClamAV Self-Check Failed — ";
        clamavSetupDetail.textContent =
          "ClamAV is not ready. Run ./setup_clamav.sh, then restart PhishGuard.";
        clamavSetupBanner.classList.remove("hidden");
      }
    } else if (clam.status === "scanner_error") {
      clamavStatusPill.className = "pill pill-error";
      clamavStatusText.textContent = "ClamAV Scanner Error";
      if (clamavSetupBanner) {
        clamavSetupTitle.textContent = "ClamAV Scanner Error — ";
        clamavSetupDetail.textContent =
          "ClamAV is not ready. Run ./setup_clamav.sh, then restart PhishGuard.";
        clamavSetupBanner.classList.remove("hidden");
      }
    } else if (clam.status === "timeout") {
      clamavStatusPill.className = "pill pill-checking";
      clamavStatusText.textContent = "ClamAV Timeout";
      if (clamavSetupBanner) {
        clamavSetupTitle.textContent = "ClamAV Timeout — ";
        clamavSetupDetail.textContent =
          "ClamAV is not ready. Run ./setup_clamav.sh, then restart PhishGuard.";
        clamavSetupBanner.classList.remove("hidden");
      }
    } else {
      clamavStatusPill.className = "pill pill-error";
      clamavStatusText.textContent = "ClamAV Binary Missing";
      if (clamavSetupBanner) {
        clamavSetupTitle.textContent = "ClamAV Binary Missing — ";
        clamavSetupDetail.textContent =
          "ClamAV is not ready. Run ./setup_clamav.sh, then restart PhishGuard.";
        clamavSetupBanner.classList.remove("hidden");
      }
    }

    if (infoRes.ok) {
      const info = await infoRes.json();
      const ev = info.evaluation || {};
      malwareModelInfoBox.innerHTML = `
        <div class="metric-chip"><span>PE Model</span><strong>${escapeHtml(info.model_name || "phishguard_malware_1d_cnn")}</strong></div>
        <div class="metric-chip"><span>PE Features</span><strong>EMBER v2 (${escapeHtml(String(info.feature_dim || 2381))})</strong></div>
        <div class="metric-chip"><span>ClamAV</span><strong>${escapeHtml(clam.available ? "Available" : (clam.status || "Unavailable"))}</strong></div>
        <div class="metric-chip"><span>Test Accuracy</span><strong>${ev.accuracy ? (ev.accuracy * 100).toFixed(2) + "%" : "N/A"}</strong></div>
        <div class="metric-chip"><span>Test Precision</span><strong>${ev.precision ? (ev.precision * 100).toFixed(2) + "%" : "N/A"}</strong></div>
        <div class="metric-chip"><span>Test ROC-AUC</span><strong>${ev.roc_auc ? ev.roc_auc.toFixed(4) : "N/A"}</strong></div>
      `;
    }
  } catch {
    malwareStatusPill.className = "pill pill-error";
    malwareStatusText.textContent = "File API Disconnected";
    clamavStatusPill.className = "pill pill-error";
    clamavStatusText.textContent = "ClamAV Unknown";
    malwareModelInfoBox.innerHTML = `<p class="muted">File scanning backend unavailable.</p>`;
  }
}

function verdictBadgeClass(verdict) {
  if (verdict === "Threat detected" || verdict === "Malicious") return "phishing";
  if (verdict === "No known threat found" || verdict === "Benign") return "safe";
  return "";
}

function renderMalwareResult(data) {
  lastMalwareReport = data;
  malwareResultSection.classList.remove("hidden");

  const verdict = data.overall_verdict || data.prediction || "Inconclusive";
  malResultBadge.textContent = verdict.toUpperCase();
  malResultBadge.className = `result-badge ${verdictBadgeClass(verdict)}`;

  malResMethod.textContent = data.analysis_mode || "Local offline static file analysis";
  malResFile.textContent = data.filename || "--";
  malResSha256.textContent = `SHA-256: ${data.sha256 || "--"}`;

  // ClamAV card
  const clam = data.clamav || {};
  clamResVerdict.textContent = clam.verdict || "Scanner unavailable";
  clamResCompleted.textContent = clam.scan_completed ? "Scan completed" : "Incomplete / Not scanned";
  clamResPill.textContent = clam.available ? "ClamAV" : "Unavailable";
  if (clam.detection_name) {
    clamResDetail.textContent = `Signature: ${clam.detection_name}`;
  } else if (clam.incomplete_reason) {
    clamResDetail.textContent = clam.incomplete_reason;
  } else {
    clamResDetail.textContent = clam.message || "--";
  }

  // Detected file type card
  const ftype = data.detected_file_type || {};
  const sizeBytes = data.file_size_bytes ?? (data.file_metadata ? data.file_metadata.file_size_bytes : 0) ?? 0;
  malResSizeType.textContent = `${formatBytes(sizeBytes)} · ${ftype.label || "Unknown"}`;
  malResMime.textContent = ftype.mime_type || "application/octet-stream";
  if (ftype.extension_mismatch) {
    fileMismatchPill.textContent = "Ext Mismatch";
    fileTypeNote.textContent = `Claimed extension ${ftype.claimed_extension || "(none)"} does not match detected content signature.`;
  } else {
    fileMismatchPill.textContent = "Magic Bytes";
    fileTypeNote.textContent = `Claimed extension: ${ftype.claimed_extension || "(none)"} (type detected from content).`;
  }

  // Optional PE 1D CNN section
  const pe = data.pe_analysis;
  const entries = [
    ["Overall Verdict", verdict],
    ["Scan Completed", data.scan_completed ? "Yes" : "No"],
    ["ClamAV Status", clam.status || "unavailable"],
    ["Detection Name", clam.detection_name || "None"],
    ["Detected Type", ftype.label || "Unknown"],
    ["Extension Mismatch", ftype.extension_mismatch ? "Yes" : "No"],
  ];

  if (pe) {
    peScorePanel.classList.remove("hidden");
    malResProb.textContent = `${pe.malicious_probability.toFixed(4)} (${pe.prediction})`;
    malResThreshold.textContent = Number(pe.threshold || 0.5).toFixed(2);
    const pct = Math.max(2, Math.round(pe.malicious_probability * 100));
    malResProbBar.style.width = `${pct}%`;
    malResProbBar.style.background =
      pe.prediction === "Malicious"
        ? "linear-gradient(90deg, #f59e0b, #ef4444)"
        : "linear-gradient(90deg, #10b981, #00e5ff)";

    const meta = pe.file_metadata || {};
    detailsPanelHeading.textContent = "Scan & Extracted PE Metadata";
    entries.push(
      ["PE Architecture", meta.machine || "N/A"],
      ["PE Type", meta.is_dll ? "Windows DLL" : "Windows EXE"],
      ["PE Sections", meta.number_of_sections ?? "N/A"],
      ["Imported DLLs", meta.imported_dll_count ?? 0],
      ["Has Exports", meta.has_exports ? "Yes" : "No"],
      ["Entry Point", meta.entry_point !== undefined ? `0x${meta.entry_point.toString(16)}` : "N/A"],
      ["PE Model", pe.model_name || "phishguard_malware_1d_cnn"]
    );
  } else {
    peScorePanel.classList.add("hidden");
    detailsPanelHeading.textContent = "Scan & File Details";
  }

  if (data.pe_analysis_error) {
    peErrorNote.textContent = `PE 1D CNN note: ${data.pe_analysis_error}`;
    peErrorNote.classList.remove("hidden");
  } else {
    peErrorNote.textContent = "";
    peErrorNote.classList.add("hidden");
  }

  peMetadataGrid.innerHTML = entries
    .map(
      ([label, val]) => `
        <div class="char-item">
          <span>${escapeHtml(String(label))}</span>
          <strong>${escapeHtml(String(val))}</strong>
        </div>
      `
    )
    .join("");
}

async function loadMalwareHistory() {
  try {
    const res = await fetch(`${API_BASE}/api/malware/history`);
    if (!res.ok) throw new Error("Failed to load malware history");
    const data = await res.json();

    malStatTotal.textContent = data.stats.total_scans;
    malStatBenign.textContent = data.stats.benign_count;
    malStatMalicious.textContent = data.stats.malicious_count;
    if (malStatInconclusive) {
      malStatInconclusive.textContent = data.stats.inconclusive_count ?? 0;
    }

    if (!data.history.length) {
      malwareHistoryTbody.innerHTML = `
        <tr>
          <td colspan="8" class="empty-state">No files scanned yet. Upload a file above to begin.</td>
        </tr>
      `;
      return;
    }

    malwareHistoryTbody.innerHTML = data.history
      .map((item) => {
        const verdict = item.overall_verdict || item.prediction || "Inconclusive";
        const badgeClass = verdictBadgeClass(verdict);
        const timeStr = new Date(item.timestamp).toLocaleString();
        const shortHash = `${(item.sha256 || "").slice(0, 12)}...`;
        const clamText = item.clamav_detection
          ? item.clamav_detection
          : item.clamav_status || "legacy";
        const peText = item.pe_prediction
          ? `${item.pe_prediction} (${Number(item.pe_probability ?? item.malicious_probability ?? 0).toFixed(2)})`
          : "N/A";
        return `
          <tr>
            <td>#${escapeHtml(String(item.id))}</td>
            <td><strong>${escapeHtml(item.filename)}</strong></td>
            <td class="muted">${escapeHtml(item.detected_file_type || "Windows PE (legacy)")}</td>
            <td title="${escapeHtml(item.sha256)}"><code>${escapeHtml(shortHash)}</code></td>
            <td><span class="result-badge ${badgeClass}">${escapeHtml(verdict.toUpperCase())}</span></td>
            <td class="muted">${escapeHtml(clamText)}</td>
            <td class="muted">${escapeHtml(peText)}</td>
            <td class="muted">${escapeHtml(timeStr)}</td>
          </tr>
        `;
      })
      .join("");
  } catch {
    malwareHistoryTbody.innerHTML = `
      <tr>
        <td colspan="7" class="empty-state">Unable to load malware scan history from backend.</td>
      </tr>
    `;
  }
}

malwareForm.addEventListener("submit", (e) => {
  e.preventDefault();
  clearMalwareError();
  if (!selectedPeFile) {
    showMalwareError("Please select a file first.");
    return;
  }

  setMalwareLoading(true);
  uploadProgressWrap.classList.remove("hidden");
  uploadProgressLabel.textContent = "Uploading file...";
  uploadProgressPct.textContent = "0%";
  uploadProgressFill.style.width = "0%";

  const formData = new FormData();
  formData.append("file", selectedPeFile);

  const xhr = new XMLHttpRequest();
  xhr.open("POST", `${API_BASE}/api/malware/analyze`, true);

  xhr.upload.onprogress = (ev) => {
    if (ev.lengthComputable) {
      const pct = Math.round((ev.loaded / ev.total) * 100);
      uploadProgressPct.textContent = `${pct}%`;
      uploadProgressFill.style.width = `${pct}%`;
      if (pct >= 100) {
        uploadProgressLabel.textContent = "Scanning file with ClamAV (and PE 1D CNN if PE)...";
      }
    }
  };

  xhr.onload = async () => {
    setMalwareLoading(false);
    uploadProgressWrap.classList.add("hidden");
    try {
      const data = JSON.parse(xhr.responseText);
      if (xhr.status >= 200 && xhr.status < 300) {
        renderMalwareResult(data);
        await loadMalwareHistory();
      } else {
        showMalwareError(data.detail || `Analysis rejected (HTTP ${xhr.status}).`);
      }
    } catch {
      showMalwareError("Unexpected response from malware analysis server.");
    }
  };

  xhr.onerror = () => {
    setMalwareLoading(false);
    uploadProgressWrap.classList.add("hidden");
    showMalwareError("Could not reach the PhishGuard backend. Make sure the server is running.");
  };

  xhr.send(formData);
});

downloadReportBtn.addEventListener("click", () => {
  if (!lastMalwareReport) return;
  const blob = new Blob([JSON.stringify(lastMalwareReport, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `phishguard_malware_report_${lastMalwareReport.filename}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

clearMalwareHistoryBtn.addEventListener("click", async () => {
  try {
    const res = await fetch(`${API_BASE}/api/malware/history`, { method: "DELETE" });
    if (res.ok) {
      await loadMalwareHistory();
    }
  } catch {
    showMalwareError("Failed to clear malware scan history.");
  }
});

checkMalwareHealthAndInfo();
loadMalwareHistory();

// =========================================================
// WovenLightHero 3D Particle Canvas & Smooth Navigation
// =========================================================
function initWovenHero() {
  const headlineEl = document.getElementById("hero-headline");
  if (headlineEl) {
    const lines = headlineEl.innerHTML
      .split(/<br\s*\/?>/i)
      .map((line) => line.replace(/<[^>]*>/g, "").trim())
      .filter(Boolean);
    headlineEl.textContent = "";
    let charIndex = 0;
    lines.forEach((line) => {
      const lineSpan = document.createElement("span");
      lineSpan.className = "hero-line";
      line.split("").forEach((ch) => {
        const span = document.createElement("span");
        span.className = "hero-char";
        span.style.animationDelay = `${0.15 + charIndex * 0.04}s`;
        span.textContent = ch === " " ? "\u00A0" : ch;
        lineSpan.appendChild(span);
        charIndex += 1;
      });
      headlineEl.appendChild(lineSpan);
    });
  }

  const heroUrlBtn = document.getElementById("hero-url-btn");
  const heroMalwareBtn = document.getElementById("hero-malware-btn");
  const workspaceEl = document.getElementById("analyzer-workspace");

  if (heroUrlBtn && workspaceEl) {
    heroUrlBtn.addEventListener("click", () => {
      switchTab("phishing");
      workspaceEl.scrollIntoView({ behavior: "smooth" });
    });
  }

  if (heroMalwareBtn && workspaceEl) {
    heroMalwareBtn.addEventListener("click", () => {
      switchTab("malware");
      workspaceEl.scrollIntoView({ behavior: "smooth" });
    });
  }

  const mount = document.getElementById("woven-canvas");
  if (!mount || typeof window.THREE === "undefined") return;

  try {
    const THREE = window.THREE;
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      75,
      mount.clientWidth / Math.max(1, mount.clientHeight),
      0.1,
      1000
    );
    camera.position.z = 5;

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setSize(mount.clientWidth, mount.clientHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    mount.appendChild(renderer.domElement);

    const particleCount = window.innerWidth < 768 ? 8000 : 18000;
    const positions = new Float32Array(particleCount * 3);
    const originalPositions = new Float32Array(particleCount * 3);
    const colors = new Float32Array(particleCount * 3);
    const velocities = new Float32Array(particleCount * 3);

    const torusKnot = new THREE.TorusKnotGeometry(1.55, 0.48, 180, 28);
    const posAttr = torusKnot.attributes.position;
    const tempColor = new THREE.Color();

    for (let i = 0; i < particleCount; i++) {
      const vIdx = i % posAttr.count;
      const x = posAttr.getX(vIdx);
      const y = posAttr.getY(vIdx);
      const z = posAttr.getZ(vIdx);

      positions[i * 3] = x;
      positions[i * 3 + 1] = y;
      positions[i * 3 + 2] = z;
      originalPositions[i * 3] = x;
      originalPositions[i * 3 + 1] = y;
      originalPositions[i * 3 + 2] = z;

      // Cyan / blue / violet / rainbow light palette matching WovenLightHero + PhishGuard
      tempColor.setHSL(0.5 + Math.random() * 0.35, 0.85, 0.65);
      colors[i * 3] = tempColor.r;
      colors[i * 3 + 1] = tempColor.g;
      colors[i * 3 + 2] = tempColor.b;
    }

    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    geometry.setAttribute("color", new THREE.BufferAttribute(colors, 3));

    const material = new THREE.PointsMaterial({
      size: 0.024,
      vertexColors: true,
      blending: THREE.AdditiveBlending,
      transparent: true,
      opacity: 0.82,
    });

    const points = new THREE.Points(geometry, material);
    scene.add(points);

    const mouse = { x: 0, y: 0 };
    const clock = new THREE.Clock();

    window.addEventListener("mousemove", (ev) => {
      mouse.x = (ev.clientX / window.innerWidth) * 2 - 1;
      mouse.y = -(ev.clientY / window.innerHeight) * 2 + 1;
    });

    window.addEventListener("resize", () => {
      if (!mount.clientWidth || !mount.clientHeight) return;
      camera.aspect = mount.clientWidth / mount.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(mount.clientWidth, mount.clientHeight);
    });

    function animate() {
      requestAnimationFrame(animate);
      const elapsed = clock.getElapsedTime();
      const mx = mouse.x * 3;
      const my = mouse.y * 3;

      for (let i = 0; i < particleCount; i++) {
        const ix = i * 3;
        const iy = ix + 1;
        const iz = ix + 2;

        const px = positions[ix];
        const py = positions[iy];
        const pz = positions[iz];

        const dx = px - mx;
        const dy = py - my;
        const dz = pz;
        const distSq = dx * dx + dy * dy + dz * dz;

        if (distSq < 2.25 && distSq > 1e-6) {
          const dist = Math.sqrt(distSq);
          const force = ((1.5 - dist) * 0.012) / dist;
          velocities[ix] += dx * force;
          velocities[iy] += dy * force;
          velocities[iz] += dz * force;
        }

        velocities[ix] = (velocities[ix] + (originalPositions[ix] - px) * 0.002) * 0.94;
        velocities[iy] = (velocities[iy] + (originalPositions[iy] - py) * 0.002) * 0.94;
        velocities[iz] = (velocities[iz] + (originalPositions[iz] - pz) * 0.002) * 0.94;

        positions[ix] = px + velocities[ix];
        positions[iy] = py + velocities[iy];
        positions[iz] = pz + velocities[iz];
      }

      geometry.attributes.position.needsUpdate = true;
      points.rotation.y = elapsed * 0.06;
      renderer.render(scene, camera);
    }

    animate();
  } catch {
    // Graceful fallback if WebGL is unavailable
  }
}

initWovenHero();

// =========================================================
// PeakChart Dynamic SVG Curve Helper
// =========================================================
function updatePeakSparkline(lineId, areaId, value01) {
  const line = document.getElementById(lineId);
  const area = document.getElementById(areaId);
  if (!line || !area) return;

  const clamped = Math.max(0.02, Math.min(0.98, value01));
  const endY = Math.round(64 - clamped * 54);
  const midY1 = Math.round(64 - clamped * 22);
  const midY2 = Math.round(64 - clamped * 38);
  const dLine = `M0,64 C45,${midY1} 90,${midY2} 135,${Math.round((midY2 + endY) / 2)} C175,${endY + 4} 200,${endY} 220,${endY}`;
  const dArea = `${dLine} L220,72 L0,72 Z`;
  line.setAttribute("d", dLine);
  area.setAttribute("d", dArea);
}
