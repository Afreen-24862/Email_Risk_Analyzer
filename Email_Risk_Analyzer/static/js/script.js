/**
 * script.js
 * =========
 * Client-side behaviour for Email Risk Analyzer:
 *  - Dark / light theme toggle (persisted in memory for the session)
 *  - Analyzer page: character counter, sample loader, analyze/clear actions,
 *    loading overlay with a simulated scan sequence
 *  - Reports page: live search/filter, delete report, clear all
 *  - Homepage: animated counters, fade-in-up reveal on scroll
 *  - Toast auto-hide
 */

(function () {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Theme toggle                                                        */
  /* ------------------------------------------------------------------ */
  const THEME_KEY = "era_theme_preference";
  let currentTheme = "dark";

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    currentTheme = theme;
    try {
      // Falls back silently if storage is unavailable in this context.
      window.__eraThemeMemory = theme;
    } catch (e) { /* no-op */ }
  }

  function initTheme() {
    const preferred =
      window.__eraThemeMemory ||
      (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    applyTheme(preferred);
  }

  const themeToggleBtn = document.getElementById("themeToggle");
  if (themeToggleBtn) {
    themeToggleBtn.addEventListener("click", () => {
      applyTheme(currentTheme === "dark" ? "light" : "dark");
    });
  }
  initTheme();

  /* ------------------------------------------------------------------ */
  /* Footer year                                                         */
  /* ------------------------------------------------------------------ */
  const footerYear = document.getElementById("footerYear");
  if (footerYear) footerYear.textContent = new Date().getFullYear();

  /* ------------------------------------------------------------------ */
  /* Toasts: auto-hide after a few seconds                               */
  /* ------------------------------------------------------------------ */
  document.querySelectorAll("[data-autohide-toast]").forEach((toastEl) => {
    if (window.bootstrap && window.bootstrap.Toast) {
      const toast = new bootstrap.Toast(toastEl, { delay: 4500 });
      toast.show();
    }
  });

  function showToast(message, type) {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const bg = type === "error" ? "text-bg-danger" : "text-bg-success";
    const icon = type === "error" ? "exclamation-triangle" : "check-circle";
    const el = document.createElement("div");
    el.className = `toast align-items-center ${bg} border-0`;
    el.setAttribute("role", "alert");
    el.innerHTML = `
      <div class="d-flex">
        <div class="toast-body"><i class="bi bi-${icon} me-2"></i>${message}</div>
        <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
      </div>`;
    container.appendChild(el);
    if (window.bootstrap && window.bootstrap.Toast) {
      const toast = new bootstrap.Toast(el, { delay: 4000 });
      toast.show();
      el.addEventListener("hidden.bs.toast", () => el.remove());
    }
  }

  /* ------------------------------------------------------------------ */
  /* Animated stat counters (homepage)                                   */
  /* ------------------------------------------------------------------ */
  function animateCounters() {
    document.querySelectorAll(".stat-number[data-count]").forEach((el) => {
      const target = parseInt(el.getAttribute("data-count"), 10) || 0;
      const duration = 1200;
      const start = performance.now();
      function tick(now) {
        const progress = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.round(eased * target);
        if (progress < 1) requestAnimationFrame(tick);
      }
      requestAnimationFrame(tick);
    });
  }
  if (document.querySelector(".stat-number[data-count]")) {
    window.addEventListener("load", animateCounters);
  }

  /* ------------------------------------------------------------------ */
  /* Analyzer page                                                       */
  /* ------------------------------------------------------------------ */
  const emailInput = document.getElementById("emailInput");
  const charCounter = document.getElementById("charCounter");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const sampleBtn = document.getElementById("sampleBtn");
  const clearBtn = document.getElementById("clearBtn");
  const analyzeError = document.getElementById("analyzeError");
  const loadingOverlay = document.getElementById("loadingOverlay");
  const loadingStep = document.getElementById("loadingStep");
  const loadingProgressBar = document.getElementById("loadingProgressBar");

  const MAX_CHARS = 50000;

  function updateCharCounter() {
    if (!emailInput || !charCounter) return;
    const len = emailInput.value.length;
    charCounter.textContent = `${len.toLocaleString()} / ${MAX_CHARS.toLocaleString()} characters`;
    charCounter.style.color = len > MAX_CHARS * 0.95 ? "var(--danger)" : "var(--text-muted)";
  }

  if (emailInput) {
    emailInput.addEventListener("input", updateCharCounter);
    updateCharCounter();
  }

  if (sampleBtn) {
    sampleBtn.addEventListener("click", () => {
      if (window.SAMPLE_EMAIL) {
        emailInput.value = window.SAMPLE_EMAIL;
        updateCharCounter();
        emailInput.focus();
        showToast("Sample phishing email loaded.", "success");
      }
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      emailInput.value = "";
      updateCharCounter();
      analyzeError.classList.add("d-none");
      emailInput.focus();
    });
  }

  const SCAN_STEPS = [
    "Checking urgency & pressure tactics",
    "Scanning for credential theft attempts",
    "Analyzing links & domains",
    "Checking for brand impersonation",
    "Evaluating financial scam indicators",
    "Calculating final risk score",
  ];

  function runLoadingSequence() {
    loadingOverlay.classList.remove("d-none");
    let step = 0;
    loadingProgressBar.style.width = "5%";
    const interval = setInterval(() => {
      step += 1;
      const pct = Math.min(96, Math.round((step / SCAN_STEPS.length) * 100));
      loadingProgressBar.style.width = pct + "%";
      if (step < SCAN_STEPS.length) {
        loadingStep.textContent = SCAN_STEPS[step];
      } else {
        clearInterval(interval);
      }
    }, 380);
    return interval;
  }

  if (analyzeBtn) {
    analyzeBtn.addEventListener("click", async () => {
      const text = emailInput.value.trim();
      analyzeError.classList.add("d-none");

      if (!text) {
        analyzeError.textContent = "Please paste email content to analyze.";
        analyzeError.classList.remove("d-none");
        return;
      }

      const btnLabel = analyzeBtn.querySelector(".btn-label");
      const btnSpinner = analyzeBtn.querySelector(".btn-spinner");
      btnLabel.classList.add("d-none");
      btnSpinner.classList.remove("d-none");
      analyzeBtn.disabled = true;

      const scanInterval = runLoadingSequence();

      try {
        const response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email_text: text }),
        });
        const data = await response.json();

        clearInterval(scanInterval);
        loadingProgressBar.style.width = "100%";

        if (data.success) {
          setTimeout(() => {
            window.location.href = data.redirect;
          }, 350);
        } else {
          loadingOverlay.classList.add("d-none");
          analyzeError.textContent = data.error || "Something went wrong. Please try again.";
          analyzeError.classList.remove("d-none");
          btnLabel.classList.remove("d-none");
          btnSpinner.classList.add("d-none");
          analyzeBtn.disabled = false;
        }
      } catch (err) {
        clearInterval(scanInterval);
        loadingOverlay.classList.add("d-none");
        analyzeError.textContent = "Network error — could not reach the analysis server.";
        analyzeError.classList.remove("d-none");
        btnLabel.classList.remove("d-none");
        btnSpinner.classList.add("d-none");
        analyzeBtn.disabled = false;
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Reports page: search, filter, delete, clear all                     */
  /* ------------------------------------------------------------------ */
  const searchInput = document.getElementById("searchInput");
  const verdictFilter = document.getElementById("verdictFilter");
  const reportsTableBody = document.getElementById("reportsTableBody");
  const resultsCount = document.getElementById("resultsCount");
  const clearAllBtn = document.getElementById("clearAllBtn");

  function verdictBadgeHtml(verdict) {
    if (verdict === "Safe") return '<span class="badge-risk badge-risk-safe">SAFE</span>';
    if (verdict === "Suspicious") return '<span class="badge-risk badge-risk-suspicious">SUSPICIOUS</span>';
    return '<span class="badge-risk badge-risk-high">HIGH RISK</span>';
  }

  function renderReportsRows(records) {
    if (!reportsTableBody) return;
    if (!records.length) {
      reportsTableBody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">No matching reports found.</td></tr>`;
      resultsCount.textContent = "0 report(s)";
      return;
    }
    reportsTableBody.innerHTML = records
      .map(
        (r) => `
      <tr data-report-id="${r.id}">
        <td class="text-truncate" style="max-width: 220px;">${escapeHtml(r.subject || "(No subject)")}</td>
        <td class="text-muted small text-truncate" style="max-width: 160px;">${escapeHtml(r.sender || "—")}</td>
        <td><strong>${r.score}</strong>/100</td>
        <td>${verdictBadgeHtml(r.verdict)}</td>
        <td>${r.threat_count}</td>
        <td class="text-muted small">${escapeHtml(r.timestamp)}</td>
        <td class="text-end">
          <a href="/results/${r.id}" class="btn btn-sm btn-outline-glass" title="View"><i class="bi bi-eye"></i></a>
          <a href="/export/pdf/${r.id}" class="btn btn-sm btn-outline-glass" title="Download PDF"><i class="bi bi-file-earmark-pdf"></i></a>
          <button class="btn btn-sm btn-outline-danger-glass delete-report-btn" data-report-id="${r.id}" title="Delete"><i class="bi bi-trash3"></i></button>
        </td>
      </tr>`
      )
      .join("");
    resultsCount.textContent = `${records.length} report(s)`;
    attachDeleteHandlers();
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : str;
    return div.innerHTML;
  }

  let searchTimeout = null;
  async function performSearch() {
    const q = searchInput ? searchInput.value.trim() : "";
    const verdict = verdictFilter ? verdictFilter.value : "all";
    try {
      const res = await fetch(`/api/reports/search?q=${encodeURIComponent(q)}&verdict=${encodeURIComponent(verdict)}`);
      const data = await res.json();
      if (data.success) renderReportsRows(data.records);
    } catch (err) {
      showToast("Could not search reports.", "error");
    }
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimeout);
      searchTimeout = setTimeout(performSearch, 300);
    });
  }
  if (verdictFilter) {
    verdictFilter.addEventListener("change", performSearch);
  }

  function attachDeleteHandlers() {
    document.querySelectorAll(".delete-report-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-report-id");
        if (!confirm("Delete this report? This cannot be undone.")) return;
        try {
          const res = await fetch(`/api/reports/${id}`, { method: "DELETE" });
          const data = await res.json();
          if (data.success) {
            const row = document.querySelector(`tr[data-report-id="${id}"]`);
            if (row) row.remove();
            showToast("Report deleted.", "success");
          } else {
            showToast(data.error || "Could not delete report.", "error");
          }
        } catch (err) {
          showToast("Network error while deleting report.", "error");
        }
      });
    });
  }
  attachDeleteHandlers();

  if (clearAllBtn) {
    clearAllBtn.addEventListener("click", async () => {
      if (!confirm("Delete ALL reports? This cannot be undone.")) return;
      try {
        const res = await fetch("/api/reports/clear", { method: "DELETE" });
        const data = await res.json();
        if (data.success) {
          showToast(`Deleted ${data.deleted} report(s).`, "success");
          setTimeout(() => window.location.reload(), 700);
        }
      } catch (err) {
        showToast("Network error while clearing reports.", "error");
      }
    });
  }

  /* ------------------------------------------------------------------ */
  /* Scroll reveal for feature/stat cards                                */
  /* ------------------------------------------------------------------ */
  const revealTargets = document.querySelectorAll(".feature-card, .stat-card");
  if ("IntersectionObserver" in window && revealTargets.length) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("fade-in-up");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.15 }
    );
    revealTargets.forEach((el) => observer.observe(el));
  }
})();
