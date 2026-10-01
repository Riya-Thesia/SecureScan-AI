document.addEventListener('DOMContentLoaded', () => {
  // Elements
  const tabJira = document.getElementById('tabJira');
  const tabCustom = document.getElementById('tabCustom');
  const jiraPanel = document.getElementById('jiraPanel');
  const customPanel = document.getElementById('customPanel');

  const jiraForm = document.getElementById('jiraForm');
  const jiraInput = document.getElementById('jiraInput');
  const customForm = document.getElementById('customForm');
  const customTitle = document.getElementById('customTitle');
  const customDesc = document.getElementById('customDesc');

  const pipelineContainer = document.getElementById('pipelineContainer');
  const resultsContainer = document.getElementById('resultsContainer');
  const systemStatusText = document.getElementById('systemStatusText');

  const riskScoreNum = document.getElementById('riskScoreNum');
  const scoreProgress = document.getElementById('scoreProgress');
  const verdictBadge = document.getElementById('verdictBadge');
  const resTicketId = document.getElementById('resTicketId');
  const resTitle = document.getElementById('resTitle');
  const resSummary = document.getElementById('resSummary');

  const countCritical = document.getElementById('countCritical');
  const countHigh = document.getElementById('countHigh');
  const countMedium = document.getElementById('countMedium');
  const countLow = document.getElementById('countLow');

  const vulnList = document.getElementById('vulnList');
  const strideTableBody = document.getElementById('strideTableBody');
  const checklistContainer = document.getElementById('checklistContainer');

  const btnDownloadMd = document.getElementById('btnDownloadMd');
  const btnCopyJson = document.getElementById('btnCopyJson');
  const historyBtn = document.getElementById('historyBtn');
  const historyModal = document.getElementById('historyModal');
  const closeHistoryBtn = document.getElementById('closeHistoryBtn');
  const historyList = document.getElementById('historyList');

  let currentScanData = null;

  // Check Backend Health
  async function checkHealth() {
    try {
      const res = await fetch('/api/health');
      if (res.ok) {
        const data = await res.json();
        systemStatusText.textContent = `Online • ${data.database_mode}`;
      }
    } catch (e) {
      systemStatusText.textContent = 'Standalone Mode';
    }
  }
  checkHealth();

  // Tab switching
  tabJira.addEventListener('click', () => {
    tabJira.classList.add('active');
    tabCustom.classList.remove('active');
    jiraPanel.classList.add('active');
    customPanel.classList.remove('active');
  });

  tabCustom.addEventListener('click', () => {
    tabCustom.classList.add('active');
    tabJira.classList.remove('active');
    customPanel.classList.add('active');
    jiraPanel.classList.remove('active');
  });

  // Preset Pills
  document.querySelectorAll('.pill-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const ticket = btn.getAttribute('data-ticket');
      jiraInput.value = `perform security review for ${ticket}`;
    });
  });

  // Animate Pipeline Steps
  async function runPipelineAnimation() {
    pipelineContainer.classList.remove('hidden');
    resultsContainer.classList.add('hidden');

    const steps = ['step1', 'step2', 'step3', 'step4'];
    steps.forEach(s => {
      const el = document.getElementById(s);
      el.classList.remove('active', 'completed');
    });

    for (let i = 0; i < steps.length; i++) {
      const el = document.getElementById(steps[i]);
      el.classList.add('active');
      await new Promise(r => setTimeout(r, 400));
      el.classList.remove('active');
      el.classList.add('completed');
    }
  }

  // Handle Jira Scan Submit
  jiraForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const command = jiraInput.value.trim();
    if (!command) return;

    await runPipelineAnimation();

    try {
      const response = await fetch('/api/scan/jira', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: command })
      });

      if (!response.ok) throw new Error('Scan request failed');
      const data = await response.json();
      displayResults(data);
    } catch (err) {
      console.error(err);
      // Fallback display if server is unreachable
      fallbackLocalScan(command);
    }
  });

  // Handle Custom Spec Submit
  customForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = customTitle.value.trim();
    const desc = customDesc.value.trim();
    if (!title || !desc) return;

    await runPipelineAnimation();

    try {
      const response = await fetch('/api/scan/custom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, description: desc })
      });

      if (!response.ok) throw new Error('Scan request failed');
      const data = await response.json();
      displayResults(data);
    } catch (err) {
      console.error(err);
      fallbackLocalScan(title, desc);
    }
  });

  // Display Results on Dashboard
  function displayResults(data) {
    currentScanData = data;
    pipelineContainer.classList.add('hidden');
    resultsContainer.classList.remove('hidden');

    // Smooth Scroll to Results
    resultsContainer.scrollIntoView({ behavior: 'smooth' });

    // Meta & Overview
    resTicketId.textContent = data.ticket_id || 'CUSTOM';
    resTitle.textContent = data.title || 'Security Architecture Assessment';
    resSummary.textContent = data.summary || 'Assessment completed.';
    const resEngine = document.getElementById('resEngine');
    if (resEngine) {
      resEngine.textContent = '⚡ ' + (data.analyzed_by || 'LLM Engine');
    }

    // Risk Score & Verdict
    const score = data.risk_score || 0;
    animateRiskScore(score);

    const verdict = data.verdict || 'CONDITIONALLY_APPROVED';
    verdictBadge.textContent = verdict.replace('_', ' ');
    verdictBadge.className = 'verdict-tag ' + (score >= 70 ? 'critical' : (score >= 40 ? 'warning' : 'approved'));

    // Counts
    const counts = data.severity_counts || {};
    countCritical.textContent = counts.CRITICAL || 0;
    countHigh.textContent = counts.HIGH || 0;
    countMedium.textContent = counts.MEDIUM || 0;
    countLow.textContent = counts.LOW || 0;

    // Vulnerabilities List
    vulnList.innerHTML = '';
    const vulns = data.vulnerabilities || [];
    if (vulns.length === 0) {
      vulnList.innerHTML = '<p class="empty-state">No critical vulnerabilities detected!</p>';
    } else {
      vulns.forEach(v => {
        const sevClass = (v.severity || 'low').toLowerCase();
        const card = document.createElement('div');
        card.className = `vuln-card ${sevClass}`;
        
        let codeHtml = '';
        if (v.code_snippet) {
          codeHtml = `
            <div class="code-container">
              <button class="btn-copy-code" onclick="navigator.clipboard.writeText(this.nextElementSibling.innerText); this.textContent='Copied!'; setTimeout(()=>this.textContent='Copy Code', 2000);">Copy Code</button>
              <pre class="code-block"><code>${escapeHtml(v.code_snippet)}</code></pre>
            </div>
          `;
        }

        card.innerHTML = `
          <div class="vuln-header">
            <div class="vuln-title-wrap">
              <span class="vuln-id">${v.id}</span>
              <span class="vuln-title">${escapeHtml(v.title)}</span>
            </div>
            <div class="sev-badge ${sevClass}">
              <span>${v.severity}</span>
            </div>
          </div>
          <div class="vuln-meta">
            <span><strong>OWASP:</strong> ${escapeHtml(v.owasp_category || 'N/A')}</span>
            <span><strong>Component:</strong> ${escapeHtml(v.affected_component || 'General')}</span>
          </div>
          <p class="vuln-desc">${escapeHtml(v.description)}</p>
          <div class="vuln-remediation">
            <strong>💡 Recommended Remediation:</strong> ${escapeHtml(v.remediation)}
          </div>
          ${codeHtml}
        `;
        vulnList.appendChild(card);
      });
    }

    // STRIDE Table
    strideTableBody.innerHTML = '';
    const stride = data.stride_threat_model || [];
    stride.forEach(s => {
      const row = document.createElement('tr');
      row.innerHTML = `
        <td><span class="category-tag">${escapeHtml(s.category)}</span></td>
        <td>${escapeHtml(s.threat)}</td>
        <td><span class="impact-badge">${escapeHtml(s.impact)}</span></td>
        <td>${escapeHtml(s.mitigation)}</td>
      `;
      strideTableBody.appendChild(row);
    });

    // Checklist
    checklistContainer.innerHTML = '';
    const checklist = data.security_checklist || [];
    checklist.forEach(item => {
      const div = document.createElement('label');
      div.className = 'checklist-item';
      div.innerHTML = `
        <input type="checkbox" />
        <span>${escapeHtml(item)}</span>
      `;
      const chk = div.querySelector('input');
      chk.addEventListener('change', () => {
        if (chk.checked) div.classList.add('checked');
        else div.classList.remove('checked');
      });
      checklistContainer.appendChild(div);
    });
  }

  // Risk Score Gauge Animation
  function animateRiskScore(targetScore) {
    let current = 0;
    const duration = 1000;
    const stepTime = 20;
    const steps = duration / stepTime;
    const increment = targetScore / steps;

    const timer = setInterval(() => {
      current += increment;
      if (current >= targetScore) {
        current = targetScore;
        clearInterval(timer);
      }
      riskScoreNum.textContent = Math.round(current);
      scoreProgress.setAttribute('stroke-dasharray', `${Math.round(current)}, 100`);

      // Color transition
      if (current >= 70) {
        scoreProgress.style.stroke = 'var(--color-critical)';
      } else if (current >= 40) {
        scoreProgress.style.stroke = 'var(--color-medium)';
      } else {
        scoreProgress.style.stroke = 'var(--color-low)';
      }
    }, stepTime);
  }

  // Export Markdown Report
  btnDownloadMd.addEventListener('click', () => {
    if (!currentScanData || !currentScanData.markdown_report) return;
    const blob = new Blob([currentScanData.markdown_report], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Security-Review-${currentScanData.ticket_id || 'REPORT'}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  // Copy JSON Payload
  btnCopyJson.addEventListener('click', () => {
    if (!currentScanData) return;
    navigator.clipboard.writeText(JSON.stringify(currentScanData, null, 2));
    btnCopyJson.textContent = 'JSON Copied!';
    setTimeout(() => {
      btnCopyJson.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        Copy JSON
      `;
    }, 2000);
  });

  // Audit History Modal
  historyBtn.addEventListener('click', async () => {
    historyModal.classList.remove('hidden');
    historyList.innerHTML = '<p class="empty-state">Loading past scans...</p>';

    try {
      const res = await fetch('/api/scans');
      if (res.ok) {
        const scans = await res.json();
        if (scans.length === 0) {
          historyList.innerHTML = '<p class="empty-state">No previous scan records found.</p>';
          return;
        }
        historyList.innerHTML = '';
        scans.forEach(s => {
          const item = document.createElement('div');
          item.className = 'history-item';
          const dt = new Date(s.created_at).toLocaleString();
          item.innerHTML = `
            <div class="history-item-info">
              <h4>${escapeHtml(s.ticket_id)}: ${escapeHtml(s.title)}</h4>
              <p>${dt} • Risk: ${s.risk_score}/100</p>
            </div>
            <button class="btn-secondary" style="font-size: 0.75rem;">View</button>
          `;
          item.addEventListener('click', async () => {
            const detailRes = await fetch(`/api/scans/${s.id}`);
            if (detailRes.ok) {
              const fullData = await detailRes.json();
              displayResults(fullData);
              historyModal.classList.add('hidden');
            }
          });
          historyList.appendChild(item);
        });
      }
    } catch (e) {
      historyList.innerHTML = '<p class="empty-state">Could not connect to database.</p>';
    }
  });

  closeHistoryBtn.addEventListener('click', () => {
    historyModal.classList.add('hidden');
  });

  // Fallback demo simulator for direct file viewing without running backend
  function fallbackLocalScan(titleOrCommand, desc = '') {
    const mock = {
      ticket_id: "DEMO-101",
      title: titleOrCommand,
      summary: "Evaluated architecture against OWASP Top 10 and STRIDE threat modeling. Identified 3 security risks requiring remediation before deployment.",
      risk_score: 65,
      verdict: "CONDITIONALLY_APPROVED",
      severity_counts: { CRITICAL: 0, HIGH: 2, MEDIUM: 1, LOW: 0 },
      vulnerabilities: [
        {
          id: "SEC-VULN-01",
          title: "Sensitive Authentication Tokens in URL Query Parameters",
          severity: "HIGH",
          owasp_category: "A02:2021-Cryptographic Failures",
          affected_component: "Authentication Router",
          description: "Password reset tokens sent via query parameters leak in browser history and server access logs.",
          remediation: "Transfer tokens via Authorization header or encrypted body payload.",
          code_snippet: "auth_header = request.headers.get('Authorization')\nif not auth_header: raise HTTPException(401)"
        },
        {
          id: "SEC-VULN-02",
          title: "Missing HttpOnly Flags on Session Cookies",
          severity: "HIGH",
          owasp_category: "A07:2021-Identification & Auth Failures",
          affected_component: "Cookie Middleware",
          description: "Allows client-side JavaScript access to sensitive session cookies.",
          remediation: "Configure response.set_cookie with httponly=True and secure=True."
        }
      ],
      stride_threat_model: [
        { category: "Information Disclosure", threat: "Token leak in logs", impact: "High", mitigation: "Use Authorization Bearer headers" },
        { category: "Spoofing", threat: "Session hijacking via XSS", impact: "High", mitigation: "Enforce HttpOnly cookie flags" }
      ],
      security_checklist: [
        "Enforce HTTPS TLS 1.3 across all endpoints.",
        "Validate JWT token expiry and signatures.",
        "Add automated rate-limiting to prevent brute-force attacks."
      ],
      markdown_report: "# SecureScan-AI Audit Report\n\nDemo Report Generated Successfully."
    };
    displayResults(mock);
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }
});
