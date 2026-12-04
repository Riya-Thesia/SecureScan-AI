document.addEventListener('DOMContentLoaded', () => {
  // Elements
  const tabJira = document.getElementById('tabJira');
  const tabCustom = document.getElementById('tabCustom');
  const tabCode = document.getElementById('tabCode');
  const jiraPanel = document.getElementById('jiraPanel');
  const customPanel = document.getElementById('customPanel');
  const codePanel = document.getElementById('codePanel');

  const jiraForm = document.getElementById('jiraForm');
  const jiraInput = document.getElementById('jiraInput');
  const customForm = document.getElementById('customForm');
  const customTitle = document.getElementById('customTitle');
  const customDesc = document.getElementById('customDesc');
  const codeForm = document.getElementById('codeForm');
  const codeTitle = document.getElementById('codeTitle');
  const githubUrl = document.getElementById('githubUrl');
  const codeFileInput = document.getElementById('codeFileInput');
  const fileDropZone = document.getElementById('fileDropZone');
  const selectedFilesInfo = document.getElementById('selectedFilesInfo');

  const pipelineContainer = document.getElementById('pipelineContainer');
  const resultsContainer = document.getElementById('resultsContainer');
  const systemStatusText = document.getElementById('systemStatusText');

  const riskScoreNum = document.getElementById('riskScoreNum');
  const scoreProgress = document.getElementById('scoreProgress');
  const verdictBadge = document.getElementById('verdictBadge');
  const simScoreNote = document.getElementById('simScoreNote');
  const btnResetSim = document.getElementById('btnResetSim');
  const resTicketId = document.getElementById('resTicketId');
  const resTitle = document.getElementById('resTitle');
  const resSummary = document.getElementById('resSummary');

  const countCritical = document.getElementById('countCritical');
  const countHigh = document.getElementById('countHigh');
  const countMedium = document.getElementById('countMedium');
  const countLow = document.getElementById('countLow');

  const threatDiagramContainer = document.getElementById('threatDiagramContainer');
  const btnCopyMermaid = document.getElementById('btnCopyMermaid');
  const exploitChainList = document.getElementById('exploitChainList');
  const vulnList = document.getElementById('vulnList');
  const strideTableBody = document.getElementById('strideTableBody');
  const acceptanceCriteriaList = document.getElementById('acceptanceCriteriaList');
  const btnCopyAC = document.getElementById('btnCopyAC');
  const checklistContainer = document.getElementById('checklistContainer');

  const btnDownloadMd = document.getElementById('btnDownloadMd');
  const btnCopyJson = document.getElementById('btnCopyJson');
  const btnPostJira = document.getElementById('btnPostJira');
  const jiraPostStatus = document.getElementById('jiraPostStatus');
  const historyBtn = document.getElementById('historyBtn');
  const historyModal = document.getElementById('historyModal');
  const closeHistoryBtn = document.getElementById('closeHistoryBtn');
  const historySearchInput = document.getElementById('historySearchInput');
  const btnCompareScans = document.getElementById('btnCompareScans');
  const compareResultContainer = document.getElementById('compareResultContainer');
  const historyList = document.getElementById('historyList');

  let currentScanData = null;
  let mitigatedVulnIndices = new Set();
  let selectedFiles = [];
  let selectedCompareIds = [];
  let scoreAnimTimer = null;

  const themeToggleBtn = document.getElementById('themeToggleBtn');
  const themeIcon = document.getElementById('themeIcon');

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('securescan-theme', theme);
    if (themeIcon) {
      themeIcon.textContent = theme === 'dark' ? '☀️' : '🌙';
    }
    if (window.mermaid) {
      window.mermaid.initialize({
        startOnLoad: false,
        theme: theme === 'dark' ? 'dark' : 'default',
        securityLevel: 'strict',
        suppressErrorRendering: true
      });
      if (currentScanData) {
        renderThreatDiagram(currentScanData.threat_diagram, currentScanData);
      }
    }
  }

  const savedTheme = localStorage.getItem('securescan-theme') || 'light';
  applyTheme(savedTheme);

  if (themeToggleBtn) {
    themeToggleBtn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme') || 'light';
      applyTheme(current === 'dark' ? 'light' : 'dark');
    });
  }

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

  // Uniform Tab switching
  const tabMap = [
    { btn: tabJira, panel: jiraPanel },
    { btn: tabCustom, panel: customPanel },
    { btn: tabCode, panel: codePanel },
  ];
  function activateTab(targetBtn) {
    tabMap.forEach(item => {
      item.btn?.classList.remove('active');
      item.panel?.classList.remove('active');
    });
    const match = tabMap.find(item => item.btn === targetBtn);
    if (match) {
      match.btn?.classList.add('active');
      match.panel?.classList.add('active');
    }
  }
  tabMap.forEach(({ btn, panel }) => {
    if (!btn || !panel) return;
    btn.addEventListener('click', () => activateTab(btn));
  });

  const scannerSection = document.getElementById('scannerSection');
  const heroQuickDemoBtn = document.getElementById('heroQuickDemoBtn');
  if (heroQuickDemoBtn) {
    heroQuickDemoBtn.addEventListener('click', async () => {
      activateTab(tabJira);
      jiraInput.value = 'perform security review for SEC-101';
      scannerSection?.scrollIntoView({ behavior: 'smooth' });
      await submitScan('/api/scan/jira', { command: jiraInput.value }, jiraInput.value);
    });
  }

  document.querySelectorAll('.vector-card').forEach(card => {
    card.addEventListener('click', () => {
      const ticket = card.getAttribute('data-ticket');
      const cTitle = card.getAttribute('data-custom-title');
      const cDesc = card.getAttribute('data-custom-desc');
      if (ticket) {
        activateTab(tabJira);
        jiraInput.value = `perform security review for ${ticket}`;
      } else if (cTitle && cDesc) {
        activateTab(tabCustom);
        customTitle.value = cTitle;
        customDesc.value = cDesc;
      }
      scannerSection?.scrollIntoView({ behavior: 'smooth' });
    });
  });

  // File drop & picker handling
  function updateSelectedFiles(fileList) {
    selectedFiles = Array.from(fileList || []).slice(0, 10);
    if (selectedFiles.length === 0) {
      selectedFilesInfo.textContent = 'No files selected';
    } else {
      selectedFilesInfo.textContent = `${selectedFiles.length} file(s): ${selectedFiles.map(f => f.name).join(', ')}`;
    }
  }

  if (codeFileInput) {
    codeFileInput.addEventListener('change', (e) => updateSelectedFiles(e.target.files));
  }
  if (fileDropZone) {
    fileDropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      fileDropZone.classList.add('dragover');
    });
    fileDropZone.addEventListener('dragleave', () => fileDropZone.classList.remove('dragover'));
    fileDropZone.addEventListener('drop', (e) => {
      e.preventDefault();
      fileDropZone.classList.remove('dragover');
      updateSelectedFiles(e.dataTransfer.files);
    });
  }

  // Preset Pills
  document.querySelectorAll('.pill-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const ticket = btn.getAttribute('data-ticket');
      jiraInput.value = `perform security review for ${ticket}`;
    });
  });

  // Animate Pipeline Steps while an async task runs
  async function runPipelineWithFetch(fetchPromise) {
    pipelineContainer.classList.remove('hidden');
    resultsContainer.classList.add('hidden');
    const existingErr = document.getElementById('scanErrorBanner');
    if (existingErr) existingErr.remove();

    const steps = ['step1', 'step2', 'step3', 'step4'];
    steps.forEach(s => {
      const el = document.getElementById(s);
      el.classList.remove('active', 'completed');
    });

    // Advance steps 1-3 visually while awaiting the backend response
    for (let i = 0; i < 3; i++) {
      const el = document.getElementById(steps[i]);
      el.classList.add('active');
      await new Promise(r => setTimeout(r, 300));
      el.classList.remove('active');
      el.classList.add('completed');
    }

    const step4 = document.getElementById('step4');
    step4.classList.add('active');
    const response = await fetchPromise;
    step4.classList.remove('active');
    step4.classList.add('completed');
    return response;
  }

  function showScanError(message) {
    pipelineContainer.classList.add('hidden');
    let banner = document.getElementById('scanErrorBanner');
    if (!banner) {
      banner = document.createElement('div');
      banner.id = 'scanErrorBanner';
      banner.style.cssText = 'background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.45); color: #fecaca; padding: 1rem 1.25rem; border-radius: 12px; font-size: 0.92rem;';
      pipelineContainer.insertAdjacentElement('afterend', banner);
    }
    banner.innerHTML = `<strong>Scan Failed:</strong> ${escapeHtml(message)}`;
  }

  async function submitScan(endpoint, payload, fallbackTitle, fallbackDesc = '') {
    try {
      const response = await runPipelineWithFetch(
        fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        })
      );

      if (!response.ok) {
        let detail = `Server returned HTTP ${response.status}`;
        try {
          const errBody = await response.json();
          if (errBody && errBody.detail) detail = errBody.detail;
        } catch (_) {}
        throw new Error(detail);
      }

      const data = await response.json();
      displayResults(data);
    } catch (err) {
      console.error(err);
      if (window.location.protocol === 'file:') {
        fallbackLocalScan(fallbackTitle, fallbackDesc);
      } else {
        showScanError(err.message || 'Unable to reach SecureScan-AI backend.');
      }
    }
  }

  // Handle Jira Scan Submit
  jiraForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const command = jiraInput.value.trim();
    if (!command) return;
    await submitScan('/api/scan/jira', { command }, command);
  });

  // Handle Custom Spec Submit
  customForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = customTitle.value.trim();
    const desc = customDesc.value.trim();
    if (!title || !desc) return;
    await submitScan('/api/scan/custom', { title, description: desc }, title, desc);
  });

  // Handle Code / GitHub Scanner Submit
  if (codeForm) {
    codeForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const title = codeTitle.value.trim();
      const repoUrl = githubUrl.value.trim();
      if (!repoUrl && selectedFiles.length === 0) {
        showScanError('Please enter a GitHub repo/PR URL or select at least one source file.');
        return;
      }
      const filesPayload = await Promise.all(
        selectedFiles.map(async (f) => ({
          filename: f.name,
          content: (await f.text()).slice(0, 4000)
        }))
      );
      await submitScan(
        '/api/scan/code',
        { title: title || null, repo_url: repoUrl || null, files: filesPayload },
        title || repoUrl || 'Code Security Scan'
      );
    });
  }

  function updateScoreVisuals(score, originalScore = null) {
    const clamped = Math.max(0, Math.min(100, Math.round(score)));
    animateRiskScore(clamped);

    let verdict = 'APPROVED';
    if (clamped >= 70) verdict = 'REJECT';
    else if (clamped >= 40) verdict = 'CONDITIONALLY_APPROVED';

    verdictBadge.textContent = verdict.replace('_', ' ');
    verdictBadge.className = 'verdict-tag ' + (clamped >= 70 ? 'critical' : (clamped >= 40 ? 'warning' : 'approved'));

    if (originalScore !== null && originalScore !== clamped) {
      const delta = originalScore - clamped;
      simScoreNote.textContent = `What-If Simulated: ${originalScore} → ${clamped} (-${delta} pts)`;
      simScoreNote.classList.remove('hidden');
      btnResetSim.classList.remove('hidden');
    } else {
      simScoreNote.classList.add('hidden');
      btnResetSim.classList.add('hidden');
    }
  }

  function recalculateSimulatedRisk() {
    if (!currentScanData) return;
    const baseScore = currentScanData.risk_score || 0;
    const vulns = currentScanData.vulnerabilities || [];
    let reduction = 0;
    mitigatedVulnIndices.forEach((idx) => {
      const v = vulns[idx];
      if (v) reduction += Number(v.risk_weight || 15);
    });
    const floorScore = vulns.length > 0 && mitigatedVulnIndices.size === vulns.length ? 10 : 15;
    const simulated = Math.max(floorScore, baseScore - reduction);
    updateScoreVisuals(simulated, baseScore);
  }

  if (btnResetSim) {
    btnResetSim.addEventListener('click', () => {
      mitigatedVulnIndices.clear();
      document.querySelectorAll('.vuln-sim-checkbox').forEach((cb) => {
        cb.checked = false;
      });
      document.querySelectorAll('.vuln-card').forEach((card) => card.classList.remove('mitigated'));
      updateScoreVisuals(currentScanData?.risk_score || 0);
    });
  }

  function cleanMermaidLabel(str, maxLen = 38) {
    return String(str || 'Component')
      .replace(/[^A-Za-z0-9 ._:/-]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, maxLen) || 'Component';
  }

  function buildFallbackMermaid(scanData) {
    const title = cleanMermaidLabel(scanData?.title || 'Application Service', 40);
    const vulns = Array.isArray(scanData?.vulnerabilities) ? scanData.vulnerabilities : [];
    const lines = [
      'flowchart LR',
      '  node_client(["Untrusted Client"])',
      `  node_entry["${title}"]`,
      '  node_client -->|Input| node_entry',
    ];
    const comps = [...new Set(vulns.map(v => cleanMermaidLabel(v?.affected_component || 'Core Service', 32)))].slice(0, 4);
    if (comps.length === 0) comps.push('Core Service');
    comps.forEach((c, idx) => {
      lines.push(`  comp_${idx + 1}["${c}"]`);
      lines.push(`  node_entry --> comp_${idx + 1}`);
    });
    vulns.slice(0, 4).forEach((v, idx) => {
      const vid = cleanMermaidLabel(v?.id || `V${idx + 1}`, 16);
      const vtitle = cleanMermaidLabel(v?.title || 'Risk', 34);
      const targetIdx = (idx % comps.length) + 1;
      lines.push(`  vuln_${idx + 1}["${vid} - ${vtitle}"]`);
      lines.push(`  node_client -.->|Threat| vuln_${idx + 1}`);
      lines.push(`  vuln_${idx + 1} -.-> comp_${targetIdx}`);
      lines.push(`  style vuln_${idx + 1} fill:#3b0d14,stroke:#ef4444,color:#fecaca`);
    });
    return lines.join('\n');
  }

  function sanitizeMermaidText(src) {
    if (typeof src !== 'string') return '';
    return src
      .trim()
      .replace(/^```(?:mermaid)?\s*/i, '')
      .replace(/\s*```$/, '')
      .replace(/\\n/g, '\n')
      .replace(/\[([^\]"\n]+)\]/g, (full, inner) => {
        const trimmed = inner.trim();
        if (trimmed.startsWith('(') || trimmed.startsWith('[')) return full;
        return `["${trimmed.replace(/"/g, "'")}"]`;
      });
  }

  function cleanupMermaidErrorNodes() {
    document.querySelectorAll('[id^="dmermaid-"], .mermaid-error').forEach((el) => el.remove());
  }

  async function renderThreatDiagram(diagramSource, scanData) {
    if (!threatDiagramContainer) return;
    cleanupMermaidErrorNodes();
    const candidates = [sanitizeMermaidText(diagramSource), buildFallbackMermaid(scanData)].filter(Boolean);

    if (window.mermaid) {
      for (const candidate of candidates) {
        try {
          await window.mermaid.parse(candidate, { suppressErrors: true });
          const renderId = `mermaid-svg-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
          const { svg } = await window.mermaid.render(renderId, candidate);
          cleanupMermaidErrorNodes();
          threatDiagramContainer.innerHTML = svg;
          if (currentScanData) currentScanData.threat_diagram = candidate;
          return;
        } catch (err) {
          cleanupMermaidErrorNodes();
          console.warn('Mermaid candidate rejected, trying fallback:', err);
        }
      }
    }
    threatDiagramContainer.innerHTML = `<pre class="code-block" style="width:100%;"><code>${escapeHtml(candidates[0] || '')}</code></pre>`;
  }

  // Display Results on Dashboard
  function displayResults(data) {
    currentScanData = data;
    mitigatedVulnIndices.clear();
    pipelineContainer.classList.add('hidden');
    resultsContainer.classList.remove('hidden');
    if (jiraPostStatus) jiraPostStatus.classList.add('hidden');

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
    updateScoreVisuals(score);

    // Counts
    const counts = data.severity_counts || {};
    countCritical.textContent = counts.CRITICAL || 0;
    countHigh.textContent = counts.HIGH || 0;
    countMedium.textContent = counts.MEDIUM || 0;
    countLow.textContent = counts.LOW || 0;

    // Threat Diagram
    renderThreatDiagram(data.threat_diagram, data);

    // Exploit Chain
    if (exploitChainList) {
      exploitChainList.innerHTML = '';
      const chain = data.exploit_chain || [];
      if (chain.length === 0) {
        exploitChainList.innerHTML = '<p class="empty-state">No multi-step exploit chain identified.</p>';
      } else {
        chain.forEach((step, idx) => {
          const el = document.createElement('div');
          el.className = 'exploit-step';
          el.innerHTML = `
            <div class="exploit-step-num">${step.step || idx + 1}</div>
            <div class="exploit-step-body">
              <div class="exploit-step-head">
                <span class="phase-badge">${escapeHtml(step.phase || 'Attack')}</span>
                <strong>${escapeHtml(step.title || '')}</strong>
                ${step.targeted_vuln ? `<span class="vuln-id">${escapeHtml(step.targeted_vuln)}</span>` : ''}
              </div>
              <p>${escapeHtml(step.description || '')}</p>
            </div>
          `;
          exploitChainList.appendChild(el);
        });
      }
    }

    // Vulnerabilities List with What-If Toggle
    vulnList.innerHTML = '';
    const vulns = data.vulnerabilities || [];
    if (vulns.length === 0) {
      vulnList.innerHTML = '<p class="empty-state">No critical vulnerabilities detected!</p>';
    } else {
      vulns.forEach((v, idx) => {
        const sevClass = (v.severity || 'low').toLowerCase();
        const weight = Number(v.risk_weight || 15);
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
              <span class="vuln-id">${escapeHtml(v.id)}</span>
              <span class="vuln-title">${escapeHtml(v.title)}</span>
            </div>
            <div class="vuln-actions-right">
              <label class="vuln-sim-toggle" title="Simulate fixing this issue">
                <input type="checkbox" class="vuln-sim-checkbox" data-idx="${idx}" />
                <span>Simulate Fix (-${weight} pts)</span>
              </label>
              <div class="sev-badge ${sevClass}">
                <span>${escapeHtml(v.severity)}</span>
              </div>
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

        const simChk = card.querySelector('.vuln-sim-checkbox');
        simChk.addEventListener('change', () => {
          if (simChk.checked) {
            mitigatedVulnIndices.add(idx);
            card.classList.add('mitigated');
          } else {
            mitigatedVulnIndices.delete(idx);
            card.classList.remove('mitigated');
          }
          recalculateSimulatedRisk();
        });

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

    // Security Acceptance Criteria
    if (acceptanceCriteriaList) {
      acceptanceCriteriaList.innerHTML = '';
      const acItems = data.security_acceptance_criteria || [];
      if (acItems.length === 0) {
        acceptanceCriteriaList.innerHTML = '<p class="empty-state">No acceptance criteria generated.</p>';
      } else {
        acItems.forEach(ac => {
          const acDiv = document.createElement('div');
          acDiv.className = 'ac-item';
          acDiv.textContent = ac;
          acceptanceCriteriaList.appendChild(acDiv);
        });
      }
    }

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
    if (scoreAnimTimer) clearInterval(scoreAnimTimer);
    let current = Number(riskScoreNum.textContent) || 0;
    const steps = 20;
    const increment = (targetScore - current) / steps;
    let tick = 0;

    scoreAnimTimer = setInterval(() => {
      tick += 1;
      current += increment;
      if (tick >= steps) {
        current = targetScore;
        clearInterval(scoreAnimTimer);
        scoreAnimTimer = null;
      }
      const rounded = Math.round(current);
      riskScoreNum.textContent = rounded;
      scoreProgress.setAttribute('stroke-dasharray', `${rounded}, 100`);

      if (rounded >= 70) {
        scoreProgress.style.stroke = 'var(--color-critical)';
      } else if (rounded >= 40) {
        scoreProgress.style.stroke = 'var(--color-medium)';
      } else {
        scoreProgress.style.stroke = 'var(--color-low)';
      }
    }, 20);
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
  btnCopyJson.addEventListener('click', async () => {
    if (!currentScanData) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(currentScanData, null, 2));
      btnCopyJson.textContent = 'JSON Copied!';
    } catch (err) {
      console.error('Clipboard copy failed:', err);
      btnCopyJson.textContent = 'Copy Failed';
    }
    setTimeout(() => {
      btnCopyJson.innerHTML = `
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        Copy JSON
      `;
    }, 2000);
  });

  if (btnCopyMermaid) {
    btnCopyMermaid.addEventListener('click', async () => {
      if (!currentScanData || !currentScanData.threat_diagram) return;
      try {
        await navigator.clipboard.writeText(currentScanData.threat_diagram);
        btnCopyMermaid.textContent = 'Copied!';
      } catch (_) {
        btnCopyMermaid.textContent = 'Copy Failed';
      }
      setTimeout(() => { btnCopyMermaid.textContent = 'Copy Mermaid'; }, 2000);
    });
  }

  if (btnCopyAC) {
    btnCopyAC.addEventListener('click', async () => {
      const items = currentScanData?.security_acceptance_criteria || [];
      if (items.length === 0) return;
      try {
        await navigator.clipboard.writeText(items.map(i => `- ${i}`).join('\n'));
        btnCopyAC.textContent = 'Copied AC!';
      } catch (_) {
        btnCopyAC.textContent = 'Copy Failed';
      }
      setTimeout(() => { btnCopyAC.textContent = 'Copy Gherkin AC'; }, 2000);
    });
  }

  if (btnPostJira) {
    btnPostJira.addEventListener('click', async () => {
      if (!currentScanData) return;
      let ticketId = currentScanData.ticket_id || '';
      if (!/^[A-Z]+-\d+$/i.test(ticketId)) {
        const entered = window.prompt('Enter the target Jira Ticket ID (e.g. SEC-101):', 'SEC-101');
        if (!entered || !entered.trim()) return;
        ticketId = entered.trim().toUpperCase();
      }
      jiraPostStatus.classList.remove('hidden');
      jiraPostStatus.textContent = `Posting security review & acceptance criteria to ${ticketId}...`;
      try {
        const res = await fetch('/api/jira/comment', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ticket_id: ticketId,
            scan_id: currentScanData.id || null,
            include_ac: true
          })
        });
        const body = await res.json();
        if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
        jiraPostStatus.textContent = `${body.status === 'posted' ? 'Posted to Jira' : 'Preview / Status'}: ${body.message}`;
      } catch (err) {
        jiraPostStatus.textContent = `Jira sync failed: ${err.message}`;
      }
    });
  }

  // Audit History Modal: Search, Delete & Compare
  function updateCompareButton() {
    if (!btnCompareScans) return;
    btnCompareScans.textContent = `Compare Selected (${selectedCompareIds.length}/2)`;
    btnCompareScans.disabled = selectedCompareIds.length !== 2;
  }

  async function loadHistoryList(query = '') {
    historyList.innerHTML = '<p class="empty-state">Loading past scans...</p>';
    try {
      const url = query.trim()
        ? `/api/scans?q=${encodeURIComponent(query.trim())}`
        : '/api/scans';
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const scans = await res.json();
      if (scans.length === 0) {
        historyList.innerHTML = '<p class="empty-state">No matching scan records found.</p>';
        return;
      }

      historyList.innerHTML = '';
      scans.forEach(s => {
        const item = document.createElement('div');
        item.className = 'history-item';
        const dt = new Date(s.created_at).toLocaleString();
        const isChecked = selectedCompareIds.includes(s.id) ? 'checked' : '';
        item.innerHTML = `
          <div class="history-left">
            <input type="checkbox" class="compare-chk" title="Select for comparison" ${isChecked} />
            <div class="history-item-info">
              <h4>${escapeHtml(s.ticket_id)}: ${escapeHtml(s.title)}</h4>
              <p>${dt} • Risk: ${s.risk_score}/100${s.verdict ? ` • ${escapeHtml(s.verdict)}` : ''}</p>
            </div>
          </div>
          <div class="history-actions">
            <button class="btn-secondary btn-view-scan" style="font-size: 0.75rem;" type="button">View</button>
            <button class="btn-icon-danger btn-del-scan" type="button" title="Delete scan">Delete</button>
          </div>
        `;

        const cmpChk = item.querySelector('.compare-chk');
        cmpChk.addEventListener('change', (e) => {
          e.stopPropagation();
          if (cmpChk.checked) {
            if (selectedCompareIds.length >= 2) {
              cmpChk.checked = false;
              return;
            }
            selectedCompareIds.push(s.id);
          } else {
            selectedCompareIds = selectedCompareIds.filter(id => id !== s.id);
          }
          updateCompareButton();
        });

        item.querySelector('.btn-view-scan').addEventListener('click', async () => {
          try {
            const detailRes = await fetch(`/api/scans/${encodeURIComponent(s.id)}`);
            if (!detailRes.ok) throw new Error(`HTTP ${detailRes.status}`);
            const fullData = await detailRes.json();
            displayResults(fullData);
            historyModal.classList.add('hidden');
          } catch (err) {
            console.error('Failed to load scan record:', err);
            showScanError(`Could not load scan '${s.id}'.`);
            historyModal.classList.add('hidden');
          }
        });

        item.querySelector('.btn-del-scan').addEventListener('click', async () => {
          try {
            const delRes = await fetch(`/api/scans/${encodeURIComponent(s.id)}`, { method: 'DELETE' });
            if (!delRes.ok) throw new Error(`HTTP ${delRes.status}`);
            selectedCompareIds = selectedCompareIds.filter(id => id !== s.id);
            updateCompareButton();
            await loadHistoryList(historySearchInput?.value || '');
          } catch (err) {
            console.error('Delete failed:', err);
          }
        });

        historyList.appendChild(item);
      });
    } catch (e) {
      historyList.innerHTML = '<p class="empty-state">Could not connect to database.</p>';
    }
  }

  historyBtn.addEventListener('click', async () => {
    historyModal.classList.remove('hidden');
    selectedCompareIds = [];
    updateCompareButton();
    if (compareResultContainer) compareResultContainer.classList.add('hidden');
    if (historySearchInput) historySearchInput.value = '';
    await loadHistoryList();
  });

  if (historySearchInput) {
    let searchTimer = null;
    historySearchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadHistoryList(historySearchInput.value), 250);
    });
  }

  if (btnCompareScans) {
    btnCompareScans.addEventListener('click', async () => {
      if (selectedCompareIds.length !== 2) return;
      const [baseId, targetId] = selectedCompareIds;
      try {
        const res = await fetch(`/api/scans/compare?base=${encodeURIComponent(baseId)}&target=${encodeURIComponent(targetId)}`);
        const cmp = await res.json();
        if (!res.ok) throw new Error(cmp.detail || `HTTP ${res.status}`);
        const delta = cmp.risk_delta;
        const deltaClass = delta <= 0 ? 'improved' : 'worsened';
        const deltaLabel = delta <= 0 ? `${delta} pts (Improved)` : `+${delta} pts (Increased Risk)`;
        compareResultContainer.classList.remove('hidden');
        compareResultContainer.innerHTML = `
          <div class="compare-header">
            <strong>Before vs. After Risk Comparison</strong>
            <span class="delta-pill ${deltaClass}">${deltaLabel}</span>
          </div>
          <div class="compare-grid">
            <div class="compare-col">
              <strong>Base:</strong> ${escapeHtml(cmp.base.ticket_id)} (${cmp.base.risk_score}/100)<br/>
              <small>${escapeHtml(cmp.base.title)}</small>
            </div>
            <div class="compare-col">
              <strong>Target:</strong> ${escapeHtml(cmp.target.ticket_id)} (${cmp.target.risk_score}/100)<br/>
              <small>${escapeHtml(cmp.target.title)}</small>
            </div>
          </div>
          <p style="font-size:0.82rem; color: var(--text-secondary);">
            <strong>Resolved:</strong> ${cmp.resolved_vulnerabilities.length} &nbsp;|&nbsp;
            <strong>New:</strong> ${cmp.introduced_vulnerabilities.length} &nbsp;|&nbsp;
            <strong>Unchanged:</strong> ${cmp.unchanged_vulnerabilities.length}
          </p>
        `;
      } catch (err) {
        compareResultContainer.classList.remove('hidden');
        compareResultContainer.innerHTML = `<p class="empty-state">Comparison failed: ${escapeHtml(err.message)}</p>`;
      }
    });
  }

  closeHistoryBtn.addEventListener('click', () => {
    historyModal.classList.add('hidden');
  });

  const modalBackdrop = historyModal.querySelector('.modal-backdrop');
  if (modalBackdrop) {
    modalBackdrop.addEventListener('click', () => {
      historyModal.classList.add('hidden');
    });
  }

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
