/* wfguard interactive GitHub Pages UI */
const SAMPLE_WORKFLOW = `name: Vulnerable PR Workflow
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Greet author
        run: |
          echo "PR title: \${{ github.event.pull_request.title }}"
          curl -sSL https://example.com/setup.sh | bash
`;

const UNTRUSTED_EXPR_RE = /\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message|discussion\.title|discussion\.body|pages\[.*\]\.page_name)\s*\}\}/;
const USES_ACTION_RE = /^\s*-?\s*uses:\s*([^\s#]+)/;
const SHA_PIN_RE = /@[0-9a-fA-F]{40}$/;

function analyzeWorkflow(yamlText, filename = '.github/workflows/ci.yml') {
  const lines = yamlText.split(/\r?\n/);
  const findings = [];

  let hasPullRequestTarget = false;
  let prTargetLine = 1;
  let hasCheckout = false;
  let checkoutLine = 1;
  let hasPermissionsBlock = false;
  let hasTimeout = false;

  lines.forEach((raw, idx) => {
    const lineNum = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    if (/^pull_request_target\b/.test(trimmed) || /\bon:\s*pull_request_target\b/.test(trimmed)) {
      hasPullRequestTarget = true;
      prTargetLine = lineNum;
    }

    if (/^permissions:\s*write-all\b/.test(trimmed)) {
      findings.push({
        ruleId: 'WFG003',
        severity: 'critical',
        title: 'Over-privileged GITHUB_TOKEN (permissions: write-all)',
        line: lineNum,
        file: filename,
        description: 'Granting write-all gives every job and third-party action full write access to contents, packages, and deployments.',
        fix: 'permissions:\n  contents: read'
      });
    } else if (/^permissions:/.test(trimmed)) {
      hasPermissionsBlock = true;
    }

    if (/^timeout-minutes:/.test(trimmed)) {
      hasTimeout = true;
    }

    if (UNTRUSTED_EXPR_RE.test(raw)) {
      findings.push({
        ruleId: 'WFG002',
        severity: 'critical',
        title: 'Script injection via untrusted github.event expression',
        line: lineNum,
        file: filename,
        description: 'Direct interpolation of user-controlled GitHub event fields inside run: allows arbitrary shell command execution.',
        fix: 'Bind the expression to an environment variable:\nenv:\n  PR_TITLE: ${{ github.event.pull_request.title }}\nrun: echo "$PR_TITLE"'
      });
    }

    if (/\bcurl\b.*\|\s*(ba)?sh\b/.test(raw) || /\bwget\b.*\|\s*(ba)?sh\b/.test(raw)) {
      findings.push({
        ruleId: 'WFG006',
        severity: 'high',
        title: 'Unverified remote script execution (curl/wget piped to shell)',
        line: lineNum,
        file: filename,
        description: 'Piping a remote URL directly into bash/sh bypasses integrity verification and exposes runners to supply-chain tampering.',
        fix: 'Download the artifact, verify its SHA-256 checksum, then execute.'
      });
    }

    const usesMatch = raw.match(USES_ACTION_RE);
    if (usesMatch) {
      const ref = usesMatch[1].replace(/['"]/g, '');
      if (ref.startsWith('actions/checkout')) {
        hasCheckout = true;
        checkoutLine = lineNum;
      }
      if (!ref.startsWith('./') && !ref.startsWith('docker://') && !SHA_PIN_RE.test(ref)) {
        findings.push({
          ruleId: 'WFG004',
          severity: 'high',
          title: `Unpinned third-party action (${ref})`,
          line: lineNum,
          file: filename,
          description: 'Mutable tags like @v3 or @main can be force-pushed by an attacker. Pin to an immutable 40-char commit SHA.',
          fix: `uses: ${ref.split('@')[0]}@<40-char-commit-sha> # ${ref.split('@')[1] || 'v4'}`
        });
      }
    }
  });

  if (hasPullRequestTarget && hasCheckout) {
    findings.push({
      ruleId: 'WFG001',
      severity: 'critical',
      title: 'Potential pwn-request: pull_request_target with actions/checkout',
      line: checkoutLine || prTargetLine,
      file: filename,
      description: 'pull_request_target runs with write-scoped secrets. Checking out untrusted PR head code allows attackers to exfiltrate secrets.',
      fix: 'Use pull_request instead, or never check out PR head code in a pull_request_target workflow.'
    });
  }

  if (!hasPermissionsBlock && !findings.some(f => f.ruleId === 'WFG003')) {
    findings.push({
      ruleId: 'WFG005',
      severity: 'medium',
      title: 'Missing explicit top-level permissions block',
      line: 1,
      file: filename,
      description: 'Without an explicit permissions block, workflows inherit repository default token permissions.',
      fix: 'permissions:\n  contents: read'
    });
  }

  if (!hasTimeout) {
    findings.push({
      ruleId: 'WFG007',
      severity: 'low',
      title: 'Missing timeout-minutes on job',
      line: 1,
      file: filename,
      description: 'Jobs without timeout-minutes default to 360 minutes (6 hours), risking hung runners and wasted CI minutes.',
      fix: 'timeout-minutes: 15'
    });
  }

  return findings;
}

function toSarif(findings, filename) {
  const levelMap = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'wfguard',
          informationUri: 'https://github.com/TheMoonlightLabs/wfguard',
          rules: Array.from(new Map(findings.map(f => [f.ruleId, {
            id: f.ruleId,
            shortDescription: { text: f.title },
            fullDescription: { text: f.description }
          }])).values())
        }
      },
      results: findings.map(f => ({
        ruleId: f.ruleId,
        level: levelMap[f.severity] || 'warning',
        message: { text: `${f.title} — ${f.description}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: filename },
            region: { startLine: f.line }
          }
        }]
      }))
    }]
  };
}

if (typeof document !== 'undefined') {
  const yamlInput = document.getElementById('yaml-input');
  const lineNumbers = document.getElementById('line-numbers');
  const findingsList = document.getElementById('findings-list');
  const summaryStrip = document.getElementById('summary-strip');
  const severityFilter = document.getElementById('severity-filter');
  const filenameLabel = document.getElementById('filename-label');

  let lastFindings = [];
  let currentFilename = '.github/workflows/ci.yml';

  function updateLineNumbers(findingLines = new Set()) {
    const count = Math.max(1, yamlInput.value.split(/\r?\n/).length);
    let html = '';
    for (let i = 1; i <= count; i++) {
      html += `<div class="${findingLines.has(i) ? 'has-finding' : ''}">${i}</div>`;
    }
    lineNumbers.innerHTML = html;
  }

  function renderFindings() {
    const filter = severityFilter.value;
    const visible = filter === 'all' ? lastFindings : lastFindings.filter(f => f.severity === filter);
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    lastFindings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

    summaryStrip.innerHTML = `
      <span class="stat-pill sev-critical">Critical: ${counts.critical}</span>
      <span class="stat-pill sev-high">High: ${counts.high}</span>
      <span class="stat-pill sev-medium">Medium: ${counts.medium}</span>
      <span class="stat-pill sev-low">Low: ${counts.low}</span>
      <span class="stat-pill">Total: ${lastFindings.length}</span>
    `;

    updateLineNumbers(new Set(lastFindings.map(f => f.line)));

    if (visible.length === 0) {
      findingsList.innerHTML = '<div class="empty-state">No findings match the current filter.</div>';
      return;
    }

    findingsList.innerHTML = visible.map(f => `
      <div class="finding-card">
        <div class="finding-top">
          <span class="finding-title">${f.ruleId}: ${f.title}</span>
          <span class="stat-pill sev-${f.severity}">${f.severity.toUpperCase()}</span>
        </div>
        <div class="finding-meta">${f.file}:${f.line}</div>
        <div class="finding-desc">${f.description}</div>
        <pre class="finding-fix">${f.fix}</pre>
      </div>
    `).join('');
  }

  function runAudit() {
    lastFindings = analyzeWorkflow(yamlInput.value, currentFilename);
    renderFindings();
  }

  function downloadFile(name, content, type = 'application/json') {
    const blob = new Blob([content], { type });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  yamlInput.addEventListener('input', () => updateLineNumbers());
  severityFilter.addEventListener('change', renderFindings);
  document.getElementById('btn-audit').addEventListener('click', runAudit);
  document.getElementById('btn-sample').addEventListener('click', () => {
    currentFilename = '.github/workflows/vulnerable-pr.yml';
    filenameLabel.textContent = currentFilename;
    yamlInput.value = SAMPLE_WORKFLOW;
    runAudit();
  });
  document.getElementById('file-upload').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    currentFilename = file.name;
    filenameLabel.textContent = currentFilename;
    yamlInput.value = await file.text();
    runAudit();
  });
  document.getElementById('btn-export-json').addEventListener('click', () => {
    downloadFile('wfguard-report.json', JSON.stringify(lastFindings, null, 2));
  });
  document.getElementById('btn-export-sarif').addEventListener('click', () => {
    downloadFile('wfguard.sarif.json', JSON.stringify(toSarif(lastFindings, currentFilename), null, 2));
  });

  updateLineNumbers();
}

if (typeof module !== 'undefined') {
  module.exports = { analyzeWorkflow, toSarif };
}
