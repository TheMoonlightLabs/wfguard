// Auto-generated single-file Cloudflare Worker bundle from src/ + worker/handler.js
// Run: node scripts/build-worker.js

// === src/yaml-parser.js ===
/**
 * Zero-dependency, line-aware YAML subset parser tailored for GitHub Actions workflows.
 * Preserves 1-indexed line numbers for every key, step, and scalar so security findings
 * report exact source locations without external dependencies (works in Node.js & Workers).
 */

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseScalar(raw) {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlow(inner).map((item) => parseScalar(item));
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const pair of splitFlow(inner)) {
      const idx = pair.indexOf(":");
      if (idx !== -1) {
        const k = parseScalar(pair.slice(0, idx));
        const v = parseScalar(pair.slice(idx + 1));
        obj[String(k)] = v;
      }
    }
    return obj;
  }
  return s;
}

function splitFlow(str) {
  const parts = [];
  let cur = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== "\\") inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
      else if (ch === "," && depth === 0) {
        parts.push(cur);
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim() !== "") parts.push(cur);
  return parts;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === ":" && !inSingle && !inDouble) {
      if (i === text.length - 1 || /\s/.test(text[i + 1])) {
        const key = text.slice(0, i).trim().replace(/^['"]|['"]$/g, "");
        const val = text.slice(i + 1).trim();
        return { key, val };
      }
    }
  }
  return null;
}

/**
 * Parse YAML text into a plain JS object plus a `lines` metadata map (`path -> lineNumber`).
 * @param {string} source
 * @returns {{ data: any, lines: Map<string, number>, rawLines: string[] }}
 */
function parseWorkflowYaml(source) {
  if (typeof source !== "string") {
    throw new TypeError("Workflow YAML source must be a string");
  }
  const rawLines = source.replace(/\r\n/g, "\n").split("\n");
  const lines = new Map();

  // Preprocess non-empty, non-comment lines with indent & 1-indexed line number
  const tokens = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const noComment = stripComment(raw);
    if (noComment.trim() === "" || noComment.trim() === "---" || noComment.trim() === "...") {
      continue;
    }
    const indent = raw.search(/\S/);
    tokens.push({
      lineNo: i + 1,
      indent,
      text: noComment.trim(),
      raw,
    });
  }

  let idx = 0;

  function collectBlockScalar(baseIndent, style, startLineNo) {
    const blockLines = [];
    let blockIndent = null;
    // Scan directly from rawLines starting after startLineNo
    for (let ln = startLineNo; ln < rawLines.length; ln++) {
      const r = rawLines[ln];
      if (r.trim() === "") {
        blockLines.push("");
        continue;
      }
      const ind = r.search(/\S/);
      if (ind <= baseIndent) {
        break;
      }
      if (blockIndent === null) blockIndent = ind;
      blockLines.push(r.slice(Math.min(ind, blockIndent)));
    }
    // Advance token index past all lines consumed by the block scalar
    const endLineNo = startLineNo + blockLines.length;
    while (idx < tokens.length && tokens[idx].lineNo <= endLineNo) {
      idx++;
    }
    // Trim trailing empty lines unless '+' chomping
    while (blockLines.length > 0 && blockLines[blockLines.length - 1] === "") {
      blockLines.pop();
    }
    return style.startsWith(">") ? blockLines.join(" ") : blockLines.join("\n");
  }

  function parseBlock(minIndent, pathPrefix) {
    if (idx >= tokens.length || tokens[idx].indent < minIndent) {
      return null;
    }
    const first = tokens[idx];
    if (first.text.startsWith("- ") || first.text === "-") {
      return parseSequence(first.indent, pathPrefix);
    }
    return parseMapping(first.indent, pathPrefix);
  }

  function parseSequence(seqIndent, pathPrefix) {
    const arr = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) break;
      if (!(tok.text.startsWith("- ") || tok.text === "-")) break;

      const itemPath = `${pathPrefix}[${arr.length}]`;
      lines.set(itemPath, tok.lineNo);

      const rest = tok.text === "-" ? "" : tok.text.slice(2).trim();
      idx++;

      if (rest === "") {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          arr.push(parseBlock(tokens[idx].indent, itemPath));
        } else {
          arr.push(null);
        }
      } else {
        const kv = splitKeyValue(rest);
        if (kv) {
          // Inline mapping inside sequence item (e.g., `- name: Checkout`)
          const obj = {};
          const keyPath = `${itemPath}.${kv.key}`;
          lines.set(keyPath, tok.lineNo);
          if (kv.val === "|" || kv.val === "|-" || kv.val === "|+" || kv.val === ">" || kv.val === ">-") {
            obj[kv.key] = collectBlockScalar(seqIndent, kv.val, tok.lineNo);
          } else if (kv.val === "") {
            if (idx < tokens.length && tokens[idx].indent > seqIndent) {
              obj[kv.key] = parseBlock(tokens[idx].indent, keyPath);
            } else {
              obj[kv.key] = null;
            }
          } else {
            obj[kv.key] = parseScalar(kv.val);
          }
          // Parse remaining keys belonging to this sequence item's mapping
          if (idx < tokens.length && tokens[idx].indent > seqIndent) {
            const subMap = parseMapping(tokens[idx].indent, itemPath);
            if (subMap && typeof subMap === "object" && !Array.isArray(subMap)) {
              Object.assign(obj, subMap);
            }
          }
          arr.push(obj);
        } else {
          arr.push(parseScalar(rest));
        }
      }
    }
    return arr;
  }

  function parseMapping(mapIndent, pathPrefix) {
    const obj = {};
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        // Unexpected extra indent; stop this mapping
        break;
      }
      if (tok.text.startsWith("- ") || tok.text === "-") break;

      const kv = splitKeyValue(tok.text);
      if (!kv) {
        idx++;
        continue;
      }
      const keyPath = pathPrefix ? `${pathPrefix}.${kv.key}` : kv.key;
      lines.set(keyPath, tok.lineNo);
      idx++;

      if (kv.val === "|" || kv.val === "|-" || kv.val === "|+" || kv.val === ">" || kv.val === ">-") {
        obj[kv.key] = collectBlockScalar(mapIndent, kv.val, tok.lineNo);
      } else if (kv.val === "") {
        if (idx < tokens.length && tokens[idx].indent > mapIndent) {
          obj[kv.key] = parseBlock(tokens[idx].indent, keyPath);
        } else if (
          idx < tokens.length &&
          tokens[idx].indent === mapIndent &&
          (tokens[idx].text.startsWith("- ") || tokens[idx].text === "-")
        ) {
          // YAML allows sequence items at the same indent as the parent key
          obj[kv.key] = parseSequence(mapIndent, keyPath);
        } else {
          obj[kv.key] = null;
        }
      } else {
        obj[kv.key] = parseScalar(kv.val);
      }
    }
    return obj;
  }

  const data = tokens.length > 0 ? parseBlock(tokens[0].indent, "") : {};
  return { data: data || {}, lines, rawLines };
}

// === src/rules.js ===
/**
 * Security & reliability rule definitions for wfguard.
 * Each rule returns an array of findings with exact line numbers, CWE, severity, and fix patch.
 */

const UNTRUSTED_CONTEXTS = [
  "github.event.issue.title",
  "github.event.issue.body",
  "github.event.pull_request.title",
  "github.event.pull_request.body",
  "github.event.pull_request.head.ref",
  "github.event.pull_request.head.label",
  "github.event.comment.body",
  "github.event.review.body",
  "github.event.review_comment.body",
  "github.event.discussion.title",
  "github.event.discussion.body",
  "github.event.head_commit.message",
  "github.event.head_commit.author.name",
  "github.event.head_commit.author.email",
  "github.head_ref",
];

const SECRET_PATTERNS = [
  { name: "GitHub Classic PAT", regex: /\bghp_[A-Za-z0-9]{30,}\b/ },
  { name: "GitHub Fine-Grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "OpenAI / Stripe Secret Key", regex: /\bsk_(?:live|test|proj)_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{32,}\b/ },
  { name: "Private Key Block", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "Slack Token", regex: /\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,}\b/ },
];

const DEPRECATED_RUNNERS = [
  "ubuntu-18.04",
  "ubuntu-20.04",
  "macos-11",
  "macos-12",
  "windows-2019",
];

const FULL_SHA_RE = /^[0-9a-f]{40}$/i;

function getTriggers(onField) {
  if (!onField) return [];
  if (typeof onField === "string") return [onField];
  if (Array.isArray(onField)) return onField.map(String);
  if (typeof onField === "object") return Object.keys(onField);
  return [];
}

function getLine(lines, ...paths) {
  for (const p of paths) {
    if (lines.has(p)) return lines.get(p);
  }
  return 1;
}

const RULE_CATALOG = [
  {
    id: "WFG001",
    title: "Pwn Request: pull_request_target with untrusted PR checkout",
    severity: "critical",
    cwe: "CWE-94",
    category: "code-execution",
    description:
      "Using pull_request_target grants write permissions and repository secrets. Checking out the untrusted PR head ref allows arbitrary code execution from a fork.",
    remediation:
      "Use `pull_request` instead, or never checkout `github.event.pull_request.head.*` inside a `pull_request_target` workflow.",
  },
  {
    id: "WFG002",
    title: "Script Injection via Untrusted GitHub Context",
    severity: "high",
    cwe: "CWE-78",
    category: "injection",
    description:
      "Interpolating untrusted event fields (issue title/body, PR title/body, branch name, comment body) directly into `run:` via `${{ ... }}` enables shell command injection.",
    remediation:
      "Pass the expression through an `env:` variable and reference `\"$VAR_NAME\"` in the shell script.",
  },
  {
    id: "WFG003",
    title: "Unpinned Third-Party Action (Mutable Tag/Branch)",
    severity: "high",
    cwe: "CWE-829",
    category: "supply-chain",
    description:
      "Referencing a third-party GitHub Action by mutable tag (e.g., `@v4`) or branch (`@main`) exposes CI to supply-chain tag-hijacking attacks.",
    remediation:
      "Pin the action to a full 40-character commit SHA with a version comment, e.g. `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`.",
  },
  {
    id: "WFG004",
    title: "Overly Broad or Missing GITHUB_TOKEN Permissions",
    severity: "high",
    cwe: "CWE-250",
    category: "least-privilege",
    description:
      "Workflows using `permissions: write-all` or omitting a top-level `permissions:` block risk exposing write-capable tokens to every step.",
    remediation:
      "Declare minimal top-level `permissions: { contents: read }` and elevate only on specific jobs that require write access.",
  },
  {
    id: "WFG005",
    title: "Hardcoded Secret or Credential in Workflow",
    severity: "critical",
    cwe: "CWE-798",
    category: "secrets",
    description:
      "A literal API key, token, or private key was detected in the workflow file.",
    remediation:
      "Revoke the exposed credential immediately and store it in GitHub Actions Secrets (`${{ secrets.MY_SECRET }}`).",
  },
  {
    id: "WFG006",
    title: "actions/checkout Persists Credentials in .git/config",
    severity: "medium",
    cwe: "CWE-522",
    category: "credentials",
    description:
      "By default, `actions/checkout` persists the `GITHUB_TOKEN` in `.git/config`, allowing subsequent untrusted build steps or scripts to read it.",
    remediation:
      "Set `with: { persist-credentials: false }` on `actions/checkout` unless a later step explicitly pushes to git.",
  },
  {
    id: "WFG007",
    title: "Job Missing timeout-minutes",
    severity: "medium",
    cwe: "CWE-400",
    category: "reliability",
    description:
      "GitHub Actions jobs default to a 360-minute (6 hour) timeout, which can cause runaway runner bills on hung tests or deadlocks.",
    remediation: "Set an explicit `timeout-minutes: 15` (or appropriate bound) on each job.",
  },
  {
    id: "WFG008",
    title: "Dangerous workflow_run Trigger with Artifact Download",
    severity: "high",
    cwe: "CWE-94",
    category: "code-execution",
    description:
      "`workflow_run` executes in the privileged base-repo context. Downloading and executing artifacts from an untrusted PR workflow can lead to privilege escalation.",
    remediation:
      "Treat downloaded artifacts as untrusted data; validate checksums/schemas and never execute scripts extracted from PR artifacts.",
  },
  {
    id: "WFG009",
    title: "Self-Hosted Runner on Public PR Trigger",
    severity: "medium",
    cwe: "CWE-284",
    category: "isolation",
    description:
      "Running `pull_request` or `pull_request_target` workflows on `self-hosted` runners exposes persistent runner machines and internal networks to untrusted fork code.",
    remediation:
      "Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for PR triggers, or isolate self-hosted runners behind approval gates.",
  },
  {
    id: "WFG010",
    title: "Unpinned Container Image (Missing SHA256 Digest)",
    severity: "low",
    cwe: "CWE-829",
    category: "supply-chain",
    description:
      "Using a mutable container tag (`:latest` or tag without `@sha256:...`) allows upstream image changes to silently alter CI execution.",
    remediation: "Pin container images by immutable digest, e.g., `node:22-alpine@sha256:...`.",
  },
  {
    id: "WFG011",
    title: "Untrusted Input Written to GITHUB_ENV or GITHUB_PATH",
    severity: "medium",
    cwe: "CWE-78",
    category: "injection",
    description:
      "Appending untrusted event data into `$GITHUB_ENV` or `$GITHUB_PATH` lets attackers inject arbitrary environment variables (e.g. `LD_PRELOAD`, `NODE_OPTIONS`).",
    remediation:
      "Never write untrusted PR/issue data to `$GITHUB_ENV` or `$GITHUB_PATH`; sanitize strictly or use step outputs.",
  },
  {
    id: "WFG012",
    title: "Deprecated GitHub-Hosted Runner Image",
    severity: "low",
    cwe: "CWE-1104",
    category: "reliability",
    description:
      "This workflow targets a deprecated or brownout-scheduled GitHub runner image that may break CI builds.",
    remediation: "Upgrade `runs-on` to a current runner image such as `ubuntu-24.04` or `ubuntu-latest`.",
  },
];

function runAllRules({ data, lines, rawLines }) {
  const findings = [];
  if (!data || typeof data !== "object") return findings;

  // Note: YAML `on:` can sometimes be parsed as key "on" or boolean "true" in other parsers; our parser keeps "on".
  const triggers = getTriggers(data.on);
  const hasPrTarget = triggers.includes("pull_request_target");
  const hasPublicPr = hasPrTarget || triggers.includes("pull_request");
  const hasWorkflowRun = triggers.includes("workflow_run");

  // WFG004: Top-level permissions
  if (data.permissions === "write-all") {
    findings.push({
      ruleId: "WFG004",
      severity: "high",
      cwe: "CWE-250",
      line: getLine(lines, "permissions"),
      job: null,
      step: null,
      message: "Top-level `permissions: write-all` grants maximum write access to GITHUB_TOKEN.",
      fix: "permissions:\n  contents: read",
    });
  } else if (data.permissions === undefined) {
    // Check if every job defines its own permissions
    const jobsObj = data.jobs && typeof data.jobs === "object" ? data.jobs : {};
    const jobIds = Object.keys(jobsObj);
    const allJobsHavePerms = jobIds.length > 0 && jobIds.every((id) => jobsObj[id] && jobsObj[id].permissions !== undefined);
    if (!allJobsHavePerms && jobIds.length > 0) {
      findings.push({
        ruleId: "WFG004",
        severity: "high",
        cwe: "CWE-250",
        line: getLine(lines, "on", "name"),
        job: null,
        step: null,
        message: "Workflow omits top-level `permissions:` block; GITHUB_TOKEN may inherit broad default write permissions.",
        fix: "permissions:\n  contents: read",
      });
    }
  }

  // WFG005: Hardcoded secrets across raw lines
  for (let i = 0; i < rawLines.length; i++) {
    const lineText = rawLines[i];
    if (lineText.trim().startsWith("#")) continue;
    for (const pat of SECRET_PATTERNS) {
      if (pat.regex.test(lineText)) {
        findings.push({
          ruleId: "WFG005",
          severity: "critical",
          cwe: "CWE-798",
          line: i + 1,
          job: null,
          step: null,
          message: `Detected hardcoded ${pat.name} in workflow file.`,
          fix: "Move this credential to GitHub Secrets and reference `${{ secrets.SECRET_NAME }}`.",
        });
      }
    }
  }

  const jobs = data.jobs && typeof data.jobs === "object" ? data.jobs : {};

  for (const [jobId, job] of Object.entries(jobs)) {
    if (!job || typeof job !== "object") continue;
    const jobPath = `jobs.${jobId}`;

    // WFG004 job-level write-all
    if (job.permissions === "write-all") {
      findings.push({
        ruleId: "WFG004",
        severity: "high",
        cwe: "CWE-250",
        line: getLine(lines, `${jobPath}.permissions`, jobPath),
        job: jobId,
        step: null,
        message: `Job '${jobId}' sets \`permissions: write-all\`.`,
        fix: "permissions:\n  contents: read",
      });
    }

    // WFG007: Missing timeout-minutes
    if (job["timeout-minutes"] === undefined && !job.uses) {
      findings.push({
        ruleId: "WFG007",
        severity: "medium",
        cwe: "CWE-400",
        line: getLine(lines, jobPath),
        job: jobId,
        step: null,
        message: `Job '${jobId}' does not set \`timeout-minutes\` (defaults to 360 minutes).`,
        fix: `timeout-minutes: 15`,
      });
    }

    // WFG009 & WFG012: runs-on checks
    const runsOnList = Array.isArray(job["runs-on"])
      ? job["runs-on"].map(String)
      : job["runs-on"]
      ? [String(job["runs-on"])]
      : [];

    if (hasPublicPr && runsOnList.some((r) => r.toLowerCase().includes("self-hosted"))) {
      findings.push({
        ruleId: "WFG009",
        severity: "medium",
        cwe: "CWE-284",
        line: getLine(lines, `${jobPath}.runs-on`, jobPath),
        job: jobId,
        step: null,
        message: `Job '${jobId}' runs on \`self-hosted\` runner for a PR trigger, exposing runner infrastructure to forks.`,
        fix: "runs-on: ubuntu-latest",
      });
    }

    for (const runner of runsOnList) {
      if (DEPRECATED_RUNNERS.includes(runner.toLowerCase())) {
        findings.push({
          ruleId: "WFG012",
          severity: "low",
          cwe: "CWE-1104",
          line: getLine(lines, `${jobPath}.runs-on`, jobPath),
          job: jobId,
          step: null,
          message: `Job '${jobId}' uses deprecated runner image '${runner}'.`,
          fix: "runs-on: ubuntu-24.04",
        });
      }
    }

    // WFG010: Unpinned container image
    const containerImg = typeof job.container === "string" ? job.container : job.container?.image;
    if (typeof containerImg === "string" && !containerImg.includes("@sha256:")) {
      findings.push({
        ruleId: "WFG010",
        severity: "low",
        cwe: "CWE-829",
        line: getLine(lines, `${jobPath}.container.image`, `${jobPath}.container`, jobPath),
        job: jobId,
        step: null,
        message: `Job '${jobId}' uses unpinned container image '${containerImg}' without a @sha256 digest.`,
        fix: `image: ${containerImg.split(":")[0]}@sha256:<64-char-digest>`,
      });
    }

    // Steps analysis
    const steps = Array.isArray(job.steps) ? job.steps : [];
    for (let sIdx = 0; sIdx < steps.length; sIdx++) {
      const step = steps[sIdx];
      if (!step || typeof step !== "object") continue;
      const stepPath = `${jobPath}.steps[${sIdx}]`;
      const stepLabel = step.name || step.uses || `step #${sIdx + 1}`;

      // Check `uses:`
      if (typeof step.uses === "string") {
        const usesVal = step.uses.trim();
        const isLocal = usesVal.startsWith("./") || usesVal.startsWith("../");
        const isDocker = usesVal.startsWith("docker://");

        // WFG001: pull_request_target + checkout of PR head
        if (hasPrTarget && usesVal.startsWith("actions/checkout")) {
          const refVal = step.with && typeof step.with.ref === "string" ? step.with.ref : "";
          if (
            refVal.includes("github.event.pull_request.head") ||
            refVal.includes("github.head_ref")
          ) {
            findings.push({
              ruleId: "WFG001",
              severity: "critical",
              cwe: "CWE-94",
              line: getLine(lines, `${stepPath}.with.ref`, `${stepPath}.uses`, stepPath),
              job: jobId,
              step: stepLabel,
              message: `Pwn Request: \`pull_request_target\` checks out untrusted PR head ref ('${refVal}').`,
              fix: "Switch trigger to `on: pull_request` or remove `with.ref` checkout of PR head.",
            });
          }
        }

        // WFG006: actions/checkout without persist-credentials: false
        if (usesVal.startsWith("actions/checkout")) {
          const persist = step.with ? step.with["persist-credentials"] : undefined;
          if (persist !== false && persist !== "false") {
            findings.push({
              ruleId: "WFG006",
              severity: "medium",
              cwe: "CWE-522",
              line: getLine(lines, `${stepPath}.uses`, stepPath),
              job: jobId,
              step: stepLabel,
              message: "`actions/checkout` persists GITHUB_TOKEN in .git/config by default.",
              fix: "with:\n  persist-credentials: false",
            });
          }
        }

        // WFG008: workflow_run + download-artifact
        if (hasWorkflowRun && usesVal.includes("actions/download-artifact")) {
          findings.push({
            ruleId: "WFG008",
            severity: "high",
            cwe: "CWE-94",
            line: getLine(lines, `${stepPath}.uses`, stepPath),
            job: jobId,
            step: stepLabel,
            message: "`workflow_run` downloads artifacts from an untrusted workflow; validate strictly before use.",
            fix: "Verify artifact integrity/schema and never execute scripts or binaries from downloaded PR artifacts.",
          });
        }

        // WFG003: Unpinned third-party action
        if (!isLocal && !isDocker && usesVal.includes("@")) {
          const atIdx = usesVal.lastIndexOf("@");
          const ref = usesVal.slice(atIdx + 1);
          if (!FULL_SHA_RE.test(ref)) {
            findings.push({
              ruleId: "WFG003",
              severity: "high",
              cwe: "CWE-829",
              line: getLine(lines, `${stepPath}.uses`, stepPath),
              job: jobId,
              step: stepLabel,
              message: `Action '${usesVal}' is pinned to mutable ref '@${ref}' instead of a full 40-char commit SHA.`,
              fix: `uses: ${usesVal.slice(0, atIdx)}@<40-char-commit-sha> # ${ref}`,
            });
          }
        }
      }

      // Check `run:` for script injection (WFG002) and GITHUB_ENV/PATH writes (WFG011)
      if (typeof step.run === "string") {
        const runText = step.run;
        const runLine = getLine(lines, `${stepPath}.run`, stepPath);

        // Find ${{ ... }} expressions
        const exprMatches = [...runText.matchAll(/\$\{\{\s*([^}]+?)\s*\}\}/g)];
        for (const m of exprMatches) {
          const expr = m[1];
          const matchedUntrusted = UNTRUSTED_CONTEXTS.find((ctx) => expr.includes(ctx));
          if (matchedUntrusted) {
            findings.push({
              ruleId: "WFG002",
              severity: "high",
              cwe: "CWE-78",
              line: runLine,
              job: jobId,
              step: stepLabel,
              message: `Untrusted expression \`\${{ ${expr} }}\` interpolated directly into \`run:\` shell script.`,
              fix: `env:\n  UNTRUSTED_VAL: \${{ ${expr} }}\nrun: |\n  # Use "$UNTRUSTED_VAL" safely quoted in shell`,
            });
          }
        }

        // WFG011: Writing untrusted context or unquoted vars to GITHUB_ENV / GITHUB_PATH
        if (
          (runText.includes("GITHUB_ENV") || runText.includes("GITHUB_PATH")) &&
          exprMatches.some((m) => UNTRUSTED_CONTEXTS.some((ctx) => m[1].includes(ctx)))
        ) {
          findings.push({
            ruleId: "WFG011",
            severity: "medium",
            cwe: "CWE-78",
            line: runLine,
            job: jobId,
            step: stepLabel,
            message: "Untrusted event data is written to `$GITHUB_ENV` or `$GITHUB_PATH`.",
            fix: "Avoid writing untrusted PR/issue data to GITHUB_ENV/GITHUB_PATH; sanitize or use step outputs.",
          });
        }
      }
    }
  }

  return findings;
}

// === src/analyzer.js ===
const SEVERITY_WEIGHTS = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
};

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SARIF_LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

function computeScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHTS[f.severity] ?? 5;
  }
  const score = Math.max(0, 100 - penalty);
  let grade = "A";
  if (score < 50) grade = "F";
  else if (score < 65) grade = "D";
  else if (score < 80) grade = "C";
  else if (score < 90) grade = "B";
  return { score, grade };
}

/**
 * Audit a single GitHub Actions workflow YAML string.
 * @param {string} yamlText
 * @param {string} [filename="workflow.yml"]
 */
function auditWorkflow(yamlText, filename = "workflow.yml") {
  const parsed = parseWorkflowYaml(yamlText);
  const findings = runAllRules(parsed).sort((a, b) => {
    const sDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    return sDiff !== 0 ? sDiff : a.line - b.line;
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }

  const { score, grade } = computeScore(findings);

  return {
    filename,
    workflowName: parsed.data?.name || filename,
    score,
    grade,
    totalFindings: findings.length,
    counts,
    findings,
  };
}

/**
 * Convert one or more audit reports into SARIF 2.1.0 JSON for GitHub Code Scanning.
 * @param {Array<ReturnType<typeof auditWorkflow>>} reports
 */
function toSarif(reports) {
  const list = Array.isArray(reports) ? reports : [reports];
  const results = [];

  for (const rep of list) {
    for (const f of rep.findings) {
      results.push({
        ruleId: f.ruleId,
        level: SARIF_LEVEL[f.severity] || "warning",
        message: { text: `${f.message} Fix: ${f.fix}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: rep.filename },
              region: { startLine: f.line || 1 },
            },
          },
        ],
        properties: {
          severity: f.severity,
          cwe: f.cwe,
          job: f.job,
          step: f.step,
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "wfguard",
            version: "0.1.0",
            informationUri: "https://github.com/TheMoonlightLabs/wfguard",
            rules: RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: {
                cwe: r.cwe,
                severity: r.severity,
                category: r.category,
              },
            })),
          },
        },
        results,
      },
    ],
  };
}

// === worker/handler.js ===
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept",
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

async function handleAuditRepo(repoParam, format) {
  if (!repoParam || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoParam)) {
    return jsonResponse(
      { ok: false, error: "Invalid repo parameter. Expected format: owner/repo (e.g. facebook/react)" },
      400
    );
  }

  const ghHeaders = {
    Accept: "application/vnd.github+json",
    "User-Agent": "wfguard-worker/0.1.0",
  };

  const listUrl = `https://api.github.com/repos/${repoParam}/contents/.github/workflows`;
  const listRes = await fetch(listUrl, { headers: ghHeaders });

  if (listRes.status === 404) {
    return jsonResponse(
      { ok: false, error: `No .github/workflows directory found in ${repoParam} (or repo is private).` },
      404
    );
  }
  if (!listRes.ok) {
    return jsonResponse(
      { ok: false, error: `GitHub API returned HTTP ${listRes.status} for ${repoParam}.` },
      502
    );
  }

  const items = await listRes.json();
  if (!Array.isArray(items)) {
    return jsonResponse({ ok: false, error: "Unexpected GitHub API response for workflows directory." }, 502);
  }

  const yamlFiles = items
    .filter((it) => it.type === "file" && (it.name.endsWith(".yml") || it.name.endsWith(".yaml")) && it.download_url)
    .slice(0, 10);

  if (yamlFiles.length === 0) {
    return jsonResponse({
      ok: true,
      repo: repoParam,
      workflowsAudited: 0,
      aggregateScore: 100,
      aggregateGrade: "A",
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      reports: [],
    });
  }

  const reports = await Promise.all(
    yamlFiles.map(async (file) => {
      const r = await fetch(file.download_url, { headers: { "User-Agent": "wfguard-worker/0.1.0" } });
      if (!r.ok) {
        return {
          filename: `.github/workflows/${file.name}`,
          error: `Failed to fetch raw file (HTTP ${r.status})`,
          score: 0,
          grade: "?",
          totalFindings: 0,
          counts: { critical: 0, high: 0, medium: 0, low: 0 },
          findings: [],
        };
      }
      const yamlText = await r.text();
      return auditWorkflow(yamlText, `.github/workflows/${file.name}`);
    })
  );

  if (format === "sarif") {
    return jsonResponse(toSarif(reports), 200);
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let scoreSum = 0;
  for (const rep of reports) {
    scoreSum += rep.score;
    for (const k of Object.keys(counts)) {
      counts[k] += rep.counts[k] || 0;
    }
  }

  const aggregateScore = Math.round(scoreSum / reports.length);
  let aggregateGrade = "A";
  if (aggregateScore < 50) aggregateGrade = "F";
  else if (aggregateScore < 65) aggregateGrade = "D";
  else if (aggregateScore < 80) aggregateGrade = "C";
  else if (aggregateScore < 90) aggregateGrade = "B";

  return jsonResponse({
    ok: true,
    repo: repoParam,
    workflowsAudited: reports.length,
    aggregateScore,
    aggregateGrade,
    counts,
    reports,
  });
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    const format = (url.searchParams.get("format") || "json").toLowerCase();

    if (request.method === "GET" && (pathname === "/" || pathname === "/api/health")) {
      return jsonResponse({
        ok: true,
        service: "wfguard-api",
        version: "0.1.0",
        repo: "https://github.com/TheMoonlightLabs/wfguard",
        pages: "https://themoonlightlabs.github.io/wfguard/",
        endpoints: [
          "GET /api/health",
          "GET /api/rules",
          "POST /api/audit (JSON { yaml, filename } or raw YAML; optional ?format=sarif)",
          "GET /api/audit-repo?repo=owner/repo (optional ?format=sarif)",
        ],
      });
    }

    if (request.method === "GET" && pathname === "/api/rules") {
      return jsonResponse({ ok: true, count: RULE_CATALOG.length, rules: RULE_CATALOG });
    }

    if (request.method === "POST" && pathname === "/api/audit") {
      try {
        const contentType = request.headers.get("content-type") || "";
        let yamlText = "";
        let filename = ".github/workflows/ci.yml";

        if (contentType.includes("application/json")) {
          const body = await request.json();
          yamlText = typeof body.yaml === "string" ? body.yaml : "";
          if (typeof body.filename === "string" && body.filename.trim()) {
            filename = body.filename.trim();
          }
        } else {
          yamlText = await request.text();
        }

        if (!yamlText.trim()) {
          return jsonResponse({ ok: false, error: "Empty workflow YAML payload." }, 400);
        }
        if (yamlText.length > 256_000) {
          return jsonResponse({ ok: false, error: "Workflow YAML exceeds 256KB limit." }, 413);
        }

        const report = auditWorkflow(yamlText, filename);
        if (format === "sarif") {
          return jsonResponse(toSarif([report]), 200);
        }
        return jsonResponse({ ok: true, report }, 200);
      } catch (err) {
        return jsonResponse({ ok: false, error: err?.message || "Failed to parse request." }, 400);
      }
    }

    if (request.method === "GET" && pathname === "/api/audit-repo") {
      const repoParam = url.searchParams.get("repo") || "";
      return handleAuditRepo(repoParam, format);
    }

    return jsonResponse({ ok: false, error: `Route not found: ${request.method} ${pathname}` }, 404);
  },
};
