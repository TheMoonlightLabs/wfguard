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

export const RULE_CATALOG = [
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
  {
    id: "WFG013",
    title: "Unverified Remote Script Execution (curl/wget piped to shell)",
    severity: "high",
    cwe: "CWE-829",
    category: "supply-chain",
    description:
      "Piping a remote URL directly into `bash` or `sh` bypasses integrity verification and exposes CI runners to remote tampering.",
    remediation:
      "Download the script/binary, verify its SHA-256 checksum against a pinned digest, then execute.",
  },
];

export function runAllRules({ data, lines, rawLines }) {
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

        // WFG013: Unverified remote script piped to shell
        if (/\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b/.test(runText)) {
          findings.push({
            ruleId: "WFG013",
            severity: "high",
            cwe: "CWE-829",
            line: runLine,
            job: jobId,
            step: stepLabel,
            message: "Remote script is piped directly into shell (`curl/wget | sh/bash`) without checksum verification.",
            fix: "Download the script, verify its SHA-256 checksum, then execute.",
          });
        }
      }
    }
  }

  return findings;
}
