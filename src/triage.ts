// @ts-nocheck
import { chat, extractJSON, isConfigured } from "./llm.js";

interface Triage {
  severity: "blocker" | "critical" | "major" | "minor" | "trivial";
  component: string;
  type: "bug" | "feature" | "regression" | "security";
  reproducible: boolean;
  suggestedAssignee: string;
  estimatedEffort: string;
  environment: string[];
  reasoning: string;
  confidence: number;
  nextSteps: string[];
}

const COMPONENT_PATTERNS: [RegExp, string, string][] = [
  [/\b(auth|login|password|token|session|cookie|jwt|oauth|saml|sso|credential|sign.?in|sign.?up|register|authenticate|authorize)\b/i, "authentication", "auth-team"],
  [/\b(ui|frontend|css|html|layout|display|button|modal|dropdown|menu|navigation|nav|page|screen|form|input|component|render|dom|react|vue|angular|styling|theme|dark.?mode|responsive|mobile|desktop)\b/i, "frontend", "frontend-team"],
  [/\b(api|endpoint|rest|graphql|grpc|request|response|http|route|controller|handler|middleware|openapi|swagger)\b/i, "api", "backend-team"],
  [/\b(database|db|query|sql|postgres|mysql|mongo|redis|elasticsearch|migration|schema|index|cursor|transaction|connection.?pool|replica|shard)\b/i, "database", "data-team"],
  [/\b(deploy|ci|cd|build|pipeline|docker|kubernetes|k8s|terraform|aws|gcp|azure|infrastructure|helm|jenkins|github.?actions)\b/i, "devops", "platform-team"],
  [/\b(payment|billing|invoice|subscription|checkout|stripe|charge|refund|plan|prorate|coupon|discount|revenue)\b/i, "payment", "billing-team"],
  [/\b(security|vulnerability|cve|xss|csrf|injection|auth.?bypass|privilege|escalation|penetration|exploit|threat|malware)\b/i, "security", "security-team"],
  [/\b(email|notification|notification|push|sms|alert|template|send.?grid|ses|mailer|inbox)\b/i, "notifications", "notifications-team"],
  [/\b(search|index|elastic|lucene|solr|autocomplete|suggest|filter|facet|ranking)\b/i, "search", "search-team"],
  [/\b(file|upload|download|storage|s3|blob|image|video|media|cdn|asset)\b/i, "storage", "storage-team"],
  [/\b(performance|slow|latency|timeout|memory|cpu|optimization|cache|profil|benchmark|load)\b/i, "performance", "platform-team"],
  [/\b(test|spec|jest|mocha|cypress|playwright|coverage|flaky|mock|stub|assertion)\b/i, "testing", "qa-team"],
];

const SEVERITY_SIGNALS: { pattern: RegExp; level: Triage["severity"]; weight: number }[] = [
  { pattern: /\b(critical|production.?down|data.?loss|security.?breach|outage|p0|severity.?0)\b/i, level: "blocker", weight: 5 },
  { pattern: /\b(crash|crashes|crashing|segfault|core.?dump|unhandled.?exception|stack.?trace)\b/i, level: "blocker", weight: 5 },
  { pattern: /\b(security|vulnerability|cve|exploit|injection|bypass)\b/i, level: "blocker", weight: 4.5 },
  { pattern: /\b(critical|urgent|emergency|showstopper|blocking|p1)\b/i, level: "critical", weight: 4 },
  { pattern: /\b(broken|not.?working|fails|failure|regression|reverted|regressed)\b/i, level: "critical", weight: 3.5 },
  { pattern: /\b(incorrect|wrong|unexpected|miscalculat|misbehav|defect)\b/i, level: "major", weight: 2.5 },
  { pattern: /\b(slow|lag|delay|timeout|sluggish|degraded|latency)\b/i, level: "major", weight: 2 },
  { pattern: /\b(issue|problem|bug|defect|error|glitch|inconsisten)\b/i, level: "major", weight: 1.5 },
  { pattern: /\b(minor|small|slight|barely|occasionally|intermittent)\b/i, level: "minor", weight: 1 },
  { pattern: /\b(cosmetic|typo|naming|whitespace|formatting|alignment|color.?shift)\b/i, level: "trivial", weight: 0.5 },
  { pattern: /\b(nice.?to.?have|polish|ux.?improvement|suggestion)\b/i, level: "trivial", weight: 0.3 },
];

const BUG_TYPE_SIGNALS: { pattern: RegExp; type: Triage["type"] }[] = [
  { pattern: /\b(security|vulnerability|cve|exploit|injection|xss|csrf|auth.?bypass|privilege.?escalation|data.?leak)\b/i, type: "security" },
  { pattern: /\b(regression|regressed|used.?to.?work|was.?working|broke.?after|update.?broke|upgrade.?broke|after.?update)\b/i, type: "regression" },
  { pattern: /\b(feature.?request|would.?be.?nice|please.?add|suggestion|enhancement|proposal|wish.?list|idea)\b/i, type: "feature" },
];

const ENVIRONMENT_PATTERNS: { pattern: RegExp; name: string }[] = [
  { pattern: /\b(windows|win\d+|win32|win64)\b/i, name: "Windows" },
  { pattern: /\b(macos|osx|os.?x|darwin|big.?sur|monterey|ventura|sonoma)\b/i, name: "macOS" },
  { pattern: /\b(linux|ubuntu|debian|centos|fedora|arch|redhat|suse)\b/i, name: "Linux" },
  { pattern: /\b(android|mobile)\b/i, name: "Android" },
  { pattern: /\b(ios|iphone|ipad)\b/i, name: "iOS" },
  { pattern: /\b(chrome|firefox|safari|edge|opera|brave)\b/i, name: (text: string) => {
    const browser = text.match(/\b(chrome|firefox|safari|edge|opera|brave)\b/i);
    return browser ? browser[0].charAt(0).toUpperCase() + browser[0].slice(1).toLowerCase() : "Unknown Browser";
  }},
  { pattern: /\b(v\d+[\d.]*|version\s*[\d.]+)\b/i, name: (text: string) => {
    const v = text.match(/\b(v?\d+\.\d+(?:\.\d+)?)\b/);
    return v ? `v${v[0].replace(/^v/i, "")}` : "Unknown Version";
  }},
];

function extractEnvironment(text: string): string[] {
  const lower = text.toLowerCase();
  const envs: string[] = [];
  const seen = new Set<string>();

  for (const { pattern, name } of ENVIRONMENT_PATTERNS) {
    const match = lower.match(pattern);
    if (match) {
      const envName = typeof name === "function" ? name(text) : name;
      if (!seen.has(envName.toLowerCase())) {
        seen.add(envName.toLowerCase());
        envs.push(envName);
      }
    }
  }
  return envs;
}

function scoreSeverity(text: string): { level: Triage["severity"]; score: number; signals: string[] } {
  const lower = text.toLowerCase();
  let bestScore = 0;
  let bestLevel: Triage["severity"] = "minor";
  const signals: string[] = [];

  for (const { pattern, level, weight } of SEVERITY_SIGNALS) {
    const matches = lower.match(new RegExp(pattern.source, "gi"));
    if (matches) {
      for (const m of matches) {
        signals.push(`"${m.trim()}" → ${level}`);
      }
      const totalWeight = weight * matches.length;
      if (totalWeight > bestScore) {
        bestScore = totalWeight;
        bestLevel = level;
      }
    }
  }

  const exclamationMarks = (text.match(/!/g) || []).length;
  const capsWords = (text.match(/\b[A-Z]{3,}\b/g) || []).length;
  if (exclamationMarks > 2) bestScore += 0.5;
  if (capsWords > 1) bestScore += 0.3;

  if (bestScore === 0) {
    bestLevel = "minor";
    signals.push("No strong severity signals detected, defaulting to minor");
  }

  return { level: bestLevel, score: bestScore, signals };
}

function extractComponent(text: string): { component: string; confidence: number } {
  const lower = text.toLowerCase();
  const matches: { component: string; score: number }[] = [];

  for (const [pattern, component] of COMPONENT_PATTERNS) {
    const found = lower.match(new RegExp(pattern.source, "gi"));
    if (found) {
      matches.push({ component, score: found.length });
    }
  }

  if (matches.length === 0) return { component: "unknown", confidence: 0 };

  matches.sort((a, b) => b.score - a.score);
  const total = matches.reduce((s, m) => s + m.score, 0);
  const confidence = matches[0].score / total;

  return { component: matches[0].component, confidence };
}

function detectType(text: string): Triage["type"] {
  const lower = text.toLowerCase();

  for (const { pattern, type } of BUG_TYPE_SIGNALS) {
    if (pattern.test(lower)) return type;
  }

  const bugIndicators = /\b(bug|error|fail|broken|crash|issue|defect|problem|wrong|unexpected)\b/i;
  if (bugIndicators.test(lower)) return "bug";

  return "bug";
}

function estimateReproducibility(text: string): boolean {
  const patterns = [
    /\b(steps?\s+to\s+reproduce)\b/i,
    /\b(always|every\s+time|consistently|reproducible|reliably)\b/i,
    /\b(1\.\s*.+2\.\s*.+3\.\s*)/i,
    /\b(first\s+.*then\s+.*finally)/i,
    /\b(\d+\.\s+\w+.*\n\s*\d+\.\s+\w+)/i,
  ];
  return patterns.some(p => p.test(text));
}

function extractFileHints(text: string): string[] {
  const filePatterns = [
    /(?:src|lib|app|components?|pages?|routes?|controllers?|models?|utils?|services?)\/[\w/.-]+\.\w{1,5}/gi,
    /[\w/.-]+\.(?:ts|tsx|js|jsx|py|java|go|rs|rb|php|vue|svelte)\b/gi,
  ];

  const files: string[] = [];
  for (const p of filePatterns) {
    let m;
    while ((m = p.exec(text)) !== null) {
      if (!files.includes(m[0])) files.push(m[0]);
    }
  }
  return files.slice(0, 10);
}

function estimateEffort(severity: string, descriptionLength: number, componentCount: number): string {
  let base = 1;
  if (severity === "blocker") base = 8;
  else if (severity === "critical") base = 5;
  else if (severity === "major") base = 3;
  else if (severity === "minor") base = 1;
  else base = 0.5;

  if (descriptionLength > 500) base *= 1.5;
  if (componentCount > 2) base *= 1.3;

  if (base <= 1) return "Trivial (< 1 hour)";
  if (base <= 3) return "Small (1-4 hours)";
  if (base <= 5) return "Medium (4-8 hours)";
  if (base <= 10) return "Large (1-2 days)";
  return "Epic (2+ days)";
}

function buildReasoning(
  severity: string,
  component: string,
  bugType: string,
  environment: string[],
  reproducible: boolean,
  severitySignals: string[]
): string {
  const parts: string[] = [];

  parts.push(`Severity classified as "${severity}" based on ${severitySignals.length} signal(s): ${severitySignals.slice(0, 3).join("; ")}.`);
  parts.push(`Component identified as "${component}" from content analysis.`);
  parts.push(`Issue type: "${bugType}".`);

  if (environment.length > 0) {
    parts.push(`Environment: ${environment.join(", ")}.`);
  }

  if (reproducible) {
    parts.push("Reproduction steps detected — high confidence fix possible.");
  } else {
    parts.push("No reproduction steps found — may need follow-up for debugging.");
  }

  return parts.join(" ");
}

function extractComponentCount(text: string): number {
  const lower = text.toLowerCase();
  let count = 0;
  for (const [pattern] of COMPONENT_PATTERNS) {
    if (pattern.test(lower)) count++;
  }
  return count;
}

function deterministicTriage(title: string, description: string, logs?: string): Triage {
  const combined = `${title} ${description} ${logs || ""}`;
  const lower = combined.toLowerCase();

  const { level: severity, score, signals: severitySignals } = scoreSeverity(combined);
  const { component, confidence: componentConfidence } = extractComponent(combined);
  const type = detectType(combined);
  const reproducible = estimateReproducibility(combined);
  const environment = extractEnvironment(combined);
  const files = extractFileHints(combined);

  const suggestedAssignee = COMPONENT_PATTERNS.find(([, comp]) => comp === component)?.[2] || "triage-team";
  const estimatedEffort = estimateEffort(severity, description.length, extractComponentCount(combined));
  const reasoning = buildReasoning(severity, component, type, environment, reproducible, severitySignals);

  const nextSteps: string[] = [];
  if (severity === "blocker" || severity === "critical") {
    nextSteps.push("Escalate immediately to on-call engineering");
    nextSteps.push("Create incident ticket if production-impacting");
  }
  nextSteps.push("Reproduce the issue in development environment");
  nextSteps.push("Check for related tickets in the last 30 days");
  if (!reproducible) nextSteps.push("Request reproduction steps from reporter");
  if (type === "security") nextSteps.push("Assess CVE impact and affected versions");
  if (files.length > 0) nextSteps.push(`Review related files: ${files.slice(0, 3).join(", ")}`);

  return {
    severity,
    component,
    type,
    reproducible,
    suggestedAssignee,
    estimatedEffort,
    environment,
    reasoning,
    confidence: Math.min(0.95, 0.4 + componentConfidence * 0.3 + (score / 5) * 0.3),
    nextSteps,
  };
}

export async function processItem(input: string, params: any = {}): Promise<any> {
  if (!input || typeof input !== "string") {
    throw new Error("Input must be a non-empty string describing the bug");
  }

  const title = params.title || input;
  const description = params.description || input;
  const logs = params.logs;

  if (!isConfigured()) {
    const result = deterministicTriage(title, description, logs);
    return { status: "completed", input, result, method: "deterministic", timestamp: new Date().toISOString() };
  }

  const system = `You are an engineering lead triaging bugs. Analyze the bug report and classify it with precision.

Return JSON with:
{
  "severity": "blocker|critical|major|minor|trivial",
  "component": "authentication|frontend|api|database|devops|payment|security|notifications|search|storage|performance|testing|unknown",
  "type": "bug|feature|regression|security",
  "reproducible": boolean,
  "suggestedAssignee": "team-name",
  "estimatedEffort": "Trivial (< 1 hour)|Small (1-4 hours)|Medium (4-8 hours)|Large (1-2 days)|Epic (2+ days)",
  "environment": ["list of detected environments"],
  "reasoning": "detailed classification rationale",
  "confidence": number between 0 and 1,
  "nextSteps": ["ordered list of recommended next steps"]
}`;

  const user = `Title: ${title}
Description: ${description}
Logs: ${logs || "none"}

Classify this bug report: determine severity, component, type, effort, and suggest next steps.`;

  const result = await extractJSON<Triage>(system, user);
  return { status: "completed", input, result, method: "llm", timestamp: new Date().toISOString() };
}
