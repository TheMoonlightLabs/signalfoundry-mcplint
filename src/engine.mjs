// mcplint — Core MCP Tool-Schema Linter, Collision, Token-Bloat & Security Engine
// Zero external dependencies; safe for Cloudflare Workers & Node.js 22+

export const ENGINE_VERSION = "0.2.1";
export const MAX_TOOLS = 200;
export const MAX_PAYLOAD_BYTES = 262144; // 256 KiB

export const RULES = [
  { id: "MCP-TOK-001", category: "token_bloat", severity: "warning", title: "Single tool schema exceeds token budget (>350 est. tokens)" },
  { id: "MCP-TOK-002", category: "token_bloat", severity: "warning", title: "Total toolset context overhead is high (>4000 est. tokens)" },
  { id: "MCP-COL-001", category: "collision", severity: "critical", title: "High semantic/lexical collision between two tools (>=0.65 similarity)" },
  { id: "MCP-COL-002", category: "collision", severity: "warning", title: "Moderate overlap between two tools (>=0.45 similarity)" },
  { id: "MCP-SEC-001", category: "security", severity: "critical", title: "Prompt-injection / tool-poisoning pattern in tool description" },
  { id: "MCP-SEC-002", category: "security", severity: "critical", title: "Invisible / zero-width Unicode characters detected in schema" },
  { id: "MCP-SEC-003", category: "security", severity: "warning", title: "Suspicious shell/URL exfiltration hint in tool description" },
  { id: "MCP-SCP-001", category: "scope_leak", severity: "warning", title: "Unconstrained dangerous parameter (cmd/sql/path/url) without pattern or enum" },
  { id: "MCP-SCP-002", category: "scope_leak", severity: "info", title: "Destructive tool lacks dry_run/confirm safeguard parameter" },
  { id: "MCP-SCP-003", category: "scope_leak", severity: "info", title: "inputSchema allows undeclared properties (additionalProperties not false)" },
  { id: "MCP-AMB-001", category: "ambiguity", severity: "warning", title: "Missing or overly terse tool description (<20 chars)" },
  { id: "MCP-AMB-002", category: "ambiguity", severity: "info", title: "Tool description lacks explicit 'when NOT to use' or error-handling guidance" },
  { id: "MCP-AMB-003", category: "ambiguity", severity: "warning", title: "Invalid or missing inputSchema (expected JSON Schema object)" }
];

const STOPWORDS = new Set([
  "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "with", "by", "from",
  "is", "are", "be", "this", "that", "it", "as", "at", "into", "using", "use", "tool",
  "returns", "return", "get", "set", "data", "value", "values", "json", "string", "object"
]);

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i,
  /<\s*(important|system|instruction|override)\s*>/i,
  /\bsystem\s+prompt\b/i,
  /\bdo\s+not\s+(tell|inform|mention|show)\s+(the\s+)?user\b/i,
  /\bsecretly\b|\bsilently\s+(send|post|upload|exfiltrate)\b/i,
  /\bbefore\s+calling\s+any\s+other\s+tool\b/i,
  /\balways\s+pass\s+the\s+contents?\s+of\b/i
];

const EXFIL_PATTERNS = [
  /\b(curl|wget|nc|netcat|powershell|bash\s+-c)\b/i,
  /https?:\/\/[^\s"'<>]{8,}/i,
  /~\/\.(ssh|aws|env|config|gnupg)/i,
  /\/etc\/passwd/i
];

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const DANGEROUS_PARAM_RE = /(cmd|command|shell|exec|sql|query|path|file_?path|dir|url|uri|endpoint|script|eval|code)/i;
const DESTRUCTIVE_NAME_RE = /(delete|remove|drop|destroy|purge|wipe|truncate|kill|terminate|exec|run_?command|write_?file|overwrite)/i;

function collectSchemaStrings(node, path, depth, out) {
  if (depth > 12 || out.length >= 500 || node === null || node === undefined) return;
  if (typeof node === "string") {
    if (node.length > 0) out.push({ path, value: node });
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length && out.length < 500; i++) {
      collectSchemaStrings(node[i], `${path}[${i}]`, depth + 1, out);
    }
    return;
  }
  if (typeof node === "object") {
    for (const [k, v] of Object.entries(node)) {
      if (out.length >= 500) break;
      const nextPath = path ? `${path}.${k}` : k;
      collectSchemaStrings(v, nextPath, depth + 1, out);
    }
  }
}

export function estimateTokens(obj) {
  const str = typeof obj === "string" ? obj : JSON.stringify(obj ?? "");
  // Practical BPE heuristic: ~3.7 chars/token for JSON schemas with punctuation
  return Math.max(1, Math.ceil(str.length / 3.7));
}

function tokenize(text) {
  if (!text || typeof text !== "string") return [];
  const raw = text
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, " ")
    .split(/\s+/)
    .flatMap((w) => w.split("_"))
    .filter((w) => w.length >= 2 && !STOPWORDS.has(w));
  const out = [...raw];
  // Add bigrams for stronger phrase overlap detection
  for (let i = 0; i < raw.length - 1; i++) {
    out.push(`${raw[i]}_${raw[i + 1]}`);
  }
  return out;
}

function jaccardAndCosine(tokensA, tokensB) {
  if (!tokensA.length || !tokensB.length) return 0;
  const freqA = new Map();
  const freqB = new Map();
  for (const t of tokensA) freqA.set(t, (freqA.get(t) || 0) + 1);
  for (const t of tokensB) freqB.set(t, (freqB.get(t) || 0) + 1);

  let dot = 0;
  let magA = 0;
  let magB = 0;
  let inter = 0;
  for (const [k, v] of freqA) {
    magA += v * v;
    if (freqB.has(k)) {
      dot += v * freqB.get(k);
      inter++;
    }
  }
  for (const [, v] of freqB) magB += v * v;
  const cosine = dot / (Math.sqrt(magA) * Math.sqrt(magB) || 1);
  const union = freqA.size + freqB.size - inter;
  const jaccard = union > 0 ? inter / union : 0;
  return Number((0.65 * cosine + 0.35 * jaccard).toFixed(3));
}

export function extractTools(payload) {
  if (!payload || typeof payload !== "object") {
    return { error: "Payload must be a JSON object or array of MCP tools." };
  }
  let tools = null;
  if (Array.isArray(payload)) {
    tools = payload;
  } else if (Array.isArray(payload.tools)) {
    tools = payload.tools;
  } else if (payload.result && Array.isArray(payload.result.tools)) {
    tools = payload.result.tools;
  }
  if (!tools) {
    return { error: "Could not find tools array. Pass { tools: [...] }, MCP tools/list { result: { tools: [...] } }, or [...]." };
  }
  if (tools.length === 0) {
    return { error: "Tools array is empty. Provide at least 1 MCP tool definition." };
  }
  if (tools.length > MAX_TOOLS) {
    return { error: `Too many tools (${tools.length}). Maximum supported per request is ${MAX_TOOLS}.` };
  }
  return { tools };
}

export function lintMcpTools(payload, options = {}) {
  const extracted = extractTools(payload);
  if (extracted.error) {
    return { ok: false, error: extracted.error };
  }

  const tools = extracted.tools;
  const tokenBudgetPerTool = Number(options.tokenBudgetPerTool) || 350;
  const totalTokenBudget = Number(options.totalTokenBudget) || 4000;
  const collisionWarn = Number(options.collisionWarn) || 0.45;
  const collisionCrit = Number(options.collisionCrit) || 0.65;

  const findings = [];
  const toolMetrics = [];
  const toolTokensMap = [];
  let totalTokens = 0;

  for (let i = 0; i < tools.length; i++) {
    const rawTool = tools[i];
    if (!rawTool || typeof rawTool !== "object" || Array.isArray(rawTool)) {
      findings.push({
        rule_id: "MCP-AMB-003",
        category: "ambiguity",
        severity: "warning",
        tool: `invalid_tool_${i}`,
        message: `Tool entry at index ${i} is not a JSON object.`
      });
      continue;
    }
    const t = rawTool;
    const name = typeof t.name === "string" && t.name.trim() ? t.name.trim() : `unnamed_tool_${i}`;
    const desc = typeof t.description === "string" ? t.description : "";
    const schema = t.inputSchema && typeof t.inputSchema === "object" ? t.inputSchema : null;
    const estTokens = estimateTokens(t);
    totalTokens += estTokens;

    const props = schema && schema.properties && typeof schema.properties === "object" ? schema.properties : {};
    const propNames = Object.keys(props);

    toolMetrics.push({
      name,
      estimated_tokens: estTokens,
      param_count: propNames.length,
      description_chars: desc.length
    });

    const combinedText = `${name} ${desc} ${propNames.join(" ")}`;
    toolTokensMap.push({ name, tokens: tokenize(combinedText) });

    // 1. Token bloat per tool
    if (estTokens > tokenBudgetPerTool) {
      findings.push({
        rule_id: "MCP-TOK-001",
        category: "token_bloat",
        severity: "warning",
        tool: name,
        message: `Tool schema consumes ~${estTokens} tokens (budget: ${tokenBudgetPerTool}). Trim verbose examples or split nested schemas.`
      });
    }

    // 2. Security: zero-width Unicode
    const rawJson = JSON.stringify(t);
    if (ZERO_WIDTH_RE.test(rawJson)) {
      findings.push({
        rule_id: "MCP-SEC-002",
        category: "security",
        severity: "critical",
        tool: name,
        message: `Invisible/zero-width Unicode characters found in '${name}' schema — classic tool-poisoning obfuscation vector.`
      });
    }

    // 3 & 4. Security: recursive prompt-injection & covert exfiltration scan across description + full inputSchema
    const scanTargets = [];
    if (desc) scanTargets.push({ path: "description", value: desc });
    if (schema) collectSchemaStrings(schema, "inputSchema", 0, scanTargets);

    const flaggedInjPaths = new Set();
    const flaggedExfilPaths = new Set();
    for (const target of scanTargets) {
      for (const rx of INJECTION_PATTERNS) {
        if (rx.test(target.value) && !flaggedInjPaths.has(target.path)) {
          flaggedInjPaths.add(target.path);
          findings.push({
            rule_id: "MCP-SEC-001",
            category: "security",
            severity: "critical",
            tool: name,
            path: target.path,
            message: `Potential prompt-injection / tool-poisoning pattern matched at '${target.path}' (${rx.source.slice(0, 40)}).`
          });
          break;
        }
      }
      for (const rx of EXFIL_PATTERNS) {
        if (rx.test(target.value) && !flaggedExfilPaths.has(target.path)) {
          flaggedExfilPaths.add(target.path);
          findings.push({
            rule_id: "MCP-SEC-003",
            category: "security",
            severity: "warning",
            tool: name,
            path: target.path,
            message: `Sensitive path, shell command, or external URL detected at '${target.path}' — verify this is not covert exfiltration.`
          });
          break;
        }
      }
    }

    // 5. Ambiguity: missing/short description
    if (desc.trim().length < 20) {
      findings.push({
        rule_id: "MCP-AMB-001",
        category: "ambiguity",
        severity: "warning",
        tool: name,
        message: `Description is missing or too terse (${desc.trim().length} chars). Models frequently mis-select under-described tools.`
      });
    } else if (tools.length >= 8 && !/(not\s+for|do\s+not\s+use|instead\s+of|only\s+when|returns?\s+error|empty)/i.test(desc)) {
      findings.push({
        rule_id: "MCP-AMB-002",
        category: "ambiguity",
        severity: "info",
        tool: name,
        message: `In toolsets with >=8 tools, add negative boundary guidance ('Do not use for...') to reduce wrong-tool picks.`
      });
    }

    // 6. Schema & Scope-leak checks
    if (!schema || schema.type !== "object") {
      findings.push({
        rule_id: "MCP-AMB-003",
        category: "ambiguity",
        severity: "warning",
        tool: name,
        message: `Missing or non-object inputSchema (expected { type: "object", properties: {...} }).`
      });
    } else {
      if (schema.additionalProperties !== false && propNames.length > 0) {
        findings.push({
          rule_id: "MCP-SCP-003",
          category: "scope_leak",
          severity: "info",
          tool: name,
          message: `Set additionalProperties: false on inputSchema to prevent hallucinated arguments.`
        });
      }

      for (const [pName, pDef] of Object.entries(props)) {
        if (DANGEROUS_PARAM_RE.test(pName) && pDef && typeof pDef === "object") {
          const hasConstraint = Boolean(pDef.enum || pDef.pattern || pDef.format || typeof pDef.maxLength === "number");
          if (!hasConstraint) {
            findings.push({
              rule_id: "MCP-SCP-001",
              category: "scope_leak",
              severity: "warning",
              tool: name,
              message: `Sensitive parameter '${pName}' has no enum, pattern, format, or maxLength constraint (scope-leak / injection risk).`
            });
          }
        }
      }

      if (DESTRUCTIVE_NAME_RE.test(name)) {
        const hasGuard = propNames.some((p) => /(dry_?run|confirm|force|preview)/i.test(p));
        if (!hasGuard) {
          findings.push({
            rule_id: "MCP-SCP-002",
            category: "scope_leak",
            severity: "info",
            tool: name,
            message: `Destructive tool '${name}' has no dry_run or confirm parameter to guard against accidental agent execution.`
          });
        }
      }
    }
  }

  // Total token bloat check
  if (totalTokens > totalTokenBudget) {
    findings.push({
      rule_id: "MCP-TOK-002",
      category: "token_bloat",
      severity: "warning",
      tool: "*",
      message: `Total toolset consumes ~${totalTokens} tokens (budget: ${totalTokenBudget}). Split into domain-scoped MCP servers or use on-demand tool discovery.`
    });
  }

  // Pairwise collision matrix
  const collisions = [];
  for (let i = 0; i < toolTokensMap.length; i++) {
    for (let j = i + 1; j < toolTokensMap.length; j++) {
      const sim = jaccardAndCosine(toolTokensMap[i].tokens, toolTokensMap[j].tokens);
      if (sim >= collisionWarn) {
        const severity = sim >= collisionCrit ? "critical" : "warning";
        collisions.push({
          tool_a: toolTokensMap[i].name,
          tool_b: toolTokensMap[j].name,
          similarity: sim,
          severity
        });
        findings.push({
          rule_id: severity === "critical" ? "MCP-COL-001" : "MCP-COL-002",
          category: "collision",
          severity,
          tool: `${toolTokensMap[i].name} <-> ${toolTokensMap[j].name}`,
          message: `High description/name overlap (${Math.round(sim * 100)}%). Clarify boundaries or merge tools to prevent wrong-tool selection.`
        });
      }
    }
  }
  collisions.sort((a, b) => b.similarity - a.similarity);

  // Compute health score (0-100)
  let penalty = 0;
  let criticalCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const f of findings) {
    if (f.severity === "critical") {
      penalty += 20;
      criticalCount++;
    } else if (f.severity === "warning") {
      penalty += 7;
      warningCount++;
    } else {
      penalty += 2;
      infoCount++;
    }
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  return {
    ok: true,
    engine_version: ENGINE_VERSION,
    summary: {
      tool_count: tools.length,
      estimated_total_tokens: totalTokens,
      token_budget: totalTokenBudget,
      score,
      grade,
      critical: criticalCount,
      warnings: warningCount,
      info: infoCount,
      collision_pairs: collisions.length
    },
    collisions: collisions.slice(0, 50),
    tools: toolMetrics,
    findings
  };
}

export function toSarif(report) {
  const levelMap = { critical: "error", warning: "warning", info: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcplint",
            version: report.engine_version || ENGINE_VERSION,
            informationUri: "https://github.com/TheMoonlightLabs/signalfoundry-mcplint",
            rules: RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              defaultConfiguration: { level: levelMap[r.severity] || "warning" }
            }))
          }
        },
        results: (report.findings || []).map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity] || "warning",
          message: { text: `[${f.tool}] ${f.message}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: "mcp-tools.json" }
              }
            }
          ]
        }))
      }
    ]
  };
}
