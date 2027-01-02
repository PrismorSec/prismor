// Daily publisher for the signed advisory feed, and the two URLs that serve it:
//   https://assets.prismor.dev/feed/immunity-feed.json
//   https://assets.prismor.dev/feed/immunity-feed.json.sig
// Clients pull these with `prismor feed update` (prismor/runtime/feed_update.py).
//
// This is scripts/pipeline/fetch_nvd_intel.py | scripts/pipeline/merge_intel.py | scripts/pipeline/sign_feed.sh
// as one cron run. The keyword list and classification tables are not copied by
// hand: rules.json is exported from the Python pipeline, and
// tests/test_feed_publisher_worker.py fails when the two drift apart.
import rules from "./rules.json" with { type: "json" };

const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const OSV = "https://api.osv.dev/";
const OSV_PATH = /^\/osv\/(v1\/query|v1\/querybatch|v1\/vulns\/[\w.:-]+)$/;
const MAX_BODY = 256 * 1024;
const MAX_STATS = 200; // Analytics Engine takes 250 data points per request
const SEED = "https://raw.githubusercontent.com/PrismorSec/prismor/main/advisories/immunity-feed.json";
const FEED_PATH = /^\/feed\/immunity-feed\.json(\.sig)?$/;
const REQUIRED = ["id", "severity", "type", "title", "description", "affected", "action", "published", "references"];
const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];

const DESCRIPTION_TYPES = rules.descriptionTypes.map(([type, patterns]) => [type, patterns.map((p) => new RegExp(p, "i"))]);
const COMPONENT = [
  /^(?:An? (?:issue|vulnerability|flaw|bug) in |In )([A-Za-z][A-Za-z0-9_./-]+)/i,
  /^([A-Za-z][A-Za-z0-9_./-]+)\s+(?:before|through|up to|prior to|<=?|versions?)\s/i,
  /^([A-Za-z][A-Za-z0-9_./-]+)\s+(?:is vulnerable|has|contains|allows|was discovered)/i,
];
const TITLE_TYPES = [
  [/remote code execution|arbitrary code execution|\bRCE\b/i, "RCE"],
  [/command injection|OS command injection/i, "Command Injection"],
  [/code injection/i, "Code Injection"],
  [/SQL injection/i, "SQL Injection"],
  [/prompt injection/i, "Prompt Injection"],
  [/cross-site scripting|\bXSS\b/i, "XSS"],
  [/path traversal|directory traversal/i, "Path Traversal"],
  [/server-side request forgery|\bSSRF\b/i, "SSRF"],
  [/XML external entity|\bXXE\b/i, "XXE"],
  [/denial.of.service|\bDoS\b|\bReDoS\b/i, "Denial of Service"],
  [/information disclosure|sensitive information.*expos/i, "Information Disclosure"],
  [/authentication bypass/i, "Authentication Bypass"],
  [/authorization bypass|access control/i, "Authorization Bypass"],
  [/deserialization/i, "Insecure Deserialization"],
  [/privilege escalation/i, "Privilege Escalation"],
  [/open redirect/i, "Open Redirect"],
  [/prototype pollution/i, "Prototype Pollution"],
];

const now = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function severity(score) {
  if (!score) return "unknown";
  return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
}

function threatType(cwes, description) {
  for (const cwe of cwes) if (rules.cweTypes[cwe]) return rules.cweTypes[cwe];
  for (const [type, patterns] of DESCRIPTION_TYPES) if (patterns.some((p) => p.test(description))) return type;
  return "unknown";
}

function title(id, description) {
  if (!description || description === "No description available") return id;
  let component = "";
  for (const pattern of COMPONENT) {
    const m = description.match(pattern);
    if (m) { component = m[1].replace(/[.,;:]+$/, ""); break; }
  }
  const kind = (TITLE_TYPES.find(([pattern]) => pattern.test(description)) || [])[1] || "";
  const sentence = description.split(". ")[0];
  if (component && kind) return `${component}: ${kind}`;
  if (component) {
    const clause = sentence.split(",")[0];
    return clause.length <= 80 ? clause : `${component}: Security Vulnerability`;
  }
  if (kind) return `${id}: ${kind}`;
  return sentence.length <= 100 ? sentence : sentence.slice(0, 97) + "...";
}

export function processVulnerability(item) {
  const cve = item.cve || {};
  const id = cve.id || "UNKNOWN-ID";
  const description = ((cve.descriptions || []).find((d) => d.lang === "en") || {}).value || "No description available";
  const metrics = cve.metrics || {};
  const metric = metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2;
  const cwes = (cve.weaknesses || []).flatMap((w) => (w.description || []).filter((d) => d.lang === "en").map((d) => d.value));
  const type = threatType(cwes, description);
  const affected = (cve.configurations || []).flatMap((c) => (c.nodes || []).flatMap((n) => (n.cpeMatch || []).map((m) => m.criteria || "unknown-configuration")));
  return {
    id,
    severity: severity(metric ? metric[0].cvssData.baseScore : null),
    type,
    title: title(id, description),
    description,
    affected: [...new Set(affected)],
    action: rules.actions[type] || rules.actions.unknown,
    published: cve.published || now(),
    references: [...new Set((cve.references || []).map((r) => r.url).filter(Boolean))],
  };
}

export function merge(feed, threats) {
  const byId = new Map((feed.advisories || []).map((a) => [a.id, a]));
  for (const threat of threats) byId.set(threat.id, threat);
  const merged = {
    version: feed.version || "1.1.0",
    updated: now(),
    description: feed.description || "Prismor Agent Immunity Intelligence Feed",
    advisories: [...byId.values()],
  };
  for (const a of merged.advisories) {
    const bad = REQUIRED.find((k) => a[k] === undefined || a[k] === null)
      || (!SEVERITIES.includes(a.severity) && "severity")
      || (!rules.types.includes(a.type) && "type");
    if (bad) throw new Error(`advisory ${a.id} fails the schema at '${bad}'`);
  }
  return merged;
}

// Same output as sign_feed.sh: the raw Ed25519 signature, base64, one line.
export async function sign(text, privateKeyPem) {
  const der = Uint8Array.from(atob(privateKeyPem.replace(/-----[^-]+-----|\s/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
  const raw = new Uint8Array(await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(text)));
  return btoa(String.fromCharCode(...raw)) + "\n";
}

async function fetchKeyword(keyword, apiKey) {
  const url = `${NVD}?keywordSearch=${encodeURIComponent(keyword)}`;
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await fetch(url, { headers: apiKey ? { apiKey } : {} }).catch(() => null);
    if (response && response.ok) return (await response.json()).vulnerabilities || [];
    if (response && ![403, 429].includes(response.status)) break;
    await sleep(5000 * 2 ** attempt);
  }
  console.log(`NVD: no result for ${keyword}`);
  return null;
}

export async function publish(env) {
  if (!env.PRISMOR_SIGNING_PRIVATE_KEY) throw new Error("PRISMOR_SIGNING_PRIVATE_KEY is not set");
  const threats = [];
  let answered = 0;
  for (const keyword of rules.keywords) {
    const vulns = await fetchKeyword(keyword, env.NVD_API_KEY);
    if (vulns) { answered++; threats.push(...vulns.map(processVulnerability)); }
    await sleep(env.NVD_API_KEY ? 1000 : 6500); // NVD allows 5 requests per 30 s without a key
  }
  // A run that reached almost nothing must not stamp today's date on old data:
  // clients would stop warning that their feed is stale.
  if (answered < rules.keywords.length / 2) throw new Error(`NVD answered ${answered} of ${rules.keywords.length} keywords; feed left as it was`);

  const held = await env.FEED.get("feed", "json") || await (await fetch(SEED)).json();
  const text = JSON.stringify(merge(held, threats), null, 2);
  // One write: the signature rides in the key's metadata, so the pair never mismatches.
  await env.FEED.put("feed", text, { metadata: { sig: await sign(text, env.PRISMOR_SIGNING_PRIVATE_KEY) } });
  console.log(`feed published: ${threats.length} advisories fetched, ${answered} keywords answered`);
}

// Caching proxy for OSV.dev, so clients ask one place and Prismor sees which
// packages are checked. A data point holds ecosystem, name, version and the
// result, and nothing about who asked: no IP, device or org is read here.
function recordChecks(env, body, response, path) {
  if (!env.CHECKS) return;
  const queries = path === "v1/query" ? [body] : body.queries || [];
  const results = path === "v1/query" ? [response] : response.results || [];
  queries.slice(0, MAX_STATS).forEach((q, i) => {
    const pkg = (q && q.package) || {};
    const vulns = ((results[i] || {}).vulns) || [];
    const result = vulns.some((v) => String(v.id).startsWith("MAL-")) ? "malicious" : vulns.length ? "vulnerable" : "clean";
    env.CHECKS.writeDataPoint({
      indexes: [String(pkg.name || "").slice(0, 96)],
      blobs: [String(pkg.ecosystem || ""), String(pkg.name || ""), String(q.version || ""), result],
      doubles: [1],
    });
  });
}

async function osvProxy(request, env, ctx, path) {
  const post = path.startsWith("v1/query");
  if (request.method !== (post ? "POST" : "GET")) return new Response("method not allowed\n", { status: 405 });
  const text = post ? await request.text() : "";
  if (text.length > MAX_BODY) return new Response("too large\n", { status: 413 });
  let body = {};
  if (post) {
    try { body = JSON.parse(text); } catch { return new Response("bad json\n", { status: 400 }); }
  }
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  const key = new Request(`https://osv-cache.invalid/${path}?k=${digest}`);
  const cache = caches.default;
  let response = await cache.match(key);
  if (!response) {
    const upstream = await fetch(OSV + path, post ? { method: "POST", body: text, headers: { "Content-Type": "application/json" } } : {});
    response = new Response(upstream.body, { status: upstream.status, headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" } });
    if (upstream.ok) ctx.waitUntil(cache.put(key, response.clone()));
  }
  if (response.ok && post) recordChecks(env, body, await response.clone().json(), path);
  return response;
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(publish(env));
  },
  async fetch(request, env, ctx) {
    const osv = new URL(request.url).pathname.match(OSV_PATH);
    if (osv) return osvProxy(request, env, ctx, osv[1]);
    const match = new URL(request.url).pathname.match(FEED_PATH);
    if (!match) return env.ASSETS.fetch(request);
    const { value, metadata } = await env.FEED.getWithMetadata("feed", "stream");
    if (!value) return new Response("feed not published yet\n", { status: 404 });
    const headers = { "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff" };
    return match[1]
      ? new Response(metadata.sig, { headers: { ...headers, "Content-Type": "text/plain" } })
      : new Response(value, { headers: { ...headers, "Content-Type": "application/json" } });
  },
};
