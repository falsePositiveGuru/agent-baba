const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2/check";
const VT_BASE = "https://www.virustotal.com/api/v3";

const CVE_REGEX = /CVE-\d{4}-\d{4,7}/gi;
const IPV4_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const DOMAIN_REGEX = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;
const HASH_REGEX = /\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b/gi;
const FILE_EXT_TAIL = /\.(js|mjs|cjs|ts|tsx|jsx|py|sh|json|yaml|yml|md|html|css|scss|sql|go|rb|java|rs|c|cpp|h|hpp|txt|log|env|toml|xml|ini|conf|cfg|key|pem|crt|pdf|csv|tsv|zip|tar|gz|tgz|bz2|7z|rar|exe|dll|so|dylib|jar|war|class|deb|rpm|apk|ipa|app|dmg|iso|img|bin|lock|map|min|gen)$/i;

export function extractCVEs(text: string): string[] {
  const matches = text.match(CVE_REGEX) ?? [];
  return [...new Set(matches.map((m) => m.toUpperCase()))];
}

export function extractPublicIPs(text: string): string[] {
  const matches = text.match(IPV4_REGEX) ?? [];
  return [...new Set(matches.filter(isPublicIPv4))];
}

export function extractDomains(text: string): string[] {
  const matches = text.match(DOMAIN_REGEX) ?? [];
  const ips = new Set(text.match(IPV4_REGEX) ?? []);
  return [...new Set(
    matches
      .map((m) => m.toLowerCase())
      .filter((d) => !ips.has(d))
      .filter((d) => !FILE_EXT_TAIL.test(d))
  )];
}

export function extractHashes(text: string): string[] {
  const matches = text.match(HASH_REGEX) ?? [];
  return [...new Set(matches.map((m) => m.toLowerCase()))];
}

function isPublicIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a >= 224) return false;
  return true;
}

export async function lookupCVE(cveId: string): Promise<string> {
  const headers: Record<string, string> = {};
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;

  const res = await fetch(`${NVD_BASE}?cveId=${cveId}`, { headers });
  if (!res.ok) return `${cveId}: NVD lookup failed (HTTP ${res.status})`;

  const data: any = await res.json();
  const vuln = data.vulnerabilities?.[0]?.cve;
  if (!vuln) return `${cveId}: not found in NVD`;

  const desc = vuln.descriptions?.find((d: any) => d.lang === "en")?.value ?? "(no description)";
  const cvss =
    vuln.metrics?.cvssMetricV31?.[0]?.cvssData ??
    vuln.metrics?.cvssMetricV30?.[0]?.cvssData ??
    vuln.metrics?.cvssMetricV2?.[0]?.cvssData;
  const score = cvss ? `CVSS ${cvss.baseScore} (${cvss.baseSeverity ?? "n/a"})` : "no CVSS";
  const published = vuln.published?.slice(0, 10) ?? "?";

  return `${cveId} | ${score} | published ${published}\n${desc}`;
}

export async function checkIP(ip: string): Promise<string> {
  const key = process.env.ABUSEIPDB_API_KEY;
  if (!key) return `${ip}: ABUSEIPDB_API_KEY not configured`;

  const res = await fetch(`${ABUSEIPDB_BASE}?ipAddress=${ip}&maxAgeInDays=90`, {
    headers: { Key: key, Accept: "application/json" },
  });
  if (!res.ok) return `${ip}: AbuseIPDB lookup failed (HTTP ${res.status})`;

  const json: any = await res.json();
  const d = json.data;
  if (!d) return `${ip}: no AbuseIPDB data`;

  return `${ip} | score ${d.abuseConfidenceScore}/100 | ${d.totalReports} reports | country ${d.countryCode ?? "?"} | ISP ${d.isp ?? "?"} | last reported ${d.lastReportedAt ?? "never"}`;
}

export async function lookupDomain(domain: string): Promise<string> {
  const key = process.env.VT_API_KEY;
  if (!key) return `${domain}: VT_API_KEY not configured`;

  const res = await fetch(`${VT_BASE}/domains/${encodeURIComponent(domain)}`, {
    headers: { "x-apikey": key, Accept: "application/json" },
  });
  if (res.status === 404) return `${domain}: not in VirusTotal`;
  if (!res.ok) return `${domain}: VirusTotal lookup failed (HTTP ${res.status})`;

  const json: any = await res.json();
  const a = json.data?.attributes;
  if (!a) return `${domain}: no VT data`;

  const s = a.last_analysis_stats ?? {};
  const total = (s.harmless ?? 0) + (s.malicious ?? 0) + (s.suspicious ?? 0) + (s.undetected ?? 0);
  const cats = Object.values(a.categories ?? {}).slice(0, 3).join(", ") || "—";
  const registrar = a.registrar ?? "?";
  const created = a.creation_date ? new Date(a.creation_date * 1000).toISOString().slice(0, 10) : "?";
  return `${domain} | malicious ${s.malicious ?? 0}/${total} engines | reputation ${a.reputation ?? 0} | registrar ${registrar} | created ${created} | categories: ${cats}`;
}

export async function lookupHash(hash: string): Promise<string> {
  const key = process.env.VT_API_KEY;
  if (!key) return `${hash}: VT_API_KEY not configured`;

  const res = await fetch(`${VT_BASE}/files/${hash}`, {
    headers: { "x-apikey": key, Accept: "application/json" },
  });
  if (res.status === 404) return `${hash}: not in VirusTotal`;
  if (!res.ok) return `${hash}: VirusTotal lookup failed (HTTP ${res.status})`;

  const json: any = await res.json();
  const a = json.data?.attributes;
  if (!a) return `${hash}: no VT data`;

  const s = a.last_analysis_stats ?? {};
  const total = (s.harmless ?? 0) + (s.malicious ?? 0) + (s.suspicious ?? 0) + (s.undetected ?? 0);
  const label = a.popular_threat_classification?.suggested_threat_label ?? "—";
  const type = a.type_description ?? "?";
  const size = a.size != null ? `${a.size} bytes` : "?";
  const firstSeen = a.first_submission_date ? new Date(a.first_submission_date * 1000).toISOString().slice(0, 10) : "?";
  return `${hash} | malicious ${s.malicious ?? 0}/${total} engines | type ${type} | size ${size} | first seen ${firstSeen} | label: ${label}`;
}

export async function enrichMessage(text: string): Promise<string | null> {
  const cves = extractCVEs(text);
  const ips = extractPublicIPs(text);
  const domains = extractDomains(text);
  const hashes = extractHashes(text);
  if (cves.length === 0 && ips.length === 0 && domains.length === 0 && hashes.length === 0) return null;

  const [cveResults, ipResults, domainResults, hashResults] = await Promise.all([
    Promise.all(cves.map((c) => lookupCVE(c).catch((e) => `${c}: ${e.message}`))),
    Promise.all(ips.map((i) => checkIP(i).catch((e) => `${i}: ${e.message}`))),
    Promise.all(domains.map((d) => lookupDomain(d).catch((e) => `${d}: ${e.message}`))),
    Promise.all(hashes.map((h) => lookupHash(h).catch((e) => `${h}: ${e.message}`))),
  ]);

  const lines: string[] = [];
  if (cveResults.length) lines.push("CVE data:", ...cveResults.map((r) => `  ${r}`));
  if (ipResults.length) lines.push("IP reputation (AbuseIPDB):", ...ipResults.map((r) => `  ${r}`));
  if (domainResults.length) lines.push("Domain reputation (VirusTotal):", ...domainResults.map((r) => `  ${r}`));
  if (hashResults.length) lines.push("Hash reputation (VirusTotal):", ...hashResults.map((r) => `  ${r}`));
  return lines.join("\n");
}
