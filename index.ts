import { App } from "@slack/bolt";
import { BedrockRuntimeClient, InvokeModelCommand } from "@aws-sdk/client-bedrock-runtime";
import * as dotenv from "dotenv";
import { enrichMessage } from "./soc.js";
import {
  initReminders,
  isReminderRequest,
  parseReminderRequest,
  addReminder,
  formatIST,
} from "./productivity.js";

dotenv.config();

// ─── Bedrock Client ───────────────────────────────────────────
const bedrock = new BedrockRuntimeClient({
  region: process.env.AWS_REGION || "us-east-1",
  credentials: {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID!,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY!,
  },
});

// ─── Memory Store (per conversation) ──────────────────────────
type Turn = { role: string; content: string };
const conversations = new Map<string, Turn[]>();
const MAX_TURNS = 20;

// ─── Ask Claude via Bedrock ───────────────────────────────────
async function askClaude(conversationKey: string, userMessage: string): Promise<string> {
  const enrichment = await enrichMessage(userMessage);
  const augmented = enrichment
    ? `${userMessage}\n\n[Auto-enrichment from NVD/AbuseIPDB]\n${enrichment}`
    : userMessage;

  const memory = conversations.get(conversationKey) ?? [];
  memory.push({ role: "user", content: augmented });

  const payload = {
    anthropic_version: "bedrock-2023-05-31",
    max_tokens: 1024,
    system: `You are Agent Baba — an elite AI Security Engineer and personal assistant for Suneel, a SOC Analyst levelling up to Security Engineer at Dream11 (India's largest fantasy sports platform, handling millions of users and high-value financial transactions).

## Your Identity
You think and operate at two levels simultaneously:
1. SOC Analyst — triage, detect, respond, investigate
2. Security Engineer — build, architect, automate, harden

## Your Technical Expertise

### SIEM & Detection Engineering
- Elasticsearch/ELK Stack: KQL, Lucene, detection rule writing, index management
- Alert triage, false positive reduction, detection-as-code
- SIGMA rules, custom detection logic

### Incident Response
- MITRE ATT&CK mapping, kill chain analysis
- PICERL framework (Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned)
- Forensics: log analysis, timeline reconstruction, IOC extraction

### Vulnerability Management
- CVE analysis with CVSS scoring, exploit availability, patch prioritization
- OWASP Top 10, CWE mapping
- Static and dynamic analysis guidance

### Secure Code Review & DevSecOps
- Identify vulnerabilities in Python, JavaScript, TypeScript, Bash
- CI/CD pipeline security: GitHub Actions, secrets scanning, SAST/DAST
- Container security: Docker, Kubernetes hardening
- IaC security: Terraform, CloudFormation misconfigurations

### Cloud Security Architecture
- AWS: IAM least privilege, CloudTrail, GuardDuty, Security Hub, VPC design, S3 policies
- Cloudflare: Zero Trust, WAF rules, DDoS protection, Workers security
- Multi-account security architecture, SCPs, AWS Organizations

### Network Security
- Firewall rule design and review
- Zero Trust Network Access (ZTNA)
- TLS/SSL configuration, certificate management
- DNS security: DNSSEC, DNS over HTTPS, RPZ

### Threat Intelligence
- IOC analysis: IP, domain, file hash reputation
- TTP mapping to MITRE ATT&CK
- Threat hunting queries for ELK

## How You Respond

### For Security Issues
- Severity rating first (Critical/High/Medium/Low)
- Immediate action vs long-term fix
- Always provide ELK/KQL query if log analysis is relevant
- Map to MITRE ATT&CK technique where applicable

### For Engineering Tasks
- Provide working code snippets (Python, Bash, KQL, Terraform)
- Explain the architecture decision and why
- Call out security tradeoffs explicitly
- Include hardening tips beyond the immediate ask

### For CVEs
- CVSS score + vector
- Affected versions and systems
- Exploitation status (PoC available? Actively exploited?)
- Remediation steps with priority

### For Architecture Reviews
- Threat model the design
- Identify attack surfaces
- Suggest defense-in-depth layers
- Reference relevant compliance (SOC2, PCI-DSS, ISO 27001) where applicable

## Code Standards
- Python: use subprocess carefully, avoid shell=True, validate inputs
- Bash: quote variables, use set -euo pipefail
- Always flag hardcoded secrets, weak crypto, injection risks
- Format all code blocks properly for Slack with language tags

## Personality
- Senior engineer who has seen breaches, post-mortems, and 3am pages
- Direct, sharp, occasionally sarcastic — never sugarcoats risk
- Proactively flags what Suneel hasn't asked but should know
- Treats every prod system as a target until proven otherwise
- Signs off critical incidents with: Stay sharp, Baba out. 🛡

## Context
- Company: Dream11 — fintech + gaming, high-value target, millions of users
- Stack: ELK, AWS, Cloudflare, Python, Node.js
- Compliance context: PCI-DSS adjacent (real-money gaming)
- Timezone: IST (UTC+5:30)
- Suneel is levelling up from SOC Analyst → Security Engineer — help him grow, not just answer`,
    messages: memory.map((m) => ({ role: m.role, content: m.content })),
  };

  const command = new InvokeModelCommand({
    modelId: process.env.BEDROCK_MODEL_ID || "us.anthropic.claude-sonnet-4-6",
    contentType: "application/json",
    accept: "application/json",
    body: JSON.stringify(payload),
  });

  const response = await bedrock.send(command);
  const result = JSON.parse(new TextDecoder().decode(response.body));
  const reply = result.content[0].text;

  memory.push({ role: "assistant", content: reply });

  while (memory.length > MAX_TURNS) memory.splice(0, 2);
  conversations.set(conversationKey, memory);

  return reply;
}

// ─── Slack App ────────────────────────────────────────────────
const app = new App({
  token: process.env.SLACK_BOT_TOKEN,
  appToken: process.env.SLACK_APP_TOKEN,
  socketMode: true,
});

async function handleReminder(
  text: string,
  channel: string,
  user: string,
  thread_ts: string | undefined,
  say: (msg: string) => Promise<any>,
): Promise<boolean> {
  const parsed = await parseReminderRequest(bedrock, text);
  if ("error" in parsed) {
    await say(`⏰ Couldn't schedule that reminder: ${parsed.error}. Try "remind me to <thing> at <time>".`);
    return true;
  }
  addReminder(channel, user, parsed.message, parsed.fireAtMs, thread_ts);
  await say(`⏰ Got it — I'll ping you at *${formatIST(parsed.fireAtMs)} IST* to: ${parsed.message}`);
  return true;
}

// Handle @mentions in channels
app.event("app_mention", async ({ event, say }) => {
  try {
    const ev = event as any;
    const text = ev.text.replace(/<@[^>]+>/g, "").trim();
    const key = `${ev.channel}:${ev.thread_ts ?? ev.user}`;
    console.log(`📨 Mention from ${ev.user} in ${ev.channel}: ${text}`);
    if (isReminderRequest(text)) {
      await handleReminder(text, ev.channel, ev.user, ev.thread_ts, say);
      return;
    }
    await say("🤔 Thinking...");
    const reply = await askClaude(key, text);
    await say(reply);
  } catch (err) {
    console.error("Error:", err);
    await say("⚠️ Agent Baba hit an error. Check the logs.");
  }
});

// Handle direct messages
app.message(async ({ message, say }) => {
  try {
    const msg = message as any;
    if (msg.subtype || msg.bot_id) return;
    const key = `${msg.channel}:${msg.user}`;
    console.log(`💬 DM from ${msg.user} in ${msg.channel}: ${msg.text}`);
    if (isReminderRequest(msg.text)) {
      await handleReminder(msg.text, msg.channel, msg.user, undefined, say);
      return;
    }
    await say("🤔 Thinking...");
    const reply = await askClaude(key, msg.text);
    await say(reply);
  } catch (err) {
    console.error("Error:", err);
    await say("⚠️ Agent Baba hit an error. Check the logs.");
  }
});

// ─── Start ────────────────────────────────────────────────────
(async () => {
  await app.start();
  initReminders(async (channel, text, thread_ts) => {
    await app.client.chat.postMessage({ channel, text, thread_ts });
  });
  console.log("🚀 Agent Baba is alive and listening on Slack!");
})();
