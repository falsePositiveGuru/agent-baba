# Agent Baba 🛡

**Resource:** github.com/falsePositiveGuru/agent-baba

A self-hosted AI security assistant that lives in your Slack. Agent Baba is purpose-built for security engineering teams — threat intel, incident triage, detection engineering, and CVE analysis, all through plain language in the channel you're already in.

It's not a general-purpose assistant. It knows what it is, stays in its lane, and goes deep. Ask it to explain AI expansion trends and it'll tell you to Google it. Ask it about a suspicious IP and it'll give you enriched threat intel, MITRE mappings, KQL queries, and a remediation table — in one response.

---

## What it offers

- **Threat Intelligence** — IP and domain reputation lookups with full enrichment (AbuseIPDB, VirusTotal), ISP/ASN context, Tor exit node identification, and confidence-weighted verdicts
- **CVE Analysis** — CVSS scoring, affected version ranges, exploit-in-wild status, attack chain breakdowns, and detection queries tailored to your stack
- **Detection Engineering** — KQL query generation for brute force, credential stuffing, distributed attacks, and post-compromise indicators; SIGMA rule drafts on request
- **Incident Response** — PICERL-structured walkthroughs, containment checklists, CloudTrail audit queries, and lateral movement detection
- **Cloud Security** — AWS IAM policy review, GuardDuty integration, S3 misconfiguration detection, Cloudflare WAF guidance
- **Secure Code Review** — Python, JavaScript, Bash vulnerability identification
- **Reminders & Scheduling** — Time-aware reminders tied to your timezone ("remind me to check WAF logs in 2 minutes" works exactly as you'd expect)
- **Session Memory** — Remembers context within a session; tell it a codeword and it'll recall it three messages later
- **Access Control** — Restricts responses to authorised users; unauthenticated users get a hard deny

---

## Stack

- Node.js + TypeScript
- Slack Bolt SDK (Socket Mode)
- AWS Bedrock (Claude Opus 4)
- Elasticsearch / ELK compatible

---

## Setup

### Prerequisites

- Node.js v18+
- AWS account with Bedrock access enabled for `claude-opus-4` in your target region
- Slack App with Socket Mode enabled and the following OAuth scopes: `chat:write`, `app_mentions:read`, `channels:history`, `im:history`

### Installation

```bash
git clone https://github.com/falsePositiveGuru/agent-baba
cd agent-baba
npm install
```

### Configuration

```bash
cp .env.example .env
# Fill in your values
```

Required environment variables:

| Variable | Description |
|---|---|
| `SLACK_BOT_TOKEN` | Bot OAuth token from your Slack App |
| `SLACK_APP_TOKEN` | App-level token for Socket Mode (`xapp-...`) |
| `AWS_REGION` | AWS region with Bedrock access |
| `AWS_ACCESS_KEY_ID` | IAM credentials with Bedrock invoke permissions |
| `AWS_SECRET_ACCESS_KEY` | IAM credentials |
| `ALLOWED_USER_IDS` | Comma-separated Slack user IDs for access control |

See `.env.example` for all optional variables (log level, reminder timezone, ELK endpoint).

### Run

```bash
# Development
npm run dev

# Production
npm run build && npm start
```

Mention `@BabaBot` in any channel it's invited to, or DM it directly.

---

## What it looks like in practice

```
You: What's the reputation of 185.220.101.1?

BabaBot: 🚨 IOC Analysis: 185.220.101.1
Verdict: MALICIOUS — High Confidence
Abuse Score: 100/100 | 139 reports | ISP: Artikel10 e.V. (Tor exit node)

This IP belongs to the Tor anonymity network. Attacker is deliberately
masking identity. 139 reports at 100/100 is active attack infrastructure.

Immediate Actions:
  - Block in Cloudflare WAF (Immediate)
  - Review all successful sessions from this IP in ELK (Immediate)
  - Enable Tor exit node range block in Cloudflare Zero Trust (High)

KQL to run now:
  source.ip: "185.220.101.1" AND event.outcome: "success"
  AND event.category: "authentication"
```

```
You: Review this AWS IAM policy: {"Effect":"Allow","Action":"*","Resource":"*"}

BabaBot: 🔴 CRITICAL — This is God Mode. Whoever holds this policy owns
your entire AWS account. Full S3 read/write/delete, IAM manipulation,
CloudTrail disable, RDS access. One compromised identity = full account
takeover. Here's how to find who has it attached, audit CloudTrail for
damage, and what a least-privilege replacement looks like...
```

---

## Cons

Agent Baba is intentionally narrow. It is a security assistant, not a general-purpose agent. It won't book your calendar, summarise Slack threads, browse the web for you, or discuss topics outside its domain. If that's what you need, this isn't the right tool.

Session memory is ephemeral. Context resets when the process restarts. There is no persistent memory store across sessions — long-running investigations need to be re-seeded.

It runs on AWS Bedrock, which means you're bound to AWS for model inference. There is no support for local models, OpenAI, or Google as alternatives. If you need model-provider flexibility, you'll need to fork and adapt the Bedrock client.

Socket Mode means you need an always-on process. This isn't a serverless webhook setup — you need a persistent host (EC2, ECS, a VPS, or a local machine) to keep the Slack connection alive.

Access control is user-ID-based and configured via an environment variable. It works, but it's not a role system. Everyone on the allowlist gets the same level of access.

---

## Who it's for

Security engineers and SOC analysts who live in Slack and want a tireless second opinion. It's not trying to replace your SIEM, your threat intel platform, or your IR runbooks — it's trying to make you faster when you're working through an incident at 11pm and need a structured triage response in thirty seconds.

If you want a general-purpose personal assistant with messaging integrations, skill marketplaces, and multi-agent orchestration, look at OpenClaw. Agent Baba does one thing and does it well.

---

## Roadmap

- Persistent memory store (Redis / DynamoDB backend)
- Multi-user role tiers (analyst vs. admin vs. read-only)
- ELK/OpenSearch direct query execution (not just query generation)
- Threat feed ingestion (MISP, OpenCTI, internal feeds)
- PagerDuty / OpsGenie integration for automated incident creation
- Support for additional model providers via a swappable inference client

---


## 👤 Author

Suneel Baba (@falsePositiveGuru)
Security Operations · Threat Detection · Incident Response

## License

MIT


*Built with ❤️ for the SOC community · Star ⭐ the repo if you find it useful!*
