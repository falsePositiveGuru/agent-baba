# Agent Baba 🛡

A Slack-based AI security assistant powered by Claude via AWS Bedrock.

## What it does
- 🛡 **SOC Analysis** — threat intel, CVE lookup, incident response guidance
- ⚡ **Productivity** — reminders, summaries, report drafting
- 🔍 **Research** — web intelligence, security news, cloud architecture

## Stack
- Node.js + TypeScript
- Slack Bolt SDK (Socket Mode)
- AWS Bedrock (Claude Opus 4.7)
- Elasticsearch/ELK compatible

## Setup

### Prerequisites
- Node.js v18+
- AWS account with Bedrock access
- Slack App with Socket Mode enabled

### Installation
```bash
git clone https://github.com/falsePositiveGuru/agent-baba
cd agent-baba
npm install
```

### Configuration
```bash
cp .env.example .env
# Fill in your values in .env
```

### Run
```bash
npm run dev
```

## Environment Variables
See `.env.example` for all required variables.

## License
MIT
