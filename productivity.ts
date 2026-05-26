import * as fs from "fs";
import * as path from "path";
import { BedrockRuntimeClient, InvokeModelCommand } from "@aws-sdk/client-bedrock-runtime";

type Reminder = {
  id: string;
  channel: string;
  thread_ts?: string;
  user: string;
  message: string;
  fireAtMs: number;
};

type DispatchFn = (channel: string, text: string, thread_ts?: string) => Promise<void>;

const STORE_PATH = path.join(process.cwd(), "reminders.json");
const reminders = new Map<string, Reminder>();
const timers = new Map<string, NodeJS.Timeout>();
let dispatcher: DispatchFn | null = null;

function loadFromDisk(): Reminder[] {
  try {
    return JSON.parse(fs.readFileSync(STORE_PATH, "utf8"));
  } catch {
    return [];
  }
}

function saveToDisk() {
  fs.writeFileSync(STORE_PATH, JSON.stringify([...reminders.values()], null, 2));
}

function schedule(r: Reminder) {
  const delay = Math.max(0, r.fireAtMs - Date.now());
  const t = setTimeout(() => fire(r), delay);
  timers.set(r.id, t);
}

async function fire(r: Reminder) {
  try {
    if (dispatcher) {
      await dispatcher(r.channel, `⏰ Reminder for <@${r.user}>: ${r.message}`, r.thread_ts);
    }
  } finally {
    reminders.delete(r.id);
    timers.delete(r.id);
    saveToDisk();
  }
}

export function initReminders(dispatch: DispatchFn) {
  dispatcher = dispatch;
  const stored = loadFromDisk();
  for (const r of stored) {
    reminders.set(r.id, r);
    schedule(r);
  }
  console.log(`⏰ Loaded ${stored.length} reminder(s)`);
}

export function isReminderRequest(text: string): boolean {
  return /\bremind me\b/i.test(text);
}

export function formatIST(ms: number): string {
  return new Date(ms).toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export async function parseReminderRequest(
  bedrock: BedrockRuntimeClient,
  text: string,
  now: Date = new Date(),
): Promise<{ message: string; fireAtMs: number } | { error: string }> {
  const prompt = `Parse this reminder request. Output ONLY a JSON object, no prose, no code fences.

Schema: {"time_iso": "<ISO8601 UTC timestamp>", "message": "<the thing to be reminded about, short>"}
If the request is ambiguous or no time can be inferred, output: {"error": "<short reason>"}

Current time (UTC): ${now.toISOString()}
User timezone: IST (Asia/Kolkata, UTC+5:30)
Request: ${text}`;

  const command = new InvokeModelCommand({
    modelId: process.env.BEDROCK_MODEL_ID || "us.anthropic.claude-sonnet-4-6",
    contentType: "application/json",
    accept: "application/json",
    body: JSON.stringify({
      anthropic_version: "bedrock-2023-05-31",
      max_tokens: 200,
      messages: [{ role: "user", content: prompt }],
    }),
  });

  const res = await bedrock.send(command);
  const result: any = JSON.parse(new TextDecoder().decode(res.body));
  const raw: string = result.content[0].text.trim();
  const jsonMatch = raw.match(/\{[\s\S]*\}/);
  if (!jsonMatch) return { error: "could not parse model response" };

  let parsed: any;
  try {
    parsed = JSON.parse(jsonMatch[0]);
  } catch {
    return { error: "invalid JSON from model" };
  }
  if (parsed.error) return { error: parsed.error };
  if (!parsed.time_iso || !parsed.message) return { error: "missing fields" };

  const fireAtMs = new Date(parsed.time_iso).getTime();
  if (isNaN(fireAtMs)) return { error: "invalid time" };
  if (fireAtMs <= Date.now()) return { error: "time is in the past" };
  return { message: parsed.message, fireAtMs };
}

export function addReminder(
  channel: string,
  user: string,
  message: string,
  fireAtMs: number,
  thread_ts?: string,
): Reminder {
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const r: Reminder = { id, channel, thread_ts, user, message, fireAtMs };
  reminders.set(id, r);
  schedule(r);
  saveToDisk();
  return r;
}
