// Record's logs (src/learn.ts), as the native host keeps them in
// ~/.local/state/deadbolt/learn/<session>.jsonl. Lines carry no values
// (bg/learn.ts drops them before a line is written).

/** One session's log: its lines as written, and when it last changed. */
export interface LearnLog {
  session: string
  updated: number
  bytes: number
  lines: string[]
}

/** Every log as one JSONL file: each line as the host writes it, with its session. */
export function learnExport(logs: LearnLog[]): string {
  return logs.flatMap((log) => log.lines.map((line) => JSON.stringify({ session: log.session, ...(JSON.parse(line) as Record<string, unknown>) }))).join("\n") + (logs.length ? "\n" : "")
}
