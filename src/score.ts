import { SEVERITY_ORDER, type Finding, type GradeLetter, type Severity } from "./types.js";

const WEIGHTS: Record<Severity, number> = {
  critical: 40,
  high: 25,
  medium: 10,
  low: 3,
  info: 0,
};

export interface Score {
  score: number;
  grade: GradeLetter;
}

/** Sum of severity weights, capped at 100. One critical finding is an F on its own. */
export function scoreOf(findings: Finding[]): Score {
  const score = Math.min(100, findings.reduce((sum, finding) => sum + WEIGHTS[finding.severity], 0));
  return { score, grade: findings.some((finding) => finding.severity === "critical") ? "F" : letter(score) };
}

/** A file is as risky as its worst server. Five ordinary servers do not add up to an F. */
export function worstOf(scores: Score[]): Score {
  return scores.reduce((worst, next) => (next.score > worst.score || next.grade > worst.grade ? next : worst), { score: 0, grade: "A" });
}

function letter(score: number): GradeLetter {
  if (score <= 4) return "A";
  if (score <= 14) return "B";
  if (score <= 29) return "C";
  if (score <= 49) return "D";
  return "F";
}

export function severityAtLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold];
}
