"use client";

import type { RiskLevel } from "../types/scan";

export function getRiskAppearance(level: RiskLevel): {
  stroke: string;
  badgeBg: string;
  badgeText: string;
  headingText: string;
  actionTag: string;
} {
  switch (level) {
    case "Low observed risk":
      return {
        stroke: "#0f766e",
        badgeBg: "bg-emerald-50 border-emerald-200",
        badgeText: "text-emerald-800",
        headingText: "text-emerald-800",
        actionTag: "LOW OBSERVED RISK",
      };
    case "Moderate observed risk":
      return {
        stroke: "#b45309",
        badgeBg: "bg-amber-50 border-amber-200",
        badgeText: "text-amber-800",
        headingText: "text-amber-800",
        actionTag: "REVIEW INDICATOR DETAILS",
      };
    case "High observed risk":
      return {
        stroke: "#c2410c",
        badgeBg: "bg-orange-50 border-orange-200",
        badgeText: "text-orange-800",
        headingText: "text-orange-800",
        actionTag: "REVIEW BEFORE USE",
      };
    case "Very high observed risk":
      return {
        stroke: "#b91c1c",
        badgeBg: "bg-red-50 border-red-200",
        badgeText: "text-red-800",
        headingText: "text-red-800",
        actionTag: "AVOID UNTIL VERIFIED",
      };
  }
}

export function ScoreRing({
  score,
  riskLevel,
}: {
  score: number;
  riskLevel: RiskLevel;
}) {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;
  const appearance = getRiskAppearance(riskLevel);

  return (
    <div
      className="relative flex h-28 w-28 shrink-0 items-center justify-center"
      aria-label={`Risk score ${clamped} out of 100`}
    >
      <svg className="h-28 w-28 -rotate-90" viewBox="0 0 112 112">
        <circle
          cx="56"
          cy="56"
          r={radius}
          fill="none"
          stroke="#e2e8f0"
          strokeWidth="10"
        />
        <circle
          cx="56"
          cy="56"
          r={radius}
          fill="none"
          stroke={appearance.stroke}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-bold text-slate-900">{clamped}</span>
        <span className="text-xs font-medium text-slate-500">/ 100</span>
      </div>
    </div>
  );
}
