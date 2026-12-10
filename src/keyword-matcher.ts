import type { FilterSettings, IncludeMode } from './types.js';

export interface CompiledKeyword {
  raw: string;
  norm: string;
}

export interface CompiledFilter {
  enabled: boolean;
  groupSet: Set<string> | null;
  includeMode: IncludeMode;
  includes: CompiledKeyword[];
  excludes: CompiledKeyword[];
}

export interface MatchEvaluation {
  matched: boolean;
  matchedKeywords: string[];
  excludedBy: string | null;
}

const COMBINING_MARKS = /[\u0300-\u036f]/;
const MULTI_WHITESPACE = /[\r\n\t]| {2,}/;

export function normalizeForMatch(value: string): string {
  let out = value;
  if (COMBINING_MARKS.test(out)) {
    out = out.normalize('NFC');
  }
  if (MULTI_WHITESPACE.test(out)) {
    out = out.replace(/\s+/g, ' ');
  }
  return out.trim().toLowerCase();
}

export function compileFilter(settings: FilterSettings): CompiledFilter {
  const compileList = (items: string[]): CompiledKeyword[] => {
    const out: CompiledKeyword[] = [];
    const seen = new Set<string>();
    for (const raw of items) {
      const trimmed = raw.normalize('NFC').replace(/\s+/g, ' ').trim();
      if (!trimmed) continue;
      const norm = trimmed.toLowerCase();
      if (seen.has(norm)) continue;
      seen.add(norm);
      out.push({ raw: trimmed, norm });
    }
    return out;
  };

  return {
    enabled: settings.enabled,
    groupSet: settings.groupIds.length > 0 ? new Set(settings.groupIds) : null,
    includeMode: settings.includeMode,
    includes: compileList(settings.includeKeywords),
    excludes: compileList(settings.excludeKeywords),
  };
}

export function evaluateFilter(
  compiled: CompiledFilter,
  groupId: string,
  content: string,
): MatchEvaluation {
  if (!compiled.enabled) {
    return { matched: false, matchedKeywords: [], excludedBy: null };
  }
  if (compiled.groupSet !== null && !compiled.groupSet.has(groupId)) {
    return { matched: false, matchedKeywords: [], excludedBy: null };
  }

  const normalized = normalizeForMatch(content);
  if (!normalized) {
    return { matched: false, matchedKeywords: [], excludedBy: null };
  }

  for (let i = 0; i < compiled.excludes.length; i++) {
    const rule = compiled.excludes[i]!;
    if (normalized.includes(rule.norm)) {
      return { matched: false, matchedKeywords: [], excludedBy: rule.raw };
    }
  }

  const includeLen = compiled.includes.length;
  if (includeLen === 0) {
    return { matched: true, matchedKeywords: [], excludedBy: null };
  }

  const matchedKeywords: string[] = [];
  if (compiled.includeMode === 'all') {
    for (let i = 0; i < includeLen; i++) {
      const rule = compiled.includes[i]!;
      if (!normalized.includes(rule.norm)) {
        return { matched: false, matchedKeywords: [], excludedBy: null };
      }
      matchedKeywords.push(rule.raw);
    }
    return { matched: true, matchedKeywords, excludedBy: null };
  }

  for (let i = 0; i < includeLen; i++) {
    const rule = compiled.includes[i]!;
    if (normalized.includes(rule.norm)) {
      matchedKeywords.push(rule.raw);
    }
  }

  return {
    matched: matchedKeywords.length > 0,
    matchedKeywords,
    excludedBy: null,
  };
}
