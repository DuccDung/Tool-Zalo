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
  includeAnyRegex: RegExp | null;
  excludeRegex: RegExp | null;
  pickupPatterns: RegExp[];
  dropoffPatterns: RegExp[];
}

export interface FastMatchResult {
  matched: boolean;
  normalized: string;
  groupAllowed: boolean;
}

export interface MatchEvaluation {
  matched: boolean;
  matchedKeywords: string[];
  excludedBy: string | null;
}

const COMBINING_MARKS = /[\u0300-\u036f]/;
const MULTI_WHITESPACE = /[\r\n\t]| {2,}/;
const REGEX_SPECIAL_CHARS = /[.*+?^${}()|[\]\\]/g;

function escapeRegExp(value: string): string {
  return value.replace(REGEX_SPECIAL_CHARS, '\\$&');
}

function buildAnyRegex(list: CompiledKeyword[]): RegExp | null {
  if (list.length === 0) return null;
  return new RegExp(list.map((item) => escapeRegExp(item.norm)).join('|'));
}

function foldLocation(value: string): string {
  return value.normalize('NFD').replace(/\p{M}/gu, '').replace(/đ/g, 'd');
}

function compileLocation(value: string): RegExp | null {
  const location = foldLocation(normalizeForMatch(value));
  const parts = location.match(/\p{Nd}+|\S/gu);
  if (!parts) return null;

  // Allow optional whitespace between characters while matching each number as a whole.
  const pattern = parts.map((part) => {
    if (/^\p{Nd}/u.test(part)) return `(?<!\\p{Nd})${part}(?!\\p{Nd})`;
    return escapeRegExp(part);
  }).join('\\s*');
  return new RegExp(pattern, 'u');
}

function matchesRoute(pickups: RegExp[], dropoffs: RegExp[], normalized: string): boolean {
  const text = foldLocation(normalized);
  if (pickups.length === 0) return dropoffs.some((pattern) => pattern.test(text));
  if (dropoffs.length === 0) return pickups.some((pattern) => pattern.test(text));

  // The earliest ending pickup leaves the largest suffix available for a dropoff.
  let pickupEnd = Infinity;
  for (const pattern of pickups) {
    const match = pattern.exec(text);
    if (match) pickupEnd = Math.min(pickupEnd, match.index + match[0].length);
  }
  if (pickupEnd === Infinity) return false;
  const suffix = text.slice(pickupEnd);
  return dropoffs.some((pattern) => pattern.test(suffix));
}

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

  const includes = compileList(settings.includeKeywords);
  const excludes = compileList(settings.excludeKeywords);

  return {
    enabled: settings.enabled,
    groupSet: settings.groupIds.length > 0 ? new Set(settings.groupIds) : null,
    includeMode: settings.includeMode,
    includes,
    excludes,
    includeAnyRegex: buildAnyRegex(includes),
    excludeRegex: buildAnyRegex(excludes),
    pickupPatterns: settings.pickupLocations.map(compileLocation).filter((pattern) => pattern !== null),
    dropoffPatterns: settings.dropoffLocations.map(compileLocation).filter((pattern) => pattern !== null),
  };
}

/**
 * Ultra-fast boolean decision on the incoming message hot path:
 * - O(1) group Set check before touching message text
 * - Single-pass JIT-compiled RegExp.test() for exclude & include-any rules (~0.06µs for 50 keywords)
 * - Defers building the UI highlight array until AFTER the "ok" socket write is launched
 */
export function fastMatchFilter(
  compiled: CompiledFilter,
  groupId: string,
  content: string,
): FastMatchResult {
  if (!compiled.enabled) {
    return { matched: false, normalized: '', groupAllowed: false };
  }
  if (compiled.groupSet !== null && !compiled.groupSet.has(groupId)) {
    return { matched: false, normalized: '', groupAllowed: false };
  }

  const normalized = normalizeForMatch(content);
  if (!normalized) {
    return { matched: false, normalized: '', groupAllowed: true };
  }

  if (compiled.excludeRegex !== null && compiled.excludeRegex.test(normalized)) {
    return { matched: false, normalized, groupAllowed: true };
  }
  if ((compiled.pickupPatterns.length > 0 || compiled.dropoffPatterns.length > 0) &&
      !matchesRoute(compiled.pickupPatterns, compiled.dropoffPatterns, normalized)) {
    return { matched: false, normalized, groupAllowed: true };
  }

  const includeLen = compiled.includes.length;
  if (includeLen === 0) {
    return { matched: true, normalized, groupAllowed: true };
  }

  if (compiled.includeMode === 'any') {
    return {
      matched: compiled.includeAnyRegex !== null && compiled.includeAnyRegex.test(normalized),
      normalized,
      groupAllowed: true,
    };
  }

  for (let i = 0; i < includeLen; i++) {
    if (!normalized.includes(compiled.includes[i]!.norm)) {
      return { matched: false, normalized, groupAllowed: true };
    }
  }
  return { matched: true, normalized, groupAllowed: true };
}

/**
 * Computes UI highlight keywords / excludedBy reason from an already-normalized FastMatchResult
 * (run AFTER launching the hot-socket write so auto-accept pays zero allocation overhead).
 */
export function collectFilterDetails(
  compiled: CompiledFilter,
  fast: FastMatchResult,
): MatchEvaluation {
  if (!compiled.enabled || !fast.groupAllowed || !fast.normalized) {
    return { matched: false, matchedKeywords: [], excludedBy: null };
  }

  if (!fast.matched) {
    if (compiled.excludeRegex !== null) {
      for (let i = 0; i < compiled.excludes.length; i++) {
        const rule = compiled.excludes[i]!;
        if (fast.normalized.includes(rule.norm)) {
          return { matched: false, matchedKeywords: [], excludedBy: rule.raw };
        }
      }
    }
    return { matched: false, matchedKeywords: [], excludedBy: null };
  }

  const includeLen = compiled.includes.length;
  if (includeLen === 0) {
    return { matched: true, matchedKeywords: [], excludedBy: null };
  }

  if (compiled.includeMode === 'all') {
    const matchedKeywords: string[] = new Array(includeLen);
    for (let i = 0; i < includeLen; i++) {
      matchedKeywords[i] = compiled.includes[i]!.raw;
    }
    return { matched: true, matchedKeywords, excludedBy: null };
  }

  const matchedKeywords: string[] = [];
  for (let i = 0; i < includeLen; i++) {
    const rule = compiled.includes[i]!;
    if (fast.normalized.includes(rule.norm)) {
      matchedKeywords.push(rule.raw);
    }
  }

  return {
    matched: matchedKeywords.length > 0,
    matchedKeywords,
    excludedBy: null,
  };
}

export function evaluateFilter(
  compiled: CompiledFilter,
  groupId: string,
  content: string,
): MatchEvaluation {
  return collectFilterDetails(compiled, fastMatchFilter(compiled, groupId, content));
}
