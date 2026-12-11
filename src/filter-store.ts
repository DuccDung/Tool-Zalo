import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { atomicWrite, WriteQueue } from './atomic-write.js';
import { compileFilter, type CompiledFilter } from './keyword-matcher.js';
import type { FilterSettings, IncludeMode } from './types.js';

export class FilterError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'FilterError';
  }
}

interface FiltersFile {
  version: 1;
  byUser: Record<string, FilterSettings>;
}

const MAX_KEYWORDS = 100;
const MAX_KEYWORD_LENGTH = 100;
const MAX_GROUPS = 200;
const MAX_REPLY_LENGTH = 500;
const GROUP_ID_PATTERN = /^\d{1,128}$/;

export function defaultFilterSettings(): FilterSettings {
  return {
    enabled: true,
    groupIds: [],
    includeKeywords: [],
    includeMode: 'any',
    excludeKeywords: [],
    pickupLocations: [],
    dropoffLocations: [],
    pickupLocation: '',
    dropoffLocation: '',
    replyText: 'ok',
    quoteAndMention: false,
    autoAccept: false,
    fallbackBot: false,
  };
}

function sanitizeKeywords(raw: unknown, label: string): string[] {
  if (!Array.isArray(raw)) {
    throw new FilterError(400, `${label} phải là danh sách chuỗi.`);
  }
  if (raw.length > MAX_KEYWORDS) {
    throw new FilterError(400, `${label} tối đa ${MAX_KEYWORDS} mục.`);
  }
  const result: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') {
      throw new FilterError(400, `${label} chứa giá trị không hợp lệ.`);
    }
    const clean = item.normalize('NFC').replace(/\s+/g, ' ').trim();
    if (!clean) continue;
    if (clean.length > MAX_KEYWORD_LENGTH) {
      throw new FilterError(400, `Mỗi mục trong ${label} tối đa ${MAX_KEYWORD_LENGTH} ký tự.`);
    }
    const key = clean.toLocaleLowerCase('vi');
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(clean);
  }
  return result;
}

function sanitizeGroupIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    throw new FilterError(400, 'Danh sách nhóm theo dõi không hợp lệ.');
  }
  if (raw.length > MAX_GROUPS) {
    throw new FilterError(400, `Tối đa chọn ${MAX_GROUPS} nhóm.`);
  }
  const result: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string' || !GROUP_ID_PATTERN.test(item.trim())) {
      throw new FilterError(400, 'Mã nhóm Zalo không hợp lệ.');
    }
    const id = item.trim();
    if (seen.has(id)) continue;
    seen.add(id);
    result.push(id);
  }
  return result;
}

function sanitizeLocations(raw: unknown, legacy: unknown, fallback: string[], label: string): string[] {
  if (raw !== undefined) return sanitizeKeywords(raw, label);
  return legacy === undefined ? [...fallback] : sanitizeKeywords([legacy], label);
}

function sanitizeSettings(raw: Partial<FilterSettings>, fallback: FilterSettings): FilterSettings {
  const enabled = raw.enabled !== undefined ? Boolean(raw.enabled) : fallback.enabled;
  const groupIds = raw.groupIds !== undefined ? sanitizeGroupIds(raw.groupIds) : [...fallback.groupIds];
  const includeKeywords =
    raw.includeKeywords !== undefined
      ? sanitizeKeywords(raw.includeKeywords, 'Từ khóa bao gồm')
      : [...fallback.includeKeywords];
  const excludeKeywords =
    raw.excludeKeywords !== undefined
      ? sanitizeKeywords(raw.excludeKeywords, 'Từ khóa loại trừ')
      : [...fallback.excludeKeywords];
  const pickupLocations = sanitizeLocations(raw.pickupLocations, raw.pickupLocation, fallback.pickupLocations, 'Điểm đón');
  const dropoffLocations = sanitizeLocations(raw.dropoffLocations, raw.dropoffLocation, fallback.dropoffLocations, 'Điểm trả');

  let includeMode: IncludeMode = fallback.includeMode;
  if (raw.includeMode !== undefined) {
    if (raw.includeMode !== 'any' && raw.includeMode !== 'all') {
      throw new FilterError(400, 'Chế độ khớp từ khóa không hợp lệ.');
    }
    includeMode = raw.includeMode;
  }

  let replyText = fallback.replyText;
  if (raw.replyText !== undefined) {
    if (typeof raw.replyText !== 'string') {
      throw new FilterError(400, 'Câu trả lời không hợp lệ.');
    }
    const clean = raw.replyText.trim();
    if (!clean || clean.length > MAX_REPLY_LENGTH) {
      throw new FilterError(400, `Câu trả lời phải từ 1 đến ${MAX_REPLY_LENGTH} ký tự.`);
    }
    replyText = clean;
  }

  const quoteAndMention = false;
  const autoAccept = raw.autoAccept !== undefined ? Boolean(raw.autoAccept) : fallback.autoAccept;
  const fallbackBot = raw.fallbackBot !== undefined ? raw.fallbackBot === true : fallback.fallbackBot;

  return {
    enabled,
    groupIds,
    includeKeywords,
    includeMode,
    excludeKeywords,
    pickupLocations,
    dropoffLocations,
    // Keep the scalar fields readable by clients using the previous filter format.
    pickupLocation: pickupLocations[0] ?? '',
    dropoffLocation: dropoffLocations[0] ?? '',
    replyText,
    quoteAndMention,
    autoAccept,
    fallbackBot,
  };
}

export class FilterStore {
  readonly file: string;
  private readonly settingsByUser = new Map<string, FilterSettings>();
  private readonly compiledByUser = new Map<string, CompiledFilter>();
  private readonly defaultSettings: Readonly<FilterSettings>;
  private readonly defaultCompiled: CompiledFilter;
  private readonly writes = new WriteQueue();

  constructor(dataDir: string) {
    const dir = resolve(dataDir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.file = join(dir, 'filters.json');
    this.defaultSettings = Object.freeze(defaultFilterSettings());
    this.defaultCompiled = compileFilter(this.defaultSettings);
    this.load();
  }

  private load(): void {
    if (!existsSync(this.file)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.file, 'utf8')) as Partial<FiltersFile>;
      if (parsed.version !== 1 || !parsed.byUser || typeof parsed.byUser !== 'object') return;
      for (const [userId, raw] of Object.entries(parsed.byUser)) {
        if (!raw || typeof raw !== 'object') continue;
        try {
          const clean = sanitizeSettings(raw, defaultFilterSettings());
          this.settingsByUser.set(userId, clean);
          this.compiledByUser.set(userId, compileFilter(clean));
        } catch {
          // Ignore single malformed user record.
        }
      }
    } catch {
      // Fall back to defaults if file is corrupt.
    }
  }

  get(userId: string): FilterSettings {
    const existing = this.settingsByUser.get(userId);
    return existing ? structuredClone(existing) : defaultFilterSettings();
  }

  peek(userId: string): Readonly<FilterSettings> {
    return this.settingsByUser.get(userId) ?? this.defaultSettings;
  }

  getCompiled(userId: string): CompiledFilter {
    return this.compiledByUser.get(userId) ?? this.defaultCompiled;
  }

  update(userId: string, patch: Partial<FilterSettings>): Promise<FilterSettings> {
    return this.writes.run(async () => {
      const next = sanitizeSettings(patch, this.peek(userId));
      const compiled = compileFilter(next);
      const byUser = { ...Object.fromEntries(this.settingsByUser), [userId]: next };
      const payload: FiltersFile = { version: 1, byUser };
      await atomicWrite(this.file, JSON.stringify(payload, null, 2));
      this.settingsByUser.set(userId, next);
      this.compiledByUser.set(userId, compiled);
      return structuredClone(next);
    });
  }

  flush(): Promise<void> {
    return this.writes.flush();
  }
}
