import type { Credentials, SendMessageQuote } from 'zca-js';

export type BotStatus =
  | 'idle'
  | 'starting'
  | 'restoring'
  | 'qr'
  | 'scanned'
  | 'connecting'
  | 'online'
  | 'reconnecting'
  | 'error';

export type LoginMode = 'auto' | 'restore' | 'qr';

export interface AuthUser {
  id: string;
  phone: string;
  displayName: string;
}

export interface ZaloGroup {
  id: string;
  name: string;
}

export interface BotRecord {
  id: string;
  ownerId: string | null;
  accountId: string | null;
  displayName: string;
  autoStart: boolean;
  createdAt: string;
}

export interface BotSnapshot {
  id: string;
  ownerId: string | null;
  accountId: string | null;
  displayName: string;
  status: BotStatus;
  statusText: string;
  autoStart: boolean;
  hasSavedSession: boolean;
  hasQr: boolean;
  qrVersion: number;
  groupCount: number;
  warning: string | null;
  needsManualLogin: boolean;
  updatedAt: string;
}

export interface SavedSession {
  accountId: string;
  displayName: string;
  credentials: Credentials;
}

export interface IncomingMessage {
  ownerId: string | null;
  botId: string;
  botAccountId: string;
  msgId: string;
  cliMsgId: string;
  threadId: string;
  isGroup: boolean;
  isSelf: boolean;
  senderId: string;
  senderName: string;
  content: unknown;
  timestamp: number;
  wsArrivedAt?: number;
  decodeMs?: number;
  quote: SendMessageQuote;
}

export interface ReplyTarget {
  threadId: string;
  isGroup: boolean;
  senderId: string;
  senderName: string;
  quote: SendMessageQuote;
}

export interface SessionEvents {
  connected: () => void;
  closed: (code: number) => void;
  error: (error: unknown) => void;
  message: (message: Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'>) => void;
}

export interface ReplyReceipt {
  msgId: string;
  reusedSocket?: boolean;
  protocol?: 'h2' | 'h1';
  edgeIp?: string;
  pingRttMs?: number | null;
}

export interface ZaloLiveSession {
  readonly accountId: string;
  readonly displayName: string;
  on(events: SessionEvents): void;
  start(): void;
  stop(): void;
  exportSession(): SavedSession;
  listGroups(): Promise<ZaloGroup[]>;
  sendText(threadId: string, text: string, isGroup: boolean): Promise<string>;
  replyMessage(target: ReplyTarget, text: string, quote?: boolean, mention?: boolean): Promise<ReplyReceipt>;
}

export interface LoginCallbacks {
  onQr: (pngBase64: string) => void;
  onScanned: (displayName: string) => void;
  onExpired: () => void;
}

export interface LoginHandle {
  result: Promise<ZaloLiveSession>;
  cancel: () => void;
}

export interface ZaloGateway {
  loginQr(callbacks: LoginCallbacks): LoginHandle;
  restore(session: SavedSession): LoginHandle;
}

export type MessageHandler = (message: IncomingMessage, session: ZaloLiveSession) => void | Promise<void>;

export type IncludeMode = 'any' | 'all';

export interface FilterSettings {
  enabled: boolean;
  groupIds: string[];
  includeKeywords: string[];
  includeMode: IncludeMode;
  excludeKeywords: string[];
  replyText: string;
  quoteAndMention: boolean;
  autoAccept: boolean;
}

export type FeedMessageStatus = 'new' | 'accepting' | 'accepted' | 'failed';

export interface FeedMessage {
  id: string;
  ownerId: string;
  botId: string;
  botAccountId: string;
  groupId: string;
  groupName: string;
  msgId: string;
  senderId: string;
  senderName: string;
  content: string;
  timestamp: number;
  receivedAt: number;
  matched: boolean;
  matchedKeywords: string[];
  excludedBy: string | null;
  status: FeedMessageStatus;
  replyMode: 'manual' | 'auto' | null;
  replyLatencyMs: number | null;
  replyLocalMs: number | null;
  decodeMs: number | null;
  wsLagMs: number | null;
  replyProtocol: 'h2' | 'h1' | null;
  replyEdgeIp: string | null;
  replyPingMs: number | null;
  replyReusedSocket: boolean | null;
  replyTextUsed: string | null;
  replyError: string | null;
  repliedAt: number | null;
}

export type MessageHubEvent =
  | { type: 'reset'; messages: FeedMessage[] }
  | { type: 'add'; message: FeedMessage }
  | { type: 'update'; message: FeedMessage };
