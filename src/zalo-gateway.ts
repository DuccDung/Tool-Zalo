import { performance } from 'node:perf_hooks';
import { LoginQRCallbackEventType, ThreadType, Zalo } from 'zca-js';
import type { API, Credentials, Message } from 'zca-js';
import { FastGroupSender } from './fast-transport.js';
import { FastZaloListener } from './fast-ws-listener.js';
import { canQuoteReply, ReplyFailure } from './types.js';
import type {
  IncomingMessage,
  LoginCallbacks,
  LoginHandle,
  ReplyReceipt,
  ReplyTarget,
  SavedSession,
  SessionEvents,
  ZaloGateway,
  ZaloGroup,
  ZaloLiveSession,
} from './types.js';

function mapIncomingMessage(message: Message): Omit<IncomingMessage, 'ownerId' | 'botId' | 'botAccountId'> {
  const numericTs = Number(message.data.ts);
  const timestamp = Number.isFinite(numericTs)
    ? numericTs > 1e12
      ? numericTs
      : numericTs * 1000
    : Date.now();
  return {
    msgId: String(message.data.msgId),
    cliMsgId: String(message.data.cliMsgId),
    threadId: String(message.threadId),
    isGroup: message.type === ThreadType.Group,
    isSelf: message.isSelf,
    senderId: String(message.data.uidFrom),
    senderName: message.data.dName || 'Thành viên',
    content: message.data.content,
    timestamp,
    quote: {
      content: message.data.content,
      msgType: message.data.msgType,
      propertyExt: message.data.propertyExt,
      uidFrom: String(message.data.uidFrom),
      msgId: String(message.data.msgId),
      cliMsgId: String(message.data.cliMsgId),
      ts: String(message.data.ts),
      ttl: message.data.ttl,
    },
  };
}

class ZcaLiveSession implements ZaloLiveSession {
  readonly accountId: string;
  readonly displayName: string;
  private readonly fastSender: FastGroupSender | null;
  private readonly fastListener: FastZaloListener | null;
  private stopped = false;

  constructor(
    private readonly api: API,
    displayName: string,
    private readonly baseCredentials: Credentials,
    private readonly abortRequests: () => void,
  ) {
    this.accountId = String(api.getOwnId());
    this.displayName = displayName.trim() || 'Tài khoản Zalo';
    this.fastSender = FastGroupSender.tryCreate(api);
    this.fastListener = FastZaloListener.tryCreate(api);
    // Prevent unhandled EventEmitter 'error' crashes during teardown.
    this.api.listener.on('error', () => undefined);
  }

  on(events: SessionEvents): void {
    if (this.fastListener) {
      this.fastListener.on({
        connected: () => {
          this.fastSender?.startWarmup();
          events.connected();
        },
        closed: (code) => events.closed(code),
        error: (error) => events.error(error),
        message: (message) => events.message(message),
      });
      return;
    }
    this.api.listener.on('connected', () => {
      this.fastSender?.startWarmup();
      events.connected();
    });
    this.api.listener.on('closed', (code) => events.closed(code));
    this.api.listener.on('error', (error) => events.error(error));
    this.api.listener.on('message', (message) => events.message(mapIncomingMessage(message)));
  }

  start(): void {
    if (this.stopped) return;
    this.fastSender?.startWarmup();
    if (this.fastListener) {
      this.fastListener.start();
      return;
    }
    this.api.listener.start({ retryOnClose: false });
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.fastSender?.stop();
    this.fastListener?.stop();
    this.abortRequests();
    try {
      this.api.listener.stop();
    } catch {
      // Ignore SDK teardown error on already-closed sockets.
    }
  }

  exportSession(): SavedSession {
    this.fastSender?.refreshCookieCache();
    const jar = this.api.getCookie().serializeSync();
    if (!jar) {
      throw new Error('Không đọc được cookie hiện tại để lưu phiên.');
    }
    return {
      accountId: this.accountId,
      displayName: this.displayName,
      credentials: {
        ...this.baseCredentials,
        cookie: jar.cookies,
      },
    };
  }

  async listGroups(): Promise<ZaloGroup[]> {
    const result = await this.api.getAllGroups();
    const ids = Object.keys(result.gridVerMap || {});
    const groups = new Map<string, ZaloGroup>(ids.map((id) => [id, { id, name: `Nhóm ${id}` }]));
    for (let index = 0; index < ids.length; index += 50) {
      try {
        const details = await this.api.getGroupInfo(ids.slice(index, index + 50));
        for (const [id, detail] of Object.entries(details.gridInfoMap || {})) {
          if (detail?.name) {
            groups.set(id, { id, name: detail.name });
          }
        }
      } catch {
        break;
      }
    }
    return [...groups.values()].sort((a, b) => a.name.localeCompare(b.name, 'vi'));
  }

  async sendText(threadId: string, text: string, isGroup: boolean): Promise<string> {
    const result = await this.api.sendMessage(
      { msg: text },
      threadId,
      isGroup ? ThreadType.Group : ThreadType.User,
    );
    if (!result.message?.msgId) {
      throw new Error('Zalo không xác nhận kết quả gửi tin nhắn.');
    }
    return String(result.message.msgId);
  }

  async replyMessage(
    target: ReplyTarget, text: string, quote = true, mention = false, deadline = Infinity,
  ): Promise<ReplyReceipt> {
    if (performance.now() >= deadline) {
      throw new ReplyFailure('retryable', 'Hết thời gian chuyển kết nối gửi phản hồi.');
    }
    const cleanText = text.trim();
    if (!cleanText) {
      throw new ReplyFailure('rejected', 'Nội dung câu trả lời không được để trống.');
    }
    if (target.isGroup && quote && !canQuoteReply(target)) {
      throw new ReplyFailure('rejected', 'Tin gốc thiếu dữ liệu để gửi phản hồi có trích dẫn.');
    }
    // Use direct hot-socket native-AES fast path for group replies.
    if (target.isGroup && this.fastSender) {
      return this.fastSender.sendGroupReply(target, cleanText, quote, mention, deadline);
    }
    const threadType = target.isGroup ? ThreadType.Group : ThreadType.User;
    let payload: Parameters<API['sendMessage']>[0];
    if (quote && mention && target.isGroup) {
      const tag = '@' + (target.senderName.replace(/[\r\n\t]/g, ' ').trim().slice(0, 150) || 'Thành viên');
      payload = {
        msg: `${tag} ${cleanText}`,
        quote: target.quote,
        mentions: [{ pos: 0, len: tag.length, uid: target.senderId }],
      };
    } else if (quote) {
      payload = { msg: cleanText, quote: target.quote };
    } else {
      payload = { msg: cleanText };
    }
    const result = await this.api.sendMessage(payload, target.threadId, threadType);
    if (!result.message?.msgId) {
      throw new Error('Zalo không xác nhận kết quả gửi phản hồi.');
    }
    return { msgId: String(result.message.msgId), reusedSocket: undefined };
  }
}

export class ZcaGateway implements ZaloGateway {
  constructor(
    private readonly createZalo: (options: ConstructorParameters<typeof Zalo>[0]) => Zalo = (options) =>
      new Zalo(options),
  ) {}

  private buildZalo(controller: AbortController, getTimeoutMs: () => number): Zalo {
    return this.createZalo({
      selfListen: false,
      checkUpdate: false,
      logging: false,
      polyfill: (input, init) => {
        const signals: AbortSignal[] = [controller.signal, AbortSignal.timeout(getTimeoutMs())];
        if (init?.signal) signals.push(init.signal);
        return fetch(input, { ...init, signal: AbortSignal.any(signals) });
      },
    });
  }

  loginQr(callbacks: LoginCallbacks): LoginHandle {
    const controller = new AbortController();
    let cancelQr: (() => unknown) | undefined;
    let authenticated = false;
    let displayName = '';
    let credentials: Credentials | undefined;
    let declined = false;

    const zalo = this.buildZalo(controller, () => (authenticated ? 20_000 : 125_000));

    const result = zalo
      .loginQR({}, (event) => {
        if (event.actions) cancelQr = event.actions.abort;
        if (controller.signal.aborted) {
          event.actions?.abort();
          return;
        }
        switch (event.type) {
          case LoginQRCallbackEventType.QRCodeGenerated:
            callbacks.onQr(event.data.image);
            break;
          case LoginQRCallbackEventType.QRCodeScanned:
            displayName = event.data.display_name || '';
            callbacks.onScanned(displayName);
            break;
          case LoginQRCallbackEventType.QRCodeExpired:
            callbacks.onExpired();
            event.actions.retry();
            break;
          case LoginQRCallbackEventType.QRCodeDeclined:
            declined = true;
            event.actions.abort();
            break;
          case LoginQRCallbackEventType.GotLoginInfo:
            credentials = event.data;
            break;
        }
      })
      .then((api) => {
        authenticated = true;
        cancelQr = undefined;
        if (controller.signal.aborted) {
          try {
            api.listener.stop();
          } catch {
            // ignore
          }
          throw new Error('Đã hủy đăng nhập QR.');
        }
        if (!credentials) {
          try {
            api.listener.stop();
          } catch {
            // ignore
          }
          throw new Error('SDK chưa trả về thông tin đăng nhập để lưu phiên.');
        }
        return new ZcaLiveSession(api, displayName, credentials, () => controller.abort());
      })
      .catch((error: unknown) => {
        if (declined) {
          throw new Error('Bạn đã từ chối đăng nhập trên điện thoại.');
        }
        throw error;
      });

    return {
      result,
      cancel: () => {
        controller.abort();
        cancelQr?.();
      },
    };
  }

  restore(session: SavedSession): LoginHandle {
    const controller = new AbortController();
    const zalo = this.buildZalo(controller, () => 20_000);

    const result = zalo.login(session.credentials).then((api) => {
      if (controller.signal.aborted) {
        try {
          api.listener.stop();
        } catch {
          // ignore
        }
        throw new Error('Đã hủy khôi phục phiên.');
      }
      return new ZcaLiveSession(api, session.displayName, session.credentials, () => controller.abort());
    });

    return {
      result,
      cancel: () => {
        controller.abort();
      },
    };
  }
}
