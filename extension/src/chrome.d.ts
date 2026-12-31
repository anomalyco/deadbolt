declare namespace chrome {
  namespace runtime {
    const id: string | undefined;
    const lastError: { message?: string } | undefined;
    interface MessageSender {
      id?: string;
      tab?: tabs.Tab;
      frameId?: number;
      url?: string;
      origin?: string;
    }
    function getURL(path: string): string;
    function sendMessage<T = unknown>(message: unknown): Promise<T>;
    namespace onMessage {
      function addListener(
        cb: (
          message: unknown,
          sender: MessageSender,
          sendResponse: (response?: unknown) => void,
        ) => boolean | void,
      ): void;
    }
  }
  namespace storage {
    interface StorageArea {
      get(keys?: string | string[] | null): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string | string[]): Promise<void>;
    }
    const local: StorageArea;
  }
  namespace alarms {
    interface Alarm {
      name: string;
      scheduledTime: number;
    }
    interface AlarmCreateInfo {
      delayInMinutes?: number;
      periodInMinutes?: number;
      when?: number;
    }
    function create(name: string, info: AlarmCreateInfo): void;
    function clear(name: string): Promise<boolean>;
    namespace onAlarm {
      function addListener(cb: (alarm: Alarm) => void): void;
    }
  }
  namespace tabs {
    interface Tab {
      id?: number;
      url?: string;
    }
    interface QueryInfo {
      active?: boolean;
      currentWindow?: boolean;
    }
    function query(info: QueryInfo): Promise<Tab[]>;
    function sendMessage<T = unknown>(tabId: number, message: unknown, options?: { frameId?: number }): Promise<T>;
  }
  namespace scripting {
    interface ScriptInjection {
      target: { tabId: number; frameIds?: number[] };
      files: string[];
    }
    function executeScript(injection: ScriptInjection): Promise<unknown[]>;
  }
}
