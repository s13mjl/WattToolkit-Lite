/** The loopback API of the running program (`crates/ui/src/web/api.rs`). Every
 * call carries the per-run token that the tray hands to the browser in the URL
 * fragment, so a page that merely guessed the port gets nothing. */

import type {
  About,
  AccelField,
  CertInfo,
  GeneralField,
  Logs,
  NetTest,
  NodeKind,
  OpenTarget,
  Plugins,
  PluginsReloaded,
  ProxyDialogData,
  ProxySettings,
  Settings,
  Status,
  Traffic,
  Tree,
} from './types.js';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export class Api {
  constructor(private readonly token: string) {}

  private async request<R>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<R> {
    const headers: Record<string, string> = { 'X-Wtlite-Token': this.token };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let response: Response;
    try {
      response = await fetch(path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: 'no-store',
      });
    } catch {
      throw new ApiError(0, '与程序的连接已断开');
    }
    if (!response.ok) {
      const text = await response.text().catch(() => '');
      throw new ApiError(response.status, text.trim() || response.statusText);
    }
    return (await response.json()) as R;
  }

  private get<R>(path: string): Promise<R> {
    return this.request<R>('GET', path);
  }

  private post<R>(path: string, body: unknown = {}): Promise<R> {
    return this.request<R>('POST', path, body);
  }

  status(): Promise<Status> {
    return this.get<Status>('/api/status');
  }

  tree(): Promise<Tree> {
    return this.get<Tree>('/api/tree');
  }

  logs(since: number): Promise<Logs> {
    return this.get<Logs>(`/api/logs?since=${since}`);
  }

  clearLogs(): Promise<Logs> {
    return this.post<Logs>('/api/logs/clear');
  }

  traffic(): Promise<Traffic> {
    return this.get<Traffic>('/api/traffic');
  }

  nettest(): Promise<NetTest> {
    return this.get<NetTest>('/api/nettest');
  }

  startNetTest(): Promise<NetTest> {
    return this.post<NetTest>('/api/nettest/start');
  }

  settings(): Promise<Settings> {
    return this.get<Settings>('/api/settings');
  }

  setGeneral(field: GeneralField, on: boolean): Promise<Settings> {
    return this.post<Settings>('/api/settings/general', { field, on });
  }

  saveGeneral(): Promise<Status> {
    return this.post<Status>('/api/settings/general/save');
  }

  setAccel(field: AccelField, on: boolean): Promise<Settings> {
    return this.post<Settings>('/api/settings/accel', { field, on });
  }

  saveAccel(): Promise<Status> {
    return this.post<Status>('/api/settings/accel/save');
  }

  setMode(mode: number): Promise<Status> {
    return this.post<Status>('/api/mode', { mode });
  }

  accel(action: 'start' | 'stop' | 'toggle'): Promise<Status> {
    return this.post<Status>(`/api/accel/${action}`);
  }

  setSelection(kind: NodeKind, id: string, on: boolean): Promise<Tree> {
    return this.post<Tree>('/api/selection', { kind, id, on });
  }

  proxySettings(): Promise<ProxySettings> {
    return this.get<ProxySettings>('/api/proxy-settings');
  }

  saveProxySettings(data: ProxyDialogData): Promise<Status> {
    return this.post<Status>('/api/proxy-settings', data);
  }

  certInfo(): Promise<CertInfo> {
    return this.get<CertInfo>('/api/cert/info');
  }

  cert(action: 'install' | 'remove'): Promise<Status> {
    return this.post<Status>(`/api/cert/${action}`);
  }

  resetHosts(): Promise<Status> {
    return this.post<Status>('/api/hosts/reset');
  }

  open(target: OpenTarget): Promise<{ ok: boolean }> {
    return this.post<{ ok: boolean }>(`/api/open/${target}`);
  }

  about(): Promise<About> {
    return this.get<About>('/api/about');
  }

  plugins(): Promise<Plugins> {
    return this.get<Plugins>('/api/plugins');
  }

  reloadPlugins(): Promise<PluginsReloaded> {
    return this.post<PluginsReloaded>('/api/plugins/reload');
  }
}
