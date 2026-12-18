import { Api, ApiError } from './api.js';
import { h, icon } from './dom.js';
import type { Host } from './host.js';
import { ICONS } from './icons.js';
import { applyTheme, effectiveTheme, toggleTheme } from './theme.js';
import { Toasts } from './toast.js';
import type { Settings, Status, Tree } from './types.js';
import { AcceleratorView, type AccTab } from './views/accelerator.js';
import { showCertDialog, showProxyDialog } from './views/dialogs.js';
import { PluginsView } from './views/plugins.js';
import { SettingsView } from './views/settings.js';

type MainTab = 'accelerator' | 'plugins' | 'settings';

const POLL_MS = 1000;
const ACC_TABS: AccTab[] = ['platform', 'services', 'script', 'logs', 'traffic', 'nettest'];

function stored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function remember(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    // A browser that refuses storage just loses the choice on the next page.
  }
}

function notice(): HTMLElement {
  return h(
    'div',
    { class: 'notice' },
    h(
      'div',
      { class: 'notice-card' },
      icon(ICONS.alert, 'notice-icon'),
      h('h1', { text: '无法打开界面' }),
      h('p', {
        text: '请从系统托盘中的 WattToolkit-Lite 图标打开界面：双击图标，或右键选择“打开界面”。',
      }),
    ),
  );
}

/** The page: sidebar, the two main tabs, the dialogs and the once-a-second
 * poll that keeps everything in step with the running program. */
class Page implements Host {
  readonly api: Api;
  private readonly toasts: Toasts;
  private readonly accelerator: AcceleratorView;
  private readonly pluginsView: PluginsView;
  private readonly settingsView: SettingsView;
  private readonly banner: HTMLElement;
  private readonly version: HTMLElement;
  private readonly themeIcon: HTMLElement;
  private readonly themeLabel: HTMLElement;
  private readonly nav = new Map<MainTab, HTMLButtonElement>();
  private mainTab: MainTab;
  private treeRev = -1;
  private logsLoaded = false;
  private polling = false;
  private stopped = false;

  constructor(
    private readonly root: HTMLElement,
    token: string,
  ) {
    this.api = new Api(token);
    const savedMain = stored('wtlite-main-tab');
    this.mainTab =
      savedMain === 'settings' || savedMain === 'plugins' ? savedMain : 'accelerator';
    const accTab = stored('wtlite-acc-tab');
    this.accelerator = new AcceleratorView(
      this,
      ACC_TABS.find((tab) => tab === accTab) ?? 'platform',
      (tab) => {
        remember('wtlite-acc-tab', tab);
        void this.poll();
      },
    );
    this.pluginsView = new PluginsView(this);
    this.settingsView = new SettingsView(this);

    const logo = h('img', {
      class: 'brand-icon',
      attrs: { src: '/icon.png', alt: '' },
      on: {
        error: () => {
          logo.hidden = true;
        },
      },
    });
    this.version = h('div', { class: 'brand-version' });
    this.themeIcon = icon(ICONS.moon, 'nav-icon');
    this.themeLabel = h('span', { text: '深色主题' });

    const nav = h('nav', { class: 'nav' });
    const items: [MainTab, string, string][] = [
      ['accelerator', '网络加速', ICONS.zap],
      ['plugins', '插件', ICONS.package],
      ['settings', '设置', ICONS.settings],
    ];
    for (const [tab, label, svg] of items) {
      const button = h(
        'button',
        {
          class: 'nav-item',
          attrs: { type: 'button' },
          on: {
            click: () => {
              this.showMain(tab);
            },
          },
        },
        icon(svg, 'nav-icon'),
        label,
      );
      this.nav.set(tab, button);
      nav.append(button);
    }

    const themeButton = h(
      'button',
      {
        class: 'nav-item',
        attrs: { type: 'button' },
        on: {
          click: () => {
            toggleTheme();
            this.syncTheme();
          },
        },
      },
      this.themeIcon,
      this.themeLabel,
    );

    this.banner = h('div', { class: 'banner', text: '与程序的连接已断开，正在重试…' });
    this.banner.hidden = true;

    root.replaceChildren(
      h(
        'div',
        { class: 'layout' },
        h(
          'aside',
          { class: 'sidebar' },
          h(
            'div',
            { class: 'brand' },
            logo,
            h(
              'div',
              { class: 'brand-text' },
              h('div', { class: 'brand-name', text: 'WattToolkit-Lite' }),
              this.version,
            ),
          ),
          nav,
          h('div', { class: 'sidebar-foot' }, themeButton),
        ),
        h(
          'main',
          { class: 'main' },
          this.banner,
          this.accelerator.el,
          this.pluginsView.el,
          this.settingsView.el,
        ),
      ),
    );
    root.classList.remove('app-loading');
    this.toasts = new Toasts(document.body);
    this.syncTheme();
    this.showMain(this.mainTab);
  }

  async start(): Promise<void> {
    await this.poll();
    await this.loadSettings();
    window.setInterval(() => {
      void this.poll();
    }, POLL_MS);
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) void this.poll();
    });
  }

  toast(id: number, text: string): void {
    this.toasts.show(id, text);
  }

  fail(error: unknown): void {
    if (error instanceof ApiError && error.status === 401) {
      this.showNotice();
      return;
    }
    if (error instanceof ApiError && error.status === 0) {
      this.setConnected(false);
      return;
    }
    this.toasts.local(error instanceof Error ? error.message : String(error));
  }

  applyStatus(status: Status): void {
    this.accelerator.applyStatus(status);
    this.version.textContent = `版本 ${status.version}`;
    if (status.toast) this.toasts.show(status.toast.id, status.toast.text);
  }

  applyTree(tree: Tree): void {
    this.treeRev = tree.rev;
    this.accelerator.applyTree(tree);
  }

  applySettings(settings: Settings): void {
    this.settingsView.apply(settings);
    this.accelerator.applySettings(settings);
  }

  openProxyDialog(): void {
    void this.api
      .proxySettings()
      .then((settings) =>
        showProxyDialog(this, settings, (status) => {
          this.applyStatus(status);
        }),
      )
      .catch((error: unknown) => {
        this.fail(error);
      });
  }

  openCertDialog(): void {
    void showCertDialog(this);
  }

  private showMain(tab: MainTab): void {
    this.mainTab = tab;
    remember('wtlite-main-tab', tab);
    this.accelerator.el.hidden = tab !== 'accelerator';
    this.pluginsView.el.hidden = tab !== 'plugins';
    this.settingsView.el.hidden = tab !== 'settings';
    for (const [id, button] of this.nav) {
      const active = id === tab;
      button.classList.toggle('is-active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    if (tab === 'settings') void this.loadSettings();
    else if (tab === 'plugins') {
      void this.pluginsView.refresh();
      void this.poll();
    } else void this.poll();
  }

  private syncTheme(): void {
    const dark = effectiveTheme() === 'dark';
    this.themeIcon.innerHTML = dark ? ICONS.sun : ICONS.moon;
    this.themeLabel.textContent = dark ? '浅色主题' : '深色主题';
  }

  private setConnected(connected: boolean): void {
    this.banner.hidden = connected;
  }

  private showNotice(): void {
    this.stopped = true;
    this.root.replaceChildren(notice());
  }

  private async poll(): Promise<void> {
    if (this.polling || this.stopped) return;
    this.polling = true;
    try {
      const status = await this.api.status();
      this.setConnected(true);
      this.applyStatus(status);
      const jobs: Promise<void>[] = [];
      if (status.treeRev !== this.treeRev) jobs.push(this.loadTree());
      if (!this.logsLoaded || status.logSeq !== this.accelerator.logs.seq) {
        jobs.push(this.loadLogs());
      }
      const onAccelerator = this.mainTab === 'accelerator';
      if (onAccelerator && this.accelerator.tab === 'traffic') jobs.push(this.loadTraffic());
      if (onAccelerator && (this.accelerator.tab === 'nettest' || status.testing)) {
        jobs.push(this.loadNetTest());
      }
      await Promise.all(jobs);
    } catch (error) {
      this.fail(error);
    } finally {
      this.polling = false;
    }
  }

  private async loadTree(): Promise<void> {
    this.applyTree(await this.api.tree());
  }

  private async loadLogs(): Promise<void> {
    const logs = await this.api.logs(this.accelerator.logs.seq);
    this.logsLoaded = true;
    this.accelerator.logs.apply(logs);
  }

  private async loadTraffic(): Promise<void> {
    this.accelerator.traffic.apply(await this.api.traffic());
  }

  private async loadNetTest(): Promise<void> {
    this.accelerator.nettest.apply(await this.api.nettest());
  }

  private async loadSettings(): Promise<void> {
    try {
      this.applySettings(await this.api.settings());
    } catch (error) {
      this.fail(error);
    }
  }
}

function boot(): void {
  const root = document.getElementById('app');
  if (!root) return;
  const saved = stored('wtlite-theme');
  applyTheme(saved === 'light' || saved === 'dark' ? saved : null);
  const token = window.location.hash.replace(/^#/, '');
  if (!token) {
    root.classList.remove('app-loading');
    root.replaceChildren(notice());
    return;
  }
  const page = new Page(root, token);
  void page.start();
}

boot();
