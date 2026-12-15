import { h, icon, setBusy } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { About, AccelField, GeneralField, Settings, Status } from '../types.js';
import { Switch, fieldRow } from '../widgets.js';

export type SettingsTab = 'general' | 'accel' | 'about';

const TABS: { id: SettingsTab; label: string; icon: string }[] = [
  { id: 'general', label: '通用', icon: ICONS.settings },
  { id: 'accel', label: '加速', icon: ICONS.zap },
  { id: 'about', label: '关于', icon: ICONS.info },
];

/** 设置: 通用 / 加速 / 关于. */
export class SettingsView {
  readonly el: HTMLElement;
  private readonly pages = new Map<SettingsTab, HTMLElement>();
  private readonly buttons = new Map<SettingsTab, HTMLButtonElement>();
  private readonly autoRun: Switch;
  private readonly minimize: Switch;
  private readonly tray: Switch;
  private readonly gpu: Switch;
  private readonly modeSelect: HTMLSelectElement;
  private readonly startupRun: Switch;
  private readonly httpToHttps: Switch;
  private readonly script: Switch;
  private readonly aboutBody: HTMLElement;
  private aboutLoaded = false;
  private modes: string[] = [];

  constructor(private readonly host: Host) {
    this.autoRun = this.generalSwitch('autoRunOnStartup');
    this.minimize = this.generalSwitch('minimizeOnStartup');
    this.tray = this.generalSwitch('trayIcon');
    this.gpu = this.generalSwitch('gpu');

    this.modeSelect = h('select', {
      class: 'input',
      attrs: { 'aria-label': '默认加速模式' },
      on: {
        change: () => {
          void this.changeMode(Number(this.modeSelect.value));
        },
      },
    });
    this.startupRun = this.accelSwitch('programStartupRunProxy');
    this.httpToHttps = this.accelSwitch('enableHttpProxyToHttps');
    this.script = this.accelSwitch('isEnableScript');

    const generalSave = h(
      'button',
      {
        class: 'btn btn-primary',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.save(() => this.host.api.saveGeneral(), generalSave);
          },
        },
      },
      icon(ICONS.save, 'btn-icon'),
      '保存',
    );
    const accelSave = h(
      'button',
      {
        class: 'btn btn-primary',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.save(() => this.host.api.saveAccel(), accelSave);
          },
        },
      },
      icon(ICONS.save, 'btn-icon'),
      '保存',
    );

    this.aboutBody = h('div', { class: 'about-body' });

    this.pages.set(
      'general',
      h(
        'div',
        { class: 'card settings-card' },
        h('h2', { class: 'card-title', text: '通用' }),
        fieldRow('开机自动启动', this.autoRun.el, '立即生效，并创建/删除开机计划任务'),
        fieldRow('启动时最小化到托盘', this.minimize.el),
        fieldRow('显示托盘图标', this.tray.el, '关闭后需重新运行程序才能打开界面'),
        fieldRow('使用 GPU 加速渲染', this.gpu.el),
        h('div', { class: 'card-foot' }, generalSave),
      ),
    );
    this.pages.set(
      'accel',
      h(
        'div',
        { class: 'card settings-card' },
        h('h2', { class: 'card-title', text: '加速' }),
        fieldRow('默认加速模式:', this.modeSelect, '切换后立即保存；加速运行中会按新模式重启'),
        fieldRow('程序启动时自动运行加速', this.startupRun.el),
        fieldRow('允许 HTTP 请求转发为 HTTPS', this.httpToHttps.el),
        fieldRow('启用加速脚本', this.script.el),
        h('div', { class: 'card-foot' }, accelSave),
      ),
    );
    this.pages.set('about', this.aboutBody);

    const bar = h('div', { class: 'tabs', attrs: { role: 'tablist' } });
    for (const tab of TABS) {
      const button = h(
        'button',
        {
          class: 'tab',
          attrs: { type: 'button', role: 'tab' },
          on: {
            click: () => {
              this.show(tab.id);
            },
          },
        },
        icon(tab.icon, 'tab-icon'),
        tab.label,
      );
      this.buttons.set(tab.id, button);
      bar.append(button);
    }

    const content = h('div', { class: 'settings-content' });
    for (const page of this.pages.values()) content.append(page);
    this.el = h('div', { class: 'settings' }, bar, content);
    this.show('general');
  }

  show(tab: SettingsTab): void {
    for (const [id, page] of this.pages) page.hidden = id !== tab;
    for (const [id, button] of this.buttons) {
      const selected = id === tab;
      button.classList.toggle('is-active', selected);
      button.setAttribute('aria-selected', String(selected));
    }
    if (tab === 'about' && !this.aboutLoaded) void this.loadAbout();
  }

  apply(settings: Settings): void {
    const general = settings.general;
    this.autoRun.set(general.autoRunOnStartup);
    this.minimize.set(general.minimizeOnStartup);
    this.tray.set(general.trayIcon);
    this.gpu.set(general.gpu);

    const accel = settings.accel;
    this.startupRun.set(accel.programStartupRunProxy);
    this.httpToHttps.set(accel.enableHttpProxyToHttps);
    this.script.set(accel.isEnableScript);
    if (settings.modes.join('\n') !== this.modes.join('\n')) {
      this.modes = settings.modes;
      this.modeSelect.replaceChildren(
        ...settings.modes.map((mode, index) =>
          h('option', { text: mode, attrs: { value: String(index) } }),
        ),
      );
    }
    const wanted = String(accel.mode);
    if (this.modeSelect.value !== wanted && document.activeElement !== this.modeSelect) {
      this.modeSelect.value = wanted;
    }
  }

  private generalSwitch(field: GeneralField): Switch {
    return new Switch((on) => {
      void this.change(this.host.api.setGeneral(field, on));
    });
  }

  private accelSwitch(field: AccelField): Switch {
    return new Switch((on) => {
      void this.change(this.host.api.setAccel(field, on));
    });
  }

  /** A switch is only a picture of the program's state: the answer decides
   * what it shows, so a setting that could not be applied (the boot task, say)
   * flips back by itself. */
  private async change(request: Promise<Settings>): Promise<void> {
    try {
      this.host.applySettings(await request);
    } catch (error) {
      this.host.fail(error);
      try {
        this.host.applySettings(await this.host.api.settings());
      } catch {
        // The next poll reports the connection, if it is still broken.
      }
    }
  }

  private async changeMode(index: number): Promise<void> {
    try {
      this.host.applyStatus(await this.host.api.setMode(index));
    } catch (error) {
      this.host.fail(error);
    }
  }

  private async save(request: () => Promise<Status>, button: HTMLButtonElement): Promise<void> {
    setBusy(button, true);
    try {
      this.host.applyStatus(await request());
    } catch (error) {
      this.host.fail(error);
    } finally {
      setBusy(button, false);
    }
  }

  private async loadAbout(): Promise<void> {
    this.aboutLoaded = true;
    try {
      this.aboutBody.replaceChildren(this.about(await this.host.api.about()));
    } catch (error) {
      this.aboutLoaded = false;
      this.host.fail(error);
    }
  }

  private about(about: About): HTMLElement {
    const image = h('img', {
      class: 'about-icon',
      attrs: { src: '/icon.png', alt: '' },
      on: {
        error: () => {
          image.hidden = true;
        },
      },
    });
    const link = (url: string): HTMLElement =>
      h('a', {
        class: 'link',
        text: url,
        attrs: { href: url, target: '_blank', rel: 'noreferrer noopener' },
      });
    return h(
      'div',
      { class: 'card about' },
      image,
      h('div', { class: 'about-name', text: about.name }),
      h('div', { class: 'about-version', text: `版本 ${about.version}` }),
      h(
        'dl',
        { class: 'about-rows' },
        h('dt', { text: '许可证:' }),
        h('dd', { text: about.license }),
        h('dt', { text: '上游项目:' }),
        h('dd', {}, link(about.upstreamUrl)),
        h('dt', { text: '二次开发:' }),
        h('dd', {}, link(about.secondaryUrl)),
      ),
      h('p', { class: 'about-desc', text: about.description }),
    );
  }
}
