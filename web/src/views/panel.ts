import { h, icon, setBusy } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { Status } from '../types.js';

function actionButton(
  label: string,
  iconSvg: string,
  onClick: () => void,
  className = 'btn btn-outline',
): HTMLButtonElement {
  return h(
    'button',
    {
      class: className,
      attrs: { type: 'button' },
      on: { click: onClick },
    },
    icon(iconSvg, 'btn-icon'),
    label,
  );
}

/** The right-hand control panel of 网络加速: start/stop, the mode, the proxy
 * dialog, certificates, the hosts file and the log folder. */
export class ControlPanel {
  readonly el: HTMLElement;
  private readonly statusDot: HTMLElement;
  private readonly statusText: HTMLElement;
  private readonly startButton: HTMLButtonElement;
  private readonly startIcon: HTMLElement;
  private readonly startLabel: HTMLElement;
  private readonly modeSelect: HTMLSelectElement;
  private modes: string[] = [];
  private startBusy = false;
  private startEnabled = true;
  private running = false;

  constructor(private readonly host: Host) {
    this.statusDot = h('span', { class: 'status-dot' });
    this.statusText = h('span', { class: 'status-text', text: '已停止' });
    this.startIcon = icon(ICONS.play, 'btn-icon');
    this.startLabel = h('span', { text: '启动加速' });
    this.startButton = h(
      'button',
      {
        class: 'btn btn-primary btn-lg',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.run(this.host.api.accel(this.running ? 'stop' : 'start'), true);
          },
        },
      },
      this.startIcon,
      this.startLabel,
    );
    this.modeSelect = h('select', {
      class: 'input',
      attrs: { 'aria-label': '加速模式' },
      on: {
        change: () => {
          void this.changeMode(Number(this.modeSelect.value));
        },
      },
    });

    const certInstall = actionButton('安装证书', ICONS.download, () => {
      void this.run(this.host.api.cert('install'), false, certInstall);
    });
    const certRemove = actionButton('删除证书', ICONS.trash, () => {
      void this.run(this.host.api.cert('remove'), false, certRemove);
    });
    const certView = actionButton('查看', ICONS.eye, () => this.host.openCertDialog());
    const certDir = actionButton('打开目录', ICONS.folder, () => {
      void this.open('cert-dir');
    });

    const hostsEdit = actionButton('编辑', ICONS.edit, () => {
      void this.open('hosts-edit');
    });
    const hostsReset = actionButton('重置', ICONS.refresh, () => {
      void this.run(this.host.api.resetHosts(), false, hostsReset);
    });
    const hostsOpen = actionButton('打开', ICONS.folder, () => {
      void this.open('hosts-reveal');
    });

    const logDir = actionButton(
      '打开日志目录',
      ICONS.folder,
      () => {
        void this.open('log-dir');
      },
      'btn btn-ghost btn-block',
    );

    this.el = h(
      'aside',
      { class: 'panel' },
      h(
        'section',
        { class: 'card' },
        h('h2', { class: 'card-title', text: '加速控制' }),
        h('div', { class: 'status' }, this.statusDot, this.statusText),
        this.startButton,
        h(
          'label',
          { class: 'field-inline' },
          h('span', { class: 'field-label', text: '加速模式:' }),
          this.modeSelect,
        ),
        actionButton('代理设置', ICONS.settings, () => this.host.openProxyDialog(), 'btn btn-outline btn-block'),
      ),
      h(
        'section',
        { class: 'card' },
        h('h2', { class: 'card-title', text: '证书' }),
        h('div', { class: 'btn-grid' }, certInstall, certRemove, certView, certDir),
      ),
      h(
        'section',
        { class: 'card' },
        h('h2', { class: 'card-title', text: 'Hosts' }),
        h('div', { class: 'btn-grid' }, hostsEdit, hostsReset, hostsOpen),
      ),
      logDir,
    );
  }

  update(status: Status): void {
    this.running = status.running;
    this.statusText.textContent = status.statusText;
    this.statusDot.classList.toggle('is-running', status.running);
    this.statusDot.classList.toggle('is-starting', status.starting && !status.running);

    this.startLabel.textContent = status.startLabel;
    this.startIcon.innerHTML = status.running ? ICONS.stop : ICONS.play;
    this.startButton.classList.toggle('is-stop', status.running);
    this.startEnabled = status.startEnabled;
    this.startButton.disabled = this.startBusy || !status.startEnabled;

    if (status.modes.join('\n') !== this.modes.join('\n')) {
      this.modes = status.modes;
      this.modeSelect.replaceChildren(
        ...status.modes.map((mode, index) =>
          h('option', { text: mode, attrs: { value: String(index) } }),
        ),
      );
    }
    const wanted = String(status.mode);
    if (this.modeSelect.value !== wanted && document.activeElement !== this.modeSelect) {
      this.modeSelect.value = wanted;
    }
  }

  private async changeMode(index: number): Promise<void> {
    try {
      this.host.applyStatus(await this.host.api.setMode(index));
    } catch (error) {
      this.host.fail(error);
    }
  }

  private async run(
    action: Promise<Status>,
    isStart: boolean,
    button?: HTMLButtonElement,
  ): Promise<void> {
    if (isStart) {
      this.startBusy = true;
      this.startButton.disabled = true;
    }
    if (button) setBusy(button, true);
    try {
      this.host.applyStatus(await action);
    } catch (error) {
      this.host.fail(error);
    } finally {
      if (isStart) {
        this.startBusy = false;
        this.startButton.disabled = !this.startEnabled;
      }
      if (button) setBusy(button, false);
    }
  }

  private async open(target: 'cert-dir' | 'log-dir' | 'hosts-edit' | 'hosts-reveal'): Promise<void> {
    try {
      await this.host.api.open(target);
    } catch (error) {
      this.host.fail(error);
    }
  }
}
