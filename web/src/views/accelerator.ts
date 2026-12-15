import { h, icon } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { Settings, Status, Tree } from '../types.js';
import { LogsView } from './logs.js';
import { NetTestView } from './nettest.js';
import { ControlPanel } from './panel.js';
import { ScriptView } from './script.js';
import { TrafficView } from './traffic.js';
import { PlatformTree, ServicesTree } from './tree.js';

export type AccTab = 'platform' | 'services' | 'script' | 'logs' | 'traffic' | 'nettest';

const TABS: { id: AccTab; label: string; icon: string }[] = [
  { id: 'platform', label: '平台加速', icon: ICONS.layers },
  { id: 'services', label: '服务', icon: ICONS.grid },
  { id: 'script', label: '加速脚本', icon: ICONS.code },
  { id: 'logs', label: '代理日志', icon: ICONS.terminal },
  { id: 'traffic', label: '流量统计', icon: ICONS.activity },
  { id: 'nettest', label: '网络检测', icon: ICONS.wifi },
];

/** 网络加速: the six sub-pages on the left and the control panel on the right. */
export class AcceleratorView {
  readonly el: HTMLElement;
  readonly panel: ControlPanel;
  readonly logs: LogsView;
  readonly nettest: NetTestView;
  readonly traffic: TrafficView;
  private readonly platform: PlatformTree;
  private readonly services: ServicesTree;
  private readonly script: ScriptView;
  private readonly pages = new Map<AccTab, HTMLElement>();
  private readonly buttons = new Map<AccTab, HTMLButtonElement>();
  private readonly counts: HTMLElement[] = [];
  private current: AccTab;

  constructor(
    host: Host,
    initial: AccTab,
    onTabChange: (tab: AccTab) => void,
  ) {
    this.current = initial;
    this.panel = new ControlPanel(host);
    this.platform = new PlatformTree(host);
    this.services = new ServicesTree(host);
    this.script = new ScriptView(host);
    this.logs = new LogsView(host);
    this.traffic = new TrafficView();
    this.nettest = new NetTestView(host);

    const treePage = (title: string, tree: HTMLElement): HTMLElement => {
      const count = h('span', { class: 'chip', text: '已启用 0 项' });
      this.counts.push(count);
      return h(
        'div',
        { class: 'tree-page' },
        h('div', { class: 'page-head' }, h('span', { class: 'page-title', text: title }), count),
        tree,
      );
    };
    this.pages.set('platform', treePage('平台加速', this.platform.el));
    this.pages.set('services', treePage('服务', this.services.el));
    this.pages.set('script', this.script.el);
    this.pages.set('logs', this.logs.el);
    this.pages.set('traffic', this.traffic.el);
    this.pages.set('nettest', this.nettest.el);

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
              onTabChange(tab.id);
            },
          },
        },
        icon(tab.icon, 'tab-icon'),
        tab.label,
      );
      this.buttons.set(tab.id, button);
      bar.append(button);
    }

    const content = h('div', { class: 'acc-content' });
    for (const page of this.pages.values()) content.append(page);

    this.el = h(
      'div',
      { class: 'acc' },
      h('div', { class: 'acc-main' }, bar, content),
      this.panel.el,
    );
    this.show(initial);
  }

  get tab(): AccTab {
    return this.current;
  }

  show(tab: AccTab): void {
    this.current = tab;
    for (const [id, page] of this.pages) page.hidden = id !== tab;
    for (const [id, button] of this.buttons) {
      const selected = id === tab;
      button.classList.toggle('is-active', selected);
      button.setAttribute('aria-selected', String(selected));
    }
  }

  applyStatus(status: Status): void {
    this.panel.update(status);
  }

  applyTree(tree: Tree): void {
    this.platform.render(tree);
    this.services.render(tree);
    for (const count of this.counts) count.textContent = `已启用 ${tree.enabled} 项`;
  }

  applySettings(settings: Settings): void {
    this.script.apply(settings);
  }
}
