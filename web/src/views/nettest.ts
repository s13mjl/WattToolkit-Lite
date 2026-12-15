import { h, icon } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { NetTest, NetTestResult } from '../types.js';

/** 网络检测: six probes, coloured green (≤ 1000 ms), orange (slower) or red
 * (failed). The hint belongs to the empty state only. */
export class NetTestView {
  readonly el: HTMLElement;
  private readonly button: HTMLButtonElement;
  private readonly label: HTMLElement;
  private readonly hint: HTMLElement;
  private readonly list: HTMLElement;

  constructor(private readonly host: Host) {
    this.label = h('span', { text: '开始检测' });
    this.button = h(
      'button',
      {
        class: 'btn btn-primary',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.start();
          },
        },
      },
      icon(ICONS.refresh, 'btn-icon'),
      this.label,
    );
    this.hint = h('div', { class: 'empty', text: '点击“开始检测”运行网络诊断。' });
    this.list = h('div', { class: 'nt-list' });
    this.el = h(
      'div',
      { class: 'nettest' },
      h('div', { class: 'nt-head' }, this.button),
      this.hint,
      this.list,
    );
  }

  apply(test: NetTest): void {
    this.button.disabled = test.testing;
    this.button.classList.toggle('is-busy', test.testing);
    this.label.textContent = test.testing ? '检测中…' : '开始检测';
    this.hint.hidden = test.results.length > 0;
    this.list.replaceChildren(...test.results.map((result) => this.row(result)));
  }

  private async start(): Promise<void> {
    this.button.disabled = true;
    try {
      this.apply(await this.host.api.startNetTest());
    } catch (error) {
      this.button.disabled = false;
      this.host.fail(error);
    }
  }

  private row(result: NetTestResult): HTMLElement {
    return h(
      'div',
      { class: `nt-row is-${result.color}` },
      h('span', { class: 'nt-dot' }),
      h('span', { class: 'nt-name', text: result.name }),
      h('span', { class: 'nt-detail', text: result.detail }),
      result.latencyMs === null
        ? null
        : h('span', { class: 'nt-latency', text: `${result.latencyMs} ms` }),
    );
  }
}
