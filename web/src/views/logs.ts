import { h, icon } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { LogLine, Logs } from '../types.js';

/** How many lines the panel keeps on screen - the "最新 1000 条" of its label. */
const MAX_LINES = 1000;

/** 代理日志: newest line first, the last 1000, paused while the reader is busy
 * with it (text selected, or scrolled away from the newest line). */
export class LogsView {
  readonly el: HTMLElement;
  private readonly body: HTMLElement;
  private readonly empty: HTMLElement;
  private readonly badge: HTMLButtonElement;
  private readonly pending: LogLine[] = [];
  private lastSeq = 0;
  private paused = false;
  private loaded = false;

  constructor(private readonly host: Host) {
    this.body = h('div', { class: 'log-body', attrs: { tabindex: '0' } });
    this.empty = h('div', { class: 'log-empty', text: '(空)' });
    this.badge = h('button', {
      class: 'log-paused',
      attrs: { type: 'button' },
      on: { click: () => this.resume() },
    });
    this.badge.hidden = true;
    const clear = h(
      'button',
      {
        class: 'btn btn-ghost btn-sm',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.clear();
          },
        },
      },
      icon(ICONS.trash, 'btn-icon'),
      '清空',
    );
    this.el = h(
      'div',
      { class: 'log' },
      h(
        'div',
        { class: 'log-head' },
        h('span', { class: 'log-title', text: '代理日志（最新 1000 条）' }),
        clear,
      ),
      h('div', { class: 'log-panel' }, this.body, this.empty, this.badge),
    );

    this.body.addEventListener('scroll', () => this.syncPaused());
    document.addEventListener('selectionchange', () => this.syncPaused());
  }

  /** The newest sequence this view has, for the next `?since=`. */
  get seq(): number {
    return this.lastSeq;
  }

  apply(logs: Logs): void {
    this.lastSeq = logs.seq;
    if (logs.reset || !this.loaded) {
      this.loaded = true;
      this.pending.length = 0;
      this.body.replaceChildren(...logs.lines.slice().reverse().map((line) => this.line(line)));
      this.body.scrollTop = 0;
      this.syncEmpty();
      this.syncPaused();
      return;
    }
    if (!logs.lines.length) return;
    this.pending.push(...logs.lines);
    this.flush();
  }

  private async clear(): Promise<void> {
    try {
      this.apply(await this.host.api.clearLogs());
    } catch (error) {
      this.host.fail(error);
    }
  }

  private flush(): void {
    if (this.paused) {
      this.syncBadge();
      return;
    }
    const lines = this.pending.splice(0);
    if (lines.length) {
      const first = this.body.firstChild;
      for (const line of lines) this.body.insertBefore(this.line(line), first);
      while (this.body.childElementCount > MAX_LINES) this.body.lastElementChild?.remove();
      this.body.scrollTop = 0;
    }
    this.syncEmpty();
    this.syncBadge();
  }

  private syncPaused(): void {
    const selection = window.getSelection();
    const selected =
      selection !== null && !selection.isCollapsed && this.body.contains(selection.anchorNode);
    const paused = selected || this.body.scrollTop > 0;
    if (paused === this.paused) return;
    this.paused = paused;
    if (paused) this.syncBadge();
    else this.flush();
  }

  private resume(): void {
    const selection = window.getSelection();
    if (selection !== null) selection.removeAllRanges();
    this.body.scrollTop = 0;
    this.paused = false;
    this.flush();
  }

  private syncEmpty(): void {
    this.empty.hidden = this.body.childElementCount > 0;
  }

  private syncBadge(): void {
    const count = this.pending.length;
    this.badge.hidden = count === 0;
    this.badge.textContent = `已暂停更新 · ${count} 条新日志，点击继续`;
  }

  private line(line: LogLine): HTMLElement {
    const el = h('div', { class: 'log-line', text: line.text });
    if (line.text.includes('[ERROR]') || line.text.includes('错误')) el.classList.add('is-error');
    return el;
  }
}
