import { h } from './dom.js';

/** Bottom-centre transient messages, the browser twin of the old toast window:
 * a dark card with a coloured accent bar, gone after three seconds. The colour
 * is chosen from the text, exactly like the native one - 失败/错误 red, 停止
 * orange, anything else green. */
export class Toasts {
  private readonly host: HTMLElement;
  private lastId = 0;

  constructor(parent: HTMLElement) {
    this.host = h('div', {
      class: 'toast-host',
      attrs: { role: 'status', 'aria-live': 'polite' },
    });
    parent.append(this.host);
  }

  /** Show the message the program reported, once per id. */
  show(id: number, text: string): void {
    if (id <= this.lastId) return;
    this.lastId = id;
    this.push(text);
  }

  /** A message from the page itself (a request that failed, say). */
  local(text: string): void {
    this.push(text);
  }

  private push(text: string): void {
    const kind = text.includes('失败') || text.includes('错误') ? 'error' : text.includes('停止') ? 'warn' : 'ok';
    const el = h(
      'div',
      { class: `toast toast-${kind}` },
      h('span', { class: 'toast-bar' }),
      h('span', { class: 'toast-text', text }),
    );
    this.host.append(el);
    window.setTimeout(() => {
      el.classList.add('is-leaving');
      window.setTimeout(() => el.remove(), 240);
    }, 3000);
  }
}
