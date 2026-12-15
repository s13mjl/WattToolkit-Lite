import { h, icon } from './dom.js';
import { ICONS } from './icons.js';

/** A three-state check box: the tree needs "some of the leaves below are on",
 * which a native input cannot show. */
export class CheckBox {
  readonly el: HTMLButtonElement;
  private checked = false;
  private partial = false;

  constructor(onToggle: () => void) {
    this.el = h('button', {
      class: 'cb',
      attrs: { type: 'button', role: 'checkbox', 'aria-checked': 'false' },
      on: { click: onToggle },
    });
    this.set(false, false);
  }

  set(checked: boolean, partial: boolean): void {
    if (checked === this.checked && partial === this.partial) return;
    this.checked = checked;
    this.partial = partial;
    this.el.setAttribute('aria-checked', partial ? 'mixed' : String(checked));
    this.el.classList.toggle('is-checked', checked);
    this.el.classList.toggle('is-partial', partial && !checked);
    this.el.replaceChildren(icon(partial && !checked ? ICONS.minus : ICONS.check, 'cb-mark'));
  }
}

/** An on/off switch, the settings pages' check box. */
export class Switch {
  readonly el: HTMLButtonElement;
  private checked = false;

  constructor(onChange: (on: boolean) => void) {
    this.el = h(
      'button',
      {
        class: 'switch',
        attrs: { type: 'button', role: 'switch', 'aria-checked': 'false' },
        on: {
          click: () => {
            const next = !this.checked;
            this.set(next);
            onChange(next);
          },
        },
      },
      h('span', { class: 'switch-thumb' }),
    );
  }

  set(on: boolean): void {
    if (on === this.checked) return;
    this.checked = on;
    this.el.setAttribute('aria-checked', String(on));
    this.el.classList.toggle('is-on', on);
  }

  get value(): boolean {
    return this.checked;
  }
}

/** Label + control on one row, the shape every settings row has. */
export function fieldRow(label: string, control: HTMLElement, hint?: string): HTMLElement {
  return h(
    'div',
    { class: 'field' },
    h('div', { class: 'field-text' }, h('span', { class: 'field-label', text: label }), hint ? h('span', { class: 'field-hint', text: hint }) : null),
    control,
  );
}
