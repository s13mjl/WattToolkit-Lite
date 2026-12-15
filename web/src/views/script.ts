import { h } from '../dom.js';
import type { Host } from '../host.js';
import type { Settings } from '../types.js';
import { Switch } from '../widgets.js';

/** 加速脚本: the switch and its description. The switch shares its field with
 * the settings page and has no save button of its own, so it is written the
 * moment it is flipped. */
export class ScriptView {
  readonly el: HTMLElement;
  private readonly toggle: Switch;
  private readonly desc: HTMLElement;

  constructor(private readonly host: Host) {
    this.toggle = new Switch((on) => {
      void this.change(on);
    });
    this.desc = h('p', { class: 'hint' });
    this.el = h(
      'div',
      { class: 'card script' },
      h(
        'div',
        { class: 'field' },
        h(
          'div',
          { class: 'field-text' },
          h('span', { class: 'field-label', text: '启用加速脚本' }),
        ),
        this.toggle.el,
      ),
      this.desc,
    );
  }

  apply(settings: Settings): void {
    this.toggle.set(settings.accel.isEnableScript);
    this.desc.textContent = settings.scriptDesc;
  }

  private async change(on: boolean): Promise<void> {
    try {
      this.host.applySettings(await this.host.api.setAccel('isEnableScript', on));
    } catch (error) {
      this.toggle.set(!on);
      this.host.fail(error);
    }
  }
}
