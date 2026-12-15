import { h, icon, setBusy } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { ProxyDialogData, ProxySettings, Status } from '../types.js';
import { Switch } from '../widgets.js';

interface Modal {
  close(): void;
}

function trapFocus(ev: KeyboardEvent, root: HTMLElement): void {
  const candidates = root.querySelectorAll<HTMLElement>(
    'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
  );
  const visible = [...candidates].filter((el) => el.offsetParent !== null);
  if (!visible.length) return;
  const first = visible[0];
  const last = visible[visible.length - 1];
  const active = document.activeElement;
  if (ev.shiftKey && (active === first || !root.contains(active))) {
    ev.preventDefault();
    last.focus();
  } else if (!ev.shiftKey && active === last) {
    ev.preventDefault();
    first.focus();
  }
}

function openModal(title: string, body: HTMLElement, foot: HTMLElement | null): Modal {
  const closeButton = h(
    'button',
    { class: 'icon-btn', attrs: { type: 'button', 'aria-label': '关闭' } },
    icon(ICONS.x),
  );
  const dialog = h(
    'div',
    { class: 'modal', attrs: { role: 'dialog', 'aria-modal': 'true', 'aria-label': title } },
    h('div', { class: 'modal-head' }, h('h2', { class: 'modal-title', text: title }), closeButton),
    body,
    foot,
  );
  const backdrop = h('div', { class: 'modal-backdrop' }, dialog);
  const onKey = (ev: KeyboardEvent): void => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      close();
    } else if (ev.key === 'Tab') {
      trapFocus(ev, dialog);
    }
  };
  const close = (): void => {
    document.removeEventListener('keydown', onKey, true);
    backdrop.remove();
  };
  closeButton.addEventListener('click', close);
  backdrop.addEventListener('mousedown', (ev) => {
    if (ev.target === backdrop) close();
  });
  document.addEventListener('keydown', onKey, true);
  document.body.append(backdrop);
  dialog.querySelector<HTMLElement>('select, input, button:not(.icon-btn)')?.focus();
  return { close };
}

function textInput(value: string, attrs: Record<string, string> = {}): HTMLInputElement {
  const input = h('input', { class: 'input', attrs: { type: 'text', ...attrs } });
  input.value = value;
  return input;
}

function select(options: string[], selected: number): HTMLSelectElement {
  const el = h('select', { class: 'input' });
  el.replaceChildren(
    ...options.map((option, index) => h('option', { text: option, attrs: { value: String(index) } })),
  );
  el.value = String(selected);
  return el;
}

function datalist(id: string, options: string[]): HTMLElement {
  return h(
    'datalist',
    { attrs: { id } },
    ...options.map((option) => h('option', { attrs: { value: option } })),
  );
}

function labelled(label: string, control: HTMLElement, hint?: HTMLElement): HTMLElement {
  return h(
    'div',
    { class: 'form-row' },
    h('span', { class: 'form-label', text: label }),
    h('div', { class: 'form-control' }, control, hint ?? null),
  );
}

function switchRow(label: string, control: Switch, hint?: HTMLElement): HTMLElement {
  return h(
    'div',
    { class: 'form-row form-row-switch' },
    h('div', { class: 'form-switch-text' }, h('span', { class: 'form-label', text: label }), hint ?? null),
    control.el,
  );
}

/** 代理设置: every field of the old dialog, with the same two hints. */
export function showProxyDialog(
  host: Host,
  settings: ProxySettings,
  onSaved: (status: Status) => void,
): void {
  const data = settings.data;
  const mode = select(settings.modes, data.mode);
  const port = textInput(data.port, { maxlength: '5', inputmode: 'numeric' });
  const dns = textInput(data.dns, { list: 'wt-dns-servers' });
  const useDoh = new Switch(() => undefined);
  useDoh.set(data.useDoh);
  const doh = textInput(data.dohAddress, { list: 'wt-doh-addresses' });
  const beforeDns = new Switch(() => undefined);
  beforeDns.set(data.beforeDnsCheck);
  const httpHttps = new Switch(() => undefined);
  httpHttps.set(data.enableHttpToHttps);
  const tls = new Switch(() => undefined);
  tls.set(data.enableTlsDecryption);
  const twoLevel = new Switch(() => syncTwoLevel());
  twoLevel.set(data.twoLevelEnable);
  const twoType = select(settings.externalTypes, data.twoLevelType);
  const twoIp = textInput(data.twoLevelIp);
  const twoPort = textInput(data.twoLevelPort, { maxlength: '5', inputmode: 'numeric' });
  const twoUser = textInput(data.twoLevelUser);
  const twoPass = textInput(data.twoLevelPassword, { type: 'password' });

  const twoLevelRows = [
    labelled('类型:', twoType),
    h(
      'div',
      { class: 'form-row form-row-split' },
      labelled('地址:', twoIp),
      labelled('端口:', twoPort),
    ),
    h(
      'div',
      { class: 'form-row form-row-split' },
      labelled('用户名:', twoUser),
      labelled('密码:', twoPass),
    ),
  ];
  function syncTwoLevel(): void {
    const on = twoLevel.value;
    for (const row of twoLevelRows) {
      row.hidden = !on;
      for (const control of row.querySelectorAll<HTMLInputElement | HTMLSelectElement>(
        'input, select',
      )) {
        control.disabled = !on;
      }
    }
  }

  const ok = h(
    'button',
    { class: 'btn btn-primary', attrs: { type: 'submit' } },
    icon(ICONS.check, 'btn-icon'),
    '确定',
  );
  const cancel = h('button', { class: 'btn btn-ghost', attrs: { type: 'button' }, text: '取消' });
  const form = h(
    'form',
    { class: 'modal-body form' },
    labelled('加速模式:', mode, h('p', { class: 'hint', text: settings.dnsHint })),
    labelled('代理端口:', port),
    labelled('DNS 服务器:', dns, datalist('wt-dns-servers', settings.dnsServers)),
    switchRow('使用 DNS-over-HTTPS (DoH)', useDoh),
    labelled('DoH 地址:', doh, datalist('wt-doh-addresses', settings.dohAddresses)),
    switchRow('启动前先竞速 DNS（选出响应最快的服务器，与原项目一致）', beforeDns),
    switchRow('允许 HTTP 请求转发为 HTTPS', httpHttps),
    switchRow(
      '允许本地解密 HTTPS 流量（需系统信任本程序的根证书）',
      tls,
      h('p', { class: 'hint', text: settings.tlsHint }),
    ),
    switchRow('启用二级代理（外部代理）', twoLevel),
    ...twoLevelRows,
    h('div', { class: 'modal-foot' }, cancel, ok),
  );
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const payload: ProxyDialogData = {
      mode: Number(mode.value),
      port: port.value,
      dns: dns.value,
      useDoh: useDoh.value,
      dohAddress: doh.value,
      beforeDnsCheck: beforeDns.value,
      enableHttpToHttps: httpHttps.value,
      enableTlsDecryption: tls.value,
      twoLevelEnable: twoLevel.value,
      twoLevelType: Number(twoType.value),
      twoLevelIp: twoIp.value,
      twoLevelPort: twoPort.value,
      twoLevelUser: twoUser.value,
      twoLevelPassword: twoPass.value,
    };
    setBusy(ok, true);
    void host.api
      .saveProxySettings(payload)
      .then((status) => {
        modal.close();
        onSaved(status);
      })
      .catch((error: unknown) => {
        setBusy(ok, false);
        host.fail(error);
      });
  });

  const modal = openModal('代理设置', form, null);
  cancel.addEventListener('click', () => modal.close());
  syncTwoLevel();
}

/** 证书信息: the text `CertificateManager::info` produces, read-only. */
export async function showCertDialog(host: Host): Promise<void> {
  let info: string;
  try {
    info = (await host.api.certInfo()).info;
  } catch (error) {
    host.fail(error);
    return;
  }
  const body = h('div', { class: 'modal-body' }, h('pre', { class: 'cert-info', text: info }));
  const close = h('button', {
    class: 'btn btn-primary',
    attrs: { type: 'button' },
    text: '关闭',
  });
  const modal = openModal('证书信息', body, h('div', { class: 'modal-foot' }, close));
  close.addEventListener('click', () => modal.close());
}
