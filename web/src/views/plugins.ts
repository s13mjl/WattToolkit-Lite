import { h, icon, setBusy } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { PluginNode, Plugins } from '../types.js';

/** 插件: the installed plugins on the left, the selected plugin's metadata and
 * declared entries on the right. Read-only: enabling entries stays in the
 * acceleration tree, and 「重新加载」 re-scans the plugins directory. */
export class PluginsView {
  readonly el: HTMLElement;
  private readonly count: HTMLElement;
  private readonly reloadButton: HTMLButtonElement;
  private readonly list: HTMLElement;
  private readonly detail: HTMLElement;
  private data: Plugins = { dir: '', plugins: [] };
  private selectedId: string | null = null;

  constructor(private readonly host: Host) {
    this.count = h('span', { class: 'chip', text: '0 个插件' });
    this.reloadButton = h(
      'button',
      {
        class: 'btn btn-outline',
        attrs: { type: 'button' },
        on: {
          click: () => {
            void this.reload();
          },
        },
      },
      icon(ICONS.refresh, 'btn-icon'),
      '重新加载',
    );
    this.list = h('div', {
      class: 'plugin-list',
      attrs: { role: 'listbox', 'aria-label': '已安装插件' },
    });
    this.detail = h('div', { class: 'plugin-main' });
    this.el = h(
      'div',
      { class: 'plugins' },
      h(
        'div',
        { class: 'plugins-head' },
        h(
          'div',
          { class: 'plugins-head-text' },
          h('span', { class: 'page-title', text: '插件' }),
          this.count,
        ),
        this.reloadButton,
      ),
      h(
        'div',
        { class: 'plugins-body' },
        h('div', { class: 'card plugin-side' }, this.list),
        this.detail,
      ),
    );
    this.render();
  }

  /** Load the list again, e.g. when the page is opened. */
  async refresh(): Promise<void> {
    try {
      this.apply(await this.host.api.plugins());
    } catch (error) {
      this.host.fail(error);
    }
  }

  private async reload(): Promise<void> {
    setBusy(this.reloadButton, true);
    try {
      const result = await this.host.api.reloadPlugins();
      this.apply({ dir: result.dir, plugins: result.plugins });
      this.host.applyStatus(result.status);
      try {
        this.host.applyTree(await this.host.api.tree());
      } catch (error) {
        this.host.fail(error);
      }
    } catch (error) {
      this.host.fail(error);
    } finally {
      setBusy(this.reloadButton, false);
    }
  }

  private apply(data: Plugins): void {
    this.data = data;
    if (this.selectedId && !data.plugins.some((plugin) => plugin.id === this.selectedId)) {
      this.selectedId = null;
    }
    if (!this.selectedId && data.plugins.length) this.selectedId = data.plugins[0].id;
    this.count.textContent = `${data.plugins.length} 个插件`;
    this.render();
  }

  private render(): void {
    this.renderList();
    this.renderDetail();
  }

  private renderList(): void {
    const items = this.data.plugins.map((plugin) => {
      const selected = plugin.id === this.selectedId;
      return h(
        'button',
        {
          class: selected ? 'plugin-item is-active' : 'plugin-item',
          attrs: { type: 'button', role: 'option', 'aria-selected': String(selected) },
          on: {
            click: () => {
              this.selectedId = plugin.id;
              this.render();
            },
          },
        },
        h('span', { class: 'plugin-item-name', text: plugin.name }),
        h('span', {
          class: 'plugin-item-meta',
          text: plugin.version ? `版本 ${plugin.version}` : plugin.id,
        }),
      );
    });
    this.list.replaceChildren(
      ...(items.length ? items : [h('div', { class: 'empty', text: '未安装插件' })]),
    );
  }

  private renderDetail(): void {
    const plugin = this.data.plugins.find((item) => item.id === this.selectedId);
    if (!plugin) {
      this.detail.replaceChildren(this.emptyDetail());
      return;
    }
    const rows: [string, HTMLElement][] = [];
    if (plugin.author) {
      rows.push(['作者', h('span', { class: 'plugin-value', text: plugin.author })]);
    }
    if (plugin.homepage) {
      rows.push([
        '主页',
        h('a', {
          class: 'link plugin-value',
          text: plugin.homepage,
          attrs: { href: plugin.homepage, target: '_blank', rel: 'noreferrer noopener' },
        }),
      ]);
    }
    rows.push(['插件 ID', h('span', { class: 'plugin-value', text: plugin.id })]);
    rows.push(['文件', h('span', { class: 'plugin-value', text: plugin.source })]);
    rows.push([
      '统计',
      h('span', {
        class: 'plugin-value',
        text: `${plugin.groupCount} 个分组 · ${plugin.ruleCount} 条规则 · ${plugin.domainCount} 个域名`,
      }),
    ]);
    const meta = h(
      'div',
      { class: 'card plugin-meta' },
      h(
        'div',
        { class: 'plugin-meta-head' },
        h('span', { class: 'plugin-name', text: plugin.name }),
        plugin.version ? h('span', { class: 'chip', text: `版本 ${plugin.version}` }) : null,
      ),
      plugin.description ? h('p', { class: 'plugin-desc', text: plugin.description }) : null,
      h(
        'dl',
        { class: 'plugin-rows' },
        ...rows.flatMap(([label, value]) => [h('dt', { text: label }), h('dd', {}, value)]),
      ),
    );
    const groups = plugin.groups.map((group) =>
      h(
        'div',
        { class: 'card plugin-group' },
        h('div', { class: 'plugin-group-title', text: `分组：${group.name}` }),
        ...group.items.map((node) => this.node(node)),
      ),
    );
    this.detail.replaceChildren(meta, ...groups);
  }

  private emptyDetail(): HTMLElement {
    return h(
      'div',
      { class: 'card plugin-empty' },
      h('div', { class: 'plugin-empty-title', text: '未安装插件' }),
      h('p', {
        class: 'hint',
        text: '将插件文件（plugin.json 或包含 plugin.json 的目录）放入以下目录，然后点击右上角「重新加载」：',
      }),
      h('pre', { class: 'plugin-path', text: this.data.dir }),
      h('p', { class: 'hint', text: '插件格式与示例见 docs/plugin-development.md。' }),
    );
  }

  private node(node: PluginNode): HTMLElement {
    const head = h(
      'div',
      { class: 'plugin-node-row' },
      h('span', { class: 'plugin-node-name', text: node.name }),
      node.kind === 'leaf'
        ? h('span', {
            class: node.checked ? 'plugin-state is-on' : 'plugin-state',
            text: node.checked ? '默认启用' : '默认停用',
          })
        : h('span', { class: 'plugin-node-kind', text: `容器 · ${node.items.length} 项` }),
    );
    const parts: HTMLElement[] = [head];
    const config = this.config(node);
    if (config) parts.push(config);
    if (node.items.length) {
      parts.push(
        h(
          'div',
          { class: 'plugin-children' },
          ...node.items.map((child) => this.node(child)),
        ),
      );
    }
    return h('div', { class: 'plugin-node' }, ...parts);
  }

  private config(node: PluginNode): HTMLElement | null {
    const hasConfig =
      node.domains.length > 0 ||
      node.listenDomains.length > 0 ||
      node.forward !== null ||
      node.ipAddress.length > 0 ||
      node.sni !== null ||
      node.userAgent !== null ||
      node.ignoreCert;
    if (!hasConfig) return null;
    const rows: [string, HTMLElement][] = [];
    const codeList = (values: string[]): HTMLElement =>
      h(
        'span',
        { class: 'plugin-chips' },
        ...values.map((value) => h('code', { text: value })),
      );
    const text = (value: string): HTMLElement =>
      h('span', { class: 'plugin-value', text: value });
    if (node.domains.length) rows.push(['匹配域名', codeList(node.domains)]);
    if (node.listenDomains.length) rows.push(['监听域名', codeList(node.listenDomains)]);
    if (node.forward) rows.push(['转发目标', text(node.forward)]);
    if (node.ipAddress.length) rows.push(['额外 IP', codeList(node.ipAddress)]);
    rows.push([
      '代理类型',
      text(node.proxyType === 'redirect' ? '重定向（Redirect）' : '本地（Normal）'),
    ]);
    if (node.proxyType === 'redirect' || node.port !== 443) {
      rows.push(['端口', text(String(node.port))]);
    }
    if (node.sni) rows.push(['SNI', text(node.sni)]);
    if (node.userAgent) rows.push(['User-Agent', text(node.userAgent)]);
    if (node.ignoreCert) rows.push(['忽略证书校验', text('是')]);
    return h(
      'dl',
      { class: 'plugin-kv' },
      ...rows.flatMap(([label, value]) => [h('dt', { text: label }), h('dd', {}, value)]),
    );
  }
}
