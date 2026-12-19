import { h, icon } from '../dom.js';
import type { Host } from '../host.js';
import { ICONS } from '../icons.js';
import type { NodeKind, ServiceGroup, ServiceLeaf, Tree, TreeNode } from '../types.js';
import { CheckBox } from '../widgets.js';

function twisty(expanded: boolean, onClick: (() => void) | null): HTMLElement {
  if (!onClick) return h('span', { class: 'tree-twisty is-leaf' });
  return h(
    'button',
    {
      class: 'tree-twisty',
      attrs: { type: 'button', 'aria-label': expanded ? '折叠' : '展开' },
      on: { click: onClick },
    },
    icon(expanded ? ICONS.chevronDown : ICONS.chevronRight, 'tree-chevron'),
  );
}

interface Row {
  key: string;
  label: string;
  box: CheckBox;
  children: HTMLElement[];
}

/** The two acceleration trees. A row's box means "every leaf below me is on",
 * a partly enabled row shows an empty box, and ticking it switches the rest on
 * - the semantics of the old tree control, kept. Every branch starts collapsed,
 * and rows the user opened stay open across a rebuild. */
abstract class TreeView {
  readonly el: HTMLElement;
  protected readonly body: HTMLElement;
  private readonly expanded = new Set<string>();
  private readonly pending = new Set<string>();
  private last: Tree | null = null;

  protected constructor(
    protected readonly host: Host,
    private readonly emptyText: string,
  ) {
    this.body = h('div', { class: 'tree-body', attrs: { role: 'tree' } });
    this.el = h('div', { class: 'tree' }, this.body);
  }

  render(tree: Tree): void {
    this.last = tree;
    const top = this.body.scrollTop;
    const rows = this.rows(tree);
    this.body.replaceChildren(
      ...(rows.length ? rows : [h('div', { class: 'empty', text: this.emptyText })]),
    );
    this.body.scrollTop = top;
  }

  protected abstract rows(tree: Tree): HTMLElement[];

  protected row(row: Row, depth: number): HTMLElement {
    const hasChildren = row.children.length > 0;
    const expanded = this.expanded.has(row.key);
    const toggle = hasChildren
      ? () => {
          if (this.expanded.has(row.key)) this.expanded.delete(row.key);
          else this.expanded.add(row.key);
          if (this.last) this.render(this.last);
        }
      : null;
    const line = h(
      'div',
      {
        class: 'tree-row',
        attrs: { role: 'treeitem', 'aria-level': String(depth + 1) },
      },
      twisty(expanded, toggle),
      row.box.el,
      h('span', {
        class: toggle ? 'tree-label is-toggle' : 'tree-label',
        text: row.label,
        on: toggle ? { click: toggle } : {},
      }),
    );
    if (hasChildren) line.setAttribute('aria-expanded', String(expanded));
    const item = h('div', { class: 'tree-item' }, line);
    if (hasChildren && expanded) {
      item.append(h('div', { class: 'tree-children', attrs: { role: 'group' } }, ...row.children));
    }
    return item;
  }

  /** Tick or untick a row; the answer is the whole tree, so every box on
   * screen is the state the program saved. */
  protected async select(kind: NodeKind, key: string, id: string, on: boolean): Promise<void> {
    if (this.pending.has(key)) return;
    this.pending.add(key);
    try {
      this.host.applyTree(await this.host.api.setSelection(kind, id, on));
    } catch (error) {
      this.host.fail(error);
    } finally {
      this.pending.delete(key);
    }
  }
}

/** 平台加速: groups -> projects -> (projects) -> leaves. */
export class PlatformTree extends TreeView {
  constructor(host: Host) {
    super(host, '暂无加速项目');
  }

  protected rows(tree: Tree): HTMLElement[] {
    return tree.platform.map((node) => this.node(node, 0));
  }

  private node(node: TreeNode, depth: number): HTMLElement {
    const box = new CheckBox(() => void this.select(node.kind, node.key, node.id, !node.checked));
    box.set(node.checked, node.partial);
    return this.row(
      {
        key: node.key,
        label: node.label,
        box,
        children: node.children.map((child) => this.node(child, depth + 1)),
      },
      depth,
    );
  }
}

/** 服务: one row per group and the flattened leaves under it. */
export class ServicesTree extends TreeView {
  constructor(host: Host) {
    super(host, '暂无服务');
  }

  protected rows(tree: Tree): HTMLElement[] {
    return tree.services.map((group) => this.group(group));
  }

  private group(group: ServiceGroup): HTMLElement {
    const key = `g:${group.id}`;
    const box = new CheckBox(() => void this.select('group', key, group.id, !group.checked));
    box.set(group.checked, group.partial);
    return this.row(
      {
        key,
        label: group.label,
        box,
        children: group.leaves.map((leaf) => this.leaf(leaf)),
      },
      0,
    );
  }

  private leaf(leaf: ServiceLeaf): HTMLElement {
    const key = `l:${leaf.id}`;
    const box = new CheckBox(() => void this.select('leaf', key, leaf.id, !leaf.checked));
    box.set(leaf.checked, false);
    return this.row({ key, label: leaf.label, box, children: [] }, 1);
  }
}
