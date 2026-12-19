import { h } from '../dom.js';
import type { Chart, Traffic, TrafficRow } from '../types.js';

function stat(label: string, dotClass: string): { el: HTMLElement; value: HTMLElement; rate: HTMLElement } {
  const value = h('div', { class: 'stat-value', text: '0.00 B' });
  const rate = h('div', { class: 'stat-rate', text: '0.00 B/s' });
  const el = h(
    'div',
    { class: 'stat' },
    h('div', { class: 'stat-label' }, h('span', { class: `dot ${dotClass}` }), label),
    value,
    rate,
  );
  return { el, value, rate };
}

/** 流量统计: the three totals with their five-second rates, the two rate
 * series over the last minute, and the per-domain breakdown. */
export class TrafficView {
  readonly el: HTMLElement;
  private readonly up: ReturnType<typeof stat>;
  private readonly down: ReturnType<typeof stat>;
  private readonly total: ReturnType<typeof stat>;
  private readonly canvas: HTMLCanvasElement;
  private readonly tbody: HTMLElement;
  private readonly empty: HTMLElement;
  private domains: string[] = [];
  private chart: Chart | null = null;

  constructor() {
    this.up = stat('上行流量', 'dot-up');
    this.down = stat('下行流量', 'dot-down');
    this.total = stat('总流量', 'dot-total');
    this.canvas = h('canvas', { class: 'chart-canvas' });
    this.tbody = h('tbody');
    this.empty = h('div', { class: 'empty', text: '暂无流量' });
    this.el = h(
      'div',
      { class: 'traffic' },
      h('div', { class: 'stat-row' }, this.up.el, this.down.el, this.total.el),
      h(
        'div',
        { class: 'card' },
        h(
          'div',
          { class: 'card-head' },
          h('span', { class: 'card-title', text: '实时速率（最近 60 秒）' }),
          h(
            'span',
            { class: 'legend' },
            h('span', { class: 'legend-item' }, h('span', { class: 'dot dot-up' }), '上行'),
            h('span', { class: 'legend-item' }, h('span', { class: 'dot dot-down' }), '下行'),
          ),
        ),
        h('div', { class: 'chart-wrap' }, this.canvas),
      ),
      h(
        'div',
        { class: 'card' },
        h(
          'div',
          { class: 'card-head' },
          h('span', { class: 'card-title', text: '域名流量' }),
        ),
        h(
          'div',
          { class: 'table-wrap' },
          h(
            'table',
            { class: 'table' },
            h('thead', {}, h('tr', {}, h('th', { text: '域名' }), h('th', { class: 'num', text: '流量' }))),
            this.tbody,
          ),
          this.empty,
        ),
      ),
    );

    new ResizeObserver(() => this.draw()).observe(this.canvas);
  }

  apply(traffic: Traffic): void {
    this.up.value.textContent = traffic.up.totalText;
    this.up.rate.textContent = traffic.up.rateText;
    this.down.value.textContent = traffic.down.totalText;
    this.down.rate.textContent = traffic.down.rateText;
    this.total.value.textContent = traffic.totalText;
    this.total.rate.textContent = '';
    this.chart = traffic.chart;
    this.draw();
    this.rows(traffic.rows);
  }

  private rows(rows: TrafficRow[]): void {
    const same =
      rows.length === this.domains.length && rows.every((row, i) => row.domain === this.domains[i]);
    this.empty.hidden = rows.length > 0;
    if (same) {
      const cells = this.tbody.querySelectorAll('td.num');
      rows.forEach((row, i) => {
        const cell = cells[i];
        if (cell) cell.textContent = row.text;
      });
      return;
    }
    this.domains = rows.map((row) => row.domain);
    this.tbody.replaceChildren(
      ...rows.map((row) =>
        h('tr', {}, h('td', { class: 'domain', text: row.domain }), h('td', { class: 'num', text: row.text })),
      ),
    );
  }

  private draw(): void {
    const canvas = this.canvas;
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(1, Math.round(rect.width));
    const height = Math.max(1, Math.round(rect.height));
    const pixelWidth = Math.round(width * dpr);
    const pixelHeight = Math.round(height * dpr);
    if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
      canvas.width = pixelWidth;
      canvas.height = pixelHeight;
    }
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const style = getComputedStyle(document.documentElement);
    const color = (name: string, fallback: string): string =>
      style.getPropertyValue(name).trim() || fallback;
    const up = color('--chart-up', '#1e90ff');
    const down = color('--chart-down', '#cd5c5c');
    const grid = color('--chart-grid', 'rgba(128,128,128,0.2)');
    const muted = color('--text-muted', '#888');

    // The window's ceiling, in the same unit format the labels use.
    ctx.font = `12px ${getComputedStyle(document.body).fontFamily}`;
    ctx.textBaseline = 'top';
    ctx.fillStyle = muted;
    ctx.fillText(this.chart ? this.chart.ceilingText : '', 6, 4);

    const left = 6;
    const right = width - 6;
    const top = 26;
    const bottom = height - 6;
    const plotWidth = Math.max(1, right - left);
    const plotHeight = Math.max(1, bottom - top);

    ctx.strokeStyle = grid;
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = Math.round(top + (plotHeight * i) / 4) + 0.5;
      ctx.beginPath();
      ctx.moveTo(left, y);
      ctx.lineTo(right, y);
      ctx.stroke();
    }

    const chart = this.chart;
    if (!chart) return;
    const series = (values: number[], stroke: string): void => {
      const count = values.length;
      if (count < 2) return;
      const points = values.map((value, i) => {
        const x = left + (i * plotWidth) / (count - 1);
        const ratio = chart.ceiling > 0 ? value / chart.ceiling : 0;
        const y = bottom - Math.min(1, Math.max(0, ratio)) * plotHeight;
        return { x, y };
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(points[0].x, points[0].y);
      // Catmull-Rom spline converted to cubic Bezier segments: the curve passes
      // through every sample while rounding the corners between them.
      const clampY = (y: number): number => Math.min(bottom, Math.max(top, y));
      for (let i = 0; i < count - 1; i++) {
        const p0 = points[Math.max(0, i - 1)];
        const p1 = points[i];
        const p2 = points[i + 1];
        const p3 = points[Math.min(count - 1, i + 2)];
        const c1x = p1.x + (p2.x - p0.x) / 6;
        const c1y = clampY(p1.y + (p2.y - p0.y) / 6);
        const c2x = p2.x - (p3.x - p1.x) / 6;
        const c2y = clampY(p2.y - (p3.y - p1.y) / 6);
        ctx.bezierCurveTo(c1x, c1y, c2x, c2y, p2.x, p2.y);
      }
      ctx.stroke();
    };
    series(chart.read, up);
    series(chart.write, down);
  }
}
