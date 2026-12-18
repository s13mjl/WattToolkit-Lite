/** The JSON shapes served by the Rust side (`crates/ui/src/web/dto.rs`). */

export interface Toast {
  id: number;
  text: string;
}

export interface Status {
  running: boolean;
  starting: boolean;
  testing: boolean;
  statusText: string;
  elapsedSecs: number | null;
  /** Index into `modes`. */
  mode: number;
  modes: string[];
  startLabel: string;
  startEnabled: boolean;
  toast: Toast | null;
  logSeq: number;
  treeRev: number;
  trayEnabled: boolean;
  manifestSource: string;
  enabled: number;
  version: string;
}

export type NodeKind = 'group' | 'container' | 'leaf';

export interface TreeNode {
  key: string;
  kind: NodeKind;
  id: string;
  label: string;
  checked: boolean;
  partial: boolean;
  children: TreeNode[];
}

export interface ServiceLeaf {
  id: string;
  label: string;
  checked: boolean;
}

export interface ServiceGroup {
  id: string;
  label: string;
  checked: boolean;
  partial: boolean;
  leaves: ServiceLeaf[];
}

export interface Tree {
  rev: number;
  platform: TreeNode[];
  services: ServiceGroup[];
  enabled: number;
}

export interface LogLine {
  seq: number;
  text: string;
}

export interface Logs {
  seq: number;
  reset: boolean;
  lines: LogLine[];
}

export interface Flow {
  label: string;
  total: number;
  totalText: string;
  rateText: string;
}

export interface TrafficRow {
  domain: string;
  bytes: number;
  text: string;
}

export interface Chart {
  ceiling: number;
  ceilingText: string;
  /** Upload rate samples, oldest first. */
  read: number[];
  /** Download rate samples, oldest first. */
  write: number[];
}

export interface Traffic {
  up: Flow;
  down: Flow;
  total: number;
  totalText: string;
  rows: TrafficRow[];
  chart: Chart;
}

export type TestColor = 'green' | 'orange' | 'red';

export interface NetTestResult {
  name: string;
  detail: string;
  color: TestColor;
  latencyMs: number | null;
}

export interface NetTest {
  testing: boolean;
  results: NetTestResult[];
}

export interface GeneralSettings {
  autoRunOnStartup: boolean;
  minimizeOnStartup: boolean;
  trayIcon: boolean;
  gpu: boolean;
}

export interface AccelSettings {
  mode: number;
  programStartupRunProxy: boolean;
  enableHttpProxyToHttps: boolean;
  isEnableScript: boolean;
}

export interface Settings {
  general: GeneralSettings;
  accel: AccelSettings;
  modes: string[];
  scriptDesc: string;
}

export interface ProxyDialogData {
  mode: number;
  port: string;
  dns: string;
  useDoh: boolean;
  dohAddress: string;
  beforeDnsCheck: boolean;
  enableHttpToHttps: boolean;
  enableTlsDecryption: boolean;
  twoLevelEnable: boolean;
  twoLevelType: number;
  twoLevelIp: string;
  twoLevelPort: string;
  twoLevelUser: string;
  twoLevelPassword: string;
}

export interface ProxySettings {
  data: ProxyDialogData;
  modes: string[];
  dnsServers: string[];
  dohAddresses: string[];
  externalTypes: string[];
  dnsHint: string;
  tlsHint: string;
}

export interface CertInfo {
  info: string;
  installed: boolean;
}

export interface About {
  name: string;
  version: string;
  license: string;
  upstreamUrl: string;
  secondaryUrl: string;
  description: string;
}

export interface PluginNode {
  id: string;
  name: string;
  kind: 'leaf' | 'container';
  /** Declared default check state (leaves), or "all leaves below are on" for containers. */
  checked: boolean;
  domains: string[];
  listenDomains: string[];
  forward: string | null;
  ipAddress: string[];
  proxyType: 'normal' | 'redirect';
  port: number;
  sni: string | null;
  userAgent: string | null;
  ignoreCert: boolean;
  items: PluginNode[];
}

export interface PluginGroup {
  name: string;
  items: PluginNode[];
}

export interface Plugin {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  homepage: string;
  source: string;
  groupCount: number;
  ruleCount: number;
  domainCount: number;
  groups: PluginGroup[];
}

export interface Plugins {
  dir: string;
  plugins: Plugin[];
}

export interface PluginsReloaded {
  dir: string;
  plugins: Plugin[];
  status: Status;
}

export type GeneralField = 'autoRunOnStartup' | 'minimizeOnStartup' | 'trayIcon' | 'gpu';
export type AccelField = 'programStartupRunProxy' | 'enableHttpProxyToHttps' | 'isEnableScript';
export type OpenTarget = 'cert-dir' | 'log-dir' | 'hosts-edit' | 'hosts-reveal';
