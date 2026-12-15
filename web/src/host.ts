import type { Api } from './api.js';
import type { Settings, Status, Tree } from './types.js';

/** What the views may ask of the page around them. */
export interface Host {
  readonly api: Api;
  /** Show the message the program reported; the same id is shown once. */
  toast(id: number, text: string): void;
  /** Report a request that failed. */
  fail(error: unknown): void;
  /** Take the answer an action returned and refresh what depends on it. */
  applyStatus(status: Status): void;
  applyTree(tree: Tree): void;
  applySettings(settings: Settings): void;
  openProxyDialog(): void;
  openCertDialog(): void;
}
