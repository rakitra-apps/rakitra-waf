// SPDX-License-Identifier: AGPL-3.0-only
import {
  MINUTE,
  counts,
  danger,
  loadStandard,
  saveStandard,
  type Reason,
  type Standard,
} from './danger';
import { sound } from './sound.svelte';
import type { Request } from './watch.svelte';

/** The alarm does not sound again before this. */
const QUIET = 30_000;

/** Warns about dangerous attacks until someone has seen the warning. */
export class Alarm {
  standard = $state.raw<Standard>(loadStandard());
  /** The last dangerous request, and how many there were since the warning was closed. */
  warning = $state.raw<{ request: Request; reason: Reason; count: number }>();
  private recent: number[] = [];
  private sounded = -Infinity;

  constructor(private ring: () => void = () => sound.alarm()) {}

  change(part: Partial<Standard>) {
    this.standard = { ...this.standard, ...part };
    saveStandard(this.standard);
    this.recent = [];
    if (!this.standard.on) this.close();
  }

  see(requests: Request[], now = Date.now()) {
    let found = false;
    for (const request of requests) {
      if (counts(request, this.standard)) this.recent.push(request.time);
      this.recent = this.recent.filter((time) => time > request.time - MINUTE);
      const reason = danger(request, this.recent, this.standard);
      if (!reason) continue;
      found = true;
      this.warning = { request, reason, count: (this.warning?.count ?? 0) + 1 };
    }
    if (found && now - this.sounded >= QUIET) {
      this.sounded = now;
      this.ring();
    }
  }

  close = () => {
    this.warning = undefined;
  };
}
