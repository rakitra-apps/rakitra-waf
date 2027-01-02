// SPDX-License-Identifier: AGPL-3.0-only
import { message, type Schemas } from './api/client';

export type Request = Schemas['LiveRequest'];
type Traffic = Schemas['LiveTraffic'];

const PAUSE = 1000;
/** After an error, so that a server that starts again is not overwhelmed. */
const RETRY = 5000;
/** Rows that are kept. */
const KEPT = 200;

/** Asks each second for the requests that are new. */
export class Watch {
  /** The newest first. */
  requests = $state.raw<Request[]>([]);
  /** Unknown until the first answer. */
  enabled = $state<boolean>();
  error = $state('');
  /** Requests that were only counted, because there were too many. */
  uncounted = $state(0);
  /** All requests since the page was opened, also those that are not in the list. */
  counts = $state.raw({ passed: 0, flagged: 0, blocked: 0 });
  /** Requests per second. */
  rate = $state(0);
  private next?: number;
  private before?: { time: number; total: number; flagged: number; blocked: number };
  private timer?: ReturnType<typeof setTimeout>;
  private running = 0;

  constructor(
    /** Nothing when there is nothing more to ask for. */
    private load: (after: number | undefined) => Promise<Traffic | undefined>,
    /** Gets what is new, the oldest first. Not what was there when the page was opened. */
    private onnew: (requests: Request[]) => void = () => {},
  ) {}

  start() {
    this.stop();
    void this.ask(this.running);
  }

  stop() {
    this.running += 1;
    clearTimeout(this.timer);
  }

  private async ask(run: number) {
    let pause = PAUSE;
    try {
      const traffic = await this.load(this.next);
      if (run !== this.running) return;
      this.error = '';
      if (!traffic) return;
      this.enabled = traffic.enabled;
      if (!traffic.enabled) {
        this.requests = [];
        return;
      }
      this.take(traffic);
    } catch (problem) {
      if (run !== this.running) return;
      this.error = message(problem);
      pause = RETRY;
    }
    this.timer = setTimeout(() => void this.ask(run), pause);
  }

  private take({ requests, next, total, flagged, blocked }: Traffic) {
    const first = this.next === undefined;
    if (requests.length) this.requests = [...[...requests].reverse(), ...this.requests].slice(0, KEPT);
    // It starts at zero again when the server does.
    const { before } = this;
    const time = performance.now();
    if (before && total >= before.total) {
      const more = total - before.total;
      this.uncounted += Math.max(0, more - requests.length);
      this.rate = Math.round((more * 1000) / Math.max(time - before.time, 1));
      this.counts = {
        passed: this.counts.passed + more - (flagged - before.flagged) - (blocked - before.blocked),
        flagged: this.counts.flagged + flagged - before.flagged,
        blocked: this.counts.blocked + blocked - before.blocked,
      };
    }
    this.before = { time, total, flagged, blocked };
    this.next = next;
    if (!first && requests.length) this.onnew(requests);
  }
}
