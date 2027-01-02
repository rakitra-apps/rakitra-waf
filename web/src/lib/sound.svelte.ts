// SPDX-License-Identifier: AGPL-3.0-only
/** Sounds of the live traffic. They are computed, so there are no files to load. */
import type { Request } from './watch.svelte';
import { stored } from './stored';

export type Effect = 'access' | 'block' | 'attack';
export type Settings = Record<Effect | 'on' | 'alarm', boolean> & {
  /** 0 to 100. */
  volume: number;
};

const KEY = 'live-sound';
const usual: Settings = {
  on: false,
  access: true,
  block: true,
  attack: true,
  alarm: true,
  volume: 50,
};
/** The most important first. */
const effects: Effect[] = ['attack', 'block', 'access'];
/** Seconds between two sounds of the same moment. */
const GAP = 0.18;
/** Seconds that the alarm takes. */
const ALARM = 3;

function load(): Settings {
  try {
    const found = JSON.parse(stored.get(KEY) ?? '{}') as Partial<Settings>;
    const volume = Number(found.volume ?? usual.volume);
    return { ...usual, ...found, volume: volume >= 0 && volume <= 100 ? volume : usual.volume };
  } catch {
    return { ...usual };
  }
}

export const effectOf = (request: Request): Effect =>
  request.attack ? 'attack' : request.action === 'blocked' ? 'block' : 'access';

/** Each kind once, however many requests there were, so that heavy traffic is no noise. */
export function choose(requests: Request[], settings: Settings): Effect[] {
  if (!settings.on) return [];
  const heard = new Set(requests.map(effectOf));
  return effects.filter((effect) => settings[effect] && heard.has(effect));
}

class Sound {
  settings = $state.raw<Settings>(load());
  /** The browser waits until someone clicks on the page. */
  waiting = $state(false);
  private context?: AudioContext;

  change(part: Partial<Settings>) {
    this.settings = { ...this.settings, ...part };
    stored.set(KEY, JSON.stringify(this.settings));
    // Called by a click, which is what the browser waits for.
    if (this.settings.on) void this.allow();
  }

  /** Has to be called by a click. */
  allow = async () => {
    const context = this.open();
    await context?.resume();
    this.waiting = Boolean(context) && context?.state !== 'running';
  };

  /** Finds out whether the browser already allows sound. */
  check = () => {
    if (this.settings.on) this.waiting = this.open()?.state === 'suspended';
  };

  requests(requests: Request[]) {
    choose(requests, this.settings).forEach((effect, index) => this.play(effect, index * GAP));
  }

  alarm() {
    if (this.settings.on && this.settings.alarm) this.play('alarm');
  }

  /** Also when sounds are off, to try one. */
  play(effect: Effect | 'alarm', delay = 0) {
    const context = this.open();
    if (!context) return;
    if (context.state !== 'running') {
      this.waiting = true;
      return;
    }
    const start = context.currentTime + delay;
    switch (effect) {
      case 'access':
        return this.tone(start, 0.06, 0.12, 'sine', [880, 1180]);
      case 'block':
        return this.tone(start, 0.16, 0.3, 'triangle', [330, 190]);
      case 'attack':
        this.tone(start, 0.09, 0.3, 'square', [620, 620]);
        return this.tone(start + 0.11, 0.14, 0.3, 'square', [440, 410]);
      case 'alarm':
        for (let at = 0; at < ALARM; at += 0.5) {
          this.tone(start + at, 0.25, 0.5, 'sawtooth', [660, 990]);
          this.tone(start + at + 0.25, 0.25, 0.5, 'sawtooth', [990, 660]);
        }
    }
  }

  /** From one pitch to another. Fades in and out, because a sudden start clicks. */
  private tone(
    start: number,
    length: number,
    loudness: number,
    type: OscillatorType,
    [from, to]: [number, number],
  ) {
    const context = this.context;
    if (!context) return;
    const tone = context.createOscillator();
    const gain = context.createGain();
    const peak = loudness * (this.settings.volume / 100) * 0.5;
    tone.type = type;
    tone.frequency.setValueAtTime(from, start);
    tone.frequency.linearRampToValueAtTime(to, start + length);
    gain.gain.setValueAtTime(0, start);
    gain.gain.linearRampToValueAtTime(peak, start + 0.01);
    gain.gain.linearRampToValueAtTime(0, start + length);
    tone.connect(gain).connect(context.destination);
    tone.start(start);
    tone.stop(start + length);
  }

  private open(): AudioContext | undefined {
    if (!this.context && typeof AudioContext !== 'undefined') {
      this.context = new AudioContext();
      this.context.onstatechange = () => {
        if (this.context?.state === 'running') this.waiting = false;
      };
    }
    return this.context;
  }
}

export const sound = new Sound();
