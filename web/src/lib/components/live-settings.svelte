<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Sounds and the alarm. Saved in this browser, so every screen can differ. -->
<script lang="ts">
  import type { Alarm } from '$lib/alarm.svelte';
  import Button from '$lib/components/ui/button.svelte';
  import Count from '$lib/components/ui/count.svelte';
  import Dialog from '$lib/components/ui/dialog.svelte';
  import Field from '$lib/components/ui/field.svelte';
  import Switch from '$lib/components/ui/switch.svelte';
  import { attackNames } from '$lib/danger';
  import { sound } from '$lib/sound.svelte';
  import { t } from '$lib/i18n';

  let { alarm, onclose }: { alarm: Alarm; onclose: () => void } = $props();
  const standard = $derived(alarm.standard);

  const effects = [
    { name: 'access', label: t('A request that passed') },
    { name: 'block', label: t('A blocked request') },
    { name: 'attack', label: t('An attack') },
    { name: 'alarm', label: t('The alarm for dangerous attacks') },
  ] as const;

  async function attempt(name: (typeof effects)[number]['name']) {
    await sound.allow();
    sound.play(name);
  }

  function ignore(kind: string, counted: boolean) {
    const others = standard.ignored.filter((name) => name !== kind);
    alarm.change({ ignored: counted ? others : [...others, kind] });
  }
</script>

<Dialog title={t('Sound and alarm')} {onclose} drawer>
  <div class="space-y-8">
    <p class="text-muted-foreground">
      {t('These settings are saved in this browser. Sounds and the alarm only work while this page is open.')}
    </p>
    <section class="space-y-4">
      <Switch
        label={t('Play sounds')}
        checked={sound.settings.on}
        onchange={(on) => sound.change({ on })}
      />
      {#if sound.settings.on}
        <Field label={t('Volume')}>
          {#snippet control(id)}
            <input
              {id}
              type="range"
              min="0"
              max="100"
              step="5"
              class="w-full max-w-sm accent-brand"
              value={sound.settings.volume}
              oninput={(event) => sound.change({ volume: Number(event.currentTarget.value) })}
            />
          {/snippet}
        </Field>
        <ul class="divide-y rounded-card border">
          {#each effects as { name, label } (name)}
            <li class="flex items-center gap-4 px-4 py-3">
              <div class="flex-1">
                <Switch
                  {label}
                  checked={sound.settings[name]}
                  onchange={(on) => sound.change({ [name]: on })}
                />
              </div>
              <Button variant="outline" aria-label={t('Try: {label}', { label })} onclick={() => attempt(name)}>
                {t('Try')}
              </Button>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
    <section class="space-y-4">
      <Switch
        label={t('Warn about dangerous attacks')}
        hint={t('Shows a red warning, and plays the alarm when sounds are on. One of the conditions below is enough.')}
        checked={standard.on}
        onchange={(on) => alarm.change({ on })}
      />
      {#if standard.on}
        <Switch
          label={t('An attack was not blocked')}
          hint={t('Because the application only detects, or because the score was too low to block.')}
          checked={standard.passed}
          onchange={(passed) => alarm.change({ passed })}
        />
        <Switch
          label={t('One request has a high score')}
          checked={standard.score > 0}
          onchange={(on) => alarm.change({ score: on ? 10 : 0 })}
        />
        {#if standard.score > 0}
          <Count
            label={t('Score of the request')}
            unit={t('or more')}
            hint={t('Most rules add 5.')}
            bind:value={() => standard.score, (score) => score > 0 && alarm.change({ score: Math.round(score) })}
          />
        {/if}
        <Switch
          label={t('Many attacks within a minute')}
          checked={standard.many > 0}
          onchange={(on) => alarm.change({ many: on ? 20 : 0 })}
        />
        {#if standard.many > 0}
          <Count
            label={t('Attacks within a minute')}
            unit={t('or more')}
            bind:value={() => standard.many, (many) => many > 0 && alarm.change({ many: Math.round(many) })}
          />
        {/if}
        <fieldset>
          <legend class="font-semibold">{t('Which attacks count?')}</legend>
          <div class="mt-2 grid gap-2 sm:grid-cols-2">
            {#each Object.entries(attackNames) as [kind, label] (kind)}
              <label class="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={!standard.ignored.includes(kind)}
                  onchange={(event) => ignore(kind, event.currentTarget.checked)}
                />
                {label}
              </label>
            {/each}
          </div>
        </fieldset>
      {/if}
    </section>
  </div>
</Dialog>
