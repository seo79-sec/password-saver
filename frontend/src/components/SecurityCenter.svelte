<script>
  import { createEventDispatcher } from 'svelte';
  import Icon from './Icon.svelte';
  import { vaultHealthScore } from '../ui.js';
  export let totpEnabled = false;
  export let backupPresent = false;
  export let total = 0;
  export let weak = 0;
  export let reused = 0;
  export let old = 0;
  export let osSecurity = null;
  const dispatch = createEventDispatcher();
  $: health = vaultHealthScore({ total, weak, reused, old, totpEnabled });
  $: osActive = Boolean(osSecurity?.supported && osSecurity?.screenCaptureProtected && osSecurity?.lockOnOSLock);
</script>
<section class="security-card">
  <header class="security-heading"><span class="shield-mark"><Icon name="shield" size={28}/></span><div><h2>Центр безопасности</h2><p>Сессия разблокирована</p></div></header>
  {#if health}
    <div class="vault-health-meter" aria-label={`Индекс гигиены паролей: ${health.score}%`}>
      <div class="vault-health-top">
        <span>Индекс гигиены</span>
        <strong class="tone-{health.tone}">{health.score}% · {health.label}</strong>
      </div>
      <div class="vault-health-track" aria-hidden="true">
        <span class="vault-health-fill tone-{health.tone}" style={`width:${health.score}%`}></span>
      </div>
    </div>
  {/if}
  <button class="security-item" on:click={() => dispatch('security')}><span class="item-icon"><Icon name="qr"/></span><span><strong>TOTP</strong><small>{totpEnabled ? 'Двухфакторная защита включена' : 'Двухфакторная защита не включена'}</small></span><Icon name={totpEnabled ? 'check' : 'chevron'}/></button>
  <button class="security-item" on:click={() => dispatch('vaults')}><span class="item-icon"><Icon name="database"/></span><span><strong>Резервная копия</strong><small>{backupPresent ? 'Копия имеется на устройстве' : 'Наличие копии не подтверждено'}</small></span><Icon name={backupPresent ? 'check' : 'warning'}/></button>
  <button class="security-item" on:click={() => dispatch('security')}><span class="item-icon"><Icon name="key"/></span><span><strong>Анализ паролей</strong><small>{weak} слабых · {reused} повторяющихся</small></span><Icon name="chevron"/></button>
  {#if osSecurity?.supported}
    <button class="security-item" on:click={() => dispatch('settings')}><span class="item-icon"><Icon name="shield"/></span><span><strong>Защита Windows</strong><small>{osActive ? 'Анти-захват и автоблок Win+L активны' : 'Часть защит ОС отключена'}</small></span><Icon name={osActive ? 'check' : 'warning'}/></button>
  {/if}
  <p class="security-footnote">Наличие копии не подтверждает её целостность.</p>
</section>
<button class="phone-card" on:click={() => dispatch('phone')}><Icon name="qr" size={33}/><span><strong>Подключить телефон</strong><small>Безопасное подключение по QR-коду — PasswordSaver 3.0</small></span><Icon name="chevron"/></button>

<style>
  .vault-health-meter { background: var(--surface-soft); border: 1px solid var(--border); border-radius: 11px; padding: 10px 12px; margin-bottom: 10px; display: flex; flex-direction: column; gap: 6px; }
  .vault-health-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 11.5px; color: var(--muted); }
  .vault-health-top strong { font-size: 11.5px; }
  .vault-health-top .tone-strong { color: var(--success); }
  .vault-health-top .tone-fair { color: var(--warning); }
  .vault-health-top .tone-weak { color: var(--danger); }
  .vault-health-track { height: 5px; border-radius: 999px; background: var(--border); overflow: hidden; }
  .vault-health-fill { display: block; height: 100%; border-radius: 999px; transition: width .25s ease; }
  .vault-health-fill.tone-strong { background: var(--success); }
  .vault-health-fill.tone-fair { background: var(--warning); }
  .vault-health-fill.tone-weak { background: var(--danger); }
</style>
