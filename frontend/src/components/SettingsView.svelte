<script>
  import { version as productVersion, releaseCandidate } from '../../package.json';
  const version = `${productVersion}-${releaseCandidate}`;
  import ThemeSelector from './ThemeSelector.svelte';
  import WindowsHelloPanel from './WindowsHelloPanel.svelte';
  import { onMount } from 'svelte';
  export let totpEnabled = false;
  import { createEventDispatcher } from 'svelte';
  import { IDLE_MINUTES, CLIPBOARD_SECONDS } from '../security.js';
  export let theme, idleMinutes, clipboardSeconds;
  export let canChangeMasterPassword = false;
  export let vaultState = '';
  export let masterPasswordHint = '';
  const dispatch = createEventDispatcher();
  let isWindows = false;
  onMount(() => {
    window.runtime?.Environment?.().then(({ platform }) => isWindows = platform === 'windows');
  });
</script>
<header class="page-heading"><div><h1>Настройки</h1><p>Подстройте PasswordSaver под себя</p></div></header>
<section class="panel settings-section">
  <h2>Безопасность аккаунта</h2>
  {#if vaultState === 'v1-active' || vaultState === 'v1-prepared'}
    <p class="muted">Для смены мастер-пароля сначала перейдите на формат v2 во вкладке «Хранилища».</p>
  {/if}
  <div class="button-row">
    <button class="secondary-button" disabled={!canChangeMasterPassword} on:click={() => dispatch('changePassword')}>Изменить мастер-пароль</button>
    {#if canChangeMasterPassword}<button class="secondary-button" on:click={() => dispatch('recoveryKey')}>Ключ восстановления</button>{/if}
    <button class="secondary-button" on:click={() => dispatch('masterHint')}>Настроить подсказку к мастер-паролю</button>
  </div>
  {#if masterPasswordHint}
    <p class="muted settings-hint-status">Подсказка на экране входа для этого профиля: <strong>{masterPasswordHint}</strong></p>
  {:else}
    <p class="muted settings-hint-status">Подсказка на экране входа не включена (экран входа отображается в обычном виде).</p>
  {/if}
</section>
<WindowsHelloPanel hasHint={!!masterPasswordHint} {totpEnabled} on:changed on:masterHint/>
<section class="panel settings-section"><h2>Оформление</h2><p class="muted">System автоматически следует цветовой схеме устройства.</p><ThemeSelector value={theme} on:change={e => dispatch('theme', e.detail)}/></section>
<section class="panel settings-section"><h2>Блокировка и буфер обмена</h2><label>Автоматическая блокировка<select value={idleMinutes} on:change={e => dispatch('idle', Number(e.currentTarget.value))}>{#each IDLE_MINUTES as minutes}<option value={minutes}>{minutes} мин.</option>{/each}</select></label><label>Очистка скопированного пароля<select value={clipboardSeconds} on:change={e => dispatch('clipboard', Number(e.currentTarget.value))}>{#each CLIPBOARD_SECONDS as seconds}<option value={seconds}>{seconds} сек.</option>{/each}</select></label><p class="muted">Буфер очищается, только если в нём остался тот же пароль.</p></section>
<section class="panel settings-section">
  <h2>О приложении</h2>
  <p>PasswordSaver Standard {version} · AES-256-GCM</p>
  <div class="button-row">
    <button class="secondary-button" on:click={() => dispatch('about')}>Информация о проекте</button>
    {#if isWindows}<button class="secondary-button" on:click={() => dispatch('uninstall')}>Удалить PasswordSaver</button>{/if}
  </div>
</section>
