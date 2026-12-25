<script>
  import { version as productVersion, releaseCandidate } from '../../package.json';
  const version = releaseCandidate ? `${productVersion}-${releaseCandidate}` : productVersion;
  import ThemeSelector from './ThemeSelector.svelte';
  import WindowsHelloPanel from './WindowsHelloPanel.svelte';
  import { onMount } from 'svelte';
  import { OpenFingerprintEnrollment } from '../../wailsjs/go/main/App.js';
  export let canManageHello = false;
  export let helloConfigured = false;
  let openingEnrollment = false;
  let enrollmentError = '';
  async function enrollFingerprint() {
    if (!isWindows || openingEnrollment) return;
    openingEnrollment = true;
    enrollmentError = '';
    try {
      await OpenFingerprintEnrollment();
    } catch {
      enrollmentError = 'Откройте «Параметры → Учётные записи → Варианты входа → Распознавание отпечатков пальцев» в Windows.';
    } finally {
      openingEnrollment = false;
    }
  }
  export let totpEnabled = false;
  import { createEventDispatcher } from 'svelte';
  import { IDLE_MINUTES, CLIPBOARD_SECONDS } from '../security.js';
  export let theme, idleMinutes, clipboardSeconds;
  export let osSecurity = { supported: false, screenCaptureProtected: false, lockOnOSLock: false, secureClipboardNative: false, trayAvailable: false, minimizeToTray: false, lockOnMinimize: false };
  export let osSecurityBusy = false;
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
{#if isWindows}
  <section class="panel settings-section">
    <h2>Вход через Windows Hello</h2>
    <p class="muted">Если отпечаток уже добавлен в Windows, сразу переходите к подключению входа. В системном окне выберите этот компьютер и подтвердите вход отпечатком, лицом или ПИН-кодом.</p>
    <p class="muted">Для входа и восстановления нужен аутентификатор с поддержкой WebAuthn PRF. Отпечатки остаются в Windows.</p>
    {#if helloConfigured}
      <p>Аутентификатор уже подключён. Новый заменит текущий для входа и восстановления.</p>
    {/if}
    <div class="button-row">
      <button class="secondary-button" disabled={openingEnrollment} on:click={enrollFingerprint}>Добавить отпечаток в Windows</button>
      <button class="secondary-button" disabled={!canManageHello} on:click={() => dispatch('helloLogin')}>
        {helloConfigured ? 'Заменить аутентификатор' : 'Подключить вход через Windows Hello'}
      </button>
    </div>
    {#if !canManageHello}<p class="muted">Подключение доступно после открытия хранилища v2 или v3 и проверки его расположения.</p>{/if}
    {#if enrollmentError}<p role="alert">{enrollmentError}</p>{/if}
  </section>
{/if}
<WindowsHelloPanel hasHint={!!masterPasswordHint} {totpEnabled} on:changed on:masterHint/>
<section class="panel settings-section"><h2>Оформление</h2><p class="muted">System автоматически следует цветовой схеме устройства.</p><ThemeSelector value={theme} on:change={e => dispatch('theme', e.detail)}/></section>
<section class="panel settings-section"><h2>Блокировка и буфер обмена</h2><label>Автоматическая блокировка<select value={idleMinutes} on:change={e => dispatch('idle', Number(e.currentTarget.value))}>{#each IDLE_MINUTES as minutes}<option value={minutes}>{minutes} мин.</option>{/each}</select></label><label>Очистка скопированного пароля<select value={clipboardSeconds} on:change={e => dispatch('clipboard', Number(e.currentTarget.value))}>{#each CLIPBOARD_SECONDS as seconds}<option value={seconds}>{seconds} сек.</option>{/each}</select></label><p class="muted">Буфер очищается, только если в нём остался тот же пароль.</p></section>
{#if osSecurity?.supported}
  <section class="panel settings-section">
    <h2>Защита среды Windows</h2>
    <label class="check-container">
      <input type="checkbox" checked={osSecurity.screenCaptureProtected} disabled={osSecurityBusy} on:change={e => dispatch('screenCapture', e.currentTarget.checked)} />
      Защита окна от захвата экрана и скриншотов
    </label>
    <label class="check-container">
      <input type="checkbox" checked={osSecurity.lockOnOSLock} disabled={osSecurityBusy} on:change={e => dispatch('osLock', e.currentTarget.checked)} />
      Автоблокировка при блокировке экрана (Win+L) или сне Windows
    </label>
    {#if osSecurity.trayAvailable}
      <label class="check-container">
        <input type="checkbox" checked={osSecurity.minimizeToTray} disabled={osSecurityBusy} on:change={e => dispatch('minimizeToTray', e.currentTarget.checked)} />
        Сворачивать в системный трей Windows (вместо панели задач и закрытия)
      </label>
    {/if}
    <label class="check-container">
      <input type="checkbox" checked={osSecurity.lockOnMinimize} disabled={osSecurityBusy} on:change={e => dispatch('lockOnMinimize', e.currentTarget.checked)} />
      Блокировать хранилище при сворачивании окна
    </label>
    <p class="muted">Защищённый буфер обмена Windows: {osSecurity.secureClipboardNative ? 'активен (исключён из истории Win+V и облачной синхронизации)' : 'включён на уровне ОС (в браузерном тесте используется Web Clipboard)'}.</p>
  </section>
{/if}
<section class="panel settings-section">
  <h2>О приложении</h2>
  <p>PasswordSaver Standard {version} · AES-256-GCM</p>
  <div class="button-row">
    <button class="secondary-button" on:click={() => dispatch('about')}>Информация о проекте</button>
    {#if isWindows}<button class="secondary-button" on:click={() => dispatch('uninstall')}>Удалить PasswordSaver</button>{/if}
  </div>
</section>
