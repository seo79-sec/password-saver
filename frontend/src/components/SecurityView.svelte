<script>
  import { createEventDispatcher, onDestroy, onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import WindowsHelloPanel from './WindowsHelloPanel.svelte';
  import { friendlyBackendError } from '../security.js';
  import { GetTwoFABackupStatus, GenerateTwoFABackupCodes, GetRecoveryReadiness, TouchActivity } from '../../wailsjs/go/main/App.js';

  export let hasHint = false;
  export let audit = { weak: 0, reused: 0, old: 0 };
  export let total = 0;
  export let breached = 0;
  export let breachState = 'idle';
  export let totpEnabled = false;
  export let workspaceActive = false;
  export let format = '';
  export let canManageRecovery = false;
  export let canManageV3Recovery = false;
  export let readinessVersion = 0;
  const dispatch = createEventDispatcher();

  let backupStatus = null;
  let readiness = null;
  let backupModalOpen = false;
  let backupBusy = false;
  let backupPassword = '';
  let backupTotp = '';
  let backupError = '';
  let printedCodes = [];
  let alive = true;
  let keepaliveTimer = null;

  function startKeepalive() {
    stopKeepalive();
    keepaliveTimer = setInterval(() => {
      if (alive && backupModalOpen) {
        Promise.resolve().then(() => TouchActivity()).catch(() => {});
      }
    }, 20000);
  }

  function stopKeepalive() {
    if (keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
  }

  async function refreshBackupStatus() {
    if (!totpEnabled) {
      backupStatus = null;
      return;
    }
    try {
      const next = await GetTwoFABackupStatus();
      if (alive) backupStatus = next;
    } catch {
      if (alive) backupStatus = null;
    }
  }

  async function refreshReadiness() {
    if (typeof GetRecoveryReadiness !== 'function') return;
    try {
      const next = await GetRecoveryReadiness();
      if (alive && next) readiness = next;
    } catch {
      if (alive) readiness = null;
    }
  }

  $: if (totpEnabled) {
    refreshBackupStatus();
  } else {
    backupStatus = null;
  }

  $: {
    void totpEnabled;
    void hasHint;
    void workspaceActive;
    void readinessVersion;
    refreshReadiness();
  }

  onMount(() => {
    refreshBackupStatus();
    refreshReadiness();
  });

  onDestroy(() => {
    alive = false;
    closeBackupModal();
  });

  function openBackupModal() {
    backupPassword = '';
    backupTotp = '';
    backupError = '';
    printedCodes = [];
    backupModalOpen = true;
    startKeepalive();
  }

  function closeBackupModal() {
    stopKeepalive();
    backupModalOpen = false;
    backupBusy = false;
    backupPassword = '';
    backupTotp = '';
    backupError = '';
    if (Array.isArray(printedCodes)) printedCodes.fill('');
    printedCodes = [];
  }

  async function submitBackupCodes() {
    if (backupBusy || !backupPassword || !backupTotp) return;
    backupBusy = true;
    backupError = '';
    const pw = backupPassword;
    const code = backupTotp;
    backupPassword = '';
    backupTotp = '';
    try {
      const codes = await GenerateTwoFABackupCodes(pw, code);
      if (!alive) {
        if (Array.isArray(codes)) codes.fill('');
        return;
      }
      printedCodes = Array.isArray(codes) ? codes : [];
      await Promise.all([refreshBackupStatus(), refreshReadiness()]);
    } catch (e) {
      if (alive) backupError = friendlyBackendError(e);
    } finally {
      if (alive) backupBusy = false;
    }
  }

  function readinessLabel(level) {
    if (level === 'high') return 'Высокая';
    if (level === 'medium') return 'Средняя';
    return 'Низкая';
  }
</script>
<header class="page-heading"><div><h1>Безопасность</h1><p>Проверьте пароли и настройки защиты</p></div><span class="heading-icon"><Icon name="shield" size={28}/></span></header>
<div class="audit-grid">
  {#each [{ id:'weak', label:'Слабые пароли', value:audit.weak, icon:'warning' }, { id:'reused', label:'Повторяющиеся', value:audit.reused, icon:'copy' }, { id:'old', label:'Старше 180 дней', value:audit.old, icon:'clock' }] as item}
    <button class="audit-card" on:click={() => dispatch('risk', item.id)}><span class="audit-icon" class:attention={item.value > 0}><Icon name={item.icon}/></span><strong class="audit-number">{item.value}</strong><span>{item.label}</span><small>Посмотреть записи <Icon name="chevron" size={14}/></small></button>
  {/each}
</div>
{#if readiness}
  <section class="panel security-section" aria-label="Надёжность восстановления">
    <div class="section-heading">
      <span class="item-icon"><Icon name="key"/></span>
      <div>
        <h2>Надёжность восстановления</h2>
        <p class="muted">Готовность хранилища к потере пароля, телефона или ПК · {readiness.score}/100</p>
      </div>
      <span class="state-chip" class:positive={readiness.level === 'high'} class:warn-chip={readiness.level === 'medium'} class:danger-chip={readiness.level === 'low'}>
        {readinessLabel(readiness.level)}
      </span>
    </div>
    <ul class="readiness-list">
      {#if readiness.v3Blocked}
        <li>
          <span>Ключ восстановления рабочей копии v3 (Paper Key / доли 2 из 3)</span>
          <strong>{readiness.v3RecoveryConfigured ? 'Настроено' : 'Не настроено'}</strong>
        </li>
        <li>
          <span>Аутентификатор WebAuthn PRF (Windows Hello / FIDO2)</span>
          <strong>{readiness.authRecoveryConfigured ? (readiness.authRecoveryLabel || 'Подключён') : 'Не подключён'}</strong>
        </li>
      {:else}
        <li>
          <span>Бумажный ключ (Paper Key) или доли (2 из 3)</span>
          <strong>{readiness.recoveryKeyConfigured ? 'Настроено' : 'Не настроено'}</strong>
        </li>
        <li>
          <span>Аутентификатор WebAuthn PRF (Windows Hello / FIDO2)</span>
          <strong>{readiness.authRecoveryConfigured ? (readiness.authRecoveryLabel || 'Подключён') : 'Не подключён'}</strong>
        </li>
      {/if}
      <li>
        <span>Резервные коды 2FA</span>
        <strong>
          {#if readiness.twoFAEnabled}
            {readiness.twoFABackupRemaining} из {readiness.twoFABackupTotal}
          {:else}
            2FA не включена
          {/if}
        </strong>
      </li>
      <li>
        <span>Подсказка к мастер-паролю</span>
        <strong>{readiness.masterHintConfigured ? 'Настроена' : 'Не задана'}</strong>
      </li>
      <li>
        <span>Штатная резервная копия (.bak)</span>
        <strong>{readiness.backupPresent ? 'Есть' : 'Нет'}</strong>
      </li>
    </ul>
    {#if readiness.recommendations?.length}
      <div class="readiness-recs">
        {#each readiness.recommendations as rec}
          <p class="muted">• {rec}</p>
        {/each}
      </div>
    {/if}
    {#if canManageRecovery && readiness.v2Active && !readiness.v3Blocked}
      <div class="button-row">
        <button class="primary-button" on:click={() => dispatch('recoveryAction', 'paper-key')}>Бумажный ключ (Paper Key + QR)</button>
        <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'shares-kit')}>Три доли с QR</button>
        <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'auth-register')}>Аутентификатор PRF</button>
        {#if readiness.recoveryKeyConfigured}
          <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'verify')}>Проверить ключ/доли</button>
        {/if}
      </div>
    {:else if canManageV3Recovery && readiness.v2Active && readiness.v3Blocked}
      <div class="button-row">
        <button class="primary-button" on:click={() => dispatch('recoveryAction', 'paper-key')}>Бумажный ключ v3 (Paper Key + QR)</button>
        <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'shares-kit')}>Три доли v3 с QR</button>
        <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'auth-register')}>Аутентификатор PRF</button>
        {#if readiness.v3RecoveryConfigured}
          <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'verify')}>Проверить ключ/доли v3</button>
          <button class="secondary-button" on:click={() => dispatch('recoveryAction', 'disable')}>Отключить ключ v3</button>
        {/if}
      </div>
    {/if}
  </section>
{/if}
<WindowsHelloPanel {hasHint} {totpEnabled} on:changed on:masterHint/>
<section class="panel security-section">
  <div class="section-heading"><span class="item-icon"><Icon name="shield"/></span><div><h2>Пароли в утечках</h2><p class="muted">Сетевая проверка Have I Been Pwned</p></div><strong class="breach-number">{['complete','partial'].includes(breachState) ? breached : '—'}</strong></div>
  <p>Проверка выполняется только с вашего согласия. На сервер отправляются первые 5 символов SHA-1 хеша, вычисленного на устройстве. Открытые пароли не отправляются.</p>
  <p class="muted" role="status">{breachState === 'checking' ? 'Проверяем пароли через интернет…' : breachState === 'complete' ? 'Проверка завершена. Результат относится к текущим записям и доступным данным HIBP.' : breachState === 'partial' ? 'Проверка завершена частично: некоторые запросы не удались. Найденные совпадения показаны, остальные пароли не проверены.' : breachState === 'error' ? 'Не удалось завершить проверку. Проверьте подключение и повторите запрос.' : 'Пароли ещё не проверены. Отсутствие результата не означает отсутствие утечек.'}</p>
  <div class="button-row"><button class="primary-button" disabled={breachState === 'checking' || !total} on:click={() => dispatch('check')}><Icon name="search" size={18}/>{breachState === 'checking' ? 'Проверка…' : 'Проверить через интернет'}</button>{#if breachState === 'checking'}<button class="secondary-button" on:click={() => dispatch('cancel')}>Остановить</button>{/if}{#if breached > 0}<button class="secondary-button" on:click={() => dispatch('risk', 'breached')}>Показать найденные</button>{/if}</div>
</section>
<section class="panel security-section">
  <div class="section-heading"><span class="item-icon"><Icon name="qr"/></span><div><h2>Двухфакторная аутентификация</h2><p class="muted">{totpEnabled ? 'TOTP включён для открытого хранилища.' : 'TOTP пока не включён.'}</p></div><span class="state-chip" class:positive={totpEnabled}>{totpEnabled ? 'Включена' : 'Не включена'}</span></div>
  <p class="muted">TOTP защищает вход в приложение на этом устройстве, но не является отдельным фактором шифрования украденного файла хранилища.</p>
  {#if !totpEnabled && !workspaceActive}
    <button class="secondary-button" on:click={() => dispatch('totp')}>Настроить TOTP</button>
  {:else if !totpEnabled && workspaceActive}
    <p class="muted">Настройка локального TOTP заблокирована при активной рабочей копии v3. Экспортируйте данные через «Устройства» и используйте отдельный профиль v2.</p>
  {:else if totpEnabled}
    {#if backupStatus}
      <p role="status">
        {#if backupStatus.total > 0}
          Одноразовые резервные коды 2FA: осталось <strong>{backupStatus.remaining}</strong> из {backupStatus.total}.
        {:else}
          Резервные коды 2FA ещё не выпущены. Выпустите 8 одноразовых кодов, чтобы не потерять доступ при утрате телефона.
        {/if}
      </p>
    {/if}
    {#if !workspaceActive}
      <div class="button-row">
        <button class="secondary-button" on:click={openBackupModal}>
          {backupStatus && backupStatus.total > 0 ? 'Перевыпустить резервные коды 2FA' : 'Выпустить резервные коды 2FA'}
        </button>
      </div>
    {/if}
  {/if}
  <p class="muted">Для входа используется мастер-пароль{totpEnabled ? ' и код TOTP или одноразовый резервный код 2FA' : ''}. При потере устройства 2FA сбросить TOTP можно на экране входа, подтвердив мастер-пароль и ключ восстановления, две доли или аутентификатор.</p>
</section>
<section class="panel security-section"><h2>Шифрование и локальная защита</h2><p>Формат: {format || 'не определён'} · AES-256-GCM · Argon2id</p><p class="muted">Хранилище находится на вашем устройстве. Резервную копию следует хранить отдельно. Копия и временные файлы не считаются проверенными до успешной аутентификации.</p><p class="muted">Локальный анализ слабости — эвристика: длина, цифры и символы. Он не гарантирует стойкость пароля.</p></section>

{#if backupModalOpen}
  <Modal title="Резервные коды 2FA" busy={backupBusy} on:close={closeBackupModal}>
    {#if printedCodes.length}
      <p>Сохраните эти 8 одноразовых кодов на бумаге или в отдельном надёжном месте вне этого компьютера. PasswordSaver показывает их один раз и хранит только хеши.</p>
      <div class="backup-codes-grid" role="list" aria-label="Резервные коды 2FA">
        {#each printedCodes as code, i}
          <code class="backup-code-item" role="listitem">{i + 1}. {code}</code>
        {/each}
      </div>
      <p class="muted">Каждый код можно использовать один раз вместо 6-значного кода TOTP при входе или сбросе мастер-пароля. Прежние коды аннулированы.</p>
      <div class="dialog-buttons">
        <button class="primary-button" on:click={closeBackupModal}>Готово, я сохранил коды</button>
      </div>
    {:else}
      <p>Выпуск нового комплекта из 8 одноразовых кодов аннулирует все предыдущие неиспользованные резервные коды 2FA. Требуется актуальный 6-значный код из приложения аутентификации.</p>
      <form on:submit|preventDefault={submitBackupCodes}>
        <label>Текущий мастер-пароль
          <input type="password" autocomplete="current-password" bind:value={backupPassword} disabled={backupBusy} required />
        </label>
        <label>Код TOTP
          <input type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" bind:value={backupTotp} disabled={backupBusy} required />
        </label>
        {#if backupError}<p class="error" role="alert">{backupError}</p>{/if}
        <div class="dialog-buttons">
          <button type="button" class="secondary-button" disabled={backupBusy} on:click={closeBackupModal}>Отмена</button>
          <button type="submit" class="primary-button" disabled={backupBusy || !backupPassword || !backupTotp}>
            {backupBusy ? 'Выпуск…' : 'Выпустить 8 кодов'}
          </button>
        </div>
      </form>
    {/if}
  </Modal>
{/if}

<style>
  .backup-codes-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    margin: 12px 0;
  }
  .backup-code-item {
    font-family: monospace;
    font-size: 1.02rem;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
    text-align: center;
    user-select: all;
  }
  .readiness-list {
    list-style: none;
    padding: 0;
    margin: 10px 0;
    display: grid;
    gap: 6px;
  }
  .readiness-list li {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    padding: 6px 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.94rem;
  }
  .readiness-recs {
    margin: 8px 0 12px;
    display: grid;
    gap: 4px;
  }
  .readiness-recs p {
    margin: 0;
  }
  .warn-chip {
    background: rgba(217, 119, 6, 0.14);
    color: #b45309;
  }
  .danger-chip {
    background: rgba(220, 38, 38, 0.14);
    color: #b91c1c;
  }
</style>
