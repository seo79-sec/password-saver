<script>
  import { onMount, onDestroy, createEventDispatcher } from 'svelte';
  import Icon from './Icon.svelte';
  import {
    GetDevicesStatus, PrepareV3Devices, ConfirmV3Devices, CancelV3DevicesPreparation, OpenV3Devices,
    CreateAndSaveV3DeviceRequest, SaveV3DeviceRequest, SaveV3DeviceInvitation, OpenV3DeviceInvitation, SaveV3DeviceAnswer, SelectV3DeviceRole, ReviewV3DeviceRequest, IssueV3DeviceAnswer, OpenAndAcceptV3DeviceAnswer,
    ConfigureV3Relay, SetV3ExchangeEnabled, RunV3Exchange, PauseV3Exchange, DisconnectV3Exchange,
    ResolveV3Conflict, RevokeV3Device, ExportV3AndReturnLocal, ExportV3LocalBackup, UpdateV3RelayAccess,
    CancelV3DeviceSetup, ReadV3ConflictVersion, ExportV3ReconnectCheckpoint, ImportV3ReconnectCheckpoint,
    CancelV3Reconnect, ReviewV3Reconnect, ApplyV3ReconnectReview, ResumeV3Reconnect,
    SelectV3TransportMode, ProbeV3RelayConnection, SelectV3RelayFolder, OpenV3RelayFolder, SwitchV3TransportMode,
    StartManagedV3Pairing, CheckManagedV3Pairing, ApproveManagedV3Pairing, CancelManagedV3Pairing,
    LookupManagedV3Pairing, SubmitManagedV3PairingRequest, ClaimManagedV3Pairing,
    ListV3LANAddresses, StartV3LANHost, StopV3LANHost, CreateV3LANInvitation, GetV3LANInvitationStatus,
    CancelV3LANInvitation, ApproveV3LANDevice, DiscoverV3LANPeers, JoinV3LANByCode, SubmitV3LANRequest,
    CompleteV3LANJoin, RefreshV3LANPeerAddress, DiagnoseV3LAN,
  } from '../../wailsjs/go/main/App.js';
  import { friendlyBackendError } from '../security.js';

  const dispatch = createEventDispatcher();
  let state = { state: 'loading', peers: [], conflicts: [], transportMode: 'private', managedRelayAvailable: false, relayIsLocal: true };
  let error = '', message = '', busy = false, alive = true;
  let password = '', code = '', fingerprint = '', relay = 'https://localhost:8443', token = '', ca = '';
  let pairingCode = '', probeResult = null, pendingTransportSwitch = '', switchRelay = 'https://localhost:8443', switchToken = '', switchCA = '', switchPeerToken = '';
  let lanAddresses = [], lanSelectedIP = '', lanPeers = [], lanHostOrigin = '', lanShortCode = '', lanQRText = '', selectedLANCandidate = '', lanDiagnostic = null;
  let inspected = null, showVariantPassword = false, pendingRole = '';
  let reconnectReview = null, reconnectFlow = null, reconnectApplyChecked = false, reconnectSendChecked = false, reconnectStaleNotice = '';
  let preview = null, migrationChecked = false, fingerprintChecked = false, disconnectChecked = false, revokeChecked = false, cancelChecked = false;
  let showFinishPanel = false;
  let pendingLanSwitchHint = false;

  const labels = {
    'local-v2': 'Локальное хранилище',
    closed: 'Рабочая копия закрыта',
    owner: 'Подключение: основной ПК',
    recipient: 'Подключение: второй ПК',
    ready: 'Обмен настроен',
    disconnected: 'Обмен отключён',
    'disconnect-pending': 'Завершите отключение',
    'removal-pending': 'Завершите отзыв устройства',
    'local-v2-copy': 'Локальная копия v2',
  };
  const transportLabels = {
    lan: 'По локальной сети',
    private: 'Через мой сервер',
    managed: 'Через сервер PasswordSaver',
  };
  const isEditDeleteConflict = versions => Array.isArray(versions) && versions.some(v => v.deleted) && versions.some(v => !v.deleted);

  function formatTimestamp(unixSec) {
    if (!unixSec) return 'Ещё не выполнялась';
    try { return new Date(unixSec * 1000).toLocaleString('ru-RU'); } catch (_) { return String(unixSec); }
  }
  function clearReconnectUI(keepReview = false) {
    if (!keepReview) reconnectReview = null;
    reconnectFlow = null;
    reconnectApplyChecked = false;
    reconnectSendChecked = false;
  }
  function clearSwitchUI() {
    pendingTransportSwitch = '';
    pendingLanSwitchHint = false;
    switchToken = '';
    switchCA = '';
    probeResult = null;
  }
  async function refresh() {
    const next = await GetDevicesStatus();
    if (!alive) return;
    const replicaOrSessionChanged = next.sessionID !== state.sessionID || next.deviceID !== state.deviceID || (state.state === 'disconnected' && next.state !== 'disconnected');
    const generationChanged = next.generation !== state.generation;
    if (replicaOrSessionChanged) {
      if (inspected) inspected.password = '';
      inspected = null; showVariantPassword = false;
      clearReconnectUI(false);
      clearSwitchUI();
      reconnectStaleNotice = '';
    } else if (generationChanged) {
      if (inspected) inspected.password = '';
      inspected = null; showVariantPassword = false;
      if (reconnectFlow && reconnectFlow.generation !== next.generation) {
        clearReconnectUI(true);
        reconnectStaleNotice = 'Состояние изменилось. Повторите шаг «Сверить с HTTPS-реле».';
      }
    }
    if (next.fingerprint) fingerprint = next.fingerprint;
    if (next.managedPairing?.code && !pairingCode) pairingCode = next.managedPairing.code;
    if (next.lanStatus?.hostIP && !lanSelectedIP) lanSelectedIP = next.lanStatus.hostIP;
    const cands = next.lanStatus?.activeInvitation?.candidates || [];
    if (cands.length === 1 && !selectedLANCandidate) selectedLANCandidate = cands[0].fingerprint;
    if (selectedLANCandidate && !cands.some(c => c.fingerprint === selectedLANCandidate)) selectedLANCandidate = cands[0]?.fingerprint || '';
    state = next;
    if (next.transportMode === 'lan' && lanAddresses.length === 0) {
      try {
        const addrs = await ListV3LANAddresses();
        if (alive && Array.isArray(addrs)) {
          lanAddresses = addrs;
          if (!lanSelectedIP && addrs.length > 0) lanSelectedIP = addrs[0];
        }
      } catch (_) {}
    }
  }
  async function reconnectAction(fn) {
    reconnectStaleNotice = '';
    await action(async () => {
      try {
        const value = await fn();
        if (alive && value?.token) {
          reconnectFlow = value;
          reconnectApplyChecked = false;
          reconnectSendChecked = false;
          if (value.stage === 'connected') {
            clearReconnectUI(false);
            return 'Сессия подготовлена. Разрешите обмен и нажмите «Запустить обмен».';
          }
          return '';
        }
      } catch (e) {
        const msg = String(e?.message ?? e ?? '').toLowerCase();
        if (alive && /replica generation changed|exchange session changed|invalid replica reconnect confirmation/.test(msg)) {
          clearReconnectUI(true);
          reconnectStaleNotice = 'Состояние изменилось. Повторите шаг «Сверить с HTTPS-реле».';
        }
        throw e;
      }
    });
  }
  async function cancelReconnect() {
    password = ''; code = ''; token = '';
    await action(async () => {
      await CancelV3Reconnect(state.sessionID);
      if (alive) {
        clearReconnectUI(false);
        reconnectStaleNotice = '';
      }
    }, 'Повторное подключение отменено. Локальная очередь сохранена.');
  }
  async function inspect(record, version) {
    await action(async () => {
      const value = await ReadV3ConflictVersion(record, version, state.generation);
      if (alive) { if (inspected) inspected.password = ''; inspected = value; showVariantPassword = false; }
    });
  }
  async function action(fn, done = '', secured = false) {
    if (busy) return; busy = true; error = ''; message = '';
    try {
      const task = fn();
      if (secured) { password = ''; code = ''; token = ''; switchToken = ''; }
      const value = await task;
      if (!alive) return;
      message = done || (typeof value === 'string' ? value : '');
      await refresh();
      if (alive) dispatch('change', state);
    } catch (e) {
      if (alive) {
        error = friendlyBackendError(e);
        try { await refresh(); if (alive) dispatch('change', state); } catch (_) {}
      }
    } finally {
      if (secured) { password = ''; code = ''; token = ''; switchToken = ''; }
      if (alive) busy = false;
    }
  }
  const securedAction = (fn, done = '') => action(fn, done, true);
  function clearSetupUI() {
    password = ''; code = ''; token = ''; fingerprint = ''; pairingCode = '';
    probeResult = null; lanDiagnostic = null; lanShortCode = ''; lanQRText = '';
    lanHostOrigin = ''; lanPeers = []; selectedLANCandidate = '';
    fingerprintChecked = false; cancelChecked = false; migrationChecked = false;
  }
  async function chooseRole(role) {
    clearSetupUI();
    if (role === state.role) return;
    if (state.role || preview) { pendingRole = role; return; }
    await action(() => SelectV3DeviceRole(role, '', ''));
  }
  async function confirmRole() {
    await securedAction(async () => {
      await SelectV3DeviceRole(pendingRole, password, code);
      if (alive) { pendingRole = ''; preview = null; clearSetupUI(); }
    }, 'Роль изменена. Начните настройку заново с новым приглашением.');
  }
  async function chooseTransport(mode) {
    if (mode === 'managed' && !showManagedOption) return;
    probeResult = null; switchPeerToken = ''; lanDiagnostic = null; pendingLanSwitchHint = false; error = '';
    if (mode === effectiveMode && !pendingTransportSwitch) return;
    if (mode === effectiveMode && pendingTransportSwitch) {
      clearSwitchUI();
      return;
    }
    if (['ready', 'disconnected'].includes(state.state)) {
      pendingTransportSwitch = mode;
      if (mode === 'lan') {
        pendingLanSwitchHint = true;
        return;
      }
      switchRelay = mode === 'private' ? 'https://localhost:8443' : '';
      switchToken = '';
      switchCA = '';
      return;
    }
    await action(() => SelectV3TransportMode(mode), `Выбран режим «${transportLabels[mode] || mode}».`);
  }
  async function refreshLANAddresses() {
    await action(async () => {
      const addrs = await ListV3LANAddresses();
      if (alive && Array.isArray(addrs)) {
        lanAddresses = addrs;
        if ((!lanSelectedIP || !addrs.includes(lanSelectedIP)) && addrs.length > 0) lanSelectedIP = addrs[0];
      }
      return addrs?.length ? `Найдено локальных интерфейсов: ${addrs.length}.` : 'Локальные сетевые интерфейсы не обнаружены.';
    });
  }
  async function discoverLANPeers() {
    lanDiagnostic = null;
    await action(async () => {
      const peers = await DiscoverV3LANPeers();
      if (alive) {
        lanPeers = Array.isArray(peers) ? peers : [];
        if (lanPeers.length > 0 && !lanHostOrigin) lanHostOrigin = lanPeers[0].origin;
      }
      return peers?.length ? `Найдено ПК в локальной сети: ${peers.length}. Выберите основной ПК и введите код.` : 'ПК в локальной сети не найдены. Нажмите «Проверить локальную сеть» или введите адрес вручную.';
    });
  }
  async function diagnoseLAN() {
    lanDiagnostic = null;
    await action(async () => {
      const res = await DiagnoseV3LAN();
      if (alive) lanDiagnostic = res;
    });
  }
  async function confirmTransportSwitch() {
    const target = pendingTransportSwitch;
    await securedAction(async () => {
      const res = await SwitchV3TransportMode(password, code, target, target === 'private' ? switchRelay : '', switchToken, target === 'private' ? switchCA : '');
      if (alive) {
        clearSwitchUI();
        switchPeerToken = res?.peerToken || '';
        return `Способ синхронизации переключён на «${transportLabels[res?.transportMode] || target}». Записи и очередь (${res?.queue ?? 0}) сохранены.`;
      }
    });
  }
  async function probeConnection(originVal, tokenVal, caVal) {
    probeResult = null;
    await action(async () => {
      const res = await ProbeV3RelayConnection(originVal, tokenVal, caVal);
      if (alive) probeResult = res;
    });
  }
  async function selectRelayFolder() {
    await action(async () => {
      const dir = await SelectV3RelayFolder();
      return dir ? 'Папка частного реле сохранена: ' + dir : '';
    });
  }
  async function openRelayFolder() {
    await action(() => OpenV3RelayFolder(), 'Открыта папка частного реле.');
  }
  async function saveFile(fn, done) {
    await action(async () => {
      const path = await fn();
      return path ? done + ': ' + path : 'Файл подготовлен. Выберите папку, чтобы сохранить';
    });
  }
  async function createRequest() {
    await securedAction(async () => {
      const path = await CreateAndSaveV3DeviceRequest(password, code, fingerprint);
      return path ? 'Запрос сохранён: ' + path + '. Перенесите его на основной ПК.' : 'Файл подготовлен. Выберите папку, чтобы сохранить';
    });
  }
  async function issueAnswer() {
    await securedAction(async () => {
      const path = await IssueV3DeviceAnswer(password, code, state.requestFingerprint);
      return path ? 'Ответ сохранён: ' + path + '. Перенесите его на второй ПК.' : 'Файл подготовлен. Выберите папку, чтобы сохранить';
    });
  }
  async function acceptAnswer() {
    await securedAction(async () => {
      const accepted = await OpenAndAcceptV3DeviceAnswer(password, code, state.fingerprint);
      return accepted ? 'Ответ проверен. Теперь укажите адрес и токен вашего HTTPS-сервера.' : '';
    });
  }
  async function pause() {
    error = '';
    try {
      await PauseV3Exchange(state.sessionID, !state.paused);
      await refresh();
      if (alive) dispatch('change', state);
    } catch (e) {
      if (alive) {
        error = friendlyBackendError(e);
        try { await refresh(); if (alive) dispatch('change', state); } catch (_) {}
      }
    }
  }
  onMount(() => action(refresh));
  onDestroy(() => {
    alive = false;
    if (inspected) inspected.password = '';
    inspected = null; showVariantPassword = false;
    clearReconnectUI(false); clearSwitchUI();
    switchPeerToken = ''; reconnectStaleNotice = '';
    lanDiagnostic = null; lanShortCode = ''; lanQRText = ''; lanHostOrigin = ''; lanPeers = []; selectedLANCandidate = '';
    password = ''; code = ''; token = ''; fingerprint = ''; ca = ''; pairingCode = '';
    if (preview) CancelV3DevicesPreparation(preview.token).catch(() => {});
    preview = null;
  });
  async function prepare() {
    await securedAction(async () => {
      const value = await PrepareV3Devices(password, code);
      if (!alive) { await CancelV3DevicesPreparation(value.token); return; }
      preview = value; migrationChecked = false;
    });
  }
  async function confirm() {
    if (!preview || !migrationChecked) return;
    await securedAction(async () => {
      await ConfirmV3Devices(preview.token, password, code);
      preview = null;
    }, 'Копия v3 готова. Теперь подключите второе устройство.');
  }
  async function cancel() {
    password = ''; code = ''; token = '';
    if (preview) {
      const id = preview.token; preview = null;
      await action(() => CancelV3DevicesPreparation(id));
    }
  }

  $: effectiveMode = state.transportMode === 'lan' ? 'lan' : state.transportMode === 'managed' ? 'managed' : 'private';
  $: showManagedOption = Boolean(state.managedRelayAvailable || state.transportMode === 'managed');
  $: isConnectedState = ['ready', 'disconnected', 'disconnect-pending', 'removal-pending'].includes(state.state);
  $: canChooseTransport = !busy && !['loading', 'closed', 'local-v2-copy', 'disconnect-pending', 'removal-pending'].includes(state.state);
  $: canChooseRole = !busy && ['local-v2', 'owner', 'recipient'].includes(state.state);
  $: canFinishExchange = ['owner', 'recipient', 'ready', 'disconnected', 'disconnect-pending'].includes(state.state);
  $: step1Done = Boolean(reconnectReview);
  $: step2Done = Boolean(reconnectFlow);
  $: step3Short = Boolean(reconnectFlow?.shortPath);
  $: step3Done = Boolean(reconnectFlow && (reconnectFlow.stage === 'send' || reconnectFlow.stage === 'matching'));
</script>

<header class="page-heading">
  <div>
    <h1>Устройства</h1>
    <p>Синхронизация паролей между вашими компьютерами</p>
  </div>
</header>

<section class="panel devices-panel" aria-label="Управление устройствами">
  <div class="state-row">
    <div class="state-summary">
      <h2>{labels[state.state] || 'Проверка состояния'}</h2>
      {#if isConnectedState}
        <p class="muted state-sub">{state.exchangeStatusText || labels[state.state]} · {transportLabels[effectiveMode] || 'Через мой сервер'}</p>
      {/if}
    </div>
    <div class="button-row">
      {#if canFinishExchange}
        <button type="button" class="secondary-button finish-trigger" disabled={busy} on:click={() => { showFinishPanel = !showFinishPanel; }}>
          <Icon name="power" size={16}/>Завершить обмен устройств
        </button>
      {/if}
      <button type="button" class="secondary-button" disabled={busy} on:click={() => action(refresh)}>Обновить состояние</button>
    </div>
  </div>

  <!-- 3 понятные плитки выбора способа синхронизации -->
  <div class="mode-section">
    <h3 class="section-label">1. Способ синхронизации</h3>
    <div class="transport-tiles" role="group" aria-label="Как синхронизировать устройства?">
      <button
        type="button"
        class="mode-tile"
        class:active={(pendingTransportSwitch || effectiveMode) === 'lan'}
        aria-pressed={(pendingTransportSwitch || effectiveMode) === 'lan'}
        disabled={!canChooseTransport}
        on:click={() => chooseTransport('lan')}
      >
        <div class="tile-top">
          <span class="tile-icon"><Icon name="wifi" size={20}/></span>
          {#if effectiveMode === 'lan' && !pendingTransportSwitch}<span class="tile-badge">Выбрано</span>{/if}
        </div>
        <strong>По локальной сети</strong>
        <span>Прямой обмен между двумя ПК в одной Wi-Fi или локальной сети. Без интернета и серверов.</span>
      </button>

      <button
        type="button"
        class="mode-tile"
        class:active={(pendingTransportSwitch || effectiveMode) === 'private'}
        aria-pressed={(pendingTransportSwitch || effectiveMode) === 'private'}
        disabled={!canChooseTransport}
        on:click={() => chooseTransport('private')}
      >
        <div class="tile-top">
          <span class="tile-icon"><Icon name="server" size={20}/></span>
          {#if effectiveMode === 'private' && !pendingTransportSwitch}<span class="tile-badge">Выбрано</span>{/if}
        </div>
        <strong>Через мой сервер</strong>
        <span>Синхронизация через ваше частное HTTPS-реле с TLS и отдельными токенами.</span>
      </button>

      <button
        type="button"
        class="mode-tile"
        class:active={(pendingTransportSwitch || effectiveMode) === 'managed'}
        class:tile-soon={!showManagedOption}
        aria-pressed={(pendingTransportSwitch || effectiveMode) === 'managed'}
        disabled={!canChooseTransport || !showManagedOption}
        on:click={() => chooseTransport('managed')}
      >
        <div class="tile-top">
          <span class="tile-icon"><Icon name="cloud" size={20}/></span>
          {#if effectiveMode === 'managed' && !pendingTransportSwitch}
            <span class="tile-badge">Выбрано</span>
          {:else if !showManagedOption}
            <span class="tile-badge muted-badge">Не включено</span>
          {/if}
        </div>
        <strong>Через сервер PasswordSaver</strong>
        <span>{showManagedOption ? 'Автоматическая настройка адреса, TLS и токенов. Сервер видит только шифротекст.' : 'Доступно в сборках с подключённым адресом сервера.'}</span>
      </button>
    </div>
  </div>

  <!-- Выбор роли на этом ПК (виден при настройке) -->
  {#if canChooseRole}
    <div class="mode-section">
      <h3 class="section-label">2. Что сделать на этом компьютере?</h3>
      <div class="role-tiles" role="group" aria-label="Что сделать на этом компьютере?">
        <button
          type="button"
          class="role-tile"
          class:active={state.role === 'owner'}
          aria-pressed={state.role === 'owner'}
          disabled={busy}
          on:click={() => chooseRole('owner')}
        >
          <span class="tile-icon"><Icon name="upload" size={20}/></span>
          <div>
            <strong>Передать пароли с этого ПК</strong>
            <span>Этот компьютер будет основным</span>
          </div>
        </button>
        <button
          type="button"
          class="role-tile"
          class:active={state.role === 'recipient'}
          aria-pressed={state.role === 'recipient'}
          disabled={busy}
          on:click={() => chooseRole('recipient')}
        >
          <span class="tile-icon"><Icon name="download" size={20}/></span>
          <div>
            <strong>Получить пароли на этот ПК</strong>
            <span>Подключить как второе устройство</span>
          </div>
        </button>
      </div>
    </div>
  {/if}

  {#if error}
    <div class="device-error" role="alert">{error}</div>
  {/if}
  {#if message}
    <p class="status-banner" role="status">{message}</p>
  {/if}
  {#if probeResult}
    <div class={probeResult.ok ? 'reconnect-box' : 'device-error'} role={probeResult.ok ? 'status' : 'alert'}>
      <strong>Проверка подключения ({probeResult.category}):</strong> {probeResult.message}
    </div>
  {/if}
  {#if lanDiagnostic}
    <div class={lanDiagnostic.ok ? 'reconnect-box' : 'device-error'} role={lanDiagnostic.ok ? 'status' : 'alert'}>
      <p><strong>Проверка локальной сети ({lanDiagnostic.category}):</strong> {lanDiagnostic.message}</p>
      {#if lanDiagnostic.details}<p>{lanDiagnostic.details}</p>{/if}
      <div class="button-row">
        <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Повторить проверку</button>
        {#if !lanDiagnostic.ok && lanDiagnostic.fallbackModes?.length}
          {#each lanDiagnostic.fallbackModes as fallbackMode}
            <button class="secondary-button" disabled={busy} on:click={() => chooseTransport(fallbackMode)}>Перейти на «{transportLabels[fallbackMode] || fallbackMode}»</button>
          {/each}
        {/if}
      </div>
    </div>
  {/if}
  {#if switchPeerToken}
    <div class="reconnect-box" role="status">
      <p><strong>Токен для второго устройства</strong> (показан один раз — передайте его на второй ПК):</p>
      <output class="fingerprint">{switchPeerToken}</output>
      <button class="text-button" on:click={() => { switchPeerToken = ''; }}>Скрыть токен второго устройства</button>
    </div>
  {/if}

  {#if !['loading', 'local-v2-copy'].includes(state.state)}
    <fieldset disabled={busy} class="credentials">
      <legend>Подтверждение для защищённых действий</legend>
      <label>Мастер-пароль<input type="password" autocomplete="off" bind:value={password}/></label>
      <label>Код TOTP, если включён<input inputmode="numeric" autocomplete="off" maxlength="6" bind:value={code}/></label>
    </fieldset>
  {/if}

  <!-- Панель «Завершить обмен устройств» -->
  {#if showFinishPanel && canFinishExchange}
    <div class="finish-box" role="region" aria-label="Завершение обмена устройств">
      <div class="finish-head">
        <h3>Завершить обмен устройств</h3>
        <button type="button" class="text-button" on:click={() => { showFinishPanel = false; pendingLanSwitchHint = false; }}>Скрыть</button>
      </div>
      {#if pendingLanSwitchHint}
        <p class="muted">Чтобы перейти с удалённого сервера на локальную сеть, сначала завершите текущий обмен, а затем подключите устройства заново по локальной сети. Все пароли сохранятся.</p>
      {/if}
      {#if state.state === 'ready'}
        <p class="muted">Остановит синхронизацию с реле. Все ваши пароли и локальная очередь изменений сохранятся на этом компьютере.</p>
        <label class="check"><input type="checkbox" bind:checked={disconnectChecked}/>Хочу отключить обмен с сохранением записей и очереди</label>
        <div class="button-row">
          <button class="secondary-button" disabled={busy || !disconnectChecked || state.conflicts?.length > 0} on:click={() => action(async () => { await DisconnectV3Exchange(state.sessionID); disconnectChecked = false; }, 'Обмен отключён. Сохранённая очередь не отправляется.')}>Отключить обмен</button>
        </div>
      {:else if state.state === 'disconnect-pending'}
        <p class="muted">Сетевая сессия закрыта, осталось подтвердить отключение в локальной базе.</p>
        <button class="primary-button" disabled={busy} on:click={() => action(() => DisconnectV3Exchange(state.sessionID), 'Обмен полностью отключён.')}>Повторить отключение</button>
      {:else if state.state === 'disconnected'}
        <p class="muted">Обмен уже отключён. Чтобы полностью выйти из режима синхронизации и работать локально (или настроить локальную сеть заново), введите мастер-пароль выше и нажмите кнопку ниже.</p>
        <button class="primary-button" disabled={busy || !password || state.conflicts?.length > 0} on:click={() => securedAction(async () => { await ExportV3AndReturnLocal(password, code); showFinishPanel = false; pendingLanSwitchHint = false; }, 'Обмен завершён. Проверенная копия сохранена, открыт локальный режим.')}>Экспортировать v2 и продолжить локально</button>
      {:else if state.state === 'owner' || state.state === 'recipient'}
        <p class="muted">Отменит незавершённую настройку синхронизации и вернёт обычное локальное хранилище. Исходные пароли не пострадают.</p>
        <label class="check"><input type="checkbox" bind:checked={cancelChecked}/>Отменить настройку и удалить только эту неподключённую копию. Исходный v2 сохранён; уже выданный снимок может остаться у получателя.</label>
        <button class="secondary-button" disabled={busy || !password || !cancelChecked} on:click={() => securedAction(async () => { await CancelV3DeviceSetup(password, code); if (alive) { clearSetupUI(); showFinishPanel = false; } }, 'Настройка отменена. Открыто локальное хранилище.')}>Отменить настройку устройства</button>
      {/if}
    </div>
  {/if}

  {#if pendingTransportSwitch}
    <div class="reconnect-box">
      <h3>Переключить способ синхронизации на «{transportLabels[pendingTransportSwitch]}»?</h3>
      {#if pendingTransportSwitch === 'lan'}
        {#if state.state === 'ready'}
          <p class="muted">Сейчас хранилище привязано к удалённому серверу. Чтобы перейти на прямой обмен по локальной сети, сначала отключите обмен с сервером (все пароли сохранятся), затем вернитесь в локальный режим и подключите ПК по локальной сети.</p>
          <label class="check"><input type="checkbox" bind:checked={disconnectChecked}/>Хочу отключить обмен с сохранением записей и очереди</label>
          <div class="button-row">
            <button class="primary-button" disabled={busy || !disconnectChecked || state.conflicts?.length > 0} on:click={() => action(async () => { await DisconnectV3Exchange(state.sessionID); disconnectChecked = false; }, 'Обмен с сервером отключён. Теперь завершите переход в локальный режим.')}>Отключить обмен</button>
            <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
          </div>
        {:else}
          <p class="muted">Обмен с удалённым сервером уже отключён. Введите мастер-пароль выше и завершите выход в локальный режим — после этого вы сможете настроить прямой обмен по локальной сети без потери паролей.</p>
          <div class="button-row">
            <button class="primary-button" disabled={busy || !password || state.conflicts?.length > 0} on:click={() => securedAction(async () => { await ExportV3AndReturnLocal(password, code); clearSwitchUI(); }, 'Переход в локальный режим завершён. Все записи сохранены.')}>Экспортировать v2 и продолжить локально</button>
            <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
          </div>
        {/if}
      {:else if pendingTransportSwitch === 'private'}
        <p class="muted">Локальные записи и очередь сохранятся. Перед переключением проверяется доступность нового сервера.</p>
        <details open><summary>Параметры сервера</summary>
          <label>HTTPS-адрес нового реле<input type="url" autocomplete="off" bind:value={switchRelay}/></label>
          <label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={switchToken}/></label>
          <label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={switchCA}></textarea></label>
        </details>
        <div class="button-row">
          <button class="secondary-button" disabled={busy} on:click={() => probeConnection(switchRelay, switchToken, switchCA)}>Проверить подключение</button>
          <button class="primary-button" disabled={busy || !password || !switchToken} on:click={confirmTransportSwitch}>Подтвердить переключение</button>
          <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
        </div>
      {:else}
        <p class="muted">Локальные записи и очередь сохранятся. Перед переключением проверяется доступность нового сервера.</p>
        {#if state.role === 'recipient'}
          <label>Токен второго устройства с основного ПК<input type="password" autocomplete="off" maxlength="64" bind:value={switchToken}/></label>
        {:else}
          <p class="muted">Основной ПК зарегистрирует пространство на сервере ({state.managedRelayURL}) и автоматически получит новые токены.</p>
        {/if}
        <div class="button-row">
          <button class="primary-button" disabled={busy || !password || (state.role === 'recipient' && !switchToken)} on:click={confirmTransportSwitch}>Подтвердить переключение</button>
          <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
        </div>
      {/if}
    </div>
  {:else if pendingRole}
    <div class="reconnect-box">
      <h3>Сменить роль этого компьютера?</h3>
      <p class="muted">Текущая незавершённая настройка будет отменена, исходные пароли сохранятся.</p>
      <div class="button-row">
        <button class="primary-button" disabled={busy || (['owner', 'recipient'].includes(state.state) && !password)} on:click={confirmRole}>Подтвердить смену роли</button>
        <button class="secondary-button" disabled={busy} on:click={() => { pendingRole = ''; clearSetupUI(); }}>Оставить текущую роль</button>
      </div>
    </div>
  {:else if state.state === 'closed'}
    <div class="action-card">
      <p class="muted">Введите мастер-пароль выше, чтобы открыть рабочую копию v3.</p>
      <button class="primary-button" disabled={busy || !password} on:click={() => securedAction(() => OpenV3Devices(password, code), 'Копия открыта.')}>Открыть рабочую копию</button>
    </div>
  {:else if state.state === 'local-v2'}
    {#if state.role === 'owner'}
      <div class="action-card">
        <h3>Шаг 1. Подготовьте пароли к передаче</h3>
        <p class="muted">{effectiveMode === 'lan' ? 'Создаст рабочую копию v3 и позволит получить короткий код для второго ПК в локальной сети.' : effectiveMode === 'managed' ? 'Создаст рабочую копию v3 и позволит получить одноразовый код подключения.' : 'Создаст рабочую копию v3 и позволит сохранить файл приглашения для второго ПК.'}</p>
        {#if preview}
          <div class="reconnect-box">
            <h4>Проверка переноса</h4>
            <p>Записей к переносу: <strong>{preview.count}</strong></p>
            <p class="fingerprint">SHA-256 исходника: {preview.sourceSHA256}</p>
            <label class="check"><input type="checkbox" bind:checked={migrationChecked}/>Проверил количество и хочу активировать отдельную копию v3</label>
            <p class="muted">Введите мастер-пароль выше ещё раз для подтверждения.</p>
            <div class="button-row">
              <button class="primary-button" disabled={busy || !migrationChecked || !password} on:click={confirm}>Активировать копию v3</button>
              <button class="secondary-button" disabled={busy} on:click={cancel}>Отменить перенос</button>
            </div>
          </div>
        {:else}
          <button class="primary-button" disabled={busy || !password} on:click={prepare}>Подготовить перенос в v3</button>
        {/if}
      </div>
    {:else if state.role === 'recipient'}
      <div class="action-card">
        {#if effectiveMode === 'lan'}
          <h3>Шаг 1. Найдите основной ПК в локальной сети</h3>
          <p class="muted">Нажмите поиск, выберите основной компьютер и введите короткий код с его экрана.</p>
          <div class="button-row">
            <button class="secondary-button" disabled={busy} on:click={discoverLANPeers}>Найти компьютер в локальной сети</button>
            <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
          </div>
          {#if lanPeers.length}
            <div class="reconnect-box">
              <p><strong>Найденные компьютеры:</strong></p>
              {#each lanPeers as peer}
                <label class="check">
                  <input type="radio" name="lan-peer" value={peer.origin} checked={lanHostOrigin === peer.origin} on:change={() => { lanHostOrigin = peer.origin; }}/>
                  <span><strong>{peer.deviceName}</strong> — <code>{peer.host}:{peer.port}</code></span>
                </label>
              {/each}
            </div>
          {/if}
          <label>Короткий код с основного ПК<input autocomplete="off" placeholder="XXXX-XXXX" maxlength="16" bind:value={lanShortCode}/></label>
          <details>
            <summary>Подключение по QR-коду или прямому адресу</summary>
            <label>Локальный адрес основного ПК<input autocomplete="off" placeholder="https://192.168.1.10:..." bind:value={lanHostOrigin}/></label>
            <label>Текст QR-приглашения<textarea rows="2" bind:value={lanQRText}></textarea></label>
          </details>
          <button class="secondary-button" disabled={busy || (!lanQRText.trim() && (!lanHostOrigin.trim() || !lanShortCode.trim()))} on:click={() => action(async () => { const p = await JoinV3LANByCode(lanHostOrigin, lanShortCode, lanQRText); if (alive && p?.ownerFingerprint) { fingerprint = p.ownerFingerprint; return `Приглашение от «${p.hostDeviceName}» проверено. Теперь отправьте запрос.`; } })}>Найти приглашение по локальной сети</button>
          {#if state.lanStatus?.joinOwnerFingerprint || state.fingerprint}
            <div class="reconnect-box" role="status">
              {#if state.lanStatus?.joinHostDeviceName}<p>Основной ПК: <strong>{state.lanStatus.joinHostDeviceName}</strong></p>{/if}
              <p class="muted">Отпечаток владельца:</p><output class="fingerprint">{state.lanStatus?.joinOwnerFingerprint || state.fingerprint}</output>
            </div>
            <h3>Шаг 2. Отправьте запрос на основной ПК</h3>
            <p class="muted">Введите мастер-пароль выше и нажмите кнопку — затем сверьте код на обоих экранах.</p>
            <button class="primary-button" disabled={busy || !password} on:click={() => securedAction(async () => { const r = await SubmitV3LANRequest(password, code); return `Запрос отправлен. Код сверки: ${r?.verificationCode || ''}. Подтвердите его на основном ПК.`; })}>Отправить запрос по локальной сети</button>
          {/if}
        {:else if effectiveMode === 'managed'}
          <h3>Шаг 1. Введите одноразовый код с основного ПК</h3>
          <label>Код подключения с основного ПК<input autocomplete="off" placeholder="XXXX-XXXX-XXXX" maxlength="20" bind:value={pairingCode}/></label>
          <div class="button-row">
            <button class="secondary-button" disabled={busy || !pairingCode.trim()} on:click={() => action(async () => { const fp = await LookupManagedV3Pairing(pairingCode); if (fp && alive) { fingerprint = fp; return 'Приглашение найдено и проверено.'; } })}>Найти приглашение по коду</button>
            <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const fp = await OpenV3DeviceInvitation(); if (fp && alive) { fingerprint = fp; return 'Приглашение проверено.'; } })}>Открыть приглашение с другого ПК</button>
          </div>
          {#if state.fingerprint}<p class="muted">Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>{/if}
          <h3>Шаг 2. Отправьте запрос на подключение</h3>
          <button class="primary-button" disabled={busy || !password || fingerprint.length !== 64 || !pairingCode.trim()} on:click={() => securedAction(async () => { await SubmitManagedV3PairingRequest(password, code, pairingCode, fingerprint); return 'Запрос отправлен. Подтвердите его на основном ПК.'; })}>Отправить запрос на подключение</button>
        {:else}
          <h3>Шаг 1. Откройте приглашение с основного ПК</h3>
          <p class="muted">Выберите файл <code>passwordsaver-invitation.json</code>, сохранённый на основном компьютере.</p>
          <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const fp = await OpenV3DeviceInvitation(); if (fp && alive) { fingerprint = fp; return 'Приглашение проверено. Теперь создайте запрос.'; } })}>Открыть приглашение с другого ПК</button>
          {#if state.fingerprint}<p class="muted">Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>{/if}
          <details><summary>Ручной ввод отпечатка</summary><label>Отпечаток владельца (64 hex)<input autocomplete="off" maxlength="64" bind:value={fingerprint}/></label></details>
          <h3>Шаг 2. Сохраните запрос для основного ПК</h3>
          <button class="primary-button" disabled={busy || !password || fingerprint.length !== 64} on:click={createRequest}>Создать и сохранить запрос</button>
        {/if}
      </div>
    {:else}
      <p class="muted">Выберите выше, хотите ли вы передать пароли с этого ПК или получить их на этот ПК.</p>
    {/if}
  {:else if state.state === 'owner' || state.state === 'recipient'}
    <div class="action-card">
      {#if effectiveMode === 'lan'}
        {#if state.state === 'owner'}
          <h3>Шаг 2. Подключите второй ПК по локальной сети</h3>
          <div class="button-row align-end">
            <label class="inline-field">Сетевой интерфейс
              <select bind:value={lanSelectedIP} disabled={busy}>
                {#if lanAddresses.length === 0}<option value="">Не найден (нажмите «Обновить»)</option>{/if}
                {#each lanAddresses as addr}<option value={addr}>{addr}</option>{/each}
              </select>
            </label>
            <button class="secondary-button" disabled={busy} on:click={refreshLANAddresses}>Обновить интерфейсы</button>
          </div>
          {#if !state.lanStatus?.activeInvitation}
            <div class="button-row">
              <button class="primary-button" disabled={busy || !password || !lanSelectedIP} on:click={() => securedAction(() => CreateV3LANInvitation(password, code, lanSelectedIP), 'Код приглашения готов (действует 5 минут).')}>Открыть приглашение по локальной сети</button>
              <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
            </div>
          {:else}
            {@const inv = state.lanStatus.activeInvitation}
            <div class="reconnect-box">
              <p><strong>Короткий код для второго ПК:</strong></p>
              <output class="fingerprint pairing-code">{inv.code}</output>
              <p class="muted">Адрес: <code>{inv.origin}</code> · Действует до {formatTimestamp(inv.expiresAt)}{inv.expired ? ' · Истёк' : ''}</p>
              {#if inv.qr}
                <details>
                  <summary>Показать QR-код (дополнительный путь)</summary>
                  <img class="lan-qr" src={inv.qr} alt="QR-код локального приглашения"/>
                  <output class="fingerprint">{inv.qrText}</output>
                </details>
              {/if}
              <div class="button-row">
                <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const st = await GetV3LANInvitationStatus(inv.id); return st?.candidates?.length ? `Получено запросов: ${st.candidates.length}. Сверьте код и подтвердите.` : 'Запросов пока нет. Введите код на втором ПК.'; })}>Проверить подключения</button>
                <button class="secondary-button" disabled={busy} on:click={() => action(() => CancelV3LANInvitation(inv.id), 'Локальное приглашение отменено.')}>Отменить приглашение</button>
                <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
              </div>
            </div>
            {#if inv.candidates?.length}
              <div class="reconnect-box">
                <h3>Шаг 3. Сверьте код и подтвердите второе устройство</h3>
                {#each inv.candidates as cand}
                  <label class="check">
                    <input type="radio" name="lan-cand" value={cand.fingerprint} checked={selectedLANCandidate === cand.fingerprint} on:change={() => { selectedLANCandidate = cand.fingerprint; fingerprintChecked = false; }}/>
                    <span>
                      <strong>{cand.deviceName}</strong> · Код сверки: <strong class="pairing-code">{cand.verificationCode}</strong><br/>
                      <small class="fingerprint">SHA-256: {cand.fingerprint}</small>
                    </span>
                  </label>
                {/each}
                <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил имя устройства и код сверки на обоих ПК и разрешаю передать записи этому устройству</label>
                <button class="primary-button" disabled={busy || !password || !fingerprintChecked || !selectedLANCandidate} on:click={() => securedAction(() => ApproveV3LANDevice(password, code, inv.id, selectedLANCandidate), 'Устройство подключено. Теперь можно запускать обмен.')}>Подтвердить устройство</button>
              </div>
            {/if}
          {/if}
        {:else}
          <h3>Шаг 3. Сверьте код и завершите подключение</h3>
          {#if state.lanStatus?.joinHostDeviceName}<p>Основной ПК: <strong>{state.lanStatus.joinHostDeviceName}</strong></p>{/if}
          {#if state.lanStatus?.joinVerificationCode}
            <div class="reconnect-box" role="status">
              <p><strong>Код сверки (должен совпадать с экраном основного ПК):</strong></p>
              <output class="fingerprint pairing-code">{state.lanStatus.joinVerificationCode}</output>
            </div>
          {/if}
          <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил код сверки и отпечаток владельца с экраном основного ПК</label>
          <div class="button-row">
            <button class="primary-button" disabled={busy || !password || !fingerprintChecked} on:click={() => securedAction(() => CompleteV3LANJoin(password, code, state.fingerprint), 'Подключение по локальной сети завершено.')}>Завершить подключение по локальной сети</button>
            <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
          </div>
        {/if}
      {:else if effectiveMode === 'managed'}
        {#if state.state === 'owner'}
          <h3>Шаг 2. Подключите второй ПК через сервер PasswordSaver</h3>
          {#if !state.managedPairing?.code}
            <button class="primary-button" disabled={busy || !password} on:click={() => securedAction(async () => { const slot = await StartManagedV3Pairing(password, code); if (alive && slot?.code) pairingCode = slot.code; return 'Код подключения создан. Введите его на втором ПК.'; })}>Добавить устройство</button>
          {:else}
            <div class="reconnect-box">
              <p><strong>Одноразовый код подключения:</strong></p>
              <output class="fingerprint pairing-code">{state.managedPairing.code}</output>
              <p class="muted">Действует до {formatTimestamp(state.managedPairing.expiresAt)}</p>
              <div class="button-row">
                <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const st = await CheckManagedV3Pairing(); return st?.requestFingerprint ? 'Запрос со второго ПК получен. Сверьте отпечаток и подтвердите.' : 'Запрос пока не поступил.'; })}>Проверить запрос</button>
                <button class="secondary-button" disabled={busy} on:click={() => action(() => CancelManagedV3Pairing(), 'Код подключения отменён.')}>Отменить код подключения</button>
              </div>
            </div>
            {#if state.requestFingerprint}
              <h3>Шаг 3. Подтвердите второе устройство</h3>
              <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток запроса на обоих ПК и разрешаю передать записи этому устройству</label>
              <button class="primary-button" disabled={busy || !password || !fingerprintChecked} on:click={() => securedAction(() => ApproveManagedV3Pairing(password, code, state.requestFingerprint), 'Устройство подтверждено.')}>Подтвердить устройство</button>
            {/if}
          {/if}
        {:else}
          <h3>Шаг 3. Завершите подключение после подтверждения</h3>
          <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток владельца и мой запрос с первым ПК</label>
          <button class="primary-button" disabled={busy || !password || !fingerprintChecked} on:click={() => securedAction(() => ClaimManagedV3Pairing(password, code, state.fingerprint), 'Подключение завершено.')}>Принять ответ и завершить подключение</button>
        {/if}
      {:else}
        {#if state.state === 'owner'}
          {#if !state.answerPrepared && state.peers?.length !== 2}
            <h3>Шаг 2. Передайте приглашение и примите запрос</h3>
            <div class="button-row">
              <button class="secondary-button" disabled={busy} on:click={() => saveFile(SaveV3DeviceInvitation, 'Приглашение сохранено')}>Сохранить приглашение для второго ПК</button>
              <button class="secondary-button" disabled={busy} on:click={() => { fingerprintChecked = false; action(async () => { const fp = await ReviewV3DeviceRequest(); return fp ? 'Запрос проверен. Подтвердите передачу ниже.' : ''; }); }}>Открыть запрос со второго ПК</button>
            </div>
            <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток запроса на обоих ПК и разрешаю передать записи этому устройству</label>
            <button class="primary-button" disabled={busy || !password || !fingerprintChecked || !state.requestFingerprint} on:click={issueAnswer}>Подтвердить и сохранить ответ</button>
          {:else}
            <h3>Ответ готов для второго ПК</h3>
            <p class="muted">Сохраните <code>passwordsaver-answer.cbor</code> и откройте его на втором компьютере.</p>
            <button class="secondary-button" disabled={busy || !state.answerPrepared} on:click={() => saveFile(SaveV3DeviceAnswer, 'Ответ сохранён')}>Сохранить подготовленный ответ</button>
          {/if}
        {:else if state.peers?.length !== 2}
          <h3>Шаг 3. Откройте ответ с основного ПК</h3>
          <div class="button-row">
            <button class="secondary-button" disabled={busy} on:click={() => saveFile(SaveV3DeviceRequest, 'Запрос сохранён')}>Сохранить подготовленный запрос</button>
          </div>
          <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток владельца и мой запрос с первым ПК</label>
          <button class="primary-button" disabled={busy || !password || !fingerprintChecked} on:click={acceptAnswer}>Открыть ответ с первого ПК</button>
        {:else}
          <h3>Устройства связаны — укажите адрес сервера</h3>
        {/if}
        {#if state.peers?.length === 2}
          <details open><summary>Параметры частного HTTPS-сервера</summary>
            <label>HTTPS-адрес реле<input type="url" autocomplete="off" bind:value={relay}/></label>
            <label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label>
            <label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={ca}></textarea></label>
          </details>
          <div class="button-row">
            <button class="secondary-button" disabled={busy} on:click={() => probeConnection(relay, token, ca)}>Проверить подключение</button>
            <button class="primary-button" disabled={busy || !password || !token} on:click={() => securedAction(() => ConfigureV3Relay(password, code, relay, token, ca), 'Привязка к серверу сохранена.')}>Сохранить привязку реле</button>
          </div>
          {#if state.relayIsLocal}
            <div class="button-row">
              {#if state.localRelayDir}
                <button class="secondary-button" disabled={busy} on:click={openRelayFolder}>Открыть папку реле</button>
                <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Изменить папку реле</button>
              {:else}
                <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Выбрать папку реле</button>
              {/if}
            </div>
          {/if}
        {/if}
      {/if}

      <details class="tech-details">
        <summary>Отпечатки и отмена настройки</summary>
        <p class="muted">Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>
        {#if state.requestFingerprint}<p class="muted">Отпечаток запроса второго ПК:</p><output class="fingerprint">{state.requestFingerprint}</output>{/if}
        <label class="check"><input type="checkbox" bind:checked={cancelChecked}/>Отменить настройку и удалить только эту неподключённую копию. Исходный v2 сохранён; уже выданный снимок может остаться у получателя.</label>
        <button class="secondary-button" disabled={busy || !password || !cancelChecked} on:click={() => securedAction(async () => { await CancelV3DeviceSetup(password, code); if (alive) clearSetupUI(); }, 'Настройка отменена. Открыт исходный v2 без сетевых запросов.')}>Отменить настройку устройства</button>
      </details>
    </div>
  {:else if isConnectedState}
    <!-- Компактная сводка состояния обмена -->
    <div class="status-pills">
      <div class="stat-pill"><span>Последняя синхронизация</span><strong>{formatTimestamp(state.lastSyncAt)}</strong></div>
      <div class="stat-pill"><span>Очередь отправки</span><strong>{state.queue ?? 0}</strong></div>
      <div class="stat-pill"><span>Устройства</span><strong>{state.peers?.length || 1}</strong></div>
    </div>
    {#if state.lastRun?.summary}
      <p class="muted run-summary">{state.lastRun.summary}{#if state.lastRun?.errorReason} <span class="error-inline">Причина: {state.lastRun.errorReason}</span>{/if}</p>
    {/if}

    {#if state.answerPrepared && state.peers?.length === 2 && state.state === 'ready'}
      <div class="reconnect-box">
        <p>Если ответ ещё не перенесён на второй ПК, сохраните файл и откройте его там.</p>
        <button class="secondary-button" disabled={busy} on:click={() => saveFile(SaveV3DeviceAnswer, 'Ответ сохранён')}>Сохранить подготовленный ответ</button>
      </div>
    {/if}

    <!-- Основные действия для текущего состояния -->
    {#if effectiveMode === 'lan'}
      <div class="reconnect-box">
        {#if state.lanStatus?.isHost}
          <p><strong>Локальный транспорт:</strong> {state.lanStatus.hostRunning ? `запущен (${state.lanStatus.hostOrigin})` : 'остановлен (запустите перед обменом)'}</p>
          {#if !state.lanStatus.hostRunning}
            <div class="button-row align-end">
              <label class="inline-field">Сетевой интерфейс
                <select bind:value={lanSelectedIP} disabled={busy}>
                  {#if lanAddresses.length === 0}<option value="">По умолчанию</option>{/if}
                  {#each lanAddresses as addr}<option value={addr}>{addr}</option>{/each}
                </select>
              </label>
              <button class="secondary-button" disabled={busy} on:click={refreshLANAddresses}>Обновить интерфейсы</button>
            </div>
          {/if}
        {:else}
          <p class="muted">Если IP-адрес основного ПК сменился, нажмите «Найти основной ПК (обновить адрес)».</p>
        {/if}
        <div class="button-row">
          {#if state.lanStatus?.isHost}
            {#if state.lanStatus.hostRunning}
              <button class="secondary-button" disabled={busy} on:click={() => action(() => StopV3LANHost(), 'Локальный транспорт остановлен.')}>Остановить локальный транспорт</button>
            {:else}
              <button class="primary-button" disabled={busy || !password} on:click={() => securedAction(() => StartV3LANHost(password, code, lanSelectedIP), 'Локальный транспорт запущен.')}>Запустить локальный транспорт</button>
            {/if}
          {:else}
            <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const origin = await RefreshV3LANPeerAddress(''); return `Основной ПК найден: ${origin}.`; })}>Найти основной ПК (обновить адрес)</button>
          {/if}
          <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
        </div>
      </div>
    {/if}

    {#if state.state === 'ready'}
      <div class="action-card">
        <h3>Обмен с устройствами</h3>
        <label class="check"><input type="checkbox" checked={state.enabled} disabled={busy} on:change={e => { const enabled = e.currentTarget.checked; action(() => SetV3ExchangeEnabled(state.sessionID, enabled)); }}/>Разрешаю обмен с этим реле в текущей разблокированной сессии</label>
        <div class="button-row">
          <button class="primary-button" disabled={busy || !state.enabled || state.paused} on:click={() => action(() => RunV3Exchange(state.sessionID), 'Один цикл завершён. Очередь и курсор перечитаны из SQLite.')}>Запустить обмен</button>
          <button class="secondary-button" on:click={pause}>{state.paused ? 'Снять паузу' : 'Приостановить обмен'}</button>
          <button class="secondary-button" disabled={busy} on:click={() => probeConnection('', '', '')}>Проверить подключение</button>
        </div>
        <div class="disconnect-inline">
          <label class="check"><input type="checkbox" bind:checked={disconnectChecked}/>Хочу отключить обмен с сохранением записей и очереди</label>
          <button class="secondary-button" disabled={busy || !disconnectChecked || state.conflicts?.length > 0} on:click={() => action(() => DisconnectV3Exchange(state.sessionID), 'Обмен отключён. Сохранённая очередь не отправляется.')}>Отключить обмен</button>
        </div>
        <details class="tech-details">
          <summary>Контрольная точка для отключённого устройства</summary>
          <p class="muted">Создаёт подписанный снимок состояния до текущего курсора, чтобы безопасно переподключить другое устройство.</p>
          <button class="secondary-button" disabled={busy || !password || !state.enabled || state.paused || state.pending > 0} on:click={() => securedAction(() => ExportV3ReconnectCheckpoint(state.sessionID, password, code))}>Экспортировать подписанную контрольную точку</button>
        </details>
      </div>
    {:else if state.state === 'disconnect-pending'}
      <div class="action-card">
        <p>Сетевая сессия закрыта, осталось подтвердить отключение в базе.</p>
        <button class="primary-button" disabled={busy} on:click={() => action(() => DisconnectV3Exchange(state.sessionID))}>Повторить отключение</button>
      </div>
    {:else if state.state === 'removal-pending'}
      <div class="action-card">
        <p>Отзыв устройства в процессе. Восстановите сеть и повторите отзыв ниже.</p>
      </div>
    {:else}
      <!-- state === 'disconnected' -->
      <div class="action-card">
        <h3>Обмен отключён — выберите действие</h3>
        <div class="disconnected-options">
          <div class="reconnect-box">
            <h4>Вернуться в локальный режим</h4>
            <p class="muted">Сохранит проверенную резервную копию v2 и полностью завершит обмен устройств. После этого можно работать локально или настроить локальную сеть заново.</p>
            <button class="primary-button" disabled={busy || !password || state.conflicts?.length > 0} on:click={() => securedAction(() => ExportV3AndReturnLocal(password, code), 'Проверенный экспорт сохранён. Открыта локальная копия v2 без сетевой сессии.')}>Экспортировать v2 и продолжить локально</button>
          </div>
          <div class="reconnect-box">
            <h4>Повторно подключиться к серверу</h4>
            <ol class="reconnect-steps" aria-label="Этапы повторного подключения">
              <li class:done={step1Done}><strong>1. Контрольная точка:</strong> {step1Done ? `проверена (курсор ${reconnectReview.cursor})` : 'выберите файл'}</li>
              <li class:done={step2Done}><strong>2. Сверка с реле:</strong> {step2Done ? `готова (изменений: ${reconnectFlow.records})` : 'ожидает'}</li>
              <li class:done={step3Done}><strong>3. Слияние:</strong> {step3Short ? 'не требуется (очередь пуста)' : step3Done ? 'применено' : 'ожидает'}</li>
              <li><strong>4. Запуск сессии:</strong> {reconnectFlow?.stage === 'send' ? `осталось операций: ${reconnectFlow.remaining}` : reconnectFlow?.stage === 'matching' ? 'подтвердите точку' : 'ожидает'}</li>
            </ol>
            <div class="button-row">
              <button class="secondary-button" disabled={busy} on:click={() => action(async () => { const value = await ImportV3ReconnectCheckpoint(state.sessionID); if (alive && value?.checkpointSHA256) { reconnectReview = value; clearReconnectUI(true); reconnectStaleNotice = ''; } })}>Проверить файл контрольной точки</button>
              {#if reconnectReview || reconnectFlow}
                <button class="secondary-button" disabled={busy} on:click={cancelReconnect}>Отменить сверку</button>
              {/if}
            </div>
            {#if reconnectReview}
              <div class="reconnect-box" role="status">
                <p>Подпись проверена. Курсор: {reconnectReview.cursor}. {reconnectReview.comparison === 'match' ? 'Снимки совпадают.' : reconnectReview.comparison === 'mismatch' ? 'Снимки различаются.' : 'Есть неразрешённые зависимости.'}</p>
                <p>Локальных отправок: {reconnectReview.unsent}; ожидающих изменений: {reconnectReview.pending}.</p>
                <p class="fingerprint">SHA-256: {reconnectReview.checkpointSHA256}</p>
                {#if !reconnectFlow && reconnectReview.diffs?.length}
                  <ul class="diff-list">
                    {#each reconnectReview.diffs as d}
                      <li><span class="fingerprint">{d.recordID}</span> — локально: {d.localVersions} верс. ({d.localDeletions} удал.), в точке: {d.mergedVersions} верс. ({d.mergedDeletions} удал.)</li>
                    {/each}
                  </ul>
                {/if}
              </div>
            {/if}
            {#if reconnectStaleNotice}<p class="device-error" role="alert">{reconnectStaleNotice}</p>{/if}
            {#if reconnectReview || reconnectFlow}
              <button class="secondary-button" disabled={busy} on:click={() => reconnectAction(() => ReviewV3Reconnect(state.sessionID))}>Сверить с HTTPS-реле</button>
            {/if}
            {#if reconnectFlow?.stage === 'review'}
              <div class="reconnect-box">
                <p>Проверено до курсора {reconnectFlow.cursor}. Изменившихся записей: {reconnectFlow.records}. Останется отправок: {reconnectFlow.remaining}.</p>
                {#if reconnectFlow.diffs?.length}
                  <ul class="diff-list" aria-label="Различия по записям">
                    {#each reconnectFlow.diffs as d}
                      <li>
                        <div><span class="fingerprint">{d.recordID}</span> — было: {d.localVersions} → станет: {d.mergedVersions}</div>
                        {#if d.editDeleteConflict}<strong>Конфликт правки и удаления:</strong>{:else if d.conflict}<strong>Конфликт версий:</strong>{/if}
                        {#if d.variants?.length}
                          <ul class="variant-list">
                            {#each d.variants as v}
                              <li>{v.deleted ? 'Удалено' : (v.title || 'Без названия')} {v.login || ''} <small class="fingerprint">{v.id}</small></li>
                            {/each}
                          </ul>
                        {/if}
                      </li>
                    {/each}
                  </ul>
                {/if}
                <label class="check"><input type="checkbox" bind:checked={reconnectApplyChecked}/>Согласен применить показанную сверку, сохранив обмен выключенным</label>
                <button class="primary-button" disabled={busy || !reconnectApplyChecked} on:click={() => reconnectAction(() => ApplyV3ReconnectReview(state.sessionID, reconnectFlow.token))}>Применить проверенную сверку</button>
              </div>
            {:else if reconnectFlow?.stage === 'send' || reconnectFlow?.stage === 'matching'}
              <div class="reconnect-box">
                <p>{reconnectFlow.stage === 'send' ? `Слияние применено (курсор ${reconnectFlow.cursor}). Осталось операций: ${reconnectFlow.remaining}.` : reconnectFlow.shortPath ? `Короткий путь: контрольная точка совпала (курсор ${reconnectFlow.cursor}), локальная очередь пуста — слияние не требуется.` : `Контрольная точка совпала (курсор ${reconnectFlow.cursor}).`}</p>
                <label class="check"><input type="checkbox" bind:checked={reconnectSendChecked}/>{reconnectFlow.stage === 'send' ? 'Отдельно согласен отправить показанную очередь после включения и запуска обмена' : 'Подтверждаю совпавшую контрольную точку для повторного подключения'}</label>
                <button class="primary-button" disabled={busy || !reconnectSendChecked} on:click={() => reconnectAction(() => ResumeV3Reconnect(state.sessionID, reconnectFlow.token))}>Подготовить повторное подключение</button>
              </div>
            {/if}
          </div>
        </div>
      </div>
    {/if}

    {#if state.conflicts?.length}
      <div class="action-card">
        <h3>Конфликты ({state.conflicts.length})</h3>
        <p class="muted">Выберите, какой вариант каждой конфликтной записи оставить.</p>
        {#each state.conflicts as conflict}
          <fieldset disabled={busy || state.state !== 'ready'}>
            <legend>Запись {conflict.recordID}{#if isEditDeleteConflict(conflict.versions)} · конфликт правки и удаления{/if}</legend>
            {#each conflict.versions as v}
              <div class="conflict">
                <span>{v.deleted ? 'Удалено' : v.title} {v.login || ''}</span>
                <small class="fingerprint">{v.id}</small>
                <div class="button-row">
                  {#if !v.deleted}<button class="secondary-button" on:click={() => inspect(conflict.recordID, v.id)}>Посмотреть вариант</button>{/if}
                  <button class="secondary-button" on:click={() => action(() => ResolveV3Conflict(conflict.recordID, v.id, state.generation), 'Решение сохранено; запустите обмен отдельно.')}>Оставить {v.deleted ? 'удаление' : 'этот вариант'}</button>
                </div>
              </div>
            {/each}
          </fieldset>
        {/each}
      </div>
    {/if}

    <!-- Сворачиваемые технические подробности и настройки сервера -->
    <details class="tech-details">
      <summary>Технические подробности и настройки сервера</summary>
      <dl class="tech-dl">
        <dt>Способ синхронизации</dt><dd>{transportLabels[effectiveMode] || 'Через мой сервер'}</dd>
        <dt>Состояние обмена</dt><dd>{state.exchangeStatusText || labels[state.state]}</dd>
        <dt>ID этого устройства</dt><dd class="fingerprint">{state.deviceID}</dd>
        <dt>Реле</dt><dd>{state.relayURL}</dd>
        <dt>Очередь / ожидание</dt><dd>{state.queue} / {state.pending}</dd>
        <dt>Курсор / поколение</dt><dd>{state.cursor} / {state.generation}</dd>
      </dl>
      {#if effectiveMode === 'private'}
        <div class="button-row">
          <button class="secondary-button" disabled={busy} on:click={() => probeConnection('', '', '')}>Проверить подключение</button>
          {#if state.relayIsLocal}
            {#if state.localRelayDir}
              <button class="secondary-button" disabled={busy} on:click={openRelayFolder}>Открыть папку реле</button>
              <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Изменить папку реле</button>
            {:else}
              <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Выбрать папку реле</button>
            {/if}
          {/if}
          {#if ['ready', 'disconnected'].includes(state.state)}
            <button class="secondary-button" disabled={busy} on:click={() => { pendingTransportSwitch = 'private'; switchRelay = 'https://localhost:8443'; switchToken = ''; switchCA = ''; probeResult = null; }}>Сменить адрес реле</button>
          {/if}
        </div>
        {#if state.localRelayDir}<p class="muted">Папка локального реле: <code>{state.localRelayDir}</code></p>{/if}
      {/if}
      {#if ['ready', 'disconnected', 'removal-pending'].includes(state.state)}
        <details><summary>Исправить доступ или доверие TLS для этого реле</summary>
          <label>Новый токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label>
          <label>Доверенный CA (PEM)<textarea rows="3" bind:value={ca}></textarea></label>
          <div class="button-row">
            <button class="secondary-button" disabled={busy} on:click={() => probeConnection(state.relayURL, token, ca)}>Проверить подключение</button>
            <button class="secondary-button" disabled={busy || !password || !token} on:click={() => securedAction(() => UpdateV3RelayAccess(password, code, token, ca), 'Доступ обновлён.')}>Обновить доступ к реле</button>
          </div>
        </details>
      {/if}
      {#if state.peers?.length}
        <h4>Подтверждённые устройства</h4>
        {#each state.peers as peer}
          <p class="fingerprint">{peer.id} {peer.owner ? '· владелец' : ''}</p>
          {#if !peer.owner && state.canRevoke && ['ready', 'removal-pending'].includes(state.state)}
            <label class="check"><input type="checkbox" bind:checked={revokeChecked}/>Подтверждаю отзыв этого устройства и смену эпохи</label>
            <button class="secondary-button" disabled={busy || !password || !revokeChecked || state.queue > 0 || state.conflicts?.length > 0} on:click={() => securedAction(() => RevokeV3Device(state.sessionID, password, code, peer.id), 'Доступ отозван.')}>Отозвать устройство</button>
          {/if}
        {/each}
      {/if}
    </details>
  {:else if state.state === 'local-v2-copy'}
    <div class="action-card">
      <p class="muted">Открыта локальная копия v2 без сетевого обмена. Все изменения сохраняются локально.</p>
      <button class="primary-button" disabled={busy} on:click={() => action(ExportV3LocalBackup)}>Экспортировать локальную копию v2</button>
    </div>
  {/if}

  {#if inspected}
    <fieldset aria-label="Просмотр варианта" class="reconnect-box">
      <legend>Выбранный вариант</legend>
      <p>{inspected.title} · {inspected.login}</p>
      <label>Пароль этого варианта<input readonly type={showVariantPassword ? 'text' : 'password'} value={inspected.password} autocomplete="off"/></label>
      <div class="button-row">
        <button class="text-button" on:click={() => showVariantPassword = !showVariantPassword}>{showVariantPassword ? 'Скрыть пароль варианта' : 'Показать пароль варианта'}</button>
        <button class="text-button" on:click={() => { inspected.password = ''; inspected = null; showVariantPassword = false; }}>Закрыть просмотр варианта</button>
      </div>
    </fieldset>
  {/if}

  {#if ['owner', 'ready', 'disconnected', 'disconnect-pending', 'removal-pending', 'local-v2-copy'].includes(state.state)}
    <div class="button-row">
      <button class="secondary-button" disabled={busy} on:click={() => dispatch('records')}>Открыть список записей</button>
    </div>
  {/if}
</section>

<style>
  .devices-panel { padding: 24px; display: grid; gap: 18px; }
  .state-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }
  .state-summary h2 { margin: 0 0 4px; }
  .state-sub { margin: 0; font-size: 13px; }
  .section-label { font-size: 13px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; margin: 0 0 10px; }
  .mode-section { display: grid; gap: 0; }
  .transport-tiles { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  .mode-tile {
    display: flex; flex-direction: column; align-items: flex-start; text-align: left; gap: 8px;
    padding: 16px; border: 1px solid var(--border); border-radius: 14px;
    background: var(--surface-soft); color: var(--text); min-height: 132px;
  }
  .mode-tile:hover:not(:disabled) { border-color: var(--blue); background: var(--surface); }
  .mode-tile.active { border-color: var(--blue); background: var(--active); box-shadow: 0 0 0 1px var(--blue); }
  .mode-tile.tile-soon { opacity: 0.72; }
  .mode-tile strong { font-size: 14px; font-weight: 600; line-height: 1.3; }
  .mode-tile > span { font-size: 12px; line-height: 1.45; color: var(--muted); }
  .tile-top { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .tile-icon { display: inline-flex; align-items: center; justify-content: center; width: 34px; height: 34px; border-radius: 10px; background: var(--surface); color: var(--blue); border: 1px solid var(--border); flex-shrink: 0; }
  .mode-tile.active .tile-icon { background: var(--blue); color: #fff; border-color: transparent; }
  .tile-badge { font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 999px; background: var(--blue); color: #fff; }
  .tile-badge.muted-badge { background: var(--surface); color: var(--muted); border: 1px solid var(--border); }

  .role-tiles { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .role-tile {
    display: flex; align-items: center; gap: 12px; text-align: left;
    padding: 14px 16px; border: 1px solid var(--border); border-radius: 12px;
    background: var(--surface-soft); color: var(--text);
  }
  .role-tile:hover:not(:disabled) { border-color: var(--blue); background: var(--surface); }
  .role-tile.active { border-color: var(--blue); background: var(--active); box-shadow: 0 0 0 1px var(--blue); }
  .role-tile strong { display: block; font-size: 14px; font-weight: 600; margin-bottom: 2px; }
  .role-tile span { display: block; font-size: 12px; color: var(--muted); }

  .finish-trigger { border-color: var(--warning); color: var(--warning); }
  .finish-box { padding: 16px; border: 1px solid var(--warning); background: var(--warning-bg); border-radius: 14px; display: grid; gap: 12px; }
  .finish-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .finish-head h3 { margin: 0; font-size: 15px; }

  .action-card { padding: 18px; border: 1px solid var(--border); border-radius: 14px; background: var(--surface-soft); display: grid; gap: 12px; }
  .action-card h3 { margin: 0; font-size: 16px; }
  .disconnected-options { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .disconnect-inline { padding-top: 10px; border-top: 1px solid var(--border); display: grid; gap: 10px; }

  .status-pills { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
  .stat-pill { padding: 12px 14px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface-soft); display: grid; gap: 4px; }
  .stat-pill span { font-size: 11px; color: var(--muted); }
  .stat-pill strong { font-size: 14px; font-variant-numeric: tabular-nums; }
  .run-summary { margin: 0; font-size: 13px; }

  .devices-panel label { display: grid; gap: 6px; margin-bottom: 0; }
  .devices-panel .check { display: flex; align-items: flex-start; gap: 10px; font-weight: 400; font-size: 13px; }
  .check input { width: auto; margin-top: 2px; }
  .credentials { display: grid; grid-template-columns: 2fr 1fr; gap: 12px; border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin: 0; }
  .credentials legend { font-size: 12px; font-weight: 600; color: var(--muted); padding: 0 6px; }
  .align-end { align-items: flex-end; }
  .inline-field { min-width: 200px; flex: 1; }
  .fingerprint { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; user-select: text; }
  .pairing-code { font-size: 1.25rem; font-weight: 700; letter-spacing: 0.08em; }
  .device-error { padding: 14px 16px; border: 1px solid var(--danger); background: var(--danger-bg); color: var(--danger); border-radius: 12px; font-size: 13px; }
  .status-banner { padding: 12px 14px; border: 1px solid var(--border); background: var(--surface-soft); border-radius: 10px; margin: 0; font-size: 13px; }
  .error-inline { color: var(--danger); }
  .conflict { display: grid; gap: 8px; margin: 10px 0; }
  .reconnect-steps { list-style: none; margin: 0; padding-left: 0; display: grid; gap: 6px; font-size: 13px; }
  .reconnect-steps li.done { color: var(--success); }
  .lan-qr { max-width: 220px; border-radius: 8px; border: 1px solid var(--border); background: #fff; padding: 6px; }
  .reconnect-box { padding: 14px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface); display: grid; gap: 10px; }
  .reconnect-box h4 { margin: 0; font-size: 14px; }
  .diff-list, .variant-list { margin: 0; padding-left: 18px; display: grid; gap: 6px; font-size: 12px; }
  .tech-details { border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; background: var(--surface); display: grid; gap: 12px; }
  .tech-details > summary { cursor: pointer; font-size: 13px; font-weight: 600; color: var(--muted); }
  .tech-dl { display: grid; grid-template-columns: 180px minmax(0, 1fr); gap: 8px 12px; margin: 0; }
  .tech-dl dd { margin: 0; }
  @media (max-width: 900px) {
    .transport-tiles, .role-tiles, .disconnected-options, .status-pills { grid-template-columns: 1fr; }
    .credentials { grid-template-columns: 1fr; }
    .tech-dl { grid-template-columns: 1fr; }
  }
</style>
