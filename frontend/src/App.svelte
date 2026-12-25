<script>
  import { version as productVersion, releaseCandidate } from '../package.json';
  const version = `${productVersion}-${releaseCandidate}`;
  import { onMount } from 'svelte';
  import AppShell from './components/AppShell.svelte';
  import Icon from './components/Icon.svelte';
  import LoginView from './components/LoginView.svelte';
  import Modal from './components/Modal.svelte';
  import PasswordList from './components/PasswordList.svelte';
  import PasswordDetailPanel from './components/PasswordDetailPanel.svelte';
  import PasswordEditor from './components/PasswordEditor.svelte';
  import SearchAndFilters from './components/SearchAndFilters.svelte';
  import SecurityCenter from './components/SecurityCenter.svelte';
  import SecurityView from './components/SecurityView.svelte';
  import StorageView from './components/StorageView.svelte';
  import StorageStatusBar from './components/StorageStatusBar.svelte';
  import StorageDiagnostics from './components/StorageDiagnostics.svelte';
  import SettingsView from './components/SettingsView.svelte';
  import UninstallDialog from './components/UninstallDialog.svelte';
  import MasterPasswordDialog from './components/MasterPasswordDialog.svelte';
  import MasterHintDialog from './components/MasterHintDialog.svelte';
  import ExternalBackupDialog from './components/ExternalBackupDialog.svelte';
  import CSVImportDialog from './components/CSVImportDialog.svelte';
  import WinterDecor from './components/WinterDecor.svelte';
  import RecoveryKeyDialog from './components/RecoveryKeyDialog.svelte';
  import PhoneTransfer from './components/PhoneTransfer.svelte';
  import DevicesView from './components/DevicesView.svelte';
  import { validView, getThemeController, auditPasswords, filterAccounts } from './ui.js';
  import {
    Login, LoginV2, LoginV2WithAuth, CreateV2Vault, CreateV2VaultWithHint, GetVaultStatus, GetStorageLocationStatus, OpenStorageFolder, OpenLegacyStorageFolder,
    PrepareStorageLocationMigration, ConfirmStorageLocationMigration, CancelStorageLocationMigration,
    SelectLegacyStorageDirectory, PrepareSelectedStorageLocationMigration, CancelLegacyStorageSelection,
    PrepareV2Migration, ConfirmV2Migration, BeginCancelV2Preparation, ConfirmCancelV2Preparation,
    Logout, GetAccounts, GetAccountPassword, GetAccountForEdit, CopyAccountPassword, CopyAccountHistoryPassword, CopyAccountTOTPCode, CheckAccountsHIBP, CancelHIBPCheck,
    AddAccountDetails, DeleteAccount, ResetVault, UpdateAccountDetails, ToggleAccountFavorite, GeneratePassphrase, ChangeMasterPassword, ChangeMasterPasswordWithHint,
    DeleteV3Account,
    GetDevicesStatus,
    GetOSSecurityStatus, SetScreenCaptureProtection, SetLockOnOSLock, SetMinimizeToTray, SetLockOnMinimize, CopySecretToClipboard,
    BeginVaultReset, CancelVaultReset, PrepareVaultRecovery, ConfirmVaultRecovery, CancelVaultRecovery,
    PrepareV2VaultRecovery, ConfirmV2VaultRecovery, CancelV2VaultRecovery,
    ExportEncryptedV2Backup, SelectExternalV2Backup, PrepareExternalV2Restore, ConfirmExternalV2Restore, CancelExternalV2Restore,
    Generate2FA, ConfirmAndEnable2FA, ConfirmAndEnable2FAWithBackupCodes, Verify2FA, SetIdleTimeout, TouchActivity, IsLocked, CheckInactivity
  } from '../wailsjs/go/main/App.js';
  import { createClipboardController, createGenerationGuard, resolveForGeneration, resolveCapabilityForGeneration, checkHIBPPasswords, IDLE_MINUTES, CLIPBOARD_SECONDS, validChoice, toggleSecretVisibility, loginModeForVaultStatus, canOfferV2BackupRecovery, friendlyBackendError } from './security.js';



  let isLoggedIn = false;
  let activeView = 'passwords';
  let editorOpen = false;
  let editorBusy = false;
  let authBusy = false;
  let totpEnabled = false;
  let riskFilter = 'all';
  let breachState = 'idle';
  let themeController = getThemeController();
  let theme = themeController.preference;
  let vaultStatus = { state: 'loading', v2ContainerPresent: false, v2BackupPresent: false, preparationFresh: false };
  let storageStatus = { state: 'loading', path: '', legacyPaths: [], format: '', algorithm: '', backupPresent: false, migrationPending: false };
  let loginFormat = 'v1';
  let setupMasterPassword = '';
  let setupConfirmPassword = '';
  let setupBusy = false;
  let confirmNewVault = false;
  let masterPassword = '';
  let errorMessage = '';
  let lockReason = '';
  let recoveryBusy = false;
  let passwordChangeOpen = false;
  let passwordChangeBusy = false;
  let passwordChangeError = '';
  let masterHintOpen = false;
  let setupHintOpen = false;
  let setupHintAction = 'separate';
  let setupHintText = '';
  let exportBusy = false;
  let externalBackupMode = null;
  let csvImportOpen = false;
  let phoneModalOpen = false;
  let recoveryKeyMode = null;
  let recoveryKeyAction = 'create';
  let recoveryReadinessVersion = 0;
  let externalImportWriting = false;
  let externalRestoreOpen = false;
  let externalRestoreBusy = false;
  let externalRestoreFileName = '';
  let externalRestorePassword = '';
  let externalRestoreTOTP = '';
  let externalRestorePreview = null;
  let externalRestoreError = '';
  $: canChangeMasterPassword = !workspaceActive && isLoggedIn && storageStatus.state === 'ready' && vaultStatus.state === 'v2-active';
  $: canManageV3Recovery = workspaceActive && isLoggedIn && storageStatus.state === 'ready' && vaultStatus.state === 'v2-active';
  $: canTransferPhone = isLoggedIn && storageStatus.state === 'ready' && vaultStatus.state === 'v2-active' && workspaceState !== 'closed';

  let accounts = [];
  let selectedAccountId = null;
  $: selectedAccount = selectedAccountId ? accounts.find(a => a.id === selectedAccountId) || null : null;
  let workspaceState='local-v2';
  let workspaceConflicts=0;
  $: workspaceActive=!['local-v2','loading'].includes(workspaceState);
  $: displayedStorage=workspaceActive?{...storageStatus,format:workspaceState==='closed'?'копия (не открыта)':workspaceState==='local-v2-copy'?'v2 (локальная копия)':'v3 / SQLite',algorithm:workspaceState==='closed'?'не определён':'AES-256-GCM',backupPresent:false}:storageStatus;

  let newTitle = '';
  let newLogin = '';
  let newPass = '';
  let newURL = '';
  let newNotes = '';
  let newFavorite = false;
  let newTOTPSecret = '';
  let editingHasTOTP = false;
  let keepExistingTOTP = false;
  let editingHistory = [];
  let revealedPasswords = new Map();
  let selectedCategory = 'Общие';
  let editingId = null;
  let editingVersion = '';

  let showAbout = false;
  let showUninstall = false;

  let showMigrationModal = false;
  let migrationStage = 'reauth';
  let migrationPassword = '';
  let migrationTotp = '';
  let activationPassword = '';
  let activationTotp = '';
  let activationToken = '';
  let migrationBusy = false;
  let migrationError = '';

  let showStorageMigrationModal = false;
  let storageMigrationStage = 'verify';
  let storageMigrationPassword = '';
  let storageMigrationTotp = '';
  let storageMigrationToken = '';
  let storageSelectionToken = '';
  let storageMigrationSource = '';
  let storageMigrationTarget = '';
  let storageMigrationBusy = false;
  let storageMigrationError = '';

  // --- ЛОГИКА 2FA ---
  let show2FAInput = false;
  let twoFACode = '';

  let show2FASetupModal = false;
  let totpSecret = '';
  let totpQRCode = '';
  let setupCode = '';
  let twoFABackupCodes = [];
  let twoFABackupKeepalive = null;
  let idleMinutes = 1;
  let clipboardSeconds = 15;
  let osSecurity = { supported: false, screenCaptureProtected: false, lockOnOSLock: false, secureClipboardNative: false, trayAvailable: false, minimizeToTray: false, lockOnMinimize: false };
  let osSecurityBusy = false;
  let clipboardController;
  let lockPoll;
  let lastActivitySent = 0;
  let componentAlive = true;
  const statusGeneration = createGenerationGuard();
  const sessionGeneration = createGenerationGuard();
  const breachGeneration = createGenerationGuard();
  const migrationGeneration = createGenerationGuard();
  const storageMigrationGeneration = createGenerationGuard();
  let breachController;

  // --- ЛОГИКА ТЕМЫ ---


  onMount(() => {
    refreshVaultStatus();
    // Storage can be unavailable even when merely accessing its getter.
    try {
      idleMinutes = validChoice(localStorage.getItem('idleLockMinutes'), IDLE_MINUTES, 1);
      clipboardSeconds = validChoice(localStorage.getItem('clipboardClearSeconds'), CLIPBOARD_SECONDS, 15);
    } catch { /* Keep safe in-memory defaults. */ }
    SetIdleTimeout(idleMinutes).catch(() => {});
    GetOSSecurityStatus().then(status => {
      if (componentAlive && status) osSecurity = status;
    }).catch(() => {});
    const unsubscribeOSLock = window.runtime?.EventsOn?.('os-locked', reason => {
      if (!componentAlive || !isLoggedIn) return;
      const msg = reason === 'suspend'
        ? 'Хранилище заблокировано перед переходом Windows в сон'
        : reason === 'minimize'
          ? 'Хранилище заблокировано при сворачивании окна'
          : reason === 'tray'
            ? 'Хранилище заблокировано из системного трея'
            : 'Хранилище заблокировано при блокировке экрана Windows';
      clearSensitiveState(msg);
    });
    clipboardController = createClipboardController(navigator.clipboard, clipboardSeconds, () => {
      toastMessage = 'Не удалось получить доступ к буферу обмена';
    });
    themeController = getThemeController();
    theme = themeController.preference;
    return () => {
      if (typeof unsubscribeOSLock === 'function') unsubscribeOSLock();
      componentAlive = false;
      stop2FABackupKeepalive();
      statusGeneration.invalidate();
      themeController.destroy();
    };
  });

  function setTheme(value) { theme = themeController.set(value); }
  function navigate(view) { activeView = validView(view); }
  function showRisk(risk) { riskFilter = risk; activeFilter = 'Все'; searchQuery = ''; navigate('passwords'); }

  // Кастомные диалоговые окна
  let dialog = { show: false, type: 'alert', title: '', message: '', onConfirm: null, onCancel: null };

  function showAlert(title, message) { dialog = { show: true, type: 'alert', title, message, onConfirm: null, onCancel: null }; }
  function showConfirm(title, message, onConfirmCallback, onCancelCallback = null) { dialog = { show: true, type: 'confirm', title, message, onConfirm: onConfirmCallback, onCancel: onCancelCallback }; }
  function closeDialog() { const cancel = dialog.onCancel; dialog = { show:false }; if (cancel) cancel(); }
  function confirmDialog() { const confirm = dialog.onConfirm; dialog = { show:false }; if (confirm) confirm(); }

  let toastMessage = '';
  let searchQuery = '';
  let activeFilter = 'Все';
  $: audit = auditPasswords(accounts);
  $: weakCount = audit.weak;
  $: reusedCount = audit.reused;
  $: filteredAccounts = filterAccounts(accounts, searchQuery, activeFilter, riskFilter);

  let breachedCount = 0;

  function cancelBreachCheck() {
    breachGeneration.invalidate();
    breachController?.abort();
    breachController = null;
    if (typeof CancelHIBPCheck === 'function') {
      CancelHIBPCheck().catch(() => {});
    }
  }

  async function checkBreaches() {
    if (!isLoggedIn) return;
    cancelBreachCheck();
    const checkToken = breachGeneration.capture();
    const sessionToken = sessionGeneration.capture();
    const controller = new AbortController();
    breachController = controller;
    breachedCount = 0; breachState = 'checking';
    accounts = accounts.map(account => ({ ...account, isBreached: undefined }));
    try {
      let result;
      if (typeof CheckAccountsHIBP === 'function') {
        result = await CheckAccountsHIBP();
      } else {
        result = await checkHIBPPasswords(accounts, {
          signal: controller.signal,
          fetchImpl: fetch,
          digest: bytes => window.crypto.subtle.digest('SHA-1', bytes),
        });
      }
      if (!breachGeneration.isCurrent(checkToken) || !sessionGeneration.isCurrent(sessionToken) || !isLoggedIn) return;
      const items = Array.isArray(result?.results) ? result.results : [];
      const byID = new Map(items.map(item => [item.id, item.breached]));
      accounts = accounts.map(account => {
        if (byID.has(account.id)) account.isBreached = byID.get(account.id);
        return account;
      });
      breachedCount = items.filter(item => item.breached).length;
      breachState = result?.failed ? (items.length ? 'partial' : 'error') : 'complete';
      toastMessage = result?.failed ? 'Сетевая проверка утечек не завершена. SHA-1 префиксы отправляются в HIBP; открытые пароли не отправляются.' : 'Проверка выполнена через сеть HIBP (отправляется только SHA-1 префикс)';
      setTimeout(() => toastMessage = '', 4500);
    } catch (error) {
      if (error?.name !== 'AbortError' && breachGeneration.isCurrent(checkToken) && sessionGeneration.isCurrent(sessionToken) && isLoggedIn) {
        console.error(error);
        breachState = 'error';
        toastMessage = 'Не удалось проверить утечки через сеть HIBP';
        setTimeout(() => toastMessage = '', 4500);
      }
    } finally {
      if (breachGeneration.isCurrent(checkToken)) {
            breachController = null;
      }
    }
  }

  function handleActivity() {
    if (!isLoggedIn) return;
    const now = Date.now();
    if (now - lastActivitySent > 1000) { lastActivitySent = now; TouchActivity().catch(() => {}); }
  }

  function clearSensitiveState(reason = '') {
    sessionGeneration.invalidate();
    cancelBreachCheck();
    clipboardController?.cancel();
    totpEnabled = false; editorOpen = false; editorBusy = false; authBusy = false; breachState = 'idle'; activeView = 'passwords'; riskFilter = 'all';
    isLoggedIn = false; accounts = []; selectedAccountId = null; workspaceState='local-v2'; workspaceConflicts=0; masterPassword = ''; newPass = ''; twoFACode = '';
    setupCode = ''; totpSecret = ''; totpQRCode = ''; show2FASetupModal = false;
    close2FABackupCodes();
    show2FAInput = false; revealedPasswords = new Map();
    showAbout = false; showUninstall = false; dialog = { show: false, type: 'alert', title: '', message: '', onConfirm: null, onCancel: null };
    closeMigrationModal(); migrationStage = 'reauth'; migrationPassword = ''; migrationTotp = '';
    activationPassword = ''; activationTotp = ''; activationToken = ''; migrationBusy = false; migrationError = '';
    closeStorageMigrationModal();
    closeMasterPasswordChange();
    masterHintOpen = false;
    phoneModalOpen = false;
    setupHintOpen = false;
    setupHintAction = 'separate';
    setupHintText = '';
    closeExternalRestore(); exportBusy = false; externalBackupMode = null; externalImportWriting = false; csvImportOpen = false;
    recoveryKeyMode = null;
    recoveryKeyAction = 'create';
    recoveryBusy = false; confirmNewVault = false; setupMasterPassword = ''; setupConfirmPassword = '';
    cancelEdit(); searchQuery = ''; breachedCount = 0; activeFilter = 'Все';
    if (reason) lockReason = reason;
  }

  function setIdlePreference(value) {
    idleMinutes = validChoice(value, IDLE_MINUTES, 1);
    try { localStorage.setItem('idleLockMinutes', String(idleMinutes)); } catch { /* In-memory preference still applies. */ }
    SetIdleTimeout(idleMinutes).catch(() => { toastMessage = 'Не удалось применить тайм-аут блокировки'; });
  }
  function setClipboardPreference(value) {
    clipboardSeconds = validChoice(value, CLIPBOARD_SECONDS, 15);
    try { localStorage.setItem('clipboardClearSeconds', String(clipboardSeconds)); } catch { /* In-memory preference still applies. */ }
    clipboardController?.cancel();
    clipboardController = createClipboardController(navigator.clipboard, clipboardSeconds, () => { toastMessage = 'Не удалось получить доступ к буферу обмена'; });
  }

  onMount(() => {
    lockPoll = setInterval(async () => {
      if (!isLoggedIn) return;
      const generation = sessionGeneration.capture();
      try {
        if (await IsLocked() && sessionGeneration.isCurrent(generation)) showBackendLock();
      }
      catch (error) { console.error(error); }
    }, 1000);
    const checkOnReturn = async () => {
      if (document.visibilityState !== 'visible' || !isLoggedIn) return;
      const generation = sessionGeneration.capture();
      try {
        const locked = await CheckInactivity();
        if (!sessionGeneration.isCurrent(generation)) return;
        if (locked) { showBackendLock(); return; }
      }
      catch (error) { console.error(error); }
      handleActivity();
    };
    document.addEventListener('visibilitychange', checkOnReturn);
    window.addEventListener('focus', checkOnReturn);
    return () => {
      clearInterval(lockPoll);
      document.removeEventListener('visibilitychange', checkOnReturn);
      window.removeEventListener('focus', checkOnReturn);
      sessionGeneration.invalidate();
      if (passwordChangeBusy) Logout().catch(() => {});
      closeStorageMigrationModal();
      closeMasterPasswordChange();
    masterHintOpen = false;
    phoneModalOpen = false;
    setupHintOpen = false;
    setupHintAction = 'separate';
    setupHintText = '';
      closeExternalRestore();
      cancelBreachCheck();
      clipboardController?.cancel();
      close2FASetup();
      closeEditor();
    };
  });

  function showBackendLock() {
    let message = 'Хранилище заблокировано по тайм-ауту';
    if (passwordChangeBusy) {
      message = 'Сессия закрыта во время смены пароля. Сначала попробуйте войти с новым паролем.';
    } else if (externalImportWriting) {
      message = 'Сессия закрыта. Проверьте записи после входа перед повтором импорта.';
    } else if (recoveryKeyMode === 'manage') {
      message = 'Сессия закрыта. Если меняли ключ восстановления, проверьте его после входа или создайте новый.';
    }
    clearSensitiveState(message);
  }

  function closeMasterPasswordChange() {
    passwordChangeOpen = false;
    passwordChangeBusy = false;
    passwordChangeError = '';
  }

  function closeExternalRestore() {
    if (externalRestorePreview?.token) CancelExternalV2Restore(externalRestorePreview.token).catch(() => {});
    else CancelExternalV2Restore('').catch(() => {});
    externalRestoreOpen = false;
    externalRestoreBusy = false;
    externalRestoreFileName = '';
    externalRestorePassword = '';
    externalRestoreTOTP = '';
    externalRestorePreview = null;
    externalRestoreError = '';
  }

  async function selectExternalBackup() {
    if (!externalRestoreOpen || externalRestoreBusy || externalRestorePreview) return;
    const generation = sessionGeneration.capture();
    externalRestoreBusy = true; externalRestoreError = '';
    try {
      const fileName = await SelectExternalV2Backup();
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen && !isLoggedIn) externalRestoreFileName = fileName || '';
      else CancelExternalV2Restore('').catch(() => {});
    } catch (error) {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) externalRestoreError = friendlyBackendError(error);
    } finally {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) externalRestoreBusy = false;
    }
  }

  async function exportEncryptedBackup() {
    if (!isLoggedIn || exportBusy || vaultStatus.state !== 'v2-active') return;
    const generation = sessionGeneration.capture();
    exportBusy = true;
    try {
      const path = await ExportEncryptedV2Backup();
      if (sessionGeneration.isCurrent(generation) && path) toastMessage = 'Зашифрованная копия сохранена и проверена.';
    } catch (error) {
      if (sessionGeneration.isCurrent(generation)) toastMessage = friendlyBackendError(error);
    } finally {
      if (sessionGeneration.isCurrent(generation)) exportBusy = false;
    }
  }

  function externalImportCompleted(event) {
    externalBackupMode = null;
    externalImportWriting = false;
    const count = event.detail;
    toastMessage = count ? `Импортировано записей: ${count}.` : 'Совпадающие записи пропущены. Хранилище не изменилось.';
    if (count) {
      loadAccounts();
      refreshVaultStatus();
    }
  }

  async function prepareExternalRestore() {
    if (!externalRestoreOpen || externalRestoreBusy || externalRestorePreview || !externalRestoreFileName || !externalRestorePassword) return;
    const generation = sessionGeneration.capture();
    const password = externalRestorePassword;
    const code = externalRestoreTOTP;
    externalRestorePassword = ''; externalRestoreTOTP = '';
    externalRestoreFileName = '';
    externalRestoreBusy = true; externalRestoreError = '';
    try {
      const preview = await PrepareExternalV2Restore(password, code);
      if (!sessionGeneration.isCurrent(generation) || !externalRestoreOpen || isLoggedIn) {
        if (preview?.token) CancelExternalV2Restore(preview.token).catch(() => {});
        return;
      }
      if (preview?.token) externalRestorePreview = preview;
    } catch (error) {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) externalRestoreError = friendlyBackendError(error);
    } finally {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) externalRestoreBusy = false;
    }
  }

  async function confirmExternalRestore() {
    if (!externalRestoreOpen || externalRestoreBusy || !externalRestorePreview?.token) return;
    const generation = sessionGeneration.capture();
    const token = externalRestorePreview.token;
    externalRestoreBusy = true; externalRestoreError = '';
    try {
      await ConfirmExternalV2Restore(token);
      if (!sessionGeneration.isCurrent(generation) || !externalRestoreOpen) return;
      closeExternalRestore();
      masterPassword = ''; errorMessage = '';
      lockReason = 'Зашифрованная копия восстановлена. Войдите с её мастер-паролем.';
      await refreshVaultStatus();
    } catch (error) {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) {
        externalRestorePreview = null;
        externalRestoreError = friendlyBackendError(error);
        await refreshVaultStatus();
      }
    } finally {
      if (sessionGeneration.isCurrent(generation) && externalRestoreOpen) externalRestoreBusy = false;
    }
  }

  async function submitMasterPasswordChange({ current, next, confirmation, totpCode, hintAction = 'delete', hintText = '' }) {
    if (!canChangeMasterPassword || !passwordChangeOpen || passwordChangeBusy) return;
    const generation = sessionGeneration.capture();
    const isCurrent = () => componentAlive && sessionGeneration.isCurrent(generation) && passwordChangeOpen;
    passwordChangeBusy = true;
    passwordChangeError = '';
    try {
      const useHintAPI = (hintAction === 'set' || Boolean(vaultStatus.masterPasswordHint)) && typeof ChangeMasterPasswordWithHint === 'function';
      const result = useHintAPI
        ? ChangeMasterPasswordWithHint(current, next, confirmation, totpCode, hintAction, hintAction === 'set' ? hintText : '')
        : ChangeMasterPassword(current, next, confirmation, totpCode);
      current = next = confirmation = totpCode = '';
      await result;
      if (!isCurrent()) return;
      errorMessage = '';
      clearSensitiveState('Мастер-пароль изменён. Войдите с новым паролем');
      await refreshVaultStatus();
    } catch (error) {
      if (!isCurrent()) return;
      const message = String(error?.message ?? error).split('\n', 1)[0];
      const unconfirmed = message.startsWith('Результат смены мастер-пароля не подтверждён');
      let locked = true;
      try { locked = await IsLocked(); }
      catch { if (isCurrent()) Logout().catch(() => {}); }
      if (!isCurrent()) return;
      if (locked || unconfirmed) {
        const detail = unconfirmed ? message : 'Сессия закрыта. Результат смены не подтверждён.';
        errorMessage = '';
        clearSensitiveState(`${detail} Сначала попробуйте новый пароль. Если он подходит только к резервной копии, подтвердите восстановление из неё. Если оба файла остались в прежнем состоянии, войдите со старым паролем.`);
        await refreshVaultStatus();
      } else if (message.startsWith('слишком много неверных кодов 2FA')) {
        passwordChangeError = 'Слишком много неверных кодов TOTP. Повторите попытку позже.';
      } else {
        passwordChangeError = friendlyBackendError(error);
      }
    } finally {
      if (isCurrent()) passwordChangeBusy = false;
    }
  }

  function generatePassword(options) {
    const { length = 16, numbers = true, symbols = true, excludeAmbiguous = false } = options || {};
    let chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (numbers) chars += '0123456789';
    if (symbols) chars += '!@#$%^&*()_+-=?';
    if (excludeAmbiguous) chars = chars.replace(/[0O1lI]/g, '');
    const bytes = new Uint32Array(length); window.crypto.getRandomValues(bytes);
    newPass = Array.from(bytes, value => chars[value % chars.length]).join('');
  }

  async function generatePassphrase(options) {
    const { words = 5, separator = '-', includeNumber = true } = options || {};
    try {
      const phrase = await GeneratePassphrase(words, separator, includeNumber);
      if (phrase) newPass = phrase;
    } catch {
      generatePassword({ length: 20, numbers: true, symbols: true });
    }
  }

  function handleWindowKeydown(event) {
    handleActivity();
    if (!isLoggedIn) return;
    const modalOpen = editorOpen || dialog.show || passwordChangeOpen || masterHintOpen || Boolean(recoveryKeyMode) || Boolean(externalBackupMode) || csvImportOpen || show2FASetupModal || twoFABackupCodes.length > 0 || showMigrationModal || showStorageMigrationModal || showAbout || showUninstall;
    if (modalOpen) return;
    if (event.key === 'Escape' && selectedAccountId) {
      selectedAccountId = null;
      return;
    }
    if (event.altKey || !(event.ctrlKey || event.metaKey)) return;
    const k = String(event.key || '').toLowerCase();
    if (k === 'f') {
      event.preventDefault();
      activeView = 'passwords';
      setTimeout(() => document.getElementById('vault-search-input')?.focus(), 0);
    } else if (k === 'n') {
      event.preventDefault();
      activeView = 'passwords';
      addRecord();
    } else if (k === 'l') {
      event.preventDefault();
      handleLogout('Хранилище заблокировано');
    }
  }

  async function toggleScreenCaptureProtection(enabled) {
    if (osSecurityBusy) return;
    osSecurityBusy = true;
    try {
      const updated = await SetScreenCaptureProtection(Boolean(enabled));
      if (componentAlive && updated) osSecurity = updated;
    } catch (err) {
      if (componentAlive) {
        toastMessage = friendlyBackendError(err);
        setTimeout(() => toastMessage = '', 3500);
      }
    } finally {
      if (componentAlive) osSecurityBusy = false;
    }
  }

  async function toggleLockOnOSLock(enabled) {
    if (osSecurityBusy) return;
    osSecurityBusy = true;
    try {
      const updated = await SetLockOnOSLock(Boolean(enabled));
      if (componentAlive && updated) osSecurity = updated;
    } catch (err) {
      if (componentAlive) {
        toastMessage = friendlyBackendError(err);
        setTimeout(() => toastMessage = '', 3500);
      }
    } finally {
      if (componentAlive) osSecurityBusy = false;
    }
  }

  async function toggleMinimizeToTray(enabled) {
    if (osSecurityBusy) return;
    osSecurityBusy = true;
    try {
      const updated = await SetMinimizeToTray(Boolean(enabled));
      if (componentAlive && updated) osSecurity = updated;
    } catch (err) {
      if (componentAlive) {
        toastMessage = friendlyBackendError(err);
        setTimeout(() => toastMessage = '', 3500);
      }
    } finally {
      if (componentAlive) osSecurityBusy = false;
    }
  }

  async function toggleLockOnMinimize(enabled) {
    if (osSecurityBusy) return;
    osSecurityBusy = true;
    try {
      const updated = await SetLockOnMinimize(Boolean(enabled));
      if (componentAlive && updated) osSecurity = updated;
    } catch (err) {
      if (componentAlive) {
        toastMessage = friendlyBackendError(err);
        setTimeout(() => toastMessage = '', 3500);
      }
    } finally {
      if (componentAlive) osSecurityBusy = false;
    }
  }

  async function copyData(text) {
    if (!isLoggedIn) return;
    const generation = sessionGeneration.capture();
    try {
      if (osSecurity?.secureClipboardNative && typeof CopySecretToClipboard === 'function') {
        await CopySecretToClipboard(text, clipboardSeconds);
        if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
        toastMessage = 'Скопировано в защищённый буфер Windows!';
        setTimeout(() => toastMessage = '', 2000);
        return;
      }
      const ok = await clipboardController.copy(text);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      if (!ok) throw new Error('clipboard write denied');
      toastMessage = 'Скопировано!'; setTimeout(() => toastMessage = '', 2000);
    } catch (err) {
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      console.error(err);
      toastMessage = 'Не удалось выполнить защищённое копирование в буфер обмена';
      setTimeout(() => toastMessage = '', 3500);
    }
  }

  async function copyAccountPassword(id) {
    if (!isLoggedIn || !id) return;
    const generation = sessionGeneration.capture();
    if (!osSecurity?.secureClipboardNative || typeof CopyAccountPassword !== 'function') {
      toastMessage = 'Защищённое копирование паролей недоступно на этой системе (незащищённый буфер браузера для секретов отключён).';
      setTimeout(() => toastMessage = '', 4000);
      return;
    }
    try {
      await CopyAccountPassword(id, clipboardSeconds);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      toastMessage = 'Скопировано в защищённый буфер Windows!';
      setTimeout(() => toastMessage = '', 2000);
    } catch (err) {
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      console.error(err);
      await reportBackendFailure(err);
    }
  }

  async function copyAccountHistoryPassword({ id, index }) {
    const targetId = id || editingId;
    if (!isLoggedIn || !targetId) return;
    const generation = sessionGeneration.capture();
    if (!osSecurity?.secureClipboardNative || typeof CopyAccountHistoryPassword !== 'function') {
      toastMessage = 'Защищённое копирование паролей недоступно на этой системе (незащищённый буфер браузера для секретов отключён).';
      setTimeout(() => toastMessage = '', 4000);
      return;
    }
    try {
      await CopyAccountHistoryPassword(targetId, index, clipboardSeconds);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      toastMessage = 'Скопировано в защищённый буфер Windows!';
      setTimeout(() => toastMessage = '', 2000);
    } catch (err) {
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      console.error(err);
      await reportBackendFailure(err);
    }
  }

  async function copyAccountTOTP({ id }) {
    if (!isLoggedIn || !id) return;
    const generation = sessionGeneration.capture();
    if (!osSecurity?.secureClipboardNative || typeof CopyAccountTOTPCode !== 'function') {
      toastMessage = 'Защищённое копирование кодов 2FA недоступно на этой системе (незащищённый буфер браузера для секретов отключён).';
      setTimeout(() => toastMessage = '', 4000);
      return;
    }
    try {
      await CopyAccountTOTPCode(id, clipboardSeconds);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      toastMessage = 'Код 2FA скопирован в защищённый буфер Windows!';
      setTimeout(() => toastMessage = '', 2000);
    } catch (err) {
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      console.error(err);
      await reportBackendFailure(err);
    }
  }

  // --- ОБНОВЛЕННЫЕ ФУНКЦИИ ВХОДА (2FA) ---
  async function handleCreateV2() {
    if (setupBusy || !confirmNewVault || storageMigrationBusy || showStorageMigrationModal || vaultStatus.state !== 'uninitialized') return;
    if ([...setupMasterPassword].length < 12) {
      errorMessage = 'Мастер-пароль должен содержать минимум 12 символов.';
      return;
    }
    if (setupMasterPassword !== setupConfirmPassword) {
      errorMessage = 'Мастер-пароли не совпадают.';
      return;
    }
    const generation = sessionGeneration.capture();
    setupBusy = true;
    const password = setupMasterPassword;
    const pendingHintAction = setupHintAction;
    const pendingHintText = setupHintText;
    setupMasterPassword = '';
    setupConfirmPassword = '';
    try {
      if (pendingHintAction === 'set' && typeof CreateV2VaultWithHint === 'function') {
        await CreateV2VaultWithHint(password, 'set', pendingHintText);
      } else {
        await CreateV2Vault(password);
      }
      if (!sessionGeneration.isCurrent(generation)) return;
      setupHintAction = 'separate';
      setupHintText = '';
      setupHintOpen = false;
      errorMessage = '';
      await refreshVaultStatus();
      // Unlock through the ordinary v2 login flow; no v1 writes.
      if (!sessionGeneration.isCurrent(generation)) return;
      if (vaultStatus.state !== 'v2-active') throw new Error('v2 initialization status could not be confirmed');
      const requires2FA = await LoginV2(password);
      if (!sessionGeneration.isCurrent(generation)) return;
      totpEnabled = requires2FA;
      if (requires2FA) show2FAInput = true;
      else { sessionGeneration.advance(); setupBusy = false; isLoggedIn = true; lockReason = ''; loadAccounts(); }
    } catch (err) {
      if (sessionGeneration.isCurrent(generation)) { errorMessage = friendlyBackendError(err); await refreshVaultStatus(); }
    } finally {
      if (sessionGeneration.isCurrent(generation)) setupBusy = false;
    }
  }

  async function handleLogin() {
    if (authBusy) return;
    loginFormat = loginModeForVaultStatus(vaultStatus);
    if (!['v1', 'v2'].includes(loginFormat)) return;
    const generation = sessionGeneration.capture();
    const password = masterPassword;
    masterPassword = ''; authBusy = true;
    try {
      const requires2FA = loginFormat === 'v2' ? await LoginV2(password) : await Login(password);
      if (!sessionGeneration.isCurrent(generation)) return;
      totpEnabled = requires2FA;
      errorMessage = '';
      if (requires2FA) show2FAInput = true;
      else { sessionGeneration.advance(); isLoggedIn = true; lockReason = ''; authBusy = false; loadAccounts(); }
    } catch (err) {
      if (!sessionGeneration.isCurrent(generation)) return;
      if (loginFormat === 'v2') { errorMessage = friendlyBackendError(err); await refreshVaultStatus(); return; }
      try {
        const recoveryToken = await PrepareVaultRecovery(password);
        if (!sessionGeneration.isCurrent(generation)) { CancelVaultRecovery(recoveryToken).catch(() => {}); return; }
        showConfirm('Восстановить резервную копию?', 'Резервная копия проверена этим мастер-паролем. Повреждённый основной файл будет сохранён для диагностики. Настройки TOTP также восстановятся из копии.', async () => {
          if (!sessionGeneration.isCurrent(generation)) return;
          try {
            const requires2FA = await ConfirmVaultRecovery(recoveryToken);
            if (!sessionGeneration.isCurrent(generation)) return;
            totpEnabled = requires2FA; errorMessage = '';
            if (requires2FA) show2FAInput = true;
            else { sessionGeneration.advance(); isLoggedIn = true; loadAccounts(); }
          } catch (error) { if (sessionGeneration.isCurrent(generation)) errorMessage = friendlyBackendError(error); }
        }, () => CancelVaultRecovery(recoveryToken).catch(() => {}));
      } catch { if (sessionGeneration.isCurrent(generation)) errorMessage = friendlyBackendError(err); }
    } finally { if (sessionGeneration.isCurrent(generation)) authBusy = false; }
  }

  async function handleLoginWithAuth() {
    if (authBusy || vaultStatus.state !== 'v2-active' || !vaultStatus.authRecoveryConfigured) return;
    const generation = sessionGeneration.capture();
    masterPassword = '';
    authBusy = true;
    errorMessage = '';
    try {
      const requires2FA = await LoginV2WithAuth();
      if (!sessionGeneration.isCurrent(generation)) return;
      totpEnabled = requires2FA;
      errorMessage = '';
      if (requires2FA) show2FAInput = true;
      else { sessionGeneration.advance(); isLoggedIn = true; lockReason = ''; authBusy = false; loadAccounts(); }
    } catch (err) {
      if (sessionGeneration.isCurrent(generation)) {
        errorMessage = friendlyBackendError(err);
        await refreshVaultStatus();
      }
    } finally {
      if (sessionGeneration.isCurrent(generation)) authBusy = false;
    }
  }

  async function handleV2Recovery() {
    if (recoveryBusy) return;
    const generation = sessionGeneration.capture();
    const password = masterPassword;
    masterPassword = '';
    recoveryBusy = true;
    try {
      const token = await PrepareV2VaultRecovery(password);
      if (!sessionGeneration.isCurrent(generation) || isLoggedIn) {
        CancelV2VaultRecovery(token);
        return;
      }
      showConfirm(
        'Восстановить хранилище v2?',
        'Резервная копия проверена этим мастер-паролем. Текущее основное хранилище будет сохранено рядом для диагностики, затем его заменит копия. Изменения после создания копии могут быть потеряны. Настройки защиты тоже восстановятся из копии: если она создана до включения TOTP, после восстановления TOTP останется выключен. Полный доступ к локальным файлам позволяет подменить или откатить и хранилище, и селектор; приложение не может гарантировать защиту от такого отката. Селектор останется на v2; автоматического перехода на v1 не будет.',
        async () => {
          if (!sessionGeneration.isCurrent(generation)) return;
          try {
            const requires2FA = await ConfirmV2VaultRecovery(token);
            if (!sessionGeneration.isCurrent(generation)) return;
            errorMessage = '';
            totpEnabled = requires2FA;
      if (requires2FA) {
              show2FAInput = true;
            } else {
              sessionGeneration.advance();
              isLoggedIn = true;
              lockReason = '';
              loadAccounts();
            }
            await refreshVaultStatus();
          } catch (recoveryErr) {
            if (sessionGeneration.isCurrent(generation)) errorMessage = friendlyBackendError(recoveryErr);
          } finally {
            if (sessionGeneration.isCurrent(generation)) recoveryBusy = false;
          }
        },
        () => {
          CancelV2VaultRecovery(token);
          if (sessionGeneration.isCurrent(generation)) recoveryBusy = false;
        }
      );
    } catch (err) {
      if (sessionGeneration.isCurrent(generation)) errorMessage = friendlyBackendError(err);
      recoveryBusy = false;
    }
  }

  async function handleVerify2FA() {
    if (authBusy) return;
    const generation = sessionGeneration.capture();
    const code = twoFACode; twoFACode = ''; authBusy = true;
    try {
      await Verify2FA(code);
      if (!sessionGeneration.isCurrent(generation)) return;
      sessionGeneration.advance(); isLoggedIn = true; totpEnabled = true;
      show2FAInput = false; masterPassword = ''; errorMessage = ''; lockReason = ''; authBusy = false;
      loadAccounts();
    } catch (err) { if (sessionGeneration.isCurrent(generation)) { errorMessage = friendlyBackendError(err); masterPassword = ''; } }
    finally { if (sessionGeneration.isCurrent(generation)) authBusy = false; }
  }

  async function handleLogout(reason = '') {
    clearSensitiveState(reason);
    try { await Logout(); } catch (error) { console.error(error); }
    await refreshVaultStatus();
  }

  async function handleReset() {
    const generation = sessionGeneration.capture();
    try {
      const resetToken = await BeginVaultReset();
      if (!sessionGeneration.isCurrent(generation)) { CancelVaultReset(resetToken).catch(() => {}); return; }
      showConfirm("Сброс хранилища", "ВНИМАНИЕ! Это действие навсегда удалит все зашифрованные пароли и резервную копию.\nВы уверены?", async () => {
        try {
          await ResetVault(resetToken);
          clearSensitiveState(); errorMessage = ''; lockReason = '';
          showAlert("Успешно", "Ваше хранилище было полностью сброшено.");
        } catch (err) { errorMessage = friendlyBackendError(err); }
      }, () => CancelVaultReset(resetToken));
    } catch (err) { errorMessage = friendlyBackendError(err); }
  }

  async function loadAccounts() {
    const token = sessionGeneration.capture();
    try {
      await resolveForGeneration(GetAccounts(), sessionGeneration, token, result => {
        if (!isLoggedIn) return;
        cancelBreachCheck(); breachState = 'idle';
        revealedPasswords = new Map();
        accounts = result || []; breachedCount = 0;
      });
      if(!sessionGeneration.isCurrent(token)||!isLoggedIn)return;
      try { const metadata=await GetDevicesStatus(); if(sessionGeneration.isCurrent(token)&&isLoggedIn){workspaceState=metadata.state;workspaceConflicts=metadata.conflicts?.length||0;} } catch (_) {}
    } catch (err) {
      if (sessionGeneration.isCurrent(token) && isLoggedIn) {
        if(String(err).includes('рабочую копию v3')) { accounts=[]; activeView='devices'; }
        await reportBackendFailure(err);
      }
    }
  }

  async function reportBackendFailure(error) {
    const message = friendlyBackendError(error);
    try {
      if (await IsLocked()) {
        clearSensitiveState('Сессия закрыта. Войдите повторно.');
        errorMessage = message;
        return;
      }
    } catch (_) {}
    toastMessage = message;
    setTimeout(() => toastMessage = '', 4500);
  }

  async function handleSave() {
    if (!isLoggedIn || editorBusy) return;
    const generation = sessionGeneration.capture();
    if (!newTitle || !newLogin || !newPass) { showAlert("Внимание", "Заполните все поля перед сохранением."); return; }
    editorBusy = true;
    const combinedTitle = `${newTitle}|||${selectedCategory}`;
    const payload = {
      title: combinedTitle,
      login: newLogin,
      password: newPass,
      url: newURL,
      notes: newNotes,
      favorite: Boolean(newFavorite),
      totpSecret: newTOTPSecret,
      keepExistingTOTP: Boolean(editingId && keepExistingTOTP && !newTOTPSecret),
    };
    try {
      if (editingId) {
        await UpdateAccountDetails(editingId, payload, editingVersion || '');
      } else {
        await AddAccountDetails(payload);
      }
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      editorOpen = false; cancelEdit(); loadAccounts(); await refreshVaultStatus();
    } catch (err) { if (sessionGeneration.isCurrent(generation)) await reportBackendFailure(err); }
    finally { if (sessionGeneration.isCurrent(generation)) editorBusy = false; }
  }

  async function handleToggleFavorite(acc) {
    if (!isLoggedIn || !acc?.id) return;
    const generation = sessionGeneration.capture();
    try {
      await ToggleAccountFavorite(acc.id, acc.syncVersion || '');
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      loadAccounts();
    } catch (err) { if (sessionGeneration.isCurrent(generation)) await reportBackendFailure(err); }
  }

  async function startEdit(acc) {
    if (!isLoggedIn || !acc?.id) return;
    const generation = sessionGeneration.capture();
    try {
      const full = await GetAccountForEdit(acc.id);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn || !full) return;
      editingVersion = full.syncVersion || acc.syncVersion || '';
      editingId = full.id;
      const [title, category] = String(full.title || '').split('|||');
      newTitle = title; newLogin = full.login; newPass = full.password || ''; selectedCategory = category || 'Общие';
      newURL = full.url || ''; newNotes = full.notes || ''; newFavorite = Boolean(full.favorite);
      editingHasTOTP = Boolean(full.hasTOTP);
      keepExistingTOTP = editingHasTOTP;
      newTOTPSecret = '';
      editingHistory = Array.isArray(full.passwordHistory) ? full.passwordHistory : [];
      editorOpen = true;
    } catch (err) {
      if (sessionGeneration.isCurrent(generation)) await reportBackendFailure(err);
    }
  }

  function addRecord() { cancelEdit(); editorOpen = true; }
  function closeEditor() { editorOpen = false; cancelEdit(); }

  function cancelEdit() {
    editingId = null; editingVersion = ''; newTitle = ''; newLogin = ''; newPass = '';
    newURL = ''; newNotes = ''; newFavorite = false; newTOTPSecret = ''; editingHasTOTP = false; keepExistingTOTP = false; editingHistory = [];
    selectedCategory = 'Общие';
  }

  async function togglePassword(id) {
    if (!isLoggedIn || !id) return;
    if (revealedPasswords.has(id)) {
      const next = new Map(revealedPasswords);
      next.delete(id);
      revealedPasswords = next;
      return;
    }
    const generation = sessionGeneration.capture();
    try {
      const pw = await GetAccountPassword(id);
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      const next = new Map(revealedPasswords);
      next.set(id, pw);
      revealedPasswords = next;
    } catch (err) {
      if (sessionGeneration.isCurrent(generation)) await reportBackendFailure(err);
    }
  }

  function close2FASetup() { show2FASetupModal = false; totpSecret = ''; totpQRCode = ''; setupCode = ''; }

  function stop2FABackupKeepalive() {
    if (twoFABackupKeepalive) {
      clearInterval(twoFABackupKeepalive);
      twoFABackupKeepalive = null;
    }
  }

  function close2FABackupCodes() {
    stop2FABackupKeepalive();
    if (Array.isArray(twoFABackupCodes)) twoFABackupCodes.fill('');
    twoFABackupCodes = [];
  }

  async function openTwoFAResetFrom2FA() {
    if (authBusy) return;
    await handleLogout('');
    if (!componentAlive) return;
    masterPassword = '';
    errorMessage = '';
    lockReason = '';
    recoveryKeyMode = 'reset-2fa';
  }

  async function handleDelete(id) {
    const generation = sessionGeneration.capture();
    const parent=accounts.find(a=>a.id===id)?.syncVersion||'';
    showConfirm("Удаление", "Удалить эту запись безвозвратно?", async () => {
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      try { if(parent) await DeleteV3Account(id,parent); else await DeleteAccount(id); if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return; if(editingId === id) cancelEdit(); loadAccounts(); } catch (err) { await reportBackendFailure(err); }
    });
  }

  // --- ФУНКЦИИ НАСТРОЙКИ 2FA ---
  async function open2FASetup() {
    const generation = sessionGeneration.capture();
    try {
      const setupData = await Generate2FA();
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) return;
      totpSecret = setupData.secret;
      totpQRCode = setupData.qrCode;
      show2FASetupModal = true;
    } catch (err) { if (sessionGeneration.isCurrent(generation) && isLoggedIn) showAlert('Ошибка', friendlyBackendError(err)); }
  }

  async function handleConfirm2FA() {
    const generation = sessionGeneration.capture();
    try {
      let codes = null;
      if (typeof ConfirmAndEnable2FAWithBackupCodes === 'function') {
        codes = await ConfirmAndEnable2FAWithBackupCodes(totpSecret, setupCode);
      } else {
        await ConfirmAndEnable2FA(totpSecret, setupCode);
      }
      if (!sessionGeneration.isCurrent(generation) || !isLoggedIn) {
        if (Array.isArray(codes)) codes.fill('');
        return;
      }
      totpEnabled = true;
      show2FASetupModal = false;
      close2FASetup();
      if (Array.isArray(codes) && codes.length) {
        twoFABackupCodes = codes;
        stop2FABackupKeepalive();
        twoFABackupKeepalive = setInterval(() => {
          if (componentAlive && isLoggedIn && twoFABackupCodes.length) {
            TouchActivity().catch(() => {});
          }
        }, 20000);
      } else {
        showAlert("Успешно", "Двухфакторная аутентификация успешно включена!");
      }
      loadAccounts();
    } catch (err) { if (sessionGeneration.isCurrent(generation) && isLoggedIn) showAlert('Ошибка', friendlyBackendError(err)); }
  }

  async function refreshVaultStatus() {
    if (!componentAlive) return;
    const request = statusGeneration.advance();
    const session = sessionGeneration.capture();
    const [storage, vault] = await Promise.allSettled([
      Promise.resolve().then(GetStorageLocationStatus),
      Promise.resolve().then(GetVaultStatus),
    ]);
    // Public metadata still needs ordering/lifetime guards: an older snapshot
    // must not replace a newer reconciliation or cross an authentication epoch.
    if (!componentAlive || !statusGeneration.isCurrent(request) || !sessionGeneration.isCurrent(session)) return;
    storageStatus = storage.status === 'fulfilled' ? storage.value : { state:'error', path:'', legacyPaths:[] };
    vaultStatus = vault.status === 'fulfilled' ? vault.value : { state:'ambiguous', v2ContainerPresent:false, v2BackupPresent:false, preparationFresh:false };
  }

  function openStorageMigrationModal() {
    closeStorageMigrationModal();
    storageMigrationSource = storageStatus.legacyPaths?.[0] || '';
    storageMigrationTarget = storageStatus.path;
    showStorageMigrationModal = true;
  }

  async function selectExistingStorage() {
    if (storageMigrationBusy || show2FAInput || setupBusy) return;
    closeStorageMigrationModal();
    confirmNewVault = false; setupMasterPassword = ''; setupConfirmPassword = '';
    const generation = storageMigrationGeneration.capture();
    storageMigrationBusy = true; errorMessage = '';
    try {
      await resolveCapabilityForGeneration(SelectLegacyStorageDirectory(), storageMigrationGeneration, generation,
        result => result.token ? CancelLegacyStorageSelection(result.token) : Promise.resolve(),
        result => {
          if (!result.token) return; // native dialog cancellation
          storageSelectionToken = result.token;
          storageMigrationSource = result.path;
          storageMigrationTarget = result.targetPath;
          showStorageMigrationModal = true;
        });
    } catch (error) {
      if (storageMigrationGeneration.isCurrent(generation)) errorMessage = friendlyBackendError(error);
    } finally {
      if (storageMigrationGeneration.isCurrent(generation)) storageMigrationBusy = false;
    }
  }

  async function prepareStorageLocationMigration() {
    if (storageMigrationBusy || !storageMigrationPassword) return;
    const generation = storageMigrationGeneration.capture();
    storageMigrationBusy = true; storageMigrationError = '';
    const password = storageMigrationPassword;
    const code = storageMigrationTotp;
    storageMigrationPassword = ''; storageMigrationTotp = '';
    try {
      const request = storageSelectionToken
        ? PrepareSelectedStorageLocationMigration(storageSelectionToken, password, code)
        : PrepareStorageLocationMigration(password, code);
      await resolveCapabilityForGeneration(request, storageMigrationGeneration, generation,
        token => CancelStorageLocationMigration(token),
        token => {
          storageSelectionToken = ''; // consumed by backend after authentication
          storageMigrationToken = token;
          storageMigrationStage = 'confirm';
        });
    } catch (error) {
      if (storageMigrationGeneration.isCurrent(generation)) storageMigrationError = friendlyBackendError(error);
    } finally {
      if (storageMigrationGeneration.isCurrent(generation)) storageMigrationBusy = false;
    }
  }

  async function confirmStorageLocationMigration() {
    if (storageMigrationBusy || !storageMigrationToken) return;
    const generation = storageMigrationGeneration.capture();
    const token = storageMigrationToken;
    storageMigrationBusy = true; storageMigrationError = '';
    try {
      await ConfirmStorageLocationMigration(token);
      if (!storageMigrationGeneration.isCurrent(generation)) return;
      storageMigrationToken = '';
      closeStorageMigrationModal();
      await refreshVaultStatus();
    } catch (error) {
      if (storageMigrationGeneration.isCurrent(generation)) {
        storageMigrationError = friendlyBackendError(error);
        await refreshVaultStatus();
      }
    } finally {
      if (storageMigrationGeneration.isCurrent(generation)) storageMigrationBusy = false;
    }
  }

  function closeStorageMigrationModal() {
    storageMigrationGeneration.invalidate();
    if (storageMigrationToken) CancelStorageLocationMigration(storageMigrationToken).catch(() => {});
    if (storageSelectionToken) CancelLegacyStorageSelection(storageSelectionToken).catch(() => {});
    storageSelectionToken = ''; storageMigrationSource = ''; storageMigrationTarget = '';
    showStorageMigrationModal = false; storageMigrationStage = 'verify';
    storageMigrationPassword = ''; storageMigrationTotp = ''; storageMigrationToken = '';
    storageMigrationBusy = false; storageMigrationError = '';
  }

  async function openVaultFolder(legacy = false) {
    try {
      if (legacy) await OpenLegacyStorageFolder();
      else await OpenStorageFolder();
    } catch (error) {
      toastMessage = 'Не удалось открыть папку хранилища';
      setTimeout(() => toastMessage = '', 3500);
    }
  }

  function openMigrationModal() {
    closeMigrationModal();
    migrationStage = 'reauth'; migrationPassword = ''; migrationTotp = '';
    activationPassword = ''; activationTotp = ''; activationToken = ''; migrationError = '';
    showMigrationModal = true;
  }

  async function prepareV2Migration() {
    if (migrationBusy) return;
    const modalToken = migrationGeneration.capture();
    const sessionToken = sessionGeneration.capture();
    migrationBusy = true; migrationError = '';
    const password = migrationPassword;
    const code = migrationTotp;
    migrationPassword = ''; migrationTotp = '';
    try {
      const token = await PrepareV2Migration(password, code);
      if (!componentAlive || !sessionGeneration.isCurrent(sessionToken) || !migrationGeneration.isCurrent(modalToken) || !isLoggedIn) return;
      activationToken = token;
      migrationStage = 'activate';
    } catch (error) {
      if (componentAlive && sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken) && isLoggedIn) migrationError = friendlyBackendError(error);
    } finally {
      if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) migrationBusy = false;
      // Preparing can durably change the selector even if the dialog closed
      // or the call failed/expired. Read CURRENT public metadata in a fresh
      // request, independently of the discarded token/password and old epoch.
      // This never reopens the modal or restores authorization; unmount is a no-op.
      await refreshVaultStatus();
    }
  }

  async function confirmV2Migration() {
    if (migrationBusy || !activationToken) return;
    const modalToken = migrationGeneration.capture();
    const sessionToken = sessionGeneration.capture();
    migrationBusy = true; migrationError = '';
    const password = activationPassword;
    const code = activationTotp;
    activationPassword = ''; activationTotp = '';
    try {
      await ConfirmV2Migration(activationToken, password, code);
      if (!sessionGeneration.isCurrent(sessionToken) || !migrationGeneration.isCurrent(modalToken) || !isLoggedIn) return;
      activationToken = '';
      showMigrationModal = false;
      clearSensitiveState('Хранилище обновлено до v2. Войдите повторно.');
      await refreshVaultStatus();
    } catch (error) {
      if (!sessionGeneration.isCurrent(sessionToken) || !migrationGeneration.isCurrent(modalToken) || !isLoggedIn) return;
      const message = friendlyBackendError(error);
      migrationError = message;
      activationToken = '';
      try {
        if (await IsLocked()) {
          if (!sessionGeneration.isCurrent(sessionToken)) return;
          clearSensitiveState('');
          errorMessage = message;
        }
      } catch (_) {}
      if (sessionGeneration.isCurrent(sessionToken)) await refreshVaultStatus();
    } finally {
      if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) migrationBusy = false;
    }
  }

  async function beginCancelV2Preparation() {
    if (migrationBusy) return;
    const modalToken = migrationGeneration.capture();
    const sessionToken = sessionGeneration.capture();
    migrationBusy = true; migrationError = '';
    try {
      const token = await BeginCancelV2Preparation();
      if (!sessionGeneration.isCurrent(sessionToken) || !migrationGeneration.isCurrent(modalToken)) return;
      activationToken = token;
      migrationStage = 'cancel';
      showMigrationModal = true;
    } catch (error) { if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) migrationError = friendlyBackendError(error); }
    finally { if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) migrationBusy = false; }
  }

  async function confirmCancelV2Preparation() {
    if (migrationBusy || !activationToken) return;
    const modalToken = migrationGeneration.capture();
    const sessionToken = sessionGeneration.capture();
    migrationBusy = true; migrationError = '';
    try {
      await ConfirmCancelV2Preparation(activationToken);
      if (!sessionGeneration.isCurrent(sessionToken) || !migrationGeneration.isCurrent(modalToken)) return;
      activationToken = ''; showMigrationModal = false; migrationStage = 'reauth';
      await refreshVaultStatus();
      toastMessage = 'Подготовка отменена. Исходные файлы сохранены.';
      setTimeout(() => toastMessage = '', 3000);
    } catch (error) { if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) { migrationError = friendlyBackendError(error); await refreshVaultStatus(); } }
    finally { if (sessionGeneration.isCurrent(sessionToken) && migrationGeneration.isCurrent(modalToken)) migrationBusy = false; }
  }

  function closeMigrationModal() {
    migrationGeneration.invalidate(); migrationBusy = false;
    showMigrationModal = false; migrationPassword = ''; migrationTotp = '';
    activationPassword = ''; activationTotp = ''; activationToken = ''; migrationError = '';
  }
</script>

<svelte:window on:mousemove={handleActivity} on:keydown={handleWindowKeydown} on:click={handleActivity} on:touchstart={handleActivity} on:wheel={handleActivity}/>
{#if theme === 'winter'}<WinterDecor loginScreen={!isLoggedIn}/>{/if}
{#if toastMessage}<div class="toast" role="status">{toastMessage}</div>{/if}
{#if !isLoggedIn}
  <LoginView {theme} on:change={e => setTheme(e.detail)}>
    <StorageDiagnostics status={storageStatus} on:click={() => openVaultFolder(false)}/>
      {#if lockReason}
        <p class="lock-warning">{lockReason}</p>
      {/if}

      {#if storageStatus.state === 'loading'}
        <p class="subtitle">Проверка состояния хранилища…</p>
      {:else if storageStatus.state === 'migration-required'}
        <div class="storage-route-panel">
          <p class="warning-text">Найдено старое зашифрованное хранилище. Перед переносом потребуется проверить мастер-пароль и код TOTP, если он включён. Копия будет проверена по байтам; исходные файлы останутся на месте.</p>
          <p><strong>Старое расположение:</strong><br><code>{storageStatus.legacyPaths?.[0]}</code></p>
          <p><strong>Новое расположение:</strong><br><code>{storageStatus.path}</code></p>
          <p>Формат: {storageStatus.format || 'не определён'}; резервная копия: {storageStatus.backupPresent ? 'есть' : 'нет'}.</p>
          <button class="btn-primary" on:click={openStorageMigrationModal}>Проверить и перенести зашифрованное хранилище</button>
          <button class="btn-secondary" on:click={() => openVaultFolder(true)}>Открыть старую папку</button>
        </div>
      {:else if storageStatus.state === 'conflict'}
        <div class="storage-route-panel">
          <p class="error">Найдены файлы хранилища в нескольких расположениях. PasswordSaver ничего не выбрал и не перезаписал. Разрешите конфликт вручную, сохранив обе копии.</p>
          <p><strong>AppData:</strong><br><code>{storageStatus.path}</code></p>
          {#each storageStatus.legacyPaths || [] as path}<p><strong>Старое расположение:</strong><br><code>{path}</code></p>{/each}
          <button class="btn-secondary" on:click={() => openVaultFolder(false)}>Открыть папку AppData</button>
          {#if storageStatus.legacyPaths?.length}<button class="btn-secondary" on:click={() => openVaultFolder(true)}>Открыть старую папку</button>{/if}
        </div>
      {:else if storageStatus.state === 'incomplete-write'}
        <p class="error">Незавершённая запись требует проверки файлов. Временные файлы автоматически не открываются и не заменяют хранилище.</p>
      {:else if storageStatus.state === 'error'}
        <p class="error">Не удалось безопасно проверить каталог хранилища. Вход и создание отключены до устранения ошибки доступа или файловой системы.</p>
      {:else if vaultStatus.state === 'uninitialized'}
        <p class="subtitle">Создайте новое хранилище v2 (AES-256-GCM).</p>
      {:else if vaultStatus.state === 'ambiguous'}
        <p class="error">Состояние формата хранилища неоднозначно или повреждено. Автоматический переход между форматами отключён.</p>
      {:else if vaultStatus.state === 'v2-active' && !vaultStatus.v2ContainerPresent}
        <p class="error">Активный контейнер v2 отсутствует. Вход в v1 не предлагается.</p>
      {:else}
        <p class="subtitle">Активное хранилище: {vaultStatus.state === 'v2-active' ? 'v2' : vaultStatus.state === 'v1-prepared' ? 'v1 (v2 подготовлен)' : 'v1'}</p>
      {/if}

      {#if !show2FAInput && storageStatus.state !== 'loading'}
        <button class="btn-secondary" disabled={storageMigrationBusy || setupBusy || showStorageMigrationModal} on:click={selectExistingStorage}>Не нашли своё хранилище? Указать расположение вручную</button>
      {/if}

      {#if storageStatus.state === 'ready' && vaultStatus.state === 'uninitialized'}
        <p class="warning-text">Ранее использовали PasswordSaver? Сначала укажите папку старого хранилища, включая рабочую папку ярлыка версии 2.0.0. Она не выбирается автоматически.</p>
        <label class="check-container"><input type="checkbox" bind:checked={confirmNewVault} />Создать отдельное пустое хранилище; перенос сейчас не требуется</label>
        <div class="input-group">
          <input type="password" bind:value={setupMasterPassword} aria-label="Новый мастер-пароль" placeholder="Новый мастер-пароль (от 12 символов)" autocomplete="new-password" />
          <input type="password" bind:value={setupConfirmPassword} aria-label="Повторите мастер-пароль" placeholder="Повторите мастер-пароль" autocomplete="new-password" on:keydown={(e) => e.key === 'Enter' && handleCreateV2()} />
          <button class="btn-secondary" type="button" disabled={setupBusy || storageMigrationBusy || showStorageMigrationModal} on:click={() => setupHintOpen = true}>Настроить подсказку к мастер-паролю</button>
          {#if setupHintAction === 'set' && setupHintText}
            <p class="subtitle" role="status">Подсказка для экрана входа готова (обычный текст): {setupHintText}</p>
          {:else if setupHintText}
            <p class="subtitle" role="status">Мнемоника подготовлена для отдельной личной памятки (не сохраняется на экране входа).</p>
          {/if}
          <button class="btn-primary" disabled={setupBusy || !confirmNewVault || storageMigrationBusy || showStorageMigrationModal || !setupMasterPassword || !setupConfirmPassword} on:click={handleCreateV2}>{setupBusy ? 'Создание хранилища…' : 'Создать хранилище v2'}</button>
        </div>
      {:else if storageStatus.state === 'ready' && loginModeForVaultStatus(vaultStatus) === 'blocked'}
        {#if vaultStatus.state === 'v1-prepared'}
          <p class="warning-text">Незавершённую подготовку можно безопасно отменить. Файлы при отмене сохраняются.</p>
          <button class="btn-secondary" disabled={migrationBusy} on:click={beginCancelV2Preparation}>Отменить подготовку v2</button>
        {/if}
      {:else if storageStatus.state === 'ready' && !show2FAInput && loginModeForVaultStatus(vaultStatus) !== 'blocked'}
        {#if vaultStatus.masterPasswordHint}
          <div class="master-hint-box" role="note" aria-label="Подсказка к мастер-паролю">
            <span class="master-hint-label">Подсказка к мастер-паролю</span>
            <p class="master-hint-text">{vaultStatus.masterPasswordHint}</p>
          </div>
        {/if}
        <div class="input-group">
          <input type="password" bind:value={masterPassword} aria-label="Мастер-пароль" placeholder="Введите мастер-пароль" autocomplete="current-password" on:keydown={(e) => e.key === 'Enter' && handleLogin()}/>
          <button class="btn-primary" disabled={authBusy || vaultStatus.state === 'loading' || (vaultStatus.state === 'v2-active' && !vaultStatus.v2ContainerPresent)} on:click={handleLogin}>Разблокировать</button>
          {#if vaultStatus.state === 'v2-active' && vaultStatus.v2ContainerPresent && vaultStatus.authRecoveryConfigured}
            <button class="btn-secondary" type="button" disabled={authBusy || vaultStatus.state === 'loading'} on:click={handleLoginWithAuth}>
              {authBusy ? 'Подтверждение аутентификатора…' : `Войти через ${vaultStatus.authRecoveryLabel || 'Windows Hello / FIDO2'}`}
            </button>
          {/if}
        </div>
      {:else if storageStatus.state === 'ready' && show2FAInput}
        <div class="input-group">
          <p class="accent-text" style="margin: 0; font-size: 0.9rem;">Включена двухфакторная защита</p>
          <input type="text" bind:value={twoFACode} aria-label="Код TOTP" placeholder="Введите 6-значный код TOTP или код XXXX-XXXX" maxlength="16" style="text-align: center; letter-spacing: 2px; font-size: 1.1rem;" on:keydown={(e) => e.key === 'Enter' && handleVerify2FA()}/>
          <button class="submit-btn" style="height: 42px;" disabled={authBusy} on:click={handleVerify2FA}>Подтвердить код</button>
          {#if vaultStatus.state === 'v2-active'}
            <button class="btn-micro" style="margin-top: 0;" disabled={authBusy} on:click={openTwoFAResetFrom2FA}>Потеряли доступ к 2FA? Сбросить TOTP</button>
          {/if}
          <button class="btn-micro" style="margin-top: 0;" on:click={() => handleLogout('')}>Назад к паролю</button>
        </div>
      {/if}

      {#if storageStatus.state === 'ready' && canOfferV2BackupRecovery(vaultStatus) && !show2FAInput}
        <button class="btn-secondary" disabled={recoveryBusy} on:click={handleV2Recovery}>
          {recoveryBusy ? 'Проверка резервной копии…' : 'Восстановить из резервной копии v2'}
        </button>
      {/if}

      {#if storageStatus.state === 'ready' && vaultStatus.state === 'v2-active' && !show2FAInput}
        <button class="btn-secondary" disabled={authBusy || recoveryBusy || externalRestoreBusy}
          on:click={() => { masterPassword = ''; recoveryKeyMode = 'recover'; }}>Забыли мастер-пароль? Восстановить по ключу</button>
        <button class="btn-secondary" disabled={recoveryBusy || externalRestoreBusy} on:click={() => { externalRestoreOpen = true; externalRestoreError = ''; }}>
          Восстановить из внешней зашифрованной копии v2
        </button>
      {/if}

      {#if errorMessage}
        <p class="error">{errorMessage}</p>
      {/if}

      {#if storageStatus.state === 'ready' && vaultStatus.state === 'v1-active'}
        <div class="reset-zone">
          <button class="btn-outline-danger" on:click={handleReset}>Сбросить хранилище (Удалить всё)</button>
        </div>
      {/if}

  </LoginView>
{:else}
  <AppShell active={activeView} on:navigate={e => navigate(e.detail)} on:lock={() => handleLogout('Хранилище заблокировано')}>
    <StorageDiagnostics status={storageStatus} on:click={() => openVaultFolder(false)}/>
    {#if activeView === 'passwords'}
      <div class="password-page">
        <header class="page-heading"><div><h1>Мои пароли</h1><p>{accounts.length} записей в хранилище «Основное»</p></div><button class="primary-button" on:click={addRecord}><Icon name="plus" size={19}/>Добавить</button></header>
        {#if workspaceActive}<p class="risk-summary">{workspaceState==='local-v2-copy'?'Открыта локальная копия v2':'Открыта рабочая копия v3'}. Конфликтов: {workspaceConflicts}. <button class="text-button" on:click={()=>navigate('devices')}>Устройства и обмен</button></p>{/if}
        <SearchAndFilters {accounts} bind:query={searchQuery} bind:category={activeFilter} bind:risk={riskFilter}/>
        {#if riskFilter !== 'all'}<div class="risk-summary"><span>Фильтр безопасности: {{ weak:'слабые', reused:'повторяющиеся', old:'старше 180 дней', breached:'найденные в утечках' }[riskFilter]}</span><button class="text-button" on:click={() => riskFilter = 'all'}>Сбросить</button></div>{/if}
        <div class="master-detail-grid" class:has-detail={Boolean(selectedAccount)}>
          <PasswordList accounts={filteredAccounts} total={accounts.length} {revealedPasswords} selectedId={selectedAccountId} on:select={e => selectedAccountId = selectedAccountId === e.detail ? null : e.detail} on:copy={e => copyData(e.detail)} on:copyPassword={e => copyAccountPassword(e.detail)} on:copyTOTP={e => copyAccountTOTP(e.detail)} on:toggle={e => togglePassword(e.detail)} on:edit={e => startEdit(e.detail)} on:delete={e => handleDelete(e.detail)} on:favorite={e => handleToggleFavorite(e.detail)}/>
          {#if selectedAccount}
            <PasswordDetailPanel account={selectedAccount} visible={revealedPasswords.has(selectedAccount.id)} revealedPassword={revealedPasswords.get(selectedAccount.id) || ''} on:close={() => selectedAccountId = null} on:copy={e => copyData(e.detail)} on:copyPassword={e => copyAccountPassword(e.detail)} on:copyHistory={e => copyAccountHistoryPassword(e.detail)} on:copyTOTP={e => copyAccountTOTP(e.detail)} on:toggle={e => togglePassword(e.detail)} on:edit={e => startEdit(e.detail)} on:delete={e => handleDelete(e.detail)} on:favorite={e => handleToggleFavorite(e.detail)}/>
          {/if}
        </div>
        <StorageStatusBar storage={displayedStorage} on:click={() => handleLogout('Хранилище заблокировано')}/>
      </div>
    {:else if activeView === 'vaults'}
      <StorageView storage={displayedStorage} vault={vaultStatus} {workspaceActive} {exportBusy} on:click={() => openVaultFolder(false)} on:export={exportEncryptedBackup}
        on:checkCopy={event => externalBackupMode = event.detail ? 'import' : 'verify'}
        on:csvImport={() => csvImportOpen = true}>
        {#if vaultStatus.state === 'v1-active' || vaultStatus.state === 'v1-prepared'}
          <div class="button-row"><button class="primary-button" disabled={migrationBusy || (vaultStatus.state === 'v1-prepared' && !vaultStatus.v2ContainerPresent)} on:click={openMigrationModal}>Подготовить переход на v2</button>{#if vaultStatus.state === 'v1-prepared'}<button class="secondary-button" disabled={migrationBusy} on:click={beginCancelV2Preparation}>Отменить подготовку v2</button>{/if}</div>
        {/if}
      </StorageView>
    {:else if activeView === 'security'}
      <SecurityView hasHint={!!vaultStatus.masterPasswordHint} canManageRecovery={canChangeMasterPassword} {canManageV3Recovery} readinessVersion={recoveryReadinessVersion} on:masterHint={() => masterHintOpen = true} on:changed={refreshVaultStatus} on:recoveryAction={e => { if (canChangeMasterPassword || canManageV3Recovery) { recoveryKeyAction = e.detail || 'create'; recoveryKeyMode = 'manage'; } }} {audit} total={accounts.length} breached={breachedCount} {breachState} {totpEnabled} {workspaceActive} format={displayedStorage.format} on:risk={e => showRisk(e.detail)} on:totp={open2FASetup} on:cancel={() => { cancelBreachCheck(); breachState = 'idle'; }} on:check={() => showConfirm('Проверка через интернет', 'HIBP получит первые 5 символов локально вычисленного SHA-1 хеша каждого пароля. Открытые пароли не отправляются. Разрешить сетевую проверку?', checkBreaches)}/>
    {:else if activeView === 'settings'}
      <SettingsView {totpEnabled} canManageHello={canChangeMasterPassword || canManageV3Recovery} helloConfigured={!!vaultStatus.authRecoveryConfigured}
        on:helloLogin={() => {
          if (canChangeMasterPassword || canManageV3Recovery) {
            recoveryKeyAction = 'auth-register';
            recoveryKeyMode = 'manage';
          }
        }} on:changed={refreshVaultStatus} {theme} {idleMinutes} {clipboardSeconds} {osSecurity} {osSecurityBusy} {canChangeMasterPassword} vaultState={vaultStatus.state} masterPasswordHint={vaultStatus.masterPasswordHint || ''}
        on:uninstall={() => showUninstall = true}
        on:screenCapture={e => toggleScreenCaptureProtection(e.detail)}
        on:osLock={e => toggleLockOnOSLock(e.detail)}
        on:minimizeToTray={e => toggleMinimizeToTray(e.detail)}
        on:lockOnMinimize={e => toggleLockOnMinimize(e.detail)}
        on:theme={e => setTheme(e.detail)} on:idle={e => setIdlePreference(e.detail)} on:clipboard={e => setClipboardPreference(e.detail)} on:about={() => showAbout = true}
        on:changePassword={() => { if (canChangeMasterPassword) passwordChangeOpen = true; }}
        on:recoveryKey={() => { if (canChangeMasterPassword) { recoveryKeyAction = 'create'; recoveryKeyMode = 'manage'; } }}
        on:masterHint={() => { masterHintOpen = true; }}/>
    {:else if activeView === 'devices'}
      <DevicesView on:change={e=>{workspaceState=e.detail.state;workspaceConflicts=e.detail.conflicts?.length||0;loadAccounts();}} on:records={()=>{activeView='passwords';loadAccounts();}}/>
      {#if canTransferPhone}<PhoneTransfer/>{:else}<p>Для передачи требуется полностью разблокированное хранилище v2 или открытая рабочая копия v3.</p>{/if}
    {/if}
    <svelte:fragment slot="security"><SecurityCenter {totpEnabled} backupPresent={displayedStorage.backupPresent} total={accounts.length} weak={weakCount} reused={reusedCount} old={audit.old} {osSecurity} on:security={() => navigate('security')} on:vaults={() => navigate('vaults')} on:phone={() => phoneModalOpen = true} on:settings={() => navigate('settings')}/></svelte:fragment>
  </AppShell>
{/if}
{#if passwordChangeOpen && isLoggedIn}
  <MasterPasswordDialog busy={passwordChangeBusy} error={passwordChangeError} {totpEnabled} hasExistingHint={Boolean(vaultStatus.masterPasswordHint)}
    on:changePassword={event => submitMasterPasswordChange(event.detail)} on:close={closeMasterPasswordChange}/>
{/if}
{#if masterHintOpen && isLoggedIn}
  <MasterHintDialog mode="settings" {totpEnabled}
    on:saved={event => { masterHintOpen = false; toastMessage = event.detail.summary; setTimeout(() => toastMessage = '', 4500); refreshVaultStatus(); }}
    on:deleted={event => { masterHintOpen = false; toastMessage = event.detail; setTimeout(() => toastMessage = '', 4500); refreshVaultStatus(); }}
    on:close={() => masterHintOpen = false}/>
{/if}
{#if setupHintOpen && !isLoggedIn && vaultStatus.state === 'uninitialized'}
  <MasterHintDialog mode="setup" initialAction={setupHintAction} initialText={setupHintText}
    on:apply={event => { setupHintAction = event.detail.action; setupHintText = event.detail.text; setupHintOpen = false; }}
    on:close={() => setupHintOpen = false}/>
{/if}
{#if ((recoveryKeyMode === 'recover' || recoveryKeyMode === 'reset-2fa') && !isLoggedIn && !show2FAInput) || (recoveryKeyMode === 'manage' && isLoggedIn)}
  <RecoveryKeyDialog recover={recoveryKeyMode === 'recover'} resetTwoFA={recoveryKeyMode === 'reset-2fa'} v3Workspace={recoveryKeyMode === 'manage' ? workspaceActive : Boolean(vaultStatus.v3WorkspacePresent)} initialAction={recoveryKeyAction} {totpEnabled} hasExistingHint={Boolean(vaultStatus.masterPasswordHint)} on:close={() => { recoveryKeyMode = null; recoveryKeyAction = 'create'; recoveryReadinessVersion += 1; if (isLoggedIn) refreshVaultStatus(); }}
    on:reset={() => { errorMessage = ''; clearSensitiveState('Мастер-пароль изменён. Войдите с новым паролем. Затем настройте новый способ восстановления в разделе «Настройки → Ключ восстановления».'); refreshVaultStatus(); }}
    on:twofaReset={() => { errorMessage = ''; clearSensitiveState('Двухфакторная защита (TOTP) отключена. Войдите с мастер-паролем и при необходимости заново настройте TOTP в разделе «Безопасность».'); refreshVaultStatus(); }}
    on:locked={event => clearSensitiveState('Сессия закрыта. ' + event.detail)}/>
{/if}
{#if externalBackupMode && isLoggedIn}
  <ExternalBackupDialog forImport={externalBackupMode === 'import'} on:close={() => externalBackupMode = null}
    on:complete={externalImportCompleted} on:writing={event => externalImportWriting = event.detail}
    on:locked={event => clearSensitiveState('Сессия закрыта. ' + event.detail)}/>
{/if}
{#if csvImportOpen && isLoggedIn}
  <CSVImportDialog on:close={() => csvImportOpen = false}
    on:complete={event => { csvImportOpen = false; toastMessage = `Импортировано записей из CSV: ${event.detail}. Не забудьте удалить открытый CSV-файл.`; setTimeout(() => toastMessage = '', 6000); loadAccounts(); refreshVaultStatus(); }}/>
{/if}
{#if phoneModalOpen && isLoggedIn}
  <Modal title="Подключить телефон по QR-коду" on:close={() => phoneModalOpen = false}>
    {#if canTransferPhone}
      <PhoneTransfer embedded={true} autoStart={true} on:close={() => phoneModalOpen = false}/>
      <div class="dialog-buttons">
        <button class="text-button" type="button" on:click={() => { phoneModalOpen = false; navigate('devices'); }}>Открыть раздел «Устройства»</button>
      </div>
    {:else if workspaceState === 'closed'}
      <p class="dialog-message">Сначала откройте рабочую копию v3 в разделе «Устройства», после чего можно будет сразу сгенерировать QR-код для телефона.</p>
      <div class="dialog-buttons">
        <button class="secondary-button" type="button" on:click={() => phoneModalOpen = false}>Закрыть</button>
        <button class="primary-button" type="button" on:click={() => { phoneModalOpen = false; navigate('devices'); }}>Перейти в «Устройства»</button>
      </div>
    {:else}
      <p class="dialog-message">Подключение телефона по QR-коду доступно в хранилище формата v2/v3. Перейдите в раздел «Хранилища», чтобы обновить формат.</p>
      <div class="dialog-buttons">
        <button class="secondary-button" type="button" on:click={() => phoneModalOpen = false}>Закрыть</button>
        <button class="primary-button" type="button" on:click={() => { phoneModalOpen = false; navigate('vaults'); }}>Перейти в «Хранилища»</button>
      </div>
    {/if}
  </Modal>
{/if}
{#if externalRestoreOpen && !isLoggedIn}
  <Modal title="Восстановить из внешней копии v2" busy={externalRestoreBusy} on:close={closeExternalRestore}>
    {#if !externalRestorePreview}
      <p class="dialog-message">Выберите созданный PasswordSaver зашифрованный контейнер. Проверка пароля, версии и TOTP выполняется до изменения файлов. Непроверенные копии не восстанавливаются.</p>
      <div class="dialog-buttons"><button class="secondary-button" disabled={externalRestoreBusy} on:click={selectExternalBackup}>Выбрать файл</button>{#if externalRestoreFileName}<span>{externalRestoreFileName}</span>{/if}</div>
      {#if externalRestoreFileName}
      <label class="migration-label">Мастер-пароль копии
        <input type="password" bind:value={externalRestorePassword} autocomplete="current-password" disabled={externalRestoreBusy} />
      </label>
      <label class="migration-label">Код TOTP копии, если он был включён
        <input type="text" bind:value={externalRestoreTOTP} inputmode="numeric" maxlength="6" autocomplete="one-time-code" disabled={externalRestoreBusy} />
      </label>
      {/if}
      <div class="dialog-buttons"><button class="secondary-button" disabled={externalRestoreBusy} on:click={closeExternalRestore}>Отмена</button>{#if externalRestoreFileName}<button class="primary-button" disabled={externalRestoreBusy || !externalRestorePassword} on:click={prepareExternalRestore}>{externalRestoreBusy ? 'Проверка…' : 'Проверить копию'}</button>{/if}</div>
    {:else}
      <p class="dialog-message"><strong>Проверенная копия:</strong> {externalRestorePreview.fileName}<br />Записей: {externalRestorePreview.accountCount}. TOTP: {externalRestorePreview.totpEnabled ? 'включён' : 'выключен'}.</p>
      <p class="dialog-message">Текущие основной файл и штатная резервная копия будут сохранены как диагностические архивы. После подтверждения их заменит выбранная копия. Изменения, сделанные позже её создания, могут отсутствовать. Старые копии по-прежнему открываются прежними паролями. Автоматической проверки свежести нет.</p>
      <div class="dialog-buttons"><button class="secondary-button" disabled={externalRestoreBusy} on:click={closeExternalRestore}>Не восстанавливать</button><button class="primary-button" disabled={externalRestoreBusy} on:click={confirmExternalRestore}>{externalRestoreBusy ? 'Восстановление…' : 'Подтвердить восстановление'}</button></div>
    {/if}
    {#if externalRestoreError}<p class="error" role="alert">{externalRestoreError}</p>{/if}
  </Modal>
{/if}
{#if editorOpen && isLoggedIn}<PasswordEditor bind:title={newTitle} bind:login={newLogin} bind:password={newPass} bind:category={selectedCategory} bind:url={newURL} bind:notes={newNotes} bind:favorite={newFavorite} bind:totpSecret={newTOTPSecret} hasExistingTOTP={editingHasTOTP} bind:keepExistingTOTP={keepExistingTOTP} passwordHistory={editingHistory} editing={!!editingId} busy={editorBusy} on:save={handleSave} on:close={closeEditor} on:copy={e => copyData(e.detail)} on:copyHistory={e => copyAccountHistoryPassword(e.detail)} on:generate={e => generatePassword(e.detail)} on:generatePassphrase={e => generatePassphrase(e.detail)}/>{/if}
{#if dialog.show}
  <Modal title={dialog.title} on:close={closeDialog}><p class="dialog-message">{dialog.message}</p><div class="dialog-buttons"><button class="secondary-button" on:click={closeDialog}>{dialog.type === 'confirm' ? 'Отмена' : 'Понятно'}</button>{#if dialog.type === 'confirm'}<button class="primary-button" on:click={confirmDialog}>Подтвердить</button>{/if}</div></Modal>
{/if}

{#if showMigrationModal}
<Modal title="Миграция формата хранилища" busy={migrationBusy && migrationStage !== 'reauth'} on:close={closeMigrationModal}>
        {#if migrationStage === 'reauth'}
          <h3 class="dialog-title">Подготовка хранилища v2</h3>
          <p class="dialog-message">Будет создан отдельный зашифрованный контейнер. Исходные файлы v1 и резервная копия сохранятся. После проверки контейнер останется неактивным до отдельного подтверждения.</p>
          <label class="migration-label">Повторно введите мастер-пароль
            <input type="password" bind:value={migrationPassword} autocomplete="current-password" />
          </label>
          <label class="migration-label">Код TOTP, если включена 2FA
            <input type="text" bind:value={migrationTotp} inputmode="numeric" maxlength="6" autocomplete="one-time-code" />
          </label>
          {#if migrationError}<p class="error">{migrationError}</p>{/if}
          <div class="dialog-buttons">
            <button class="btn-cancel" disabled={migrationBusy} on:click={closeMigrationModal}>Закрыть</button>
            <button class="submit-btn" disabled={migrationBusy || !migrationPassword} on:click={prepareV2Migration}>{migrationBusy ? 'Проверка…' : 'Создать и проверить контейнер'}</button>
          </div>
        {:else if migrationStage === 'activate'}
          <h3 class="dialog-title">Контейнер v2 проверен</h3>
          <p class="dialog-message">Backend повторно открыл контейнер и сверил записи, настройки 2FA и секрет TOTP с активным хранилищем. Подтвердите активацию повторным вводом мастер-пароля и кода TOTP. После активации потребуется войти снова.</p>
          <label class="migration-label">Мастер-пароль для подтверждения
            <input type="password" bind:value={activationPassword} autocomplete="current-password" />
          </label>
          <label class="migration-label">Код TOTP, если включена 2FA
            <input type="text" bind:value={activationTotp} inputmode="numeric" maxlength="6" autocomplete="one-time-code" />
          </label>
          {#if migrationError}<p class="error">{migrationError}</p>{/if}
          <div class="dialog-buttons migration-buttons">
            <button class="btn-cancel" disabled={migrationBusy} on:click={closeMigrationModal}>Оставить подготовку</button>
            <button class="btn-danger-solid" disabled={migrationBusy} on:click={beginCancelV2Preparation}>Отменить переход…</button>
            <button class="submit-btn" disabled={migrationBusy || !activationPassword || !activationToken} on:click={confirmV2Migration}>{migrationBusy ? 'Активация…' : 'Явно активировать v2'}</button>
          </div>
        {:else if migrationStage === 'cancel'}
          <h3 class="dialog-title">Подтвердите отмену подготовки</h3>
          <p class="dialog-message">Активным останется формат v1. Файл v2, основной файл v1 и резервная копия не будут изменены или удалены. Продолжить отмену?</p>
          {#if migrationError}<p class="error">{migrationError}</p>{/if}
          <div class="dialog-buttons">
            <button class="btn-cancel" disabled={migrationBusy} on:click={closeMigrationModal}>Оставить подготовку</button>
            <button class="btn-danger-solid" disabled={migrationBusy || !activationToken} on:click={confirmCancelV2Preparation}>{migrationBusy ? 'Отмена…' : 'Подтвердить отмену'}</button>
          </div>
        {/if}

</Modal>
{/if}

{#if showStorageMigrationModal}
<Modal title="Перенос в AppData" busy={storageMigrationBusy && storageMigrationStage === 'confirm'} on:close={closeStorageMigrationModal}>
        {#if storageMigrationStage === 'verify'}
          <h3 class="dialog-title">Перенос в AppData</h3>
          <p class="dialog-message">Будут скопированы текущий зашифрованный контейнер, резервные копии и селектор формата. Приложение проверит активное хранилище мастер-паролем и TOTP, если он включён. Если основной файл повреждён, перенос разрешается только после проверки резервной копии; после копирования её восстановление остаётся отдельной подтверждаемой операцией. Исходные файлы останутся без изменений; перенос не удаляет и не объединяет данные.</p>
          <p><strong>Источник:</strong><br><code>{storageMigrationSource}</code></p>
          <p><strong>Назначение:</strong><br><code>{storageMigrationTarget}</code></p>
          <label class="migration-label">Мастер-пароль
            <input type="password" bind:value={storageMigrationPassword} autocomplete="current-password" />
          </label>
          <label class="migration-label">Код TOTP, если включена 2FA
            <input type="text" bind:value={storageMigrationTotp} inputmode="numeric" maxlength="6" autocomplete="one-time-code" />
          </label>
          {#if storageMigrationError}<p class="error">{storageMigrationError}</p>{/if}
          <div class="dialog-buttons">
            <button class="btn-cancel" disabled={storageMigrationBusy} on:click={closeStorageMigrationModal}>Отмена</button>
            <button class="submit-btn" disabled={storageMigrationBusy || !storageMigrationPassword} on:click={prepareStorageLocationMigration}>{storageMigrationBusy ? 'Проверка…' : 'Проверить хранилище'}</button>
          </div>
        {:else}
          <h3 class="dialog-title">Подтвердите копирование</h3>
          <p><strong>Источник:</strong><br><code>{storageMigrationSource}</code></p>
          <p><strong>Назначение:</strong><br><code>{storageMigrationTarget}</code></p>
          <p class="dialog-message">Аутентификация пройдена. PasswordSaver создаст зашифрованную копию в AppData, сверит каждый файл по байтам и только затем переключит приложение на неё. Старые файлы и пользовательские данные останутся в исходной папке. Подтверждение действует ограниченное время.</p>
          {#if storageMigrationError}<p class="error">{storageMigrationError}</p>{/if}
          <div class="dialog-buttons">
            <button class="btn-cancel" disabled={storageMigrationBusy} on:click={closeStorageMigrationModal}>Не переносить</button>
            <button class="submit-btn" disabled={storageMigrationBusy || !storageMigrationToken} on:click={confirmStorageLocationMigration}>{storageMigrationBusy ? 'Копирование…' : 'Подтвердить копирование'}</button>
          </div>
        {/if}

</Modal>
{/if}

{#if show2FASetupModal && isLoggedIn}
  <Modal title="Настройка TOTP" on:close={close2FASetup}>
    <p class="muted">Отсканируйте QR-код в приложении аутентификации, затем подтвердите код.</p>
    {#if totpQRCode}<img class="totp-qr" src={totpQRCode} alt="QR-код настройки TOTP"/>{/if}
    <div class="field"><span>Секрет TOTP</span><code class="secret-code">{totpSecret}</code></div>
    <label>Код подтверждения<input bind:value={setupCode} inputmode="numeric" maxlength="6" autocomplete="one-time-code"/></label>
    <div class="dialog-buttons"><button class="secondary-button" on:click={close2FASetup}>Отмена</button><button class="primary-button" on:click={handleConfirm2FA}>Включить TOTP</button></div>
  </Modal>
{/if}
{#if twoFABackupCodes.length && isLoggedIn}
  <Modal title="Сохраните резервные коды 2FA" on:close={close2FABackupCodes}>
    <p>Двухфакторная аутентификация включена. Сохраните эти 8 одноразовых кодов на бумаге или в отдельном надёжном месте — они показываются только один раз.</p>
    <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:12px 0;" role="list" aria-label="Резервные коды 2FA">
      {#each twoFABackupCodes as code, i}
        <code role="listitem" style="font-family:monospace;font-size:1.02rem;padding:8px 10px;border:1px solid var(--border);border-radius:6px;text-align:center;user-select:all;">{i + 1}. {code}</code>
      {/each}
    </div>
    <p class="muted">Любой код можно использовать один раз вместо 6-значного кода TOTP при входе или сбросе мастер-пароля. Вы всегда можете перевыпустить комплект в разделе «Безопасность».</p>
    <div class="dialog-buttons"><button class="primary-button" on:click={close2FABackupCodes}>Готово, я сохранил коды</button></div>
  </Modal>
{/if}
{#if showAbout}<Modal title="О PasswordSaver" on:close={() => showAbout = false}><p>PasswordSaver Standard — локальный менеджер паролей.</p><p class="muted">Разработано студентами МТУСИ: Дрейман Артём, Лосев Илья, Егоров Семен.</p><p class="muted">Версия {version}. Редакция Standard использует AES-256-GCM и Argon2id.</p></Modal>{/if}
{#if showUninstall}<UninstallDialog storage={storageStatus} on:close={() => showUninstall = false}/>{/if}
