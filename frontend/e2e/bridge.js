// Synthetic Wails boundary for browser regression tests only. Production uses
// the generated Go bindings unchanged; this is never imported by the app.
export const demoAccounts = [
  {id:'1',title:'GitHub|||Работа',login:'developer@example.com',password:'Synthetic-GitHub!42',updatedAt:1794600000},
  {id:'2',title:'Example.com|||Общие',login:'user@example.com',password:'weak',updatedAt:1794600000},
  {id:'3',title:'Рабочая почта|||Работа',login:'alex@example.test',password:'weak',updatedAt:1},
  {id:'4',title:'Банк Пример|||Финансы',login:'synthetic-user',password:'Synthetic-Bank!842',updatedAt:1794600000},
];
export async function installBridge(page, options = {}) {
  await page.addInitScript(({ accounts, options }) => {
    const copy = value => JSON.parse(JSON.stringify(value));
    const state = { accounts, devices:options.devices, locked:true, pending:false, calls:[], totp: options.totp ?? true,
      vault:{state:'v2-active', v2ContainerPresent:true,v2BackupPresent:true,preparationFresh:false, ...options.vault},
      storage:{ state:'ready',path:'C:\\Users\\Test\\AppData\\Local\\PasswordSaver\\vaults\\default',legacyPaths:[],format:'v2',algorithm:'AES-256-GCM',backupPresent:true,temporaryFiles:0,diagnostic:'', ...options.storage },
      osSecurity:{ supported:true, screenCaptureProtected:true, lockOnOSLock:true, secureClipboardNative:true, trayAvailable:true, minimizeToTray:false, lockOnMinimize:false, ...options.osSecurity },
      nativeClipboardText: '',
      trackedNativeSecret: '',
    };
    window.mock = state;
    const later = key => new Promise((resolve, reject) => { state[key] = resolve; state['reject' + key.slice(7)] = reject; });
    const methods = {
      GetDevicesStatus: async()=>copy(state.devices||{state:'local-v2',role:'',transportMode:options.managedRelayAvailable?'managed':'private',managedRelayAvailable:Boolean(options.managedRelayAvailable),managedRelayURL:options.managedRelayAvailable?'https://sync.example.test':'',relayIsLocal:true,peers:[],conflicts:[]}),
      SelectV3DeviceRole: async(role)=>{
        const base = state.devices || {transportMode:options.managedRelayAvailable?'managed':'private',managedRelayAvailable:Boolean(options.managedRelayAvailable),managedRelayURL:options.managedRelayAvailable?'https://sync.example.test':'',relayIsLocal:true};
        state.devices={...base,state:'local-v2',role,peers:[],conflicts:[]};
      },
      SelectV3TransportMode: async(mode)=>{state.devices={...(state.devices||{state:'local-v2',role:'',peers:[],conflicts:[]}),transportMode:mode};},
      ProbeV3RelayConnection: async(origin,token,ca)=>{
        if(options.probeHandler)return options.probeHandler(origin,token,ca);
        if(origin && !origin.startsWith('https://'))return {ok:false,category:'invalid-url',message:'Неверный адрес реле: укажите корректный HTTPS-адрес.'};
        if(token==='bad-token')return {ok:false,category:'unauthorized',message:'Доступ отклонён (401): сервер не принял токен этого устройства.'};
        if(ca==='bad-ca')return {ok:false,category:'tls-error',message:'Ошибка TLS: сертификат сервера не прошёл проверку.'};
        if(origin==='https://unreachable.test:8443')return {ok:false,category:'unreachable',message:'Сервер недоступен: не удалось установить соединение.'};
        return {ok:true,category:'ok',message:'Подключение к HTTPS-реле проверено: TLS и токен доступа приняты. Записи не отправлялись.'};
      },
      SelectV3RelayFolder: async()=>{
        if(options.cancelRelayFolder)return '';
        const dir=options.relayFolderPath||'C:\\Users\\Test\\Папка реле тест 1';
        state.devices={...(state.devices||{}),localRelayDir:dir,relayIsLocal:true};
        return dir;
      },
      OpenV3RelayFolder: async()=>{},
      SwitchV3TransportMode: async(pass,code,targetMode,origin,token)=>{
        state.devices={
          ...(state.devices||{}),
          transportMode:targetMode,
          relayURL:targetMode==='managed'?'https://sync.example.test':origin,
          relayIsLocal:targetMode==='private'&&String(origin||'').includes('localhost'),
          enabled:false,
          cursor:0,
        };
        return {transportMode:targetMode,relayURL:state.devices.relayURL,queue:state.devices.queue||0,peerToken:targetMode==='managed'&&state.devices.role==='owner'?'synthetic-peer-token-for-second-pc':''};
      },
      StartManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),transportMode:'managed',managedPairing:{code:'ABCD-EFGH-JKLM',state:'open',expiresAt:Math.floor(Date.now()/1000)+600}};
        return copy(state.devices.managedPairing);
      },
      CheckManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),requestFingerprint:'c'.repeat(64),managedPairing:{...(state.devices?.managedPairing||{code:'ABCD-EFGH-JKLM',expiresAt:Math.floor(Date.now()/1000)+600}),state:'requested',requestFingerprint:'c'.repeat(64)}};
        return copy(state.devices.managedPairing);
      },
      ApproveManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),state:'ready',transportMode:'managed',relayURL:'https://sync.example.test',relayIsLocal:false,enabled:false,paused:false,sessionID:'managed-owner-session',deviceID:'1'.repeat(32),peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:true,managedPairing:null,exchangeStatusText:'Готов к обмену (выключен до согласия)'};
      },
      CancelManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),requestFingerprint:'',managedPairing:null};
      },
      LookupManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),role:'recipient',transportMode:'managed',fingerprint:'b'.repeat(64)};
        return 'b'.repeat(64);
      },
      SubmitManagedV3PairingRequest: async()=>{
        state.devices={...(state.devices||{}),state:'recipient',role:'recipient',transportMode:'managed',sessionID:'managed-rec-pairing',fingerprint:'b'.repeat(64),requestFingerprint:'c'.repeat(64),managedPairing:{code:'ABCD-EFGH-JKLM',state:'requested',requestFingerprint:'c'.repeat(64)},peers:[],conflicts:[]};
        return 'c'.repeat(64);
      },
      ClaimManagedV3Pairing: async()=>{
        state.devices={...(state.devices||{}),state:'ready',transportMode:'managed',relayURL:'https://sync.example.test',relayIsLocal:false,enabled:false,paused:false,sessionID:'managed-rec-session',deviceID:'2'.repeat(32),peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:false,managedPairing:null,exchangeStatusText:'Готов к обмену (выключен до согласия)'};
      },
      ListV3LANAddresses: async()=>options.lanAddresses||['192.168.1.10'],
      StartV3LANHost: async(pass,code,hostIP)=>{
        const ip = hostIP || '192.168.1.10';
        const origin = `https://${ip}:48123`;
        state.devices={...(state.devices||{}),transportMode:'lan',relayURL:origin,lanStatus:{...(state.devices?.lanStatus||{}),isHost:true,hostRunning:true,hostOrigin:origin,hostIP:ip,deviceName:'DESKTOP-OWNER'}};
        return {running:true,origin,hostIP:ip,deviceName:'DESKTOP-OWNER'};
      },
      StopV3LANHost: async()=>{
        state.devices={...(state.devices||{}),lanStatus:{...(state.devices?.lanStatus||{}),hostRunning:false,activeInvitation:null}};
      },
      CreateV3LANInvitation: async(pass,code,hostIP)=>{
        const ip = hostIP || '192.168.1.10';
        const inv = {
          id:'lan-inv-1',
          code:'K7M2-9Q4R',
          origin:`https://${ip}:48123`,
          deviceName:'DESKTOP-OWNER',
          qr:'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB',
          qrText:'{"v":1,"u":"https://192.168.1.10:48123","c":"K7M2-9Q4R"}',
          expiresAt:Math.floor(Date.now()/1000)+300,
          expired:false,
          candidates:[],
        };
        state.devices={...(state.devices||{}),transportMode:'lan',lanStatus:{isHost:true,hostRunning:true,hostOrigin:inv.origin,hostIP:ip,deviceName:'DESKTOP-OWNER',activeInvitation:inv}};
        return copy(inv);
      },
      GetV3LANInvitationStatus: async()=>{
        const cand = {deviceName:'LAPTOP-SECOND',deviceID:'2'.repeat(32),fingerprint:'c'.repeat(64),verificationCode:'1234-5678-9012'};
        const inv = {...(state.devices?.lanStatus?.activeInvitation||{id:'lan-inv-1',code:'K7M2-9Q4R',origin:'https://192.168.1.10:48123'}),candidates:[cand]};
        state.devices={...(state.devices||{}),lanStatus:{...(state.devices?.lanStatus||{}),activeInvitation:inv}};
        return copy(inv);
      },
      CancelV3LANInvitation: async()=>{
        state.devices={...(state.devices||{}),lanStatus:{...(state.devices?.lanStatus||{}),activeInvitation:null}};
      },
      ApproveV3LANDevice: async()=>{
        state.devices={...(state.devices||{}),state:'ready',transportMode:'lan',relayURL:'https://192.168.1.10:48123',relayIsLocal:false,enabled:false,paused:false,sessionID:'lan-owner-session',deviceID:'1'.repeat(32),peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:true,lanStatus:{isHost:true,hostRunning:true,hostOrigin:'https://192.168.1.10:48123',hostIP:'192.168.1.10',deviceName:'DESKTOP-OWNER'},exchangeStatusText:'Готов к обмену (выключен до согласия)'};
      },
      DiscoverV3LANPeers: async()=>options.lanPeers||[{deviceName:'DESKTOP-OWNER',host:'192.168.1.10',port:48123,origin:'https://192.168.1.10:48123',mode:'pairing'}],
      JoinV3LANByCode: async(hostOrigin)=>{
        const preview={invitationID:'lan-inv-1',hostOrigin:hostOrigin||'https://192.168.1.10:48123',hostDeviceName:'DESKTOP-OWNER',ownerFingerprint:'b'.repeat(64),expiresAt:Math.floor(Date.now()/1000)+300};
        state.devices={...(state.devices||{}),role:'recipient',transportMode:'lan',fingerprint:'b'.repeat(64),lanStatus:{isHost:false,joinHostOrigin:preview.hostOrigin,joinHostDeviceName:'DESKTOP-OWNER',joinOwnerFingerprint:'b'.repeat(64)}};
        return preview;
      },
      SubmitV3LANRequest: async()=>{
        const view={requestFingerprint:'c'.repeat(64),verificationCode:'1234-5678-9012',hostOrigin:'https://192.168.1.10:48123',hostDeviceName:'DESKTOP-OWNER'};
        state.devices={...(state.devices||{}),state:'recipient',role:'recipient',transportMode:'lan',sessionID:'lan-rec-pairing',fingerprint:'b'.repeat(64),requestFingerprint:'c'.repeat(64),lanStatus:{isHost:false,joinHostOrigin:view.hostOrigin,joinHostDeviceName:'DESKTOP-OWNER',joinOwnerFingerprint:'b'.repeat(64),joinRequestFingerprint:'c'.repeat(64),joinVerificationCode:'1234-5678-9012',joinSubmitted:true},peers:[],conflicts:[]};
        return view;
      },
      CompleteV3LANJoin: async()=>{
        state.devices={...(state.devices||{}),state:'ready',transportMode:'lan',relayURL:'https://192.168.1.10:48123',relayIsLocal:false,enabled:false,paused:false,sessionID:'lan-rec-session',deviceID:'2'.repeat(32),peers:[{id:'1'.repeat(32),owner:true},{id:'2'.repeat(32),owner:false}],canRevoke:false,lanStatus:{isHost:false},exchangeStatusText:'Готов к обмену (выключен до согласия)'};
      },
      RefreshV3LANPeerAddress: async()=>{
        state.devices={...(state.devices||{}),relayURL:'https://192.168.1.25:49001',enabled:false};
        return 'https://192.168.1.25:49001';
      },
      DiagnoseV3LAN: async()=>options.lanDiagnostic||{ok:false,category:'client-isolated',message:'Основной ПК недоступен по локальной сети: сеть может изолировать устройства (гостевой Wi-Fi / AP Isolation), брандмауэр Windows блокирует обмен или основной ПК выключен.',details:'Проверьте частную сеть или явно выберите другой способ синхронизации.',canRetry:true,fallbackModes:options.managedRelayAvailable?['managed','private']:['private'],discoveredCount:0},
      OpenV3DeviceInvitation: async()=>{if(options.cancelInvitationOpen)return '';state.devices={...state.devices,role:'recipient',fingerprint:'b'.repeat(64)};return state.devices.fingerprint;},
      SaveV3DeviceInvitation: async()=>options.cancelDeviceSave?'':'passwordsaver-invitation.json',
      CreateAndSaveV3DeviceRequest: async()=>{
        state.devices={state:'recipient',role:'recipient',sessionID:'pairing-session',fingerprint:'b'.repeat(64),requestFingerprint:'c'.repeat(64),peers:[],conflicts:[]};
        state.preparedRequest='synthetic-immutable-request-bytes';
        state.calls.push({name:'NativeSaveDialog',args:['passwordsaver-request.cbor',state.preparedRequest]});
        if(options.delayDeviceRequestSave)return later('resolveDeviceRequestSave');
        return options.cancelDeviceSave?'':'passwordsaver-request.cbor';
      },
      SaveV3DeviceRequest: async()=>{state.calls.push({name:'NativeSaveDialog',args:['passwordsaver-request.cbor',state.preparedRequest]});return state.cancelDeviceSave?'':'passwordsaver-request.cbor';},
      ReviewV3DeviceRequest: async()=>{if(options.cancelRequestOpen)return '';state.devices.requestFingerprint='c'.repeat(64);return state.devices.requestFingerprint;},
      IssueV3DeviceAnswer: async()=>{state.devices.answerPrepared=true;state.devices.peers=[{owner:true},{owner:false}];state.calls.push({name:'NativeSaveDialog',args:['passwordsaver-answer.cbor']});return options.cancelDeviceSave?'':'passwordsaver-answer.cbor';},
      SaveV3DeviceAnswer: async()=> 'passwordsaver-answer.cbor',
      OpenAndAcceptV3DeviceAnswer: async()=>{if(options.cancelAnswerOpen)return false;state.devices.peers=[{owner:true},{owner:false}];return true;},
      ConfigureV3Relay: async()=>{state.devices.state='ready';},
      PrepareV3Devices: async()=>options.delayDevicePrepare?later('resolveDevicePrepare'):{token:'synthetic-device-preview',count:accounts.length,sourceSHA256:'a'.repeat(64)},
      CancelV3DevicesPreparation: async()=>{},
      ConfirmV3Devices: async()=>{state.devices={state:'owner',role:'owner',fingerprint:'b'.repeat(64),peers:[],conflicts:[]};},
      OpenV3Devices: async()=>{state.devices={...state.devices,state:'ready',enabled:false,paused:false};},
      SetV3ExchangeEnabled: async(sessionID,enabled)=>{state.devices.enabled=enabled;},
      RunV3Exchange: async()=>{
        if(options.delayDeviceRun)return later('resolveDeviceRun');
        const beforeQueue = state.devices.queue || 0;
        const beforeCursor = state.devices.cursor || 0;
        const sent = beforeQueue > 0 ? 1 : 0;
        state.devices.queue = Math.max(0, beforeQueue - sent);
        state.devices.cursor = beforeCursor + 1;
        state.devices.lastRun = {
          status:'ok',
          cursorBefore:beforeCursor,
          cursorAfter:state.devices.cursor,
          queueBefore:beforeQueue,
          queueAfter:state.devices.queue,
          sent,
          received:1,
          summary:`Успешно: отправлено ${sent}, получено до курсора ${state.devices.cursor}, в очереди ${state.devices.queue}.`,
        };
      },
      PauseV3Exchange: async(sessionID,paused)=>{state.devices.paused=paused;if(state.rejectDeviceRun)state.rejectDeviceRun(Error('exchange paused'));},
      ReadV3ConflictVersion: async()=>({id:'synthetic-record',title:'Synthetic variant',login:'synthetic@example.test',password:'Synthetic-variant-secret',updatedAt:1}),
      DisconnectV3Exchange: async()=>{state.devices.state='disconnected';state.devices.enabled=false;},
      ResolveV3Conflict: async()=>{state.devices.conflicts=[];state.devices.queue++;},
      RevokeV3Device: async()=>{state.devices.peers=state.devices.peers.filter(p=>p.owner);state.devices.enabled=false;state.devices.canRevoke=false;},
      ExportV3AndReturnLocal: async()=>{state.devices.state='local-v2-copy';return 'C:\\Synthetic\\verified-v3.v2.enc';},
      ExportV3LocalBackup: async()=> 'C:\\Synthetic\\local-v2.enc',
      ExportV3ReconnectCheckpoint: async()=> 'reconnect-checkpoint.cbor',
      CancelV3Reconnect: async()=>{},
      ImportV3ReconnectCheckpoint: async()=>options.cancelReconnectImport?({generation:0,cursor:0,checkpointSHA256:'',comparison:'',unsent:0,pending:0,diffs:[]}):options.delayReconnectImport?later('resolveReconnectImport'):({
        generation:state.devices.generation,
        cursor:options.shortPathReconnect?state.devices.cursor:9,
        checkpointSHA256:'c'.repeat(64),
        comparison:options.shortPathReconnect?'match':'mismatch',
        unsent:options.emptyReconnectQueue||options.shortPathReconnect?0:2,
        pending:0,
        diffs:options.offlineDiffs||[],
      }),
      ReviewV3Reconnect: async()=>options.delayReconnectReview?later('resolveReconnectReview'):({
        token:'review-capability',
        generation:state.devices.generation,
        stage:options.shortPathReconnect?'matching':'review',
        cursor:options.shortPathReconnect?state.devices.cursor:9,
        remaining:options.emptyReconnectQueue||options.shortPathReconnect?0:2,
        records:options.shortPathReconnect?0:(options.reconnectDiffs?.length||1),
        shortPath:Boolean(options.shortPathReconnect),
        diffs:options.reconnectDiffs||[],
      }),
      ApplyV3ReconnectReview: async()=>{
        state.devices.generation++;
        state.devices.cursor=9;
        if(options.reconnectConflictAfterApply){
          state.devices.conflicts=copy(options.reconnectConflictAfterApply);
        }
        return {
          token:'consent-capability',
          generation:state.devices.generation,
          stage:options.emptyReconnectQueue?'matching':'send',
          cursor:9,
          remaining:options.emptyReconnectQueue?0:2,
          records:options.reconnectDiffs?.length||1,
          shortPath:false,
          diffs:options.reconnectDiffs||[],
        };
      },
      ResumeV3Reconnect: async()=>{state.devices={...state.devices,state:'ready',generation:state.devices.generation+1,sessionID:'resumed-desktop-session',enabled:false,paused:false,lastRun:null};return {token:'connected',generation:state.devices.generation,stage:'connected',cursor:state.devices.cursor,remaining:state.devices.queue||0,records:0,shortPath:false,diffs:[]};},
      UpdateV3RelayAccess: async()=>{state.devices.enabled=false;},
      CancelV3DeviceSetup: async()=>{state.devices={state:'local-v2',peers:[],conflicts:[]};},
      PhoneTransferAddresses: async()=>['192.168.0.106'],
      BeginPhoneTransfer: async()=> options.delayPhoneBegin ? later('resolvePhoneBegin') : ({id:'synthetic-invitation',qr:'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB',invitation:'synthetic-public-metadata',expires:Math.floor(Date.now()/1000)+300,count:accounts.length}),
      PhoneTransferStatus: async()=>({candidates:state.phoneCandidates||[],approved:state.phoneApproved||'',expires:Math.floor(Date.now()/1000)+300,count:accounts.length}),
      ConfirmPhoneTransfer: async(id,fp)=>{state.phoneApproved=fp;},
      CancelPhoneTransfer: async()=>{},
      GetStorageLocationStatus:async()=>copy(state.storage),
      GetVaultStatus:async()=>{
        const snapshot = copy(state.vault);
        if(state.deferNextStatus) { state.deferNextStatus = false; return new Promise(resolve => state.releaseStatus = () => resolve(snapshot)); }
        return snapshot;
      },
      SetIdleTimeout:async()=>{},TouchActivity:async()=>{},CheckInactivity:async()=>state.locked,
      LoginV2:async()=>{state.locked=false;state.pending=state.totp;return state.totp;},
      LoginV2WithAuth:async()=>{
        if(options.authLoginError) throw Error(options.authLoginError);
        if(!state.vault.authRecoveryConfigured) throw Error('восстановление с аутентификатором не настроено');
        if(state.vault.v3WorkspacePresent) throw Error('v3 workspace blocks authenticator login');
        state.locked=false;
        state.pending=state.totp;
        return state.totp;
      },
      GetOSSecurityStatus:async()=>copy(state.osSecurity),
      SetScreenCaptureProtection:async enabled=>{
        state.osSecurity={...state.osSecurity,screenCaptureProtected:Boolean(enabled)};
        return copy(state.osSecurity);
      },
      SetLockOnOSLock:async enabled=>{
        state.osSecurity={...state.osSecurity,lockOnOSLock:Boolean(enabled)};
        return copy(state.osSecurity);
      },
      SetMinimizeToTray:async enabled=>{
        state.osSecurity={...state.osSecurity,minimizeToTray:Boolean(enabled)};
        return copy(state.osSecurity);
      },
      SetLockOnMinimize:async enabled=>{
        state.osSecurity={...state.osSecurity,lockOnMinimize:Boolean(enabled)};
        return copy(state.osSecurity);
      },
      HandleWindowMinimise:async()=>{
        if(state.osSecurity.lockOnMinimize){ state.locked=true; state.pending=false; }
      },
      QuitApp:async()=>{ state.locked=true; state.pending=false; },
      CopySecretToClipboard:async(value,seconds)=>{
        state.lastNativeClipboard={value,seconds};
        state.nativeClipboardText=value;
        state.trackedNativeSecret=value;
      },
      Login:async()=>{state.locked=false;state.pending=state.totp;return state.totp;},
      Verify2FA:async code=>{if(code !== '123456')throw Error('неверный код 2FA');state.pending=false;},
      Logout:async()=>{
        state.locked=true;state.pending=false;
        if(state.trackedNativeSecret && state.nativeClipboardText === state.trackedNativeSecret){
          state.nativeClipboardText='';
        }
        state.trackedNativeSecret='';
      }, IsLocked:async()=>state.locked || state.pending,
      ChangeMasterPassword: async () => {
        if (options.delayPasswordChange) await later('resolvePasswordChange');
        state.vault.masterPasswordHint = '';
        state.locked = true;
        state.pending = false;
      },
      ChangeMasterPasswordWithHint: async (cur, next, conf, code, hintAction, hintText) => {
        if (options.delayPasswordChange) await later('resolvePasswordChange');
        state.vault.masterPasswordHint = hintAction === 'set' ? String(hintText || '').trim() : '';
        state.locked = true;
        state.pending = false;
      },
      ListMasterPasswordHintThemes: async () => [
        { id: 'random', label: 'Случайный нейтральный образ' },
        { id: 'nature', label: 'Природа и пейзаж' },
        { id: 'travel', label: 'Путешествия и места' },
        { id: 'home', label: 'Дом и повседневные вещи' },
        { id: 'books', label: 'Книги, музыка и образы' },
        { id: 'memory', label: 'Личная ассоциация' },
      ],
      GenerateMasterPasswordHint: async (theme) => {
        const map = {
          nature: 'Сосновый берег после утреннего дождя',
          travel: 'Старый маяк на каменистом мысе',
          home: 'Теплая кружка чая на деревянном столе',
          books: 'Закладка в середине любимого романа',
          memory: 'Место, где прошло самое спокойное лето',
        };
        return map[theme] || 'Каменный мост через тихую реку';
      },
      GetMasterPasswordHintStatus: async () => {
        const text = state.vault.masterPasswordHint || '';
        return text ? { configured: true, mode: 'login-visible', text, updatedAt: 1794600000 } : { configured: false, mode: 'none' };
      },
      SetMasterPasswordHint: async (pw, code, text, showOnLogin) => {
        if (state.locked) throw Error('Разблокируйте хранилище для управления подсказкой к мастер-паролю');
        if (pw === 'wrong-password') throw Error('неверный мастер-пароль');
        if (!showOnLogin) {
          state.vault.masterPasswordHint = '';
          return { configured: false, mode: 'none' };
        }
        const cleaned = String(text || '').trim();
        if (!cleaned) throw Error('Введите текст подсказки или выберите предложенную фразу');
        if ([...cleaned].length > 160) throw Error('Подсказка к мастер-паролю не должна превышать 160 символов');
        if (cleaned.toLowerCase().includes('secret')) throw Error('Подсказка для экрана входа не должна содержать слова, начало, окончание, последовательности цифр или фрагменты мастер-пароля');
        state.vault.masterPasswordHint = cleaned;
        return { configured: true, mode: 'login-visible', text: cleaned, updatedAt: 1794600000 };
      },
      DeleteMasterPasswordHint: async (pw) => {
        if (state.locked) throw Error('Разблокируйте хранилище для управления подсказкой к мастер-паролю');
        if (pw === 'wrong-password') throw Error('неверный мастер-пароль');
        state.vault.masterPasswordHint = '';
      },
      CreateV2VaultWithHint: async (pw, hintAction, hintText) => {
        state.vault.state = 'v2-active';
        state.vault.masterPasswordHint = hintAction === 'set' ? String(hintText || '').trim() : '';
      },
      ConfirmRecoveryKeyResetWithHint: async (token, hintAction, hintText) => {
        state.vault.masterPasswordHint = hintAction === 'set' ? String(hintText || '').trim() : '';
        state.locked = true;
        state.pending = false;
      },
      CreateRecoveryKey: async () => options.delayRecoveryKeyCreate
        ? later('resolveRecoveryKeyCreate') : 'PSRK1-synthetic-key-not-a-real-secret',
      CreatePaperKeyKit: async () => {
        if (options.delayRecoveryKeyCreate) return later('resolveRecoveryKeyCreate');
        state.recoveryKeyConfigured = true;
        return {
          key: 'PSRK1-synthetic-paper-key-qr',
          keyID: 'P7K2-9M4Q',
          qrCode: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
          createdAt: '2026-12-09 20:30 UTC',
          vaultFormat: 'v2 (AES-256-GCM / Argon2id)',
        };
      },
      CreateRecoverySharesKit: async () => {
        if (options.delayRecoveryKeyCreate) return later('resolveRecoveryKeyCreate');
        state.recoveryKeyConfigured = true;
        const qr = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
        return {
          kitID: 'S4R8-2W9N',
          createdAt: '2026-12-09 20:30 UTC',
          vaultFormat: 'v2 (AES-256-GCM / Argon2id)',
          shares: [
            { index: 1, total: 3, share: 'PSRS1-synthetic-share-one', qrCode: qr },
            { index: 2, total: 3, share: 'PSRS1-synthetic-share-two', qrCode: qr },
            { index: 3, total: 3, share: 'PSRS1-synthetic-share-three', qrCode: qr },
          ],
        };
      },
      GetRecoveryReadiness: async () => {
        const v3Blocked = Boolean(state.vault.v3WorkspacePresent || (state.devices && !['local-v2', 'loading'].includes(state.devices.state)));
        const v3Configured = Boolean(state.v3RecoveryConfigured ?? options.v3RecoveryConfigured);
        const keyConfigured = Boolean(state.recoveryKeyConfigured ?? options.recoveryKeyConfigured);
        const authConfigured = Boolean(state.vault.authRecoveryConfigured);
        const twoFA = Boolean(state.totp);
        const backupTotal = state.backupCodes ? state.backupCodes.total : (twoFA ? 8 : 0);
        const backupRemaining = state.backupCodes ? state.backupCodes.remaining : (twoFA ? 8 : 0);
        const backupPresent = Boolean(state.storage.backupPresent);
        const score = v3Blocked
          ? (v3Configured ? 60 : 0) + (twoFA ? (backupRemaining >= 2 ? 25 : backupRemaining === 1 ? 10 : 0) : 15) + (backupPresent ? 15 : 0)
          : (keyConfigured && authConfigured ? 70 : keyConfigured ? 50 : authConfigured ? 45 : 0)
            + (twoFA ? (backupRemaining >= 2 ? 20 : backupRemaining === 1 ? 10 : 0) : 10)
            + (backupPresent ? 10 : 0);
        const level = v3Blocked
          ? (!v3Configured ? 'low' : (twoFA && backupRemaining === 0 ? 'medium' : (score >= 80 ? 'high' : 'medium')))
          : ((!keyConfigured && !authConfigured) ? 'low' : (twoFA && backupRemaining === 0 ? 'medium' : (score >= 80 ? 'high' : score >= 45 ? 'medium' : 'low')));
        const recommendations = [];
        if (v3Blocked && !v3Configured) recommendations.push('Настройте бумажный ключ (Paper Key + QR) или три доли (2 из 3) для рабочей копии v3, чтобы не потерять доступ к синхронизированному хранилищу при утрате мастер-пароля.');
        if (!v3Blocked && !keyConfigured && !authConfigured) recommendations.push('Настройте способ восстановления мастер-пароля: бумажный ключ (Paper Key), три доли (2 из 3) или аутентификатор Windows Hello / FIDO2.');
        if (twoFA && backupRemaining === 0) recommendations.push('Включена 2FA, но нет действующих резервных кодов. Выпустите 8 одноразовых кодов, чтобы не потерять доступ при утрате телефона.');
        return {
          v2Active: state.vault.state === 'v2-active',
          v3Blocked,
          v3RecoveryConfigured: v3Configured,
          recoveryKeyConfigured: keyConfigured,
          authRecoveryConfigured: authConfigured,
          authRecoveryLabel: state.vault.authRecoveryLabel || '',
          authRecoveryAvailable: true,
          twoFAEnabled: twoFA,
          twoFABackupTotal: backupTotal,
          twoFABackupRemaining: backupRemaining,
          masterHintConfigured: Boolean(state.vault.masterPasswordHint),
          backupPresent,
          level,
          score,
          recommendations,
          ...options.recoveryReadiness,
        };
      },
      CreateRecoveryKeyShares: async () => {
        if (options.delayRecoveryKeyCreate) return later('resolveRecoveryKeyCreate');
        state.recoveryKeyConfigured = true;
        return ['PSRS1-synthetic-share-one', 'PSRS1-synthetic-share-two', 'PSRS1-synthetic-share-three'];
      },
      CreateV3RecoveryPaperKeyKit: async () => {
        state.v3RecoveryConfigured = true;
        return {
          key: 'PSRK1-synthetic-v3-paper-key',
          keyID: 'V3P2-8K9M',
          qrCode: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
          createdAt: '2026-12-09 21:00 UTC',
          vaultFormat: 'v3 / SQLite + v2 (AES-256-GCM / Argon2id)',
        };
      },
      CreateV3RecoverySharesKit: async () => {
        state.v3RecoveryConfigured = true;
        const qr = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
        return {
          kitID: 'V3S4-7N2Q',
          createdAt: '2026-12-09 21:00 UTC',
          vaultFormat: 'v3 / SQLite + v2 (AES-256-GCM / Argon2id)',
          shares: [
            { index: 1, total: 3, share: 'PSRS1-v3-share-one', qrCode: qr },
            { index: 2, total: 3, share: 'PSRS1-v3-share-two', qrCode: qr },
            { index: 3, total: 3, share: 'PSRS1-v3-share-three', qrCode: qr },
          ],
        };
      },
      VerifyV3RecoveryKey: async () => {},
      VerifyV3RecoveryShares: async () => {},
      DisableV3Recovery: async () => { state.v3RecoveryConfigured = false; },
      PrepareV3RecoveryKeyReset: async () => 'synthetic-v3-reset-token',
      PrepareV3RecoverySharesReset: async () => 'synthetic-v3-reset-token',
      ConfirmV3RecoveryReset: async () => { state.locked = true; state.pending = false; state.v3RecoveryConfigured = false; },
      ConfirmV3RecoveryResetWithHint: async (_token, hintAction, hintText) => {
        state.vault.masterPasswordHint = hintAction === 'set' ? String(hintText || '').trim() : '';
        state.locked = true;
        state.pending = false;
        state.v3RecoveryConfigured = false;
      },
      CancelV3RecoveryReset: async () => {},
      VerifyRecoveryKeyShares: async () => {},
      PrepareRecoverySharesReset: async () => options.delayRecoveryKeyReset
        ? later('resolveRecoveryKeyReset') : 'synthetic-key-confirmation',
      VerifyRecoveryKey: async () => {},
      DisableRecoveryKey: async () => {},
      PrepareRecoveryKeyReset: async () => options.delayRecoveryKeyReset
        ? later('resolveRecoveryKeyReset') : 'synthetic-key-confirmation',
      GetAuthRecoveryStatus: async () => copy(state.authRecovery || {
        available: true,
        prfApiReady: true,
        apiVersion: 9,
        uvpaAvailable: true,
        configured: Boolean(state.vault.authRecoveryConfigured),
        backupConfigured: Boolean(state.vault.authRecoveryConfigured),
        label: state.vault.authRecoveryLabel || '',
        method: state.vault.authRecoveryConfigured ? 'webauthn-prf-v1' : '',
        v3Blocked: false,
        ...options.authRecovery,
      }),
      RegisterAuthRecovery: async (pw, code, label) => {
        if (options.delayAuthRecoveryRegister) return later('resolveAuthRecoveryRegister');
        const nextLabel = String(label || '').trim() || 'Windows Hello';
        state.vault.authRecoveryConfigured = true;
        state.vault.authRecoveryLabel = nextLabel;
        state.authRecovery = {
          available: true,
          prfApiReady: true,
          apiVersion: 9,
          uvpaAvailable: true,
          configured: true,
          backupConfigured: true,
          label: nextLabel,
          method: 'webauthn-prf-v1',
          v3Blocked: false,
        };
        return copy(state.authRecovery);
      },
      DisableAuthRecovery: async () => {
        state.vault.authRecoveryConfigured = false;
        state.vault.authRecoveryLabel = '';
        state.authRecovery = {
          available: true,
          prfApiReady: true,
          apiVersion: 9,
          uvpaAvailable: true,
          configured: false,
          backupConfigured: false,
          label: '',
          method: '',
          v3Blocked: false,
        };
      },
      PrepareAuthRecoveryReset: async () => options.delayAuthRecoveryReset
        ? later('resolveAuthRecoveryReset') : 'synthetic-auth-confirmation',
      ConfirmRecoveryKeyReset: async () => { state.locked = true; state.pending = false; },
      CancelRecoveryKeyReset: async () => {},
      ExportEncryptedV2Backup: async () => options.delayBackupExport ? later('resolveBackupExport') : 'C:\\Synthetic\\backup.v2.enc',
      SelectExternalV2Backup: async () => 'backup.v2.enc',
      PrepareExternalV2Restore: async () => options.delayExternalRestore ? later('resolveExternalRestore') : ({
        token: 'synthetic-external-token', fileName: 'backup.v2.enc', accountCount: 2,
        totpEnabled: true, primaryPresent: true, backupPresent: true,
      }),
      ConfirmExternalV2Restore: async () => { state.locked = true; state.pending = false; },
      CancelExternalV2Restore: async () => {},
      SelectExternalV2Import: async forImport => {
        state.importMode = forImport;
        if (options.delayImportSelection) return later('resolveImportSelection');
        return options.cancelImportPicker ? {} : { token: 'synthetic-selection', fileName: 'backup.v2.enc' };
      },
      CheckSelectedExternalV2Backup: async () => {
        if (options.delayImportReview) return later('resolveImportReview');
        return {
          token: state.importMode ? 'synthetic-import-review' : '',
          fileName: 'backup.v2.enc', accountCount: 2, totpEnabled: true,
          records: state.importMode ? [
            { index: 0, title: 'GitHub|||Работа', login: 'developer@example.com', conflict: true },
            { index: 1, title: 'Synthetic other service', login: 'source@example.test', conflict: false },
          ] : null,
        };
      },
      ConfirmExternalV2Import: async (_token, choices) => {
        if (options.delayImportConfirm) return later('resolveImportConfirm');
        const separate = choices.some(choice => choice.index === 0 && choice.separate);
        const other = choices.some(choice => choice.index === 1);
        if (separate) state.accounts.push({ id: 'synthetic-imported-0', title: 'GitHub|||Работа', login: 'developer@example.com', password: 'synthetic-duplicate' });
        if (other) state.accounts.push({ id: 'synthetic-imported-1', title: 'Synthetic other service', login: 'source@example.test', password: 'synthetic-new-copy-value' });
        return Number(separate) + Number(other);
      },
      CancelExternalV2Import: async () => {},
      SelectAndPreviewCSVImport: async () => ({
        token: 'synthetic-csv-token',
        fileName: 'chrome-passwords.csv',
        detectedFormat: 'Chrome / Edge CSV',
        totalRows: 3,
        skippedRows: 1,
        duplicateCount: 1,
        conflictCount: 1,
        records: [
          { index: 0, title: 'GitHub', category: 'Работа', login: 'developer@example.com', url: 'https://github.com', duplicate: true, conflict: false },
          { index: 1, title: 'Example.com', category: 'Общие', login: 'user@example.com', url: 'https://example.com', duplicate: false, conflict: true },
          { index: 2, title: 'Cloudflare', category: 'Работа', login: 'ops@example.test', url: 'https://dash.cloudflare.com', hasTOTP: true, duplicate: false, conflict: false },
        ],
      }),
      ConfirmCSVImport: async (_token, indices) => {
        for (const idx of indices) {
          if (idx === 2) {
            state.accounts.push({ id: 'csv-imported-2', title: 'Cloudflare|||Работа', login: 'ops@example.test', password: 'CSV-Imported-Strong!99', url: 'https://dash.cloudflare.com', totpSecret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', updatedAt: Date.now() / 1000 });
          }
        }
        return indices.length;
      },
      CancelCSVImport: async () => {},
      GetAccounts:async()=>{
        if(state.locked || state.pending)throw Error('locked');
        if(options.delayAccounts)return later('resolveAccounts');
        const counts = new Map();
        for (const a of state.accounts) {
          if (a.password) counts.set(a.password, (counts.get(a.password) || 0) + 1);
        }
        return state.accounts.map(a => {
          const pw = String(a.password || '');
          const weak = pw.length < 8 || pw === 'weak' || pw === '__proto__';
          const strength = !pw ? { score: 0, label: 'Пустой', tone: 'weak', weak: true }
            : weak ? { score: 1, label: 'Слабый', tone: 'weak', weak: true }
            : pw.length >= 16 ? { score: 4, label: 'Надёжный', tone: 'strong', weak: false }
            : { score: 3, label: 'Хороший', tone: 'good', weak: false };
          const reusedCount = pw ? (counts.get(pw) || 0) : 0;
          return {
            id: a.id,
            title: a.title,
            login: a.login,
            url: a.url || '',
            notes: a.notes || '',
            favorite: Boolean(a.favorite),
            hasTOTP: Boolean(a.totpSecret),
            passwordHistory: (a.passwordHistory || []).map((h, index) => ({ index, changedAt: h.changedAt })),
            updatedAt: a.updatedAt,
            syncVersion: a.syncVersion || '',
            strength,
            weak: strength.weak,
            reusedCount,
            reused: reusedCount > 1,
          };
        });
      },
      GetAccountPassword:async(id)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc) throw Error('запись не найдена');
        return acc.password || '';
      },
      GetAccountHistoryPassword:async(id, index)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc || !acc.passwordHistory?.[index]) throw Error('запись истории паролей не найдена');
        return acc.passwordHistory[index].password || '';
      },
      GetAccountForEdit:async(id)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc) throw Error('запись не найдена');
        return {
          id: acc.id,
          title: acc.title,
          login: acc.login,
          password: acc.password || '',
          url: acc.url || '',
          notes: acc.notes || '',
          favorite: Boolean(acc.favorite),
          hasTOTP: Boolean(acc.totpSecret),
          passwordHistory: (acc.passwordHistory || []).map((h, index) => ({ index, changedAt: h.changedAt })),
          updatedAt: acc.updatedAt,
          syncVersion: acc.syncVersion || '',
        };
      },
      CopyAccountPassword:async(id, seconds)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc) throw Error('запись не найдена');
        state.lastNativeClipboard={value:acc.password, seconds};
        state.nativeClipboardText=acc.password;
        state.trackedNativeSecret=acc.password;
      },
      CopyAccountHistoryPassword:async(id, index, seconds)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc || !acc.passwordHistory?.[index]) throw Error('запись истории паролей не найдена');
        const val = acc.passwordHistory[index].password;
        state.lastNativeClipboard={value:val, seconds};
        state.nativeClipboardText=val;
        state.trackedNativeSecret=val;
      },
      CopyAccountTOTPCode:async(id, seconds)=>{
        if(state.locked || state.pending)throw Error('locked');
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc?.totpSecret) throw Error('для этой записи не настроен TOTP');
        state.lastNativeClipboard={value:'482913', seconds};
        state.nativeClipboardText='482913';
        state.trackedNativeSecret='482913';
      },
      CancelHIBPCheck:async()=>{
        state.hibpAbort?.abort();
        state.hibpAbort = null;
      },
      CheckAccountsHIBP:async()=>{
        if(state.locked || state.pending)throw Error('locked');
        state.hibpAbort?.abort();
        const controller = new AbortController();
        state.hibpAbort = controller;
        const byPrefix = new Map();
        for (const a of state.accounts) {
          if (!a.password) continue;
          const bytes = new TextEncoder().encode(a.password);
          const hash = new Uint8Array(await window.crypto.subtle.digest('SHA-1', bytes));
          const hex = Array.from(hash, b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
          const pref = hex.slice(0, 5);
          if (!byPrefix.has(pref)) byPrefix.set(pref, []);
          byPrefix.get(pref).push({ id: a.id, suffix: hex.slice(5) });
        }
        const results = [];
        let failed = false;
        for (const [pref, entries] of byPrefix.entries()) {
          if (controller.signal.aborted) {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            throw err;
          }
          try {
            const res = await fetch(`https://api.pwnedpasswords.com/range/${pref}`, {
              signal: controller.signal,
              headers: { 'Add-Padding': 'true' },
            });
            if (!res.ok) throw Error(`HTTP ${res.status}`);
            const text = await res.text();
            const breached = new Set();
            for (const line of text.split('\n')) {
              const [s, cnt] = line.trim().split(':');
              if (s && (cnt === undefined || Number(cnt) > 0)) breached.add(s.toUpperCase());
            }
            for (const e of entries) results.push({ id: e.id, breached: breached.has(e.suffix) });
          } catch (e) {
            if (controller.signal.aborted || e?.name === 'AbortError') throw e;
            failed = true;
          }
        }
        return { results, failed };
      },
      AddAccount:async(title,login,password)=>{state.accounts.push({id:String(Date.now()),title,login,password,updatedAt:Date.now()/1000});},
      AddAccountDetails:async(input)=>{
        if(state.errors?.AddAccount) throw Error(state.errors.AddAccount);
        state.accounts.push({
          id:String(Date.now()+Math.floor(Math.random()*1000)),
          title:input.title, login:input.login, password:input.password,
          url:input.url||'', notes:input.notes||'', favorite:Boolean(input.favorite), totpSecret:input.totpSecret||'',
          passwordHistory:[], updatedAt:Date.now()/1000,
        });
      },
      UpdateAccount:async(id,title,login,password)=>{state.accounts=state.accounts.map(a=>a.id===id?{...a,title,login,password}:a);},
      UpdateAccountDetails:async(id,input)=>{
        if(state.errors?.UpdateAccount) throw Error(state.errors.UpdateAccount);
        state.accounts=state.accounts.map(a=>{
          if(a.id!==id) return a;
          const history = a.password !== input.password ? [{password:a.password, changedAt:Math.floor(Date.now()/1000)}, ...(a.passwordHistory||[])].slice(0,5) : (a.passwordHistory||[]);
          const nextTOTP = input.keepExistingTOTP && !input.totpSecret ? (a.totpSecret || '') : (input.totpSecret || '');
          return {...a, title:input.title, login:input.login, password:input.password, url:input.url||'', notes:input.notes||'', favorite:Boolean(input.favorite), totpSecret:nextTOTP, passwordHistory:history, updatedAt:Date.now()/1000};
        });
      },
      ToggleAccountFavorite:async(id)=>{
        state.accounts=state.accounts.map(a=>a.id===id?{...a, favorite:!a.favorite}:a);
      },
      GetAccountTOTPCode:async(id)=>{
        const acc = state.accounts.find(a=>a.id===id);
        if(!acc?.totpSecret) throw Error('для этой записи не настроен TOTP');
        return { code:'482913', remaining:22, period:30 };
      },
      GeneratePassphrase:async(words,sep,includeNum)=>{
        const base = ['Amber','Falcon','Bridge','River','Cedar','Harbor','Quartz','Linden'].slice(0, Math.max(4, Math.min(8, words||5)));
        const s = sep || '-';
        return includeNum ? `${base.join(s)}${s}42` : base.join(s);
      },
      DeleteAccount:async id=>{state.accounts=state.accounts.filter(a=>a.id!==id);},
      Generate2FA:async()=> options.delayTOTP ? later('resolveTOTP') : ({secret:'SYNTHETICSETUPSECRET',qrCode:''}),
      ConfirmAndEnable2FA:async()=>{state.totp=true;},
      ConfirmAndEnable2FAWithBackupCodes:async()=>{
        if(state.errors?.ConfirmAndEnable2FA) throw Error(state.errors.ConfirmAndEnable2FA);
        state.totp=true;
        state.backupCodes = { enabled:true, total:8, remaining:8 };
        return ['A234-5678','B234-5678','C234-5678','D234-5678','E234-5678','F234-5678','G234-5678','H234-5678'];
      },
      GetTwoFABackupStatus:async()=> copy(state.backupCodes || { enabled: state.totp, total: state.totp ? 8 : 0, remaining: state.totp ? 8 : 0 }),
      GenerateTwoFABackupCodes:async()=>{
        state.backupCodes = { enabled:true, total:8, remaining:8 };
        return ['J234-5678','K234-5678','M234-5678','N234-5678','P234-5678','Q234-5678','R234-5678','S234-5678'];
      },
      PrepareTwoFAResetByKey:async()=> 'synthetic-twofa-reset-token',
      PrepareTwoFAResetByShares:async()=> 'synthetic-twofa-reset-token',
      PrepareTwoFAResetByAuth:async()=> 'synthetic-twofa-reset-token',
      ConfirmTwoFAReset:async()=>{ state.totp=false; state.backupCodes={ enabled:false, total:0, remaining:0 }; state.locked=true; state.pending=false; },
      CancelTwoFAReset:async()=>{},
      OpenStorageFolder:async()=>{}, OpenLegacyStorageFolder:async()=>{},
      SelectLegacyStorageDirectory:async()=>({token:'synthetic-selection',path:'D:\\SyntheticVault',targetPath:state.storage.path}),
      CancelLegacyStorageSelection:async()=>{}, CancelStorageLocationMigration:async()=>{},
      PrepareStorageLocationMigration:async()=>options.delayMigration?later('resolveMigration'):'synthetic-copy-token',
      PrepareSelectedStorageLocationMigration:async()=>options.delayMigration?later('resolveMigration'):'synthetic-copy-token',
      ConfirmStorageLocationMigration:async()=>{state.storage.state='ready';state.storage.legacyPaths=[];},
      PrepareV2VaultRecovery:async()=> 'synthetic-recovery-token', CancelV2VaultRecovery:async()=>{},
      ConfirmV2VaultRecovery:async()=>{state.locked=false;state.pending=state.totp;return state.totp;},
      PrepareV2Migration:async()=>{
        const token = options.delayMigration ? await later('resolveMigration') : 'synthetic-activation';
        state.vault={...state.vault,state:'v1-prepared',v2ContainerPresent:true,preparationFresh:true};
        return token;
      },
      ConfirmV2Migration:async()=>{state.vault.state='v2-active';state.locked=true;},
      BeginCancelV2Preparation:async()=> 'synthetic-cancel', ConfirmCancelV2Preparation:async()=>{state.vault.state='v1-active';},
      CreateV2Vault:async()=>{state.vault.state='v2-active';},
      BeginVaultReset:async()=> 'synthetic-reset', CancelVaultReset:async()=>{}, ResetVault:async()=>{state.accounts=[];state.vault.state='uninitialized';},
    };
    window.go = { main:{ App: new Proxy({}, { get:(_,name)=>async(...args)=>{
      state.calls.push({name,args});
      if(state.errors?.[name])throw Error(state.errors[name]);
      if (!methods[name]) throw Error('Unexpected test bridge call: '+String(name));
      return methods[name](...args);
    } }) } };
  }, {accounts:demoAccounts, options});
}
export async function unlock(page, { totp = true } = {}) {
  await page.getByRole('textbox', { name:'Мастер-пароль',exact:true }).fill('Synthetic-master!42');
  await page.getByRole('button', {name:'Разблокировать',exact:true}).click();
  if(totp) {
    await page.getByRole('textbox', {name:'Код TOTP',exact:true}).fill('123456');
    await page.getByRole('button', {name:'Подтвердить код',exact:true}).click();
  }
  await page.getByRole('heading', {name:'Мои пароли',exact:true}).waitFor();
}
