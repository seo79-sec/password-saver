<script>
 import {onMount,onDestroy,createEventDispatcher} from 'svelte';
 import {
  GetDevicesStatus,PrepareV3Devices,ConfirmV3Devices,CancelV3DevicesPreparation,OpenV3Devices,
  CreateAndSaveV3DeviceRequest,SaveV3DeviceRequest,SaveV3DeviceInvitation,OpenV3DeviceInvitation,SaveV3DeviceAnswer,SelectV3DeviceRole,ReviewV3DeviceRequest,IssueV3DeviceAnswer,OpenAndAcceptV3DeviceAnswer,
  ConfigureV3Relay,SetV3ExchangeEnabled,RunV3Exchange,PauseV3Exchange,DisconnectV3Exchange,
  ResolveV3Conflict,RevokeV3Device,ExportV3AndReturnLocal,ExportV3LocalBackup,UpdateV3RelayAccess,
  CancelV3DeviceSetup,ReadV3ConflictVersion,ExportV3ReconnectCheckpoint,ImportV3ReconnectCheckpoint,
  CancelV3Reconnect,ReviewV3Reconnect,ApplyV3ReconnectReview,ResumeV3Reconnect,
  SelectV3TransportMode,ProbeV3RelayConnection,SelectV3RelayFolder,OpenV3RelayFolder,SwitchV3TransportMode,
  StartManagedV3Pairing,CheckManagedV3Pairing,ApproveManagedV3Pairing,CancelManagedV3Pairing,
  LookupManagedV3Pairing,SubmitManagedV3PairingRequest,ClaimManagedV3Pairing,
  ListV3LANAddresses,StartV3LANHost,StopV3LANHost,CreateV3LANInvitation,GetV3LANInvitationStatus,
  CancelV3LANInvitation,ApproveV3LANDevice,DiscoverV3LANPeers,JoinV3LANByCode,SubmitV3LANRequest,
  CompleteV3LANJoin,RefreshV3LANPeerAddress,DiagnoseV3LAN
 } from '../../wailsjs/go/main/App.js';
 import {friendlyBackendError} from '../security.js';
 const dispatch=createEventDispatcher();
 let state={state:'loading',peers:[],conflicts:[],transportMode:'private',managedRelayAvailable:false,relayIsLocal:true},error='',message='',busy=false,alive=true;
 let password='',code='',fingerprint='',relay='https://localhost:8443',token='',ca='';
 let pairingCode='',probeResult=null,pendingTransportSwitch='',switchRelay='https://localhost:8443',switchToken='',switchCA='',switchPeerToken='';
 let lanAddresses=[],lanSelectedIP='',lanPeers=[],lanHostOrigin='',lanShortCode='',lanQRText='',selectedLANCandidate='',lanDiagnostic=null;
 let inspected=null,showVariantPassword=false,pendingRole='';
 let reconnectReview=null,reconnectFlow=null,reconnectApplyChecked=false,reconnectSendChecked=false,reconnectStaleNotice='';
 let preview=null,migrationChecked=false,fingerprintChecked=false,disconnectChecked=false,revokeChecked=false,cancelChecked=false;
 const labels={'local-v2':'Локальное хранилище v2',closed:'Рабочая копия закрыта',owner:'Подключение: владелец',recipient:'Подключение: второе устройство',ready:'Обмен настроен',disconnected:'Обмен отключён','disconnect-pending':'Завершите отключение','removal-pending':'Завершите отзыв','local-v2-copy':'Локальная копия v2'};
 const transportLabels={lan:'По локальной сети',managed:'Через сервер PasswordSaver',private:'Через мой сервер'};
 const isEditDeleteConflict = versions => Array.isArray(versions) && versions.some(v=>v.deleted) && versions.some(v=>!v.deleted);
 function formatTimestamp(unixSec){
  if(!unixSec)return 'Ещё не выполнялась';
  try{return new Date(unixSec*1000).toLocaleString('ru-RU');}catch(_){return String(unixSec);}
 }
 function clearReconnectUI(keepReview=false){
  if(!keepReview) reconnectReview=null;
  reconnectFlow=null;
  reconnectApplyChecked=false;
  reconnectSendChecked=false;
 }
 function clearSwitchUI(){
  pendingTransportSwitch='';
  switchToken='';
  switchCA='';
  probeResult=null;
 }
 async function refresh(){
  const next=await GetDevicesStatus();
  if(!alive)return;
  const replicaOrSessionChanged = next.sessionID!==state.sessionID || next.deviceID!==state.deviceID || (state.state==='disconnected' && next.state!=='disconnected');
  const generationChanged = next.generation!==state.generation;
  if(replicaOrSessionChanged){
   if(inspected)inspected.password='';
   inspected=null;showVariantPassword=false;
   clearReconnectUI(false);
   clearSwitchUI();
   reconnectStaleNotice='';
  }else if(generationChanged){
   if(inspected)inspected.password='';
   inspected=null;showVariantPassword=false;
   if(reconnectFlow && reconnectFlow.generation!==next.generation){
    clearReconnectUI(true);
    reconnectStaleNotice='Поколение реплики изменилось. Ожидающее действие сброшено — повторите шаг «Сверить с HTTPS-реле».';
   }
  }
  if(next.fingerprint)fingerprint=next.fingerprint;
  if(next.managedPairing?.code && !pairingCode)pairingCode=next.managedPairing.code;
  if(next.lanStatus?.hostIP && !lanSelectedIP)lanSelectedIP=next.lanStatus.hostIP;
  const cands=next.lanStatus?.activeInvitation?.candidates||[];
  if(cands.length===1 && !selectedLANCandidate)selectedLANCandidate=cands[0].fingerprint;
  if(selectedLANCandidate && !cands.some(c=>c.fingerprint===selectedLANCandidate))selectedLANCandidate=cands[0]?.fingerprint||'';
  state=next;
  if(next.transportMode==='lan' && lanAddresses.length===0){
   try{
    const addrs=await ListV3LANAddresses();
    if(alive && Array.isArray(addrs)){
     lanAddresses=addrs;
     if(!lanSelectedIP && addrs.length>0)lanSelectedIP=addrs[0];
    }
   }catch(_){}
  }
 }
 async function reconnectAction(fn){
  reconnectStaleNotice='';
  await action(async()=>{
   try{
    const value=await fn();
    if(alive&&value?.token){
     reconnectFlow=value;
     reconnectApplyChecked=false;
     reconnectSendChecked=false;
     if(value.stage==='connected'){
      clearReconnectUI(false);
      return 'Сессия подготовлена. Разрешите обмен и нажмите «Запустить обмен».';
     }
     return '';
    }
   }catch(e){
    const msg=String(e?.message??e??'').toLowerCase();
    if(alive && /replica generation changed|exchange session changed|invalid replica reconnect confirmation/.test(msg)){
     clearReconnectUI(true);
     reconnectStaleNotice='Поколение реплики или сессия изменились. Повторите шаг «Сверить с HTTPS-реле».';
    }
    throw e;
   }
  });
 }
 async function cancelReconnect(){
  password='';code='';token='';
  await action(async()=>{
   await CancelV3Reconnect(state.sessionID);
   if(alive){
    clearReconnectUI(false);
    reconnectStaleNotice='';
   }
  },'Ожидающее повторное подключение отменено. Локальная очередь сохранена.');
 }
 async function inspect(record,version){
  await action(async()=>{
   const value=await ReadV3ConflictVersion(record,version,state.generation);
   if(alive){if(inspected)inspected.password='';inspected=value;showVariantPassword=false;}
  });
 }
 async function action(fn,done='',secured=false){
  if(busy)return;busy=true;error='';message='';
  try{const task=fn();if(secured){password='';code='';token='';switchToken='';}const value=await task;if(!alive)return;message=done||(typeof value==='string'?value:'');await refresh();if(alive)dispatch('change',state);}
  catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}
  finally{if(secured){password='';code='';token='';switchToken='';}if(alive)busy=false;}
 }
 const securedAction=(fn,done='')=>action(fn,done,true);
 function clearSetupUI(){password='';code='';token='';fingerprint='';pairingCode='';probeResult=null;lanDiagnostic=null;lanShortCode='';lanQRText='';lanHostOrigin='';lanPeers=[];selectedLANCandidate='';fingerprintChecked=false;cancelChecked=false;migrationChecked=false;}
 async function chooseRole(role){
  clearSetupUI();
  if(role===state.role)return;
  if(state.role||preview){pendingRole=role;return;}
  await action(()=>SelectV3DeviceRole(role,'',''));
 }
 async function confirmRole(){
  await securedAction(async()=>{await SelectV3DeviceRole(pendingRole,password,code);if(alive){pendingRole='';preview=null;clearSetupUI();}},'Роль изменена. Начните настройку заново с новым приглашением.');
 }
 async function chooseTransport(mode){
  probeResult=null;switchPeerToken='';lanDiagnostic=null;
  if(mode===effectiveMode && !pendingTransportSwitch)return;
  if(['ready','disconnected'].includes(state.state)){
   if(mode==='lan'){
    error='Для перехода с удалённого сервера на локальную сеть выполните отключение и новое подключение по локальной сети.';
    return;
   }
   pendingTransportSwitch=mode;
   switchRelay=mode==='private'?'https://localhost:8443':'';
   switchToken='';
   switchCA='';
   return;
  }
  await action(()=>SelectV3TransportMode(mode),'Способ синхронизации обновлён.');
 }
 async function refreshLANAddresses(){
  await action(async()=>{
   const addrs=await ListV3LANAddresses();
   if(alive && Array.isArray(addrs)){
    lanAddresses=addrs;
    if((!lanSelectedIP || !addrs.includes(lanSelectedIP)) && addrs.length>0)lanSelectedIP=addrs[0];
   }
   return addrs?.length?`Найдено локальных интерфейсов: ${addrs.length}.`:'Активные локальные IPv4-интерфейсы не обнаружены.';
  });
 }
 async function discoverLANPeers(){
  lanDiagnostic=null;
  await action(async()=>{
   const peers=await DiscoverV3LANPeers();
   if(alive){
    lanPeers=Array.isArray(peers)?peers:[];
    if(lanPeers.length>0 && !lanHostOrigin)lanHostOrigin=lanPeers[0].origin;
   }
   return peers?.length?`Найдено компьютеров в локальной сети: ${peers.length}. Выберите основной ПК и введите короткий код.`:'Компьютеры в локальной сети не найдены. Нажмите «Проверить локальную сеть» для диагностики или используйте QR-приглашение.';
  });
 }
 async function diagnoseLAN(){
  lanDiagnostic=null;
  await action(async()=>{
   const res=await DiagnoseV3LAN();
   if(alive)lanDiagnostic=res;
  });
 }
 async function confirmTransportSwitch(){
  const target=pendingTransportSwitch;
  await securedAction(async()=>{
   const res=await SwitchV3TransportMode(password,code,target,target==='private'?switchRelay:'',switchToken,target==='private'?switchCA:'');
   if(alive){
    clearSwitchUI();
    switchPeerToken=res?.peerToken||'';
    return `Способ синхронизации переключён на «${transportLabels[res?.transportMode]||target}». Локальные записи и очередь (${res?.queue??0}) сохранены; включите обмен и нажмите «Запустить обмен».`;
   }
  });
 }
 async function probeConnection(originVal,tokenVal,caVal){
  probeResult=null;
  await action(async()=>{
   const res=await ProbeV3RelayConnection(originVal,tokenVal,caVal);
   if(alive)probeResult=res;
  });
 }
 async function selectRelayFolder(){
  await action(async()=>{
   const dir=await SelectV3RelayFolder();
   return dir?'Папка частного реле сохранена: '+dir:'';
  });
 }
 async function openRelayFolder(){
  await action(()=>OpenV3RelayFolder(),'Открыта папка частного реле.');
 }
 async function saveFile(fn,done){await action(async()=>{const path=await fn();return path?done+': '+path:'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function createRequest(){await securedAction(async()=>{const path=await CreateAndSaveV3DeviceRequest(password,code,fingerprint);return path?'Запрос сохранён: '+path+'. Перенесите его на первый ПК и откройте в «Устройства».':'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function issueAnswer(){await securedAction(async()=>{const path=await IssueV3DeviceAnswer(password,code,state.requestFingerprint);return path?'Ответ сохранён: '+path+'. Перенесите его на второй ПК и откройте в «Устройства».':'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function acceptAnswer(){await securedAction(async()=>{const accepted=await OpenAndAcceptV3DeviceAnswer(password,code,state.fingerprint);return accepted?'Ответ проверен: владелец, подпись и снимок подтверждены. Следующий шаг — настроить HTTPS-реле.':'';});}
 async function pause(){error='';try{await PauseV3Exchange(state.sessionID,!state.paused);await refresh();if(alive)dispatch('change',state);}catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}}
 onMount(()=>action(refresh));
 onDestroy(()=>{alive=false;if(inspected)inspected.password='';inspected=null;showVariantPassword=false;clearReconnectUI(false);clearSwitchUI();switchPeerToken='';reconnectStaleNotice='';lanDiagnostic=null;lanShortCode='';lanQRText='';lanHostOrigin='';lanPeers=[];selectedLANCandidate='';password='';code='';token='';fingerprint='';ca='';pairingCode='';if(preview)CancelV3DevicesPreparation(preview.token).catch(()=>{});preview=null;});
 async function prepare(){await securedAction(async()=>{const value=await PrepareV3Devices(password,code);if(!alive){await CancelV3DevicesPreparation(value.token);return;}preview=value;migrationChecked=false;});}
 async function confirm(){if(!preview||!migrationChecked)return;await securedAction(async()=>{await ConfirmV3Devices(preview.token,password,code);preview=null;},'Копия v3 проверена и открыта. Исходный v2 сохранён.');}
 async function cancel(){password='';code='';token='';if(preview){const id=preview.token;preview=null;await action(()=>CancelV3DevicesPreparation(id));}}
 $: effectiveMode = state.transportMode==='lan' ? 'lan' : state.transportMode==='managed' ? 'managed' : 'private';
 $: showManagedOption = Boolean(state.managedRelayAvailable || state.transportMode==='managed');
 $: isConnectedState = ['ready','disconnected','disconnect-pending','removal-pending'].includes(state.state);
 $: step1Done = Boolean(reconnectReview);
 $: step2Done = Boolean(reconnectFlow);
 $: step3Short = Boolean(reconnectFlow?.shortPath);
 $: step3Done = Boolean(reconnectFlow && (reconnectFlow.stage==='send' || reconnectFlow.stage==='matching'));
</script>
<header class="page-heading"><div><h1>Устройства</h1><p>Подключение Windows и ручной обмен</p></div></header>
<section class="panel devices-panel" aria-label="Управление устройствами">
 <div class="state-row"><h2>{labels[state.state]||'Проверка состояния'}</h2><button class="secondary-button" disabled={busy} on:click={()=>action(refresh)}>Обновить состояние</button></div>

 <div class="transport-box">
  <label>Как синхронизировать устройства?
   <select value={pendingTransportSwitch||effectiveMode} disabled={busy||['loading','closed','local-v2-copy','disconnect-pending','removal-pending'].includes(state.state)} on:change={e=>{const mode=e.currentTarget.value;e.currentTarget.value=effectiveMode;chooseTransport(mode);}}>
    <option value="lan">По локальной сети</option>
    {#if showManagedOption}<option value="managed">Через сервер PasswordSaver</option>{/if}
    <option value="private">Через мой сервер</option>
   </select>
  </label>
  <ul class="transport-notes">
   <li><strong>По локальной сети:</strong> прямой обмен между двумя ПК в одной Wi-Fi или проводной сети без интернета, ручного запуска реле, IP и сертификатов.</li>
   {#if showManagedOption}<li><strong>Через сервер PasswordSaver:</strong> адрес, TLS и отдельный токен устройства настраиваются программой; сервер хранит только зашифрованные сообщения.</li>{/if}
   <li><strong>Через мой сервер:</strong> ваше частное HTTPS-реле под контролем администратора с проверкой TLS и отдельными токенами.</li>
  </ul>
  {#if !showManagedOption}
   <p class="muted">Сейчас доступны режимы «По локальной сети» и «Через мой сервер». Режим «Через сервер PasswordSaver» включается в сборках с проверенным HTTPS-адресом сервера.</p>
  {/if}
 </div>

 <label>Что сделать на этом компьютере?
  <select value={state.role||''} disabled={busy||!['local-v2','owner','recipient'].includes(state.state)} on:change={e=>{const role=e.currentTarget.value;e.currentTarget.value=state.role||'';chooseRole(role);}}>
   <option value="" disabled>Выберите действие</option><option value="owner">Передать пароли с этого ПК</option><option value="recipient">Получить пароли на этот ПК</option>
  </select>
 </label>

 {#if isConnectedState}<p>Для подключённого устройства используйте отключение обмена, переключение способа синхронизации или отзыв ниже. Записи и очередь сохраняются по правилам этих действий.</p>{/if}
 <p>Рабочая копия v3 хранится отдельно от исходного v2 и используется списком паролей. После блокировки откройте её здесь снова; исходник не подставляется автоматически.</p>
 {#if error}<div class="device-error" role="alert">{error}<p>Исправьте указанную причину и повторите указанный шаг. «Обновить состояние» перечитывает SQLite без обращения к реле.</p></div>{/if}
 {#if message}<p role="status">{message}</p>{/if}
 {#if probeResult}
  <div class={probeResult.ok?'reconnect-box':'device-error'} role={probeResult.ok?'status':'alert'}>
   <strong>Проверка подключения ({probeResult.category}):</strong> {probeResult.message}
  </div>
 {/if}
 {#if lanDiagnostic}
  <div class={lanDiagnostic.ok?'reconnect-box':'device-error'} role={lanDiagnostic.ok?'status':'alert'}>
   <p><strong>Проверка локальной сети ({lanDiagnostic.category}):</strong> {lanDiagnostic.message}</p>
   {#if lanDiagnostic.details}<p>{lanDiagnostic.details}</p>{/if}
   <div class="button-row">
    <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Повторить проверку</button>
    {#if !lanDiagnostic.ok && lanDiagnostic.fallbackModes?.length}
     {#each lanDiagnostic.fallbackModes as fallbackMode}
      <button class="secondary-button" disabled={busy} on:click={()=>chooseTransport(fallbackMode)}>Перейти на «{transportLabels[fallbackMode]||fallbackMode}»</button>
     {/each}
    {/if}
   </div>
  </div>
 {/if}
 {#if switchPeerToken}
  <div class="reconnect-box" role="status">
   <p><strong>Токен для второго устройства после переключения на сервер PasswordSaver</strong> (показан один раз — передайте его на второе устройство и введите при переключении режима):</p>
   <output class="fingerprint">{switchPeerToken}</output>
   <button class="text-button" on:click={()=>{switchPeerToken='';}}>Скрыть токен второго устройства</button>
  </div>
 {/if}
 {#if !['loading','local-v2-copy'].includes(state.state)}
 <fieldset disabled={busy} class="credentials"><legend>Мастер-пароль и TOTP для следующего защищённого действия</legend><label>Мастер-пароль<input type="password" autocomplete="off" bind:value={password}/></label><label>Код TOTP, если включён<input inputmode="numeric" autocomplete="off" maxlength="6" bind:value={code}/></label></fieldset>
 {/if}

 {#if pendingTransportSwitch}
  <div class="reconnect-box">
   <h3>Переключить способ синхронизации на «{transportLabels[pendingTransportSwitch]}»?</h3>
   <p>Перед переключением программа проверит подключение и доступ на новом сервере без отправки записей. При отмене или ошибке локальные записи, очередь и прежнее подтверждённое состояние сохранятся без изменений. Уже отправленные операции повторно не отправляются.</p>
   {#if pendingTransportSwitch==='private'}
    <details open><summary>Дополнительные настройки</summary>
     <label>HTTPS-адрес нового реле<input type="url" autocomplete="off" bind:value={switchRelay}/></label>
     <label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={switchToken}/></label>
     <label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={switchCA}/></label>
    </details>
    <div class="button-row">
     <button class="secondary-button" disabled={busy} on:click={()=>probeConnection(switchRelay,switchToken,switchCA)}>Проверить подключение</button>
     <button class="primary-button" disabled={busy||!password||!switchToken} on:click={confirmTransportSwitch}>Подтвердить переключение</button>
     <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
    </div>
   {:else}
    {#if state.role==='recipient'}
     <label>Токен второго устройства с основного ПК<input type="password" autocomplete="off" maxlength="64" bind:value={switchToken}/></label>
    {:else}
     <p>Основной ПК зарегистрирует пространство на сервере PasswordSaver ({state.managedRelayURL}) и автоматически получит новые токены доступа.</p>
    {/if}
    <div class="button-row">
     <button class="primary-button" disabled={busy||!password||(state.role==='recipient'&&!switchToken)} on:click={confirmTransportSwitch}>Подтвердить переключение</button>
     <button class="secondary-button" disabled={busy} on:click={clearSwitchUI}>Отмена</button>
    </div>
   {/if}
  </div>
 {:else if pendingRole}
  <h3>Сменить роль этого компьютера?</h3><p>Смена роли отменит текущую настройку. Потребуется новое приглашение и новый запрос. Исходные локальные записи сохранятся; уже выданный снимок может остаться на втором ПК.</p>
  <button class="primary-button" disabled={busy||(['owner','recipient'].includes(state.state)&&!password)} on:click={confirmRole}>Подтвердить смену роли</button>
  <button class="secondary-button" disabled={busy} on:click={()=>{pendingRole='';clearSetupUI();}}>Оставить текущую роль</button>
 {:else if state.state==='closed'}
  <p>Откройте сохранённую копию. Редактирование и экспорт исходника заблокированы.</p>
  <button class="primary-button" disabled={busy||!password} on:click={()=>securedAction(()=>OpenV3Devices(password,code),'Копия открыта. Обмен выключен до отдельного согласия.')}>Открыть рабочую копию</button>
 {:else if state.state==='local-v2'}
  {#if state.role==='owner'}
   <h3>1. Подготовьте пароли для второго ПК</h3>
   <p>{effectiveMode==='lan'?'На этом ПК уже есть пароли. Подготовьте рабочую копию v3, затем откройте короткий код приглашения по локальной сети без ручного запуска сервера и копирования сертификатов.':effectiveMode==='managed'?'На этом ПК уже есть пароли. Подготовьте рабочую копию v3, затем нажмите «Добавить устройство», чтобы получить одноразовый код подключения.':'На этом ПК уже есть пароли. Подготовьте отдельную рабочую копию v3, затем сохраните приглашение на флешку.'}</p>
   {#if preview}
    <h3>Проверенный перенос</h3><p>Записей: {preview.count}</p><p class="fingerprint">SHA-256 исходника: {preview.sourceSHA256}</p>
    <label class="check"><input type="checkbox" bind:checked={migrationChecked}/>Проверил количество и хочу активировать отдельную копию v3</label><p>Введите пароль и TOTP повторно для активации.</p>
    <div class="button-row"><button class="primary-button" disabled={busy||!migrationChecked||!password} on:click={confirm}>Активировать копию v3</button><button class="secondary-button" disabled={busy} on:click={cancel}>Отменить перенос</button></div>
   {:else}
    <button class="primary-button" disabled={busy||!password} on:click={prepare}>Подготовить перенос в v3</button>
   {/if}
  {:else if state.role==='recipient'}
   {#if effectiveMode==='lan'}
    <h3>1. Найдите основной ПК в локальной сети</h3>
    <p>Интернет и камера не нужны. Нажмите «Найти компьютер в локальной сети», выберите основной ПК и введите короткий код приглашения. Доверие устанавливается подписанным протоколом и кодом сверки, а не именем компьютера.</p>
    <div class="button-row">
     <button class="secondary-button" disabled={busy} on:click={discoverLANPeers}>Найти компьютер в локальной сети</button>
     <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
    </div>
    {#if lanPeers.length}
     <div class="reconnect-box">
      <p><strong>Обнаруженные компьютеры (подсказки локальной сети):</strong></p>
      {#each lanPeers as peer}
       <label class="check">
        <input type="radio" name="lan-peer" value={peer.origin} checked={lanHostOrigin===peer.origin} on:change={()=>{lanHostOrigin=peer.origin;}}/>
        <span><strong>{peer.deviceName}</strong> — <code>{peer.host}:{peer.port}</code></span>
       </label>
      {/each}
     </div>
    {/if}
    <label>Короткий код с основного ПК<input autocomplete="off" placeholder="XXXX-XXXX" maxlength="16" bind:value={lanShortCode}/></label>
    <details>
     <summary>Подключение по QR-коду или прямому адресу (дополнительно)</summary>
     <label>Локальный адрес основного ПК (если поиск не сработал)<input autocomplete="off" placeholder="https://192.168.1.10:..." bind:value={lanHostOrigin}/></label>
     <label>Текст QR-приглашения (если сканировали на другом устройстве)<textarea rows="2" bind:value={lanQRText}/></label>
    </details>
    <button class="secondary-button" disabled={busy||(!lanQRText.trim()&&(!lanHostOrigin.trim()||!lanShortCode.trim()))} on:click={()=>action(async()=>{const p=await JoinV3LANByCode(lanHostOrigin,lanShortCode,lanQRText);if(alive&&p?.ownerFingerprint){fingerprint=p.ownerFingerprint;return `Приглашение от «${p.hostDeviceName}» криптографически проверено. Сверьте отпечаток владельца и отправьте запрос.`;}})}>Найти приглашение по локальной сети</button>
    {#if state.lanStatus?.joinOwnerFingerprint || state.fingerprint}
     <div class="reconnect-box" role="status">
      {#if state.lanStatus?.joinHostDeviceName}<p>Предлагаемый ПК: <strong>{state.lanStatus.joinHostDeviceName}</strong> <span class="muted">(имя — подсказка, не основа доверия)</span></p>{/if}
      <p>Отпечаток владельца (проверен в Go):</p><output class="fingerprint">{state.lanStatus?.joinOwnerFingerprint||state.fingerprint}</output>
     </div>
     <h3>2. Отправьте подписанный запрос на основной ПК</h3>
     <p>Введите мастер-пароль этого ПК. После отправки сравните код сверки на обоих экранах и подтвердите устройство на основном ПК.</p>
     <button class="primary-button" disabled={busy||!password} on:click={()=>securedAction(async()=>{const r=await SubmitV3LANRequest(password,code);return `Запрос отправлен. Код сверки: ${r?.verificationCode||''}. Сверьте его на основном ПК и подтвердите подключение.`;})}>Отправить запрос по локальной сети</button>
    {/if}
   {:else if effectiveMode==='managed'}
    <h3>1. Введите одноразовый код с первого ПК</h3>
    <p>Код используется только чтобы найти подписанное приглашение на сервере PasswordSaver. Доверие устанавливается криптографической проверкой отпечатка владельца и подтверждением на обоих ПК.</p>
    <label>Код подключения с основного ПК<input autocomplete="off" placeholder="XXXX-XXXX-XXXX" maxlength="20" bind:value={pairingCode}/></label>
    <div class="button-row">
     <button class="secondary-button" disabled={busy||!pairingCode.trim()} on:click={()=>action(async()=>{const fp=await LookupManagedV3Pairing(pairingCode);if(fp&&alive){fingerprint=fp;return 'Приглашение найдено и криптографически проверено. Сверьте отпечаток владельца и отправьте запрос.';}})}>Найти приглашение по коду</button>
     <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const fp=await OpenV3DeviceInvitation();if(fp&&alive){fingerprint=fp;return 'Приглашение проверено. Введите мастер-пароль этого ПК и отправьте запрос.';}})}>Открыть приглашение с другого ПК</button>
    </div>
    {#if state.fingerprint}<p>Приглашение проверено в Go. Сверьте отпечаток владельца с экраном основного ПК:</p><output class="fingerprint">{state.fingerprint}</output>{/if}
    <h3>2. Отправьте подписанный запрос на основной ПК</h3>
    <p>Введите мастер-пароль этого ПК. После отправки подтвердите запрос на основном ПК; сервер настроит TLS и выдаст отдельный токен этому устройству.</p>
    <button class="primary-button" disabled={busy||!password||fingerprint.length!==64||!pairingCode.trim()} on:click={()=>securedAction(async()=>{await SubmitManagedV3PairingRequest(password,code,pairingCode,fingerprint);return 'Запрос отправлен. Сверьте отпечаток запроса на основном ПК и подтвердите подключение.';})}>Отправить запрос на подключение</button>
   {:else}
    <h3>1. Возьмите приглашение с первого ПК</h3>
    <p>На первом ПК, где уже есть пароли, сохраните passwordsaver-invitation.json на флешку. Откройте его здесь. Для получения нужен пустой локальный профиль.</p>
    <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const fp=await OpenV3DeviceInvitation();if(fp&&alive){fingerprint=fp;return 'Приглашение проверено. Введите мастер-пароль этого ПК и создайте запрос.';}})}>Открыть приглашение с другого ПК</button>
    {#if state.fingerprint}<p>Приглашение проверено в Go. Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>{/if}
    <details><summary>Дополнительные параметры</summary><label>Отпечаток владельца (64 hex)<input autocomplete="off" maxlength="64" bind:value={fingerprint}/></label><p>Для ручного подключения сверьте отпечаток с первым ПК по доверенному каналу.</p></details>
    <h3>2. Сохраните запрос для первого ПК</h3><p>Введите мастер-пароль этого ПК. Запрос действует 10 минут. Окно сохранения откроется сразу; выберите флешку.</p>
    <button class="primary-button" disabled={busy||!password||fingerprint.length!==64} on:click={createRequest}>Создать и сохранить запрос</button>
   {/if}
  {:else}<p>Выберите роль этого компьютера в списке выше.</p>{/if}
 {:else if state.state==='owner'||state.state==='recipient'}
  <p>Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>
  {#if state.requestFingerprint}<p>Отпечаток запроса второго ПК:</p><output class="fingerprint">{state.requestFingerprint}</output>{/if}
  {#if effectiveMode==='lan'}
   {#if state.state==='owner'}
    <h3>2. Подключите второе устройство по локальной сети</h3>
    <p>Локальный транспорт запускается только на выбранном локальном IPv4-интерфейсе этого ПК. При первом запуске Windows может запросить разрешение брандмауэра для частной сети. Приглашение действует 5 минут.</p>
    <div class="button-row">
     <label>Локальный интерфейс этого ПК
      <select bind:value={lanSelectedIP} disabled={busy}>
       {#if lanAddresses.length===0}<option value="">Не найден (нажмите «Обновить»)</option>{/if}
       {#each lanAddresses as addr}<option value={addr}>{addr}</option>{/each}
      </select>
     </label>
     <button class="secondary-button" disabled={busy} on:click={refreshLANAddresses}>Обновить интерфейсы</button>
    </div>
    {#if !state.lanStatus?.activeInvitation}
     <div class="button-row">
      <button class="primary-button" disabled={busy||!password||!lanSelectedIP} on:click={()=>securedAction(()=>CreateV3LANInvitation(password,code,lanSelectedIP),'Локальный транспорт запущен, короткий код приглашения готов (действует 5 минут).')}>Открыть приглашение по локальной сети</button>
      <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
     </div>
    {:else}
     {@const inv = state.lanStatus.activeInvitation}
     <div class="reconnect-box">
      <p><strong>Короткий код для второго ПК:</strong></p>
      <output class="fingerprint pairing-code">{inv.code}</output>
      <p class="muted">Узел: <code>{inv.origin}</code> · Действует до {formatTimestamp(inv.expiresAt)}{inv.expired?' · Срок действия истёк':''}</p>
      {#if inv.qr}
       <details>
        <summary>Показать QR-код (дополнительный путь)</summary>
        <img class="lan-qr" src={inv.qr} alt="QR-код локального приглашения"/>
        <output class="fingerprint">{inv.qrText}</output>
       </details>
      {/if}
      <div class="button-row">
       <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const st=await GetV3LANInvitationStatus(inv.id);return st?.candidates?.length?`Получено запросов от устройств: ${st.candidates.length}. Сверьте имя устройства и код сверки.`:'Запросов пока нет. Введите код на втором ПК и нажмите «Проверить подключения».';})}>Проверить подключения</button>
       <button class="secondary-button" disabled={busy} on:click={()=>action(()=>CancelV3LANInvitation(inv.id),'Локальное приглашение отменено.')}>Отменить приглашение</button>
       <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
      </div>
     </div>
     {#if inv.candidates?.length}
      <div class="reconnect-box">
       <h3>3. Сверьте устройство и подтвердите подключение</h3>
       <p>Перед подтверждением сверьте имя устройства и <strong>код сверки</strong> на обоих экранах. Имя устройства — только подсказка; доверие основано на подписанном протоколе и коде сверки.</p>
       {#each inv.candidates as cand}
        <label class="check">
         <input type="radio" name="lan-cand" value={cand.fingerprint} checked={selectedLANCandidate===cand.fingerprint} on:change={()=>{selectedLANCandidate=cand.fingerprint;fingerprintChecked=false;}}/>
         <span>
          <strong>{cand.deviceName}</strong> · Код сверки: <strong class="pairing-code">{cand.verificationCode}</strong><br/>
          <small class="fingerprint">SHA-256 запроса: {cand.fingerprint}</small>
         </span>
        </label>
       {/each}
       <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил имя устройства и код сверки на обоих ПК и разрешаю передать записи этому устройству</label>
       <button class="primary-button" disabled={busy||!password||!fingerprintChecked||!selectedLANCandidate} on:click={()=>securedAction(()=>ApproveV3LANDevice(password,code,inv.id,selectedLANCandidate),'Устройство подтверждено, локальный TLS и отдельные токены настроены автоматически. Разрешите и запустите обмен отдельно.')}>Подтвердить устройство</button>
      </div>
     {/if}
    {/if}
   {:else}
    <h3>3. Сверьте код и завершите подключение по локальной сети</h3>
    {#if state.lanStatus?.joinHostDeviceName}<p>Основной ПК: <strong>{state.lanStatus.joinHostDeviceName}</strong> <span class="muted">(имя — подсказка, не основа доверия)</span></p>{/if}
    {#if state.lanStatus?.joinVerificationCode}
     <div class="reconnect-box" role="status">
      <p><strong>Код сверки (должен совпадать с экраном основного ПК):</strong></p>
      <output class="fingerprint pairing-code">{state.lanStatus.joinVerificationCode}</output>
     </div>
    {/if}
    <p>После подтверждения этого устройства на основном ПК отметьте сверку, введите мастер-пароль и завершите подключение. Адрес, TLS и токен настроятся автоматически.</p>
    <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил код сверки и отпечаток владельца с экраном основного ПК</label>
    <div class="button-row">
     <button class="primary-button" disabled={busy||!password||!fingerprintChecked} on:click={()=>securedAction(()=>CompleteV3LANJoin(password,code,state.fingerprint),'Подключение по локальной сети завершено: ответ проверен, TLS и токен настроены автоматически. Разрешите и запустите обмен отдельно.')}>Завершить подключение по локальной сети</button>
     <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
    </div>
   {/if}
  {:else if effectiveMode==='managed'}
   {#if state.state==='owner'}
    <h3>2. Подключите второе устройство через сервер PasswordSaver</h3>
    {#if !state.managedPairing?.code}
     <p>Нажмите «Добавить устройство», чтобы опубликовать подписанное приглашение и получить одноразовый код поиска. Мастер-пароль, TOTP и приватные ключи остаются на этом ПК.</p>
     <button class="primary-button" disabled={busy||!password} on:click={()=>securedAction(async()=>{const slot=await StartManagedV3Pairing(password,code);if(alive&&slot?.code)pairingCode=slot.code;return 'Одноразовый код подключения создан. Введите его на втором ПК и затем нажмите «Проверить запрос».';})}>Добавить устройство</button>
    {:else}
     <div class="reconnect-box">
      <p><strong>Код подключения (только для поиска приглашения):</strong></p>
      <output class="fingerprint pairing-code">{state.managedPairing.code}</output>
      <p class="muted">Код действует до {formatTimestamp(state.managedPairing.expiresAt)}. Доверие устанавливается криптографической проверкой подписи и вашим явным подтверждением ниже.</p>
      <div class="button-row">
       <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const st=await CheckManagedV3Pairing();return st?.requestFingerprint?'Запрос со второго ПК проверен. Сверьте отпечаток запроса и подтвердите устройство.':'Запрос со второго ПК ещё не поступил. Введите код на втором ПК и нажмите «Проверить запрос» снова.';})}>Проверить запрос</button>
       <button class="secondary-button" disabled={busy} on:click={()=>action(()=>CancelManagedV3Pairing(),'Код подключения отменён.')}>Отменить код подключения</button>
      </div>
     </div>
     {#if state.requestFingerprint}
      <h3>3. Подтвердите второе устройство</h3>
      <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток запроса на обоих ПК и разрешаю передать записи этому устройству</label>
      <button class="primary-button" disabled={busy||!password||!fingerprintChecked} on:click={()=>securedAction(()=>ApproveManagedV3Pairing(password,code,state.requestFingerprint),'Устройство подтверждено, сервер и отдельный токен настроены автоматически. Разрешите и запустите обмен отдельно.')}>Подтвердить устройство</button>
     {/if}
    {/if}
   {:else}
    <h3>3. Завершите подключение после подтверждения на основном ПК</h3>
    <p>После того как основной ПК подтвердит ваш запрос, отметьте сверку отпечатков, введите мастер-пароль этого ПК и завершите подключение. Адрес сервера, TLS и отдельный токен настроятся автоматически.</p>
    <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток владельца и мой запрос с первым ПК</label>
    <button class="primary-button" disabled={busy||!password||!fingerprintChecked} on:click={()=>securedAction(()=>ClaimManagedV3Pairing(password,code,state.fingerprint),'Подключение завершено: ответ проверен, сервер и токен настроены автоматически. Разрешите и запустите обмен отдельно.')}>Принять ответ и завершить подключение</button>
   {/if}
  {:else}
   {#if state.state==='owner'}
    {#if !state.answerPrepared && state.peers?.length!==2}
     <h3>2. Передайте приглашение на второй ПК</h3><p>Сохраните passwordsaver-invitation.json на флешку. На втором ПК выберите «Получить пароли на этот ПК» и откройте это приглашение. В приглашении только версия и публичные данные владельца, без паролей и записей.</p>
     <button class="secondary-button" disabled={busy} on:click={()=>saveFile(SaveV3DeviceInvitation,'Приглашение сохранено. Откройте passwordsaver-invitation.json на втором ПК')}>Сохранить приглашение для второго ПК</button>
     <h3>3. Подтвердите запрос со второго ПК</h3><p>Возьмите с флешки passwordsaver-request.cbor, созданный на втором ПК.</p>
     <button class="secondary-button" disabled={busy} on:click={()=>{fingerprintChecked=false;action(async()=>{const fp=await ReviewV3DeviceRequest();return fp?'Запрос проверен. Сверьте его отпечаток на обоих ПК и подтвердите передачу записей.':'';});}}>Открыть запрос со второго ПК</button>
     <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток запроса на обоих ПК и разрешаю передать записи этому устройству</label>
     <button class="primary-button" disabled={busy||!password||!fingerprintChecked||!state.requestFingerprint} on:click={issueAnswer}>Подтвердить и сохранить ответ</button>
    {:else}
     <h3>Ответ подготовлен для второго ПК</h3><p>Сохраните passwordsaver-answer.cbor на флешку и откройте его на втором ПК кнопкой «Открыть ответ с первого ПК». Повтор сохранения использует тот же ответ.</p>
     <button class="secondary-button" disabled={busy||!state.answerPrepared} on:click={()=>saveFile(SaveV3DeviceAnswer,'Ответ сохранён. Откройте passwordsaver-answer.cbor на втором ПК')}>Сохранить подготовленный ответ</button>
    {/if}
   {:else if state.peers?.length!==2}
    <h3>3. Передайте запрос на первый ПК</h3><p>Откройте passwordsaver-request.cbor на первом ПК кнопкой «Открыть запрос со второго ПК». После подтверждения верните passwordsaver-answer.cbor сюда. Повтор сохранения использует тот же запрос и отпечаток.</p>
    <button class="secondary-button" disabled={busy} on:click={()=>saveFile(SaveV3DeviceRequest,'Запрос сохранён. Откройте passwordsaver-request.cbor на первом ПК')}>Сохранить подготовленный запрос</button>
    <label class="check"><input type="checkbox" bind:checked={fingerprintChecked}/>Сверил отпечаток владельца и мой запрос с первым ПК</label>
    <button class="primary-button" disabled={busy||!password||!fingerprintChecked} on:click={acceptAnswer}>Открыть ответ с первого ПК</button>
   {:else}
    <h3>Файловый этап завершён</h3><p>Подтверждены владелец, подпись ответа и снимок. Полученные записи станут доступны после настройки HTTPS-реле следующим шагом.</p>
   {/if}
   {#if state.peers?.length===2}
    <h3>Следующий шаг: частное HTTPS-реле</h3><p>Администратор выдаёт HTTPS-адрес, отдельный токен для каждого ПК и при необходимости сертификат CA. Сохранение привязки откроет проверенный снимок локально и не запускает обмен.</p>
    <details open><summary>Дополнительные настройки</summary>
     <label>HTTPS-адрес реле<input type="url" autocomplete="off" bind:value={relay}/></label>
     <label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label>
     <label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={ca}/></label>
    </details>
    <div class="button-row">
     <button class="secondary-button" disabled={busy} on:click={()=>probeConnection(relay,token,ca)}>Проверить подключение</button>
     <button class="primary-button" disabled={busy||!password||!token} on:click={()=>securedAction(()=>ConfigureV3Relay(password,code,relay,token,ca),'Привязка сохранена. Записи доступны в списке паролей. Разрешите и запустите обмен отдельно.')}>Сохранить привязку реле</button>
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
  <label class="check"><input type="checkbox" bind:checked={cancelChecked}/>Отменить настройку и удалить только эту неподключённую копию. Исходный v2 сохранён; уже выданный снимок может остаться у получателя.</label>
  <button class="secondary-button" disabled={busy||!password||!cancelChecked} on:click={()=>securedAction(async()=>{await CancelV3DeviceSetup(password,code);if(alive)clearSetupUI();},'Настройка отменена. Открыт исходный v2 без сетевых запросов.')}>Отменить настройку устройства</button>
 {:else if isConnectedState}
  {#if state.answerPrepared && state.peers?.length===2 && state.state==='ready'}
   <p>Если ответ ещё не перенесён на второй ПК, сохраните подготовленный passwordsaver-answer.cbor на флешку и откройте его там.</p>
   <button class="secondary-button" disabled={busy} on:click={()=>saveFile(SaveV3DeviceAnswer,'Ответ сохранён. Откройте passwordsaver-answer.cbor на втором ПК')}>Сохранить подготовленный ответ</button>
  {/if}
  <dl>
   <dt>Способ синхронизации</dt><dd>{transportLabels[effectiveMode]||'Через мой сервер'}</dd>
   <dt>Состояние обмена</dt><dd>{state.exchangeStatusText||labels[state.state]}</dd>
   <dt>Последняя синхронизация</dt><dd>{formatTimestamp(state.lastSyncAt)}</dd>
   <dt>ID этого устройства</dt><dd class="fingerprint">{state.deviceID}</dd>
   <dt>Реле</dt><dd>{state.relayURL}</dd>
   <dt>Очередь отправки</dt><dd>{state.queue}</dd>
   <dt>Ожидание зависимостей</dt><dd>{state.pending}</dd>
   <dt>Курсор / поколение</dt><dd>{state.cursor} / {state.generation}</dd>
   <dt>Последний запуск обмена</dt><dd>{state.lastRun?.summary || 'В этой сессии обмен ещё не запускался.'}{#if state.lastRun?.errorReason} <span class="error-inline">Причина: {state.lastRun.errorReason}</span>{/if}</dd>
  </dl>
  <div class="button-row">
   <button class="secondary-button" disabled={busy} on:click={()=>probeConnection('','','')}>Проверить подключение</button>
   {#if effectiveMode==='lan'}
    <button class="secondary-button" disabled={busy} on:click={diagnoseLAN}>Проверить локальную сеть</button>
    {#if state.lanStatus?.isHost}
     {#if state.lanStatus.hostRunning}
      <button class="secondary-button" disabled={busy} on:click={()=>action(()=>StopV3LANHost(),'Локальный транспорт остановлен.')}>Остановить локальный транспорт</button>
     {:else}
      <button class="primary-button" disabled={busy||!password} on:click={()=>securedAction(()=>StartV3LANHost(password,code,lanSelectedIP),'Локальный транспорт запущен. Разрешите и запустите обмен отдельно.')}>Запустить локальный транспорт</button>
     {/if}
    {:else}
     <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const origin=await RefreshV3LANPeerAddress('');return `Подлинность основного ПК подтверждена криптографической подписью. Актуальный адрес: ${origin}.`;})}>Найти основной ПК (обновить адрес)</button>
    {/if}
   {:else if effectiveMode==='private'}
    {#if state.relayIsLocal}
     {#if state.localRelayDir}
      <button class="secondary-button" disabled={busy} on:click={openRelayFolder}>Открыть папку реле</button>
      <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Изменить папку реле</button>
     {:else}
      <button class="secondary-button" disabled={busy} on:click={selectRelayFolder}>Выбрать папку реле</button>
     {/if}
    {/if}
    {#if ['ready','disconnected'].includes(state.state)}
     <button class="secondary-button" disabled={busy} on:click={()=>{pendingTransportSwitch='private';switchRelay='https://localhost:8443';switchToken='';switchCA='';probeResult=null;}}>Сменить адрес реле</button>
    {/if}
   {/if}
  </div>
  {#if effectiveMode==='lan'}
   <div class="reconnect-box">
    {#if state.lanStatus?.isHost}
     <p><strong>Локальный транспорт этого ПК:</strong> {state.lanStatus.hostRunning ? `запущен (${state.lanStatus.hostOrigin})` : 'остановлен (запустите перед обменом со вторым ПК)'}</p>
     {#if !state.lanStatus.hostRunning}
      <div class="button-row">
       <label>Интерфейс запуска
        <select bind:value={lanSelectedIP} disabled={busy}>
         {#if lanAddresses.length===0}<option value="">По умолчанию</option>{/if}
         {#each lanAddresses as addr}<option value={addr}>{addr}</option>{/each}
        </select>
       </label>
       <button class="secondary-button" disabled={busy} on:click={refreshLANAddresses}>Обновить интерфейсы</button>
      </div>
     {/if}
    {:else}
     <p class="muted">Если роутер изменил IP-адрес основного ПК (DHCP), нажмите «Найти основной ПК (обновить адрес)». Новый адрес принимается только после криптографической проверки подписи владельца; курсор и очередь сохраняются.</p>
    {/if}
   </div>
  {:else if effectiveMode==='private' && state.relayURL && !state.relayIsLocal}
   <p class="muted">Файлы удалённого сервера находятся на сервере администратора.</p>
  {:else if effectiveMode==='private' && state.localRelayDir}
   <p class="muted">Папка локального реле: <code>{state.localRelayDir}</code></p>
  {/if}
  {#if state.state==='ready'}
   <label class="check"><input type="checkbox" checked={state.enabled} disabled={busy} on:change={e=>{const enabled=e.currentTarget.checked;action(()=>SetV3ExchangeEnabled(state.sessionID,enabled));}}/>Разрешаю обмен с этим реле в текущей разблокированной сессии</label>
   <div class="button-row">
    <button class="primary-button" disabled={busy||!state.enabled||state.paused} on:click={()=>action(()=>RunV3Exchange(state.sessionID),'Один цикл завершён. Очередь и курсор перечитаны из SQLite.')}>Запустить обмен</button>
    <button class="secondary-button" on:click={pause}>{state.paused?'Снять паузу':'Приостановить обмен'}</button>
   </div>
   <h3>Контрольная точка для отключённого устройства</h3><p>Экспорт сверит снимок с журналом реле до текущего курсора. Файл зашифрован и подписан ключом этого устройства. При новых локальных правках сначала завершите обмен.</p>
   <button class="secondary-button" disabled={busy||!password||!state.enabled||state.paused||state.pending>0} on:click={()=>securedAction(()=>ExportV3ReconnectCheckpoint(state.sessionID,password,code))}>Экспортировать подписанную контрольную точку</button>
   <label class="check"><input type="checkbox" bind:checked={disconnectChecked}/>Хочу отключить обмен с сохранением записей и очереди</label><button class="secondary-button" disabled={busy||!disconnectChecked||state.conflicts?.length>0} on:click={()=>action(()=>DisconnectV3Exchange(state.sessionID),'Обмен отключён. Сохранённая очередь не отправляется.')}>Отключить обмен</button>
  {:else if state.state==='disconnect-pending'}
   <p>Сетевая сессия закрыта, запись отключения ещё не подтверждена. Повторите запись; очередь сохранена.</p><button class="primary-button" disabled={busy} on:click={()=>action(()=>DisconnectV3Exchange(state.sessionID))}>Повторить отключение</button>
  {:else if state.state==='removal-pending'}
   <p>Отзыв сохранён, обмен и локальные правки приостановлены. Восстановите сеть и повторите отзыв того же устройства ниже. После потери ответа доступ на реле уже мог быть отозван.</p>
  {:else}
   <h3>Повторное подключение к HTTPS-реле</h3>
   <p>Выберите подписанную контрольную точку с подключённого устройства. Подтверждения и проверенное состояние хранятся в Go; каждый шаг выполняется отдельно.</p>
   <ol class="reconnect-steps" aria-label="Этапы повторного подключения">
    <li class:done={step1Done}><strong>1. Подписанная точка:</strong> {step1Done ? `проверена офлайн (курсор ${reconnectReview.cursor})` : 'выберите файл контрольной точки'}</li>
    <li class:done={step2Done}><strong>2. Сверка с HTTPS-реле:</strong> {step2Done ? `проверена (курсор ${reconnectFlow.cursor}, изменений записей: ${reconnectFlow.records})` : 'ожидает запуска'}</li>
    <li class:done={step3Done}><strong>3. Применение слияния:</strong> {step3Short ? 'пропущено (короткий путь: очередь пуста, точка совпадает)' : step3Done ? 'слияние применено, обмен остаётся выключенным' : 'ожидает подтверждения'}</li>
    <li><strong>4. Подготовка новой сессии:</strong> {reconnectFlow?.stage==='send' ? `требуется отдельное согласие на отправку (${reconnectFlow.remaining} опер.)` : reconnectFlow?.stage==='matching' ? 'требуется подтверждение совпавшей точки' : 'ожидает предыдущих шагов'}</li>
   </ol>
   <div class="button-row">
    <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const value=await ImportV3ReconnectCheckpoint(state.sessionID);if(alive&&value?.checkpointSHA256){reconnectReview=value;clearReconnectUI(true);reconnectStaleNotice='';}})}>Проверить файл контрольной точки</button>
    {#if reconnectReview||reconnectFlow}
     <button class="secondary-button" disabled={busy} on:click={cancelReconnect}>Отменить сверку</button>
    {/if}
   </div>
   {#if reconnectReview}
    <div class="reconnect-box" role="status">
     <p>Подпись проверена. Курсор: {reconnectReview.cursor}. {reconnectReview.comparison==='match'?'Снимки совпадают.':reconnectReview.comparison==='mismatch'?'Снимки различаются.':'Сверка отложена: есть неразрешённые зависимости.'}</p>
     <p>Локальных отправок: {reconnectReview.unsent}; ожидающих изменений: {reconnectReview.pending}.</p>
     <p class="fingerprint">SHA-256: {reconnectReview.checkpointSHA256}</p>
     {#if !reconnectFlow && reconnectReview.diffs?.length}
      <p>Различия по записям до сверки с реле ({reconnectReview.diffs.length}):</p>
      <ul class="diff-list">
       {#each reconnectReview.diffs as d}
        <li><span class="fingerprint">{d.recordID}</span> — локально: {d.localVersions} верс. ({d.localDeletions} удал.), в точке: {d.mergedVersions} верс. ({d.mergedDeletions} удал.)</li>
       {/each}
      </ul>
     {/if}
    </div>
   {/if}
   {#if reconnectStaleNotice}<p class="device-error" role="alert">{reconnectStaleNotice}</p>{/if}
   {#if reconnectReview||reconnectFlow}
    <p>«Сверить с HTTPS-реле» разрешает ограниченное чтение текущего реле. Отправка потребует отдельного согласия, включения обмена и кнопки «Запустить обмен».</p>
    <button class="secondary-button" disabled={busy} on:click={()=>reconnectAction(()=>ReviewV3Reconnect(state.sessionID))}>Сверить с HTTPS-реле</button>
   {/if}
   {#if reconnectFlow?.stage==='review'}
    <div class="reconnect-box">
     <p>Проверен префикс до курсора {reconnectFlow.cursor}. Изменившихся записей: {reconnectFlow.records}. Останется локальных отправок: {reconnectFlow.remaining}.</p>
     {#if reconnectFlow.diffs?.length}
      <ul class="diff-list" aria-label="Различия по записям">
       {#each reconnectFlow.diffs as d}
        <li>
         <div><span class="fingerprint">{d.recordID}</span> — было: {d.localVersions} верс. ({d.localDeletions} удал.) → станет: {d.mergedVersions} верс. ({d.mergedDeletions} удал.)</div>
         {#if d.editDeleteConflict}
          <strong>Конфликт правки и удаления — оба варианта сохранятся до выбора владельца:</strong>
         {:else if d.conflict}
          <strong>Конфликт версий — все варианты сохранятся до выбора владельца:</strong>
         {/if}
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
     <button class="primary-button" disabled={busy||!reconnectApplyChecked} on:click={()=>reconnectAction(()=>ApplyV3ReconnectReview(state.sessionID,reconnectFlow.token))}>Применить проверенную сверку</button>
    </div>
   {:else if reconnectFlow?.stage==='send'||reconnectFlow?.stage==='matching'}
    <div class="reconnect-box">
     {#if reconnectFlow.stage==='send'}
      <p>Слияние применено (курсор {reconnectFlow.cursor}). Осталось сохранённых локальных операций: {reconnectFlow.remaining}. Будут отправлены их исходные байты в прежнем порядке.</p>
     {:else if reconnectFlow.shortPath}
      <p>Короткий путь: контрольная точка совпала (курсор {reconnectFlow.cursor}), локальная очередь пуста — слияние не требуется.</p>
     {:else}
      <p>Контрольная точка совпала (курсор {reconnectFlow.cursor}). Неотправленных операций нет.</p>
     {/if}
     <label class="check"><input type="checkbox" bind:checked={reconnectSendChecked}/>{reconnectFlow.stage==='send'?'Отдельно согласен отправить показанную очередь после включения и запуска обмена':'Подтверждаю совпавшую контрольную точку для повторного подключения'}</label>
     <button class="primary-button" disabled={busy||!reconnectSendChecked} on:click={()=>reconnectAction(()=>ResumeV3Reconnect(state.sessionID,reconnectFlow.token))}>Подготовить повторное подключение</button>
    </div>
   {/if}
   <p>Для локального продолжения без повторного подключения также доступен проверенный экспорт v2.</p>
   <button class="primary-button" disabled={busy||!password||state.conflicts?.length>0} on:click={()=>securedAction(()=>ExportV3AndReturnLocal(password,code),'Проверенный экспорт сохранён. Открыта локальная копия v2 без сетевой сессии.')}>Экспортировать v2 и продолжить локально</button>
  {/if}
  {#if ['ready','disconnected','removal-pending'].includes(state.state)}
   <details><summary>Исправить доступ или доверие TLS для этого реле</summary><p>Адрес и журнал сохраняются. Сетевой проверки нет; потребуется новое согласие на обмен или повторная сверка.</p><details open><summary>Дополнительные настройки</summary><label>Новый токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label><label>Доверенный CA (PEM)<textarea rows="3" bind:value={ca}/></label></details><div class="button-row"><button class="secondary-button" disabled={busy} on:click={()=>probeConnection(state.relayURL,token,ca)}>Проверить подключение</button><button class="secondary-button" disabled={busy||!password||!token} on:click={()=>securedAction(()=>UpdateV3RelayAccess(password,code,token,ca),'Доступ обновлён. Повторите сверку или разрешите обмен отдельно.')}>Обновить доступ к реле</button></div></details>
  {/if}
  {#if state.conflicts?.length}
   <h3>Конфликты ({state.conflicts.length})</h3>
   <p>Выбор учитывает все версии, включая удаление. До решения конфликт не попадает в обычный список или экспорт.{#if state.state!=='ready'} Подготовьте сессию обмена, чтобы выбрать итоговый вариант.{/if}</p>
   {#each state.conflicts as conflict}
    <fieldset disabled={busy||state.state!=='ready'}>
     <legend>Запись {conflict.recordID}{#if isEditDeleteConflict(conflict.versions)} · конфликт правки и удаления{/if}</legend>
     {#each conflict.versions as v}
      <div class="conflict">
       <span>{v.deleted?'Удалено':v.title} {v.login||''}</span>
       <small class="fingerprint">{v.id}</small>
       {#if !v.deleted}<button class="secondary-button" on:click={()=>inspect(conflict.recordID,v.id)}>Посмотреть вариант</button>{/if}
       <button class="secondary-button" on:click={()=>action(()=>ResolveV3Conflict(conflict.recordID,v.id,state.generation),'Решение сохранено в очереди; запустите обмен отдельно.')}>Оставить {v.deleted?'удаление':'этот вариант'}</button>
      </div>
     {/each}
    </fieldset>
   {/each}
  {/if}
 {:else if state.state==='local-v2-copy'}
  <p>Локальная копия открыта. Изменения сохраняются в зашифрованном v2, сетевого обмена нет. Экспорт храните отдельно; исходник до миграции сохранён.</p><button class="primary-button" disabled={busy} on:click={()=>action(ExportV3LocalBackup)}>Экспортировать локальную копию v2</button>
 {/if}
 {#if inspected}<fieldset aria-label="Просмотр варианта"><legend>Выбранный вариант</legend><p>{inspected.title} · {inspected.login}</p><label>Пароль этого варианта<input readonly type={showVariantPassword?'text':'password'} value={inspected.password} autocomplete="off"/></label><button class="text-button" on:click={()=>showVariantPassword=!showVariantPassword}>{showVariantPassword?'Скрыть пароль варианта':'Показать пароль варианта'}</button><button class="text-button" on:click={()=>{inspected.password='';inspected=null;showVariantPassword=false;}}>Закрыть просмотр варианта</button></fieldset>{/if}
 {#if state.peers?.length}<h3>Подтверждённые устройства</h3>{#each state.peers as peer}<p class="fingerprint">{peer.id} {peer.owner?'· владелец':''}</p>{#if !peer.owner&&state.canRevoke&&['ready','removal-pending'].includes(state.state)}<label class="check"><input type="checkbox" bind:checked={revokeChecked}/>Подтверждаю отзыв этого устройства и смену эпохи</label><button class="secondary-button" disabled={busy||!password||!revokeChecked||state.queue>0||state.conflicts?.length>0} on:click={()=>securedAction(()=>RevokeV3Device(state.sessionID,password,code,peer.id),'Доступ отозван, установлена новая эпоха. Разрешите обмен отдельно.')}>Отозвать устройство</button>{/if}{/each}{/if}
 {#if ['owner','ready','disconnected','disconnect-pending','removal-pending','local-v2-copy'].includes(state.state)}<button class="secondary-button" disabled={busy} on:click={()=>dispatch('records')}>Открыть список записей</button>{/if}
</section>
<style>
 .devices-panel{padding:24px;display:grid;gap:14px}.state-row{display:flex;justify-content:space-between;align-items:center;gap:16px}.devices-panel label{display:grid;gap:6px}.devices-panel .check{display:flex;align-items:flex-start;gap:10px}.check input{width:auto}.credentials{display:grid;grid-template-columns:2fr 1fr;gap:12px;border:1px solid var(--border);padding:16px}.devices-panel input,.devices-panel textarea,.devices-panel select{font:inherit;padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--surface);color:inherit}.fingerprint{font-family:monospace;overflow-wrap:anywhere;user-select:text}.pairing-code{font-size:1.3rem;font-weight:700;letter-spacing:0.08em}.device-error{padding:16px;border:1px solid #b94a48;border-radius:8px}.error-inline{color:#b94a48}.conflict{display:grid;gap:8px;margin:12px 0}.reconnect-steps{margin:0;padding-left:20px;display:grid;gap:6px}.reconnect-steps li.done{color:var(--accent,#2d6a4f)}.lan-qr{max-width:220px;border-radius:8px;border:1px solid var(--border);background:#fff;padding:6px}.reconnect-box,.transport-box{padding:14px;border:1px solid var(--border);border-radius:8px;display:grid;gap:10px}.transport-notes{margin:0;padding-left:18px;display:grid;gap:4px}.diff-list,.variant-list{margin:0;padding-left:18px;display:grid;gap:6px}dl{display:grid;grid-template-columns:1fr 2fr;gap:8px}dd{margin:0}@media(max-width:700px){.credentials{grid-template-columns:1fr}.state-row{align-items:flex-start;flex-direction:column}dl{grid-template-columns:1fr}}
</style>
