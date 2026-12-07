<script>
 import {onMount,onDestroy,createEventDispatcher} from 'svelte';
 import {
  GetDevicesStatus,PrepareV3Devices,ConfirmV3Devices,CancelV3DevicesPreparation,OpenV3Devices,
  CreateAndSaveV3DeviceRequest,SaveV3DeviceRequest,SaveV3DeviceInvitation,OpenV3DeviceInvitation,SaveV3DeviceAnswer,SelectV3DeviceRole,ReviewV3DeviceRequest,IssueV3DeviceAnswer,OpenAndAcceptV3DeviceAnswer,
  ConfigureV3Relay,SetV3ExchangeEnabled,RunV3Exchange,PauseV3Exchange,DisconnectV3Exchange,
  ResolveV3Conflict,RevokeV3Device,ExportV3AndReturnLocal,ExportV3LocalBackup,UpdateV3RelayAccess,
  CancelV3DeviceSetup,ReadV3ConflictVersion,ExportV3ReconnectCheckpoint,ImportV3ReconnectCheckpoint,
  CancelV3Reconnect,ReviewV3Reconnect,ApplyV3ReconnectReview,ResumeV3Reconnect
 } from '../../wailsjs/go/main/App.js';
 import {friendlyBackendError} from '../security.js';
 const dispatch=createEventDispatcher();
 let state={state:'loading',peers:[],conflicts:[]},error='',message='',busy=false,alive=true;
 let password='',code='',fingerprint='',relay='https://localhost:8443',token='',ca='';
 let inspected=null,showVariantPassword=false,pendingRole='';
 let reconnectReview=null,reconnectFlow=null,reconnectApplyChecked=false,reconnectSendChecked=false,reconnectStaleNotice='';
 let preview=null,migrationChecked=false,fingerprintChecked=false,disconnectChecked=false,revokeChecked=false,cancelChecked=false;
 const labels={'local-v2':'Локальное хранилище v2',closed:'Рабочая копия закрыта',owner:'Подключение: владелец',recipient:'Подключение: второе устройство',ready:'Обмен настроен',disconnected:'Обмен отключён','disconnect-pending':'Завершите отключение','removal-pending':'Завершите отзыв','local-v2-copy':'Локальная копия v2'};
 const isEditDeleteConflict = versions => Array.isArray(versions) && versions.some(v=>v.deleted) && versions.some(v=>!v.deleted);
 function clearReconnectUI(keepReview=false){
  if(!keepReview) reconnectReview=null;
  reconnectFlow=null;
  reconnectApplyChecked=false;
  reconnectSendChecked=false;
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
  state=next;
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
  try{const task=fn();if(secured){password='';code='';token='';}const value=await task;if(!alive)return;message=done||(typeof value==='string'?value:'');await refresh();if(alive)dispatch('change',state);}
  catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}
  finally{if(secured){password='';code='';token='';}if(alive)busy=false;}
 }
 const securedAction=(fn,done='')=>action(fn,done,true);
 function clearSetupUI(){password='';code='';token='';fingerprint='';fingerprintChecked=false;cancelChecked=false;migrationChecked=false;}
 async function chooseRole(role){
  clearSetupUI();
  if(role===state.role)return;
  if(state.role||preview){pendingRole=role;return;}
  await action(()=>SelectV3DeviceRole(role,'',''));
 }
 async function confirmRole(){
  await securedAction(async()=>{await SelectV3DeviceRole(pendingRole,password,code);if(alive){pendingRole='';preview=null;clearSetupUI();}},'Роль изменена. Начните настройку заново с новым приглашением.');
 }
 async function saveFile(fn,done){await action(async()=>{const path=await fn();return path?done+': '+path:'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function createRequest(){await securedAction(async()=>{const path=await CreateAndSaveV3DeviceRequest(password,code,fingerprint);return path?'Запрос сохранён: '+path+'. Перенесите его на первый ПК и откройте в «Устройства».':'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function issueAnswer(){await securedAction(async()=>{const path=await IssueV3DeviceAnswer(password,code,state.requestFingerprint);return path?'Ответ сохранён: '+path+'. Перенесите его на второй ПК и откройте в «Устройства».':'Файл подготовлен. Выберите папку, чтобы сохранить';});}
 async function acceptAnswer(){await securedAction(async()=>{const accepted=await OpenAndAcceptV3DeviceAnswer(password,code,state.fingerprint);return accepted?'Ответ проверен: владелец, подпись и снимок подтверждены. Следующий шаг — настроить HTTPS-реле.':'';});}
 async function pause(){error='';try{await PauseV3Exchange(state.sessionID,!state.paused);await refresh();if(alive)dispatch('change',state);}catch(e){if(alive){error=friendlyBackendError(e);try{await refresh();if(alive)dispatch('change',state);}catch(_){}}}}
 onMount(()=>action(refresh));
 onDestroy(()=>{alive=false;if(inspected)inspected.password='';inspected=null;showVariantPassword=false;clearReconnectUI(false);reconnectStaleNotice='';password='';code='';token='';fingerprint='';ca='';if(preview)CancelV3DevicesPreparation(preview.token).catch(()=>{});preview=null;});
 async function prepare(){await securedAction(async()=>{const value=await PrepareV3Devices(password,code);if(!alive){await CancelV3DevicesPreparation(value.token);return;}preview=value;migrationChecked=false;});}
 async function confirm(){if(!preview||!migrationChecked)return;await securedAction(async()=>{await ConfirmV3Devices(preview.token,password,code);preview=null;},'Копия v3 проверена и открыта. Исходный v2 сохранён.');}
 async function cancel(){password='';code='';token='';if(preview){const id=preview.token;preview=null;await action(()=>CancelV3DevicesPreparation(id));}}
 $: step1Done = Boolean(reconnectReview);
 $: step2Done = Boolean(reconnectFlow);
 $: step3Short = Boolean(reconnectFlow?.shortPath);
 $: step3Done = Boolean(reconnectFlow && (reconnectFlow.stage==='send' || reconnectFlow.stage==='matching'));
</script>
<header class="page-heading"><div><h1>Устройства</h1><p>Подключение Windows и ручной обмен</p></div></header>
<section class="panel devices-panel" aria-label="Управление устройствами">
 <div class="state-row"><h2>{labels[state.state]||'Проверка состояния'}</h2><button class="secondary-button" disabled={busy} on:click={()=>action(refresh)}>Обновить состояние</button></div>
 <label>Что сделать на этом компьютере?
  <select value={state.role||''} disabled={busy||!['local-v2','owner','recipient'].includes(state.state)} on:change={e=>{const role=e.currentTarget.value;e.currentTarget.value=state.role||'';chooseRole(role);}}>
   <option value="" disabled>Выберите действие</option><option value="owner">Передать пароли с этого ПК</option><option value="recipient">Получить пароли на этот ПК</option>
  </select>
 </label>
 {#if ['ready','disconnected','disconnect-pending','removal-pending'].includes(state.state)}<p>Для подключённого устройства используйте отключение обмена или отзыв ниже. Записи и очередь сохраняются по правилам этих действий.</p>{/if}
 <p>Рабочая копия v3 хранится отдельно от исходного v2 и используется списком паролей. После блокировки откройте её здесь снова; исходник не подставляется автоматически.</p>
 {#if error}<div class="device-error" role="alert">{error}<p>Исправьте указанную причину и повторите указанный шаг. «Обновить состояние» перечитывает SQLite без обращения к реле.</p></div>{/if}
 {#if message}<p role="status">{message}</p>{/if}
 {#if !['loading','local-v2-copy'].includes(state.state)}
 <fieldset disabled={busy} class="credentials"><legend>Мастер-пароль и TOTP для следующего защищённого действия</legend><label>Мастер-пароль<input type="password" autocomplete="off" bind:value={password}/></label><label>Код TOTP, если включён<input inputmode="numeric" autocomplete="off" maxlength="6" bind:value={code}/></label></fieldset>
 {/if}
 {#if pendingRole}
  <h3>Сменить роль этого компьютера?</h3><p>Смена роли отменит текущую настройку. Потребуется новое приглашение и новый запрос. Исходные локальные записи сохранятся; уже выданный снимок может остаться на втором ПК.</p>
  <button class="primary-button" disabled={busy||(['owner','recipient'].includes(state.state)&&!password)} on:click={confirmRole}>Подтвердить смену роли</button>
  <button class="secondary-button" disabled={busy} on:click={()=>{pendingRole='';clearSetupUI();}}>Оставить текущую роль</button>
 {:else if state.state==='closed'}
  <p>Откройте сохранённую копию. Редактирование и экспорт исходника заблокированы.</p>
  <button class="primary-button" disabled={busy||!password} on:click={()=>securedAction(()=>OpenV3Devices(password,code),'Копия открыта. Обмен выключен до отдельного согласия.')}>Открыть рабочую копию</button>
 {:else if state.state==='local-v2'}
  {#if state.role==='owner'}
   <h3>1. Подготовьте пароли для второго ПК</h3>
   <p>На этом ПК уже есть пароли. Подготовьте отдельную рабочую копию v3, затем сохраните приглашение на флешку.</p>
   {#if preview}
    <h3>Проверенный перенос</h3><p>Записей: {preview.count}</p><p class="fingerprint">SHA-256 исходника: {preview.sourceSHA256}</p>
    <label class="check"><input type="checkbox" bind:checked={migrationChecked}/>Проверил количество и хочу активировать отдельную копию v3</label><p>Введите пароль и TOTP повторно для активации.</p>
    <div class="button-row"><button class="primary-button" disabled={busy||!migrationChecked||!password} on:click={confirm}>Активировать копию v3</button><button class="secondary-button" disabled={busy} on:click={cancel}>Отменить перенос</button></div>
   {:else}
    <button class="primary-button" disabled={busy||!password} on:click={prepare}>Подготовить перенос в v3</button>
   {/if}
  {:else if state.role==='recipient'}
   <h3>1. Возьмите приглашение с первого ПК</h3>
   <p>На первом ПК, где уже есть пароли, сохраните passwordsaver-invitation.json на флешку. Откройте его здесь. Для получения нужен пустой локальный профиль.</p>
   <button class="secondary-button" disabled={busy} on:click={()=>action(async()=>{const fp=await OpenV3DeviceInvitation();if(fp&&alive){fingerprint=fp;return 'Приглашение проверено. Введите мастер-пароль этого ПК и создайте запрос.';}})}>Открыть приглашение с другого ПК</button>
   {#if state.fingerprint}<p>Приглашение проверено в Go. Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>{/if}
   <details><summary>Дополнительные параметры</summary><label>Отпечаток владельца (64 hex)<input autocomplete="off" maxlength="64" bind:value={fingerprint}/></label><p>Для ручного подключения сверьте отпечаток с первым ПК по доверенному каналу.</p></details>
   <h3>2. Сохраните запрос для первого ПК</h3><p>Введите мастер-пароль этого ПК. Запрос действует 10 минут. Окно сохранения откроется сразу; выберите флешку.</p>
   <button class="primary-button" disabled={busy||!password||fingerprint.length!==64} on:click={createRequest}>Создать и сохранить запрос</button>
  {:else}<p>Выберите роль этого компьютера в списке выше.</p>{/if}
 {:else if state.state==='owner'||state.state==='recipient'}
  <p>Отпечаток владельца:</p><output class="fingerprint">{state.fingerprint}</output>
  {#if state.requestFingerprint}<p>Отпечаток запроса второго ПК:</p><output class="fingerprint">{state.requestFingerprint}</output>{/if}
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
   <label>HTTPS-адрес реле<input type="url" autocomplete="off" bind:value={relay}/></label><label>Токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label><label>Доверенный сертификат CA (PEM; пусто для системного доверия)<textarea rows="3" bind:value={ca}/></label>
   <button class="primary-button" disabled={busy||!password||!token} on:click={()=>securedAction(()=>ConfigureV3Relay(password,code,relay,token,ca),'Привязка сохранена. Записи доступны в списке паролей. Разрешите и запустите обмен отдельно.')}>Сохранить привязку реле</button>
  {/if}
  <label class="check"><input type="checkbox" bind:checked={cancelChecked}/>Отменить настройку и удалить только эту неподключённую копию. Исходный v2 сохранён; уже выданный снимок может остаться у получателя.</label>
  <button class="secondary-button" disabled={busy||!password||!cancelChecked} on:click={()=>securedAction(async()=>{await CancelV3DeviceSetup(password,code);if(alive)clearSetupUI();},'Настройка отменена. Открыт исходный v2 без сетевых запросов.')}>Отменить настройку устройства</button>
 {:else if ['ready','disconnected','disconnect-pending','removal-pending'].includes(state.state)}
  {#if state.answerPrepared && state.peers?.length===2 && state.state==='ready'}
   <p>Если ответ ещё не перенесён на второй ПК, сохраните подготовленный passwordsaver-answer.cbor на флешку и откройте его там.</p>
   <button class="secondary-button" disabled={busy} on:click={()=>saveFile(SaveV3DeviceAnswer,'Ответ сохранён. Откройте passwordsaver-answer.cbor на втором ПК')}>Сохранить подготовленный ответ</button>
  {/if}
  <dl>
   <dt>ID этого устройства</dt><dd class="fingerprint">{state.deviceID}</dd>
   <dt>Реле</dt><dd>{state.relayURL}</dd>
   <dt>Очередь отправки</dt><dd>{state.queue}</dd>
   <dt>Ожидание зависимостей</dt><dd>{state.pending}</dd>
   <dt>Курсор / поколение</dt><dd>{state.cursor} / {state.generation}</dd>
   <dt>Последний запуск обмена</dt><dd>{state.lastRun?.summary || 'В этой сессии обмен ещё не запускался.'}</dd>
  </dl>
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
   <details><summary>Исправить доступ или доверие TLS для этого реле</summary><p>Адрес и журнал сохраняются. Сетевой проверки нет; потребуется новое согласие на обмен или повторная сверка.</p><label>Новый токен этого устройства<input type="password" autocomplete="off" maxlength="64" bind:value={token}/></label><label>Доверенный CA (PEM)<textarea rows="3" bind:value={ca}/></label><button class="secondary-button" disabled={busy||!password||!token} on:click={()=>securedAction(()=>UpdateV3RelayAccess(password,code,token,ca),'Доступ обновлён. Повторите сверку или разрешите обмен отдельно.')}>Обновить доступ к реле</button></details>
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
 .devices-panel{padding:24px;display:grid;gap:14px}.state-row{display:flex;justify-content:space-between;align-items:center;gap:16px}.devices-panel label{display:grid;gap:6px}.devices-panel .check{display:flex;align-items:flex-start;gap:10px}.check input{width:auto}.credentials{display:grid;grid-template-columns:2fr 1fr;gap:12px;border:1px solid var(--border);padding:16px}.devices-panel input,.devices-panel textarea,.devices-panel select{font:inherit;padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--surface);color:inherit}.fingerprint{font-family:monospace;overflow-wrap:anywhere;user-select:text}.device-error{padding:16px;border:1px solid #b94a48;border-radius:8px}.conflict{display:grid;gap:8px;margin:12px 0}.reconnect-steps{margin:0;padding-left:20px;display:grid;gap:6px}.reconnect-steps li.done{color:var(--accent,#2d6a4f)}.reconnect-box{padding:14px;border:1px solid var(--border);border-radius:8px;display:grid;gap:10px}.diff-list,.variant-list{margin:0;padding-left:18px;display:grid;gap:6px}dl{display:grid;grid-template-columns:1fr 2fr;gap:8px}dd{margin:0}@media(max-width:700px){.credentials{grid-template-columns:1fr}.state-row{align-items:flex-start;flex-direction:column}dl{grid-template-columns:1fr}}
</style>
