"use strict";
((setup) => {
  const popup = document.querySelector('[data-receiver-manager]');
  if (!popup) {
    const root = document.querySelector('[data-meercata-admin]');
    if (root) setup(root);
    return;
  }

  // Import only the static Meercata forms. Both views use the same controller
  // and request fresh administrator data separately on every open.
  const status = popup.querySelector('[data-receiver-manager-status]');
  const content = popup.querySelector('[data-receiver-manager-content]');
  let mountRequest, admin;
  popup.addEventListener('meercata-clear', () => {
    if (!mountRequest) return;
    mountRequest.abort();
    mountRequest = null;
    admin?.hide();
    status.textContent = '';
    content.hidden = true;
  });
  popup.addEventListener('meercata-open', async event => {
    mountRequest?.abort();
    const request = mountRequest = new AbortController();
    content.hidden = true;
    status.textContent = 'Loading sensor controls…';
    try {
      if (!admin) {
        const response = await fetch('/maintenance.html', {
          credentials: 'same-origin', cache: 'no-store', redirect: 'error',
          signal: AbortSignal.any([request.signal, AbortSignal.timeout(10000)])
        });
        if (!response.ok) throw new Error();
        const html = await response.text();
        if (request.signal.aborted || !popup.open) return;
        const source = new DOMParser().parseFromString(html, 'text/html');
        const forms = ['admin', 'dialog', 'pair-dialog'].map(name =>
          source.querySelector('[data-meercata-' + name + ']'));
        if (forms.some(form => !form)) {
          popup.dispatchEvent(new Event('meercata-expired'));
          return;
        }
        content.replaceChildren(...forms.map(form => document.importNode(form, true)));
        const root = content.querySelector('[data-meercata-admin]');
        root.querySelector('.meercata-inventory-head a')?.remove();
        root.setAttribute('aria-labelledby', 'manager-title');
        admin = setup(root, popup);
      }
      status.textContent = '';
      content.hidden = false;
      admin.open(event.detail);
    } catch {
      if (!request.signal.aborted) status.textContent = 'Unable to load sensor controls. Check your administrator session and reopen this window.';
    }
  });

})(function setup(root, popup = null) {
  let selected = null;
  const find = name => (popup || document).querySelector(`[data-meercata-${name}]`);
  const node = (tag,text='',className='') => {const item=document.createElement(tag);item.textContent=text;item.className=className;return item;};
  const endpoint = '/api/admin/meercata';
  const dates = new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kuala_Lumpur',dateStyle:'medium',timeStyle:'medium'});
  const date = value => value && Number.isFinite(Date.parse(value)) ? dates.format(new Date(value))+' MYT' : 'No accepted delivery';
  const dialog = find('dialog');
  let data=null, busy=false, loading=false, generation=0, controller=null, pending=null, opener=null, secret='', secretTimer=null;
  const message = (text,error=false) => {find('message').textContent=text;find('message').dataset.state=error?'error':'ready';};
  const feedback = text => {find('feedback').textContent=text;};
  function controls() {for(const button of root.querySelectorAll('button:not([data-meercata-copy-endpoint])'))button.disabled=busy||loading||(button.matches('[data-meercata-create],[data-meercata-pair-new]')&&data?.sensors.length>=data?.maxSensors)||button.dataset.unavailable==='true'||(button.dataset.needsVault==='true'&&data?.keyStorageAvailable===false)||(!data && !button.matches('[data-meercata-refresh]'));}
  function clearSecret() {clearTimeout(secretTimer);secret='';find('token').value='';find('token').type='password';find('reveal').textContent='Show token';find('reveal').setAttribute('aria-pressed','false');find('import-token').value='';}
  function closeDialog() {clearSecret();pending=null;if(dialog.open)dialog.close();}
  function clearPrivate() {feedback('');data=null;closeDialog();find('sensors').replaceChildren();find('summary').textContent='Settings unavailable';ingestURL='';find('copy-endpoint').disabled=true;for(const name of ['endpoint','hostname','server-hostname']){if(find(name))find(name).textContent='Unavailable';}controls();}
  async function request(options={}) {
    const activeRequest = controller;
    const response=await fetch(endpoint,{credentials:'same-origin',cache:'no-store',signal:controller ? AbortSignal.any([controller.signal,AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),...options});
    if (popup && (response.status === 401 || response.status === 403)) {
      if (!activeRequest?.signal.aborted) popup.dispatchEvent(new Event('meercata-expired'));
      throw new Error('Administrator sign-in required.');
    }
    const result=await response.json();
    if(!response.ok){const error=new Error(result.message||'Meercata API settings are unavailable.');error.status=response.status;throw error;}
    return result;
  }
  function render() {
    if (popup) find('message').toggleAttribute('data-loaded', true);
    find('pair-new').closest('.meercata-pair-intro').hidden=!data.pairingAvailable;
    if (data.connection) {
      ingestURL = data.connection.endpoint || '';
      find('endpoint').textContent = ingestURL || 'HTTPS gateway not configured';
      if (find('hostname')) find('hostname').textContent = data.connection.hostname || 'Not configured';
      if (find('server-hostname')) find('server-hostname').textContent = data.connection.server_hostname || 'Not reported';
      find('copy-endpoint').disabled = !ingestURL;
    }
    find('sensors').replaceChildren();
    const enabled=data.sensors.filter(sensor=>sensor.enabled).length;
    find('summary').textContent=`${enabled} enabled / ${data.sensors.length} registered · Limit ${data.maxSensors}`;
    message(data.storageAvailable ? `Retained events: ${data.totalEvents.toLocaleString()} / ${data.capacity.toLocaleString()} capacity${data.storageFull?' · Storage is full; new deliveries will retry':''}. Last accepted delivery describes arrival, not continuous sensor health.` : 'Receiver storage is unavailable. Delivery counts cannot be verified.',!data.storageAvailable||data.storageFull);
    if(data.keyStorageAvailable===false)message('API key display storage is unavailable. Ingestion continues independently; access can still be revoked.',true);
    const visible = selected
      ? data.sensors.filter(item => item.id === selected.id && item.interface === selected.interface)
      : data.sensors;
    if (selected && !visible.length) {
      message('This registration has changed. Close this window and refresh the map.', true);
      return;
    }
    if(!visible.length)find('sensors').append(node('p','No registered sensors. Choose Add sensor to connect Meercata.'));
    for(const sensor of visible){
      const card=node('article','','meercata-sensor');card.dataset.enabled=String(sensor.enabled);card.dataset.sensor=sensor.id;
      card.id='meercata-sensor-'+sensor.id;
      card.tabIndex=-1;
      const head=node('div','','meercata-sensor-head');head.append(node('h3',sensor.id),node('span',sensor.enabled?'API access enabled':'Access revoked','meercata-access'));card.append(head);
      const list=node('dl');for(const [name,value] of [['Meercata sensor hostname',sensor.hostname ? sensor.hostname+' · configured' : 'Not reported / not configured'],['SEC//OPS API hostname',data.connection?.hostname||'Not configured'],['API key',!sensor.enabled?'Revoked':sensor.apiKeyAvailable?'•••••••••••• · Saved':'Not retained yet'],['Capture interface',sensor.interface],['Accepted events',sensor.eventCount===null?'Unavailable':sensor.eventCount.toLocaleString()],['Last accepted delivery',data.storageAvailable?date(sensor.lastReceived):'Unavailable']]){const item=node('div');item.append(node('dt',name),node('dd',value));list.append(item);}card.append(list);
      const actions=node('div','','admin-actions');
      const danger=popup ? node('div','','admin-actions') : actions;
      if(sensor.enabled){
        const show=node('button','Show API key','portal-button');show.type='button';show.dataset.meercataAction='reveal';show.dataset.unavailable=String(!sensor.apiKeyAvailable);show.disabled=!sensor.apiKeyAvailable;show.addEventListener('click',()=>{opener=show;void update({action:'reveal',sensor:sensor.id,previousRevision:sensor.revision},show);});actions.append(show);
        const save=node('button','Import current key','portal-button');save.type='button';save.dataset.meercataAction='import';save.dataset.needsVault='true';save.addEventListener('click',()=>openChange(sensor,'import',save));actions.append(save);
      }
      const host=node('button','Set sensor hostname','portal-button');host.type='button';host.dataset.meercataAction='hostname';host.dataset.needsVault='true';host.addEventListener('click',()=>openChange(sensor,'hostname',host));actions.append(host);
      if(sensor.enabled&&data.pairingAvailable){
        const pair=node('button','Pair sensor key','portal-button portal-button--primary');
        pair.type='button';pair.dataset.meercataAction='pair';pair.dataset.needsVault='true';
        pair.addEventListener('click',()=>openPair(sensor,pair));actions.append(pair);
      }
      const rotate=node('button',sensor.enabled?'Replace API token':'Generate replacement token','portal-button');rotate.type='button';rotate.dataset.meercataAction='rotate';rotate.dataset.needsVault='true';rotate.addEventListener('click',()=>openChange(sensor,'rotate',rotate));actions.append(rotate);
      if(sensor.enabled){const revoke=node('button','Revoke access','portal-button meercata-revoke');revoke.type='button';revoke.dataset.meercataAction='revoke';revoke.addEventListener('click',()=>openChange(sensor,'revoke',revoke));danger.append(revoke);}
      if(data.deletionAvailable){
        const remove=node('button','Delete sensor','portal-button meercata-delete');
        remove.type='button';
        remove.dataset.meercataAction='delete';
        remove.dataset.needsVault='true';
        remove.addEventListener('click',()=>openChange(sensor,'delete',remove));
        danger.append(remove);
      }
      card.append(actions);
      if (popup && danger.childElementCount) card.append(danger);
      find('sensors').append(card);
      if(sensor.enabled&&!sensor.apiKeyAvailable)card.append(node('p','The original key was not retained. It can become viewable after the next accepted Meercata delivery, or you can import the current key without rotating it.'));
    }
    if(!selected && data.sensors.length>=data.maxSensors)message('Sensor limit reached. Delete an unused registration to add a sensor.',true);
  }
  function focusRequestedSensor() {
    if (popup || !location.hash.startsWith('#meercata-sensor-')) return;
    const card = document.getElementById(location.hash.slice(1));
    if (!card || !find('sensors').contains(card)) {
      message('This sensor is no longer registered. Check the sensor inventory.',true);
      root.scrollIntoView({block:'start'});
      return;
    }
    card.focus({preventScroll:true});
    card.scrollIntoView({block:'center'});
  }

  async function load() {
    if(loading||busy||document.hidden||(popup&&!popup.open))return;loading=true;const current=++generation;controller=new AbortController();controls();
    try{const result=await request();if(current!==generation)return;if(!Array.isArray(result.sensors))throw new Error('Incomplete sensor settings.');data=result;render();focusRequestedSensor();}
    catch(error){if(current!==generation)return;clearPrivate();message(error.message,true);}
    finally{if(current===generation){loading=false;controls();}}
  }
  function openChange(sensor,action,button){
    if(busy||loading)return;clearSecret();opener=button;pending={sensor,action};
    find('change-form').hidden=true;find('hostname-form').hidden=true;find('import-form').hidden=true;find('secret-panel').hidden=true;find('dialog-message').textContent='';
    if(action==='hostname'){
      find('dialog-title').textContent='Meercata sensor hostname';find('dialog-description').textContent=`Sensor: ${sensor.id}. This is administrator-configured metadata; current v1 events do not report the sensor hostname.`;find('hostname-input').value=sensor.hostname||'';find('hostname-form').hidden=false;dialog.showModal();find('hostname-input').focus();return;
    }
    if(action==='import'){
      find('dialog-title').textContent='Import the current Meercata API key';find('dialog-description').textContent=`Sensor: ${sensor.id}. Paste its existing key to save an encrypted display copy. The key must match the current credential; this does not rotate it or interrupt delivery.`;find('import-form').hidden=false;dialog.showModal();find('import-token').focus();return;
    }
    const changes={
      delete:['Delete sensor','Delete sensor',
        'SEC//OPS will remove this registration and its saved key. The key will stop working immediately. Meercata will keep running on the device. Saved events stay in Honeypot under this ID.'],
      revoke:['Revoke Meercata API access','Revoke access',
        'The current key will stop working. The registration and saved events will stay in SEC//OPS.'],
      rotate:['Replace Meercata API token','Generate replacement token',
        'The old token will stop working immediately. Update the credential on the Meercata sender to resume delivery.']
    };
    const [title,label,description]=changes[action];
    find('dialog-title').textContent=title;
    find('dialog-description').textContent=sensor.id+' · '+sensor.interface+'. '+description;
    find('confirm-label').textContent='Type '+sensor.id+' to confirm';
    find('confirmation').value='';
    find('change-form').hidden=false;
    const submit=find('confirm-submit');
    submit.textContent=label;
    submit.classList.toggle('meercata-delete',action==='delete');
    submit.disabled=action==='delete';
    dialog.showModal();
    find('confirmation').focus();
  }
  function syncConfirmation(){
    find('confirm-submit').disabled=busy||loading||(pending?.action==='delete'&&find('confirmation').value!==pending.sensor.id);
  }
  find('confirmation').addEventListener('input',syncConfirmation);
  function showSecret(result,button){
    clearSecret();secret=result.token;find('token').value=secret;opener=button;
    find('dialog-title').textContent=result.action==='reveal'?'Meercata API key':'Save the Meercata API token';find('dialog-description').textContent=`Sensor: ${result.sensor} · Hostname: ${result.hostname||'Not configured'} · Capture interface: ${result.interface}`;
    find('change-form').hidden=true;find('hostname-form').hidden=true;find('import-form').hidden=true;find('secret-panel').hidden=false;find('dialog-message').textContent='';find('copy-token').disabled=false;find('copy-token').textContent='Copy token';
    if(result.action==='reveal'){find('token').type='text';find('reveal').textContent='Hide token';find('reveal').setAttribute('aria-pressed','true');}
    secretTimer=setTimeout(()=>{closeDialog();message('API key hidden after 60 seconds. Use Show API key to view it again.');},60000);
    if(!dialog.open)dialog.showModal();
  }
  async function update(payload,button){
    if(busy||loading)return;feedback('');busy=true;const current=++generation;controller=new AbortController();controls();find('confirm-submit').disabled=true;
    try{
      const result=await request({method:'POST',headers:{'Content-Type':'application/json','X-SECOPS-Action':'meercata-settings'},body:JSON.stringify(payload)});
      if(current!==generation)return;
      if(result.token)showSecret(result,button);
      else{
        closeDialog();
        const notices={
          delete:'Deleted '+result.sensor+'. Saved events remain in Honeypot.',
          revoke:'API access revoked for '+result.sensor+'. Retained history is unchanged.',
          import:'The current API key is saved for administrator display.',
          hostname:'Sensor hostname saved.'
        };
        feedback(notices[payload.action]);
      }
      if(payload.action==='create')find('register').reset();
      if(payload.action!=='reveal')popup?.dispatchEvent(new Event('meercata-changed'));
    }catch(error){
      if(current!==generation)return;
      const text=error.status ? error.message : 'Response interrupted. Reload settings to check the result before retrying.';
      message(text,true);find('dialog-message').textContent=text;
    }finally{
      if(current===generation){
        find('import-token').value='';
        busy=false;controls();await load();syncConfirmation();
      }
    }
  }
  find('register').addEventListener('submit',event=>{event.preventDefault();if(!data)return;void update({action:'create',sensor:find('sensor-id').value.trim(),interface:find('interface').value.trim(),hostname:find('sensor-hostname').value.trim()||null,previousRevision:data.revision},find('create'));});
  find('change-form').addEventListener('submit',event=>{event.preventDefault();if(!pending)return;void update({action:pending.action,sensor:pending.sensor.id,confirmation:find('confirmation').value,previousRevision:pending.sensor.revision},opener);});
  find('hostname-form').addEventListener('submit',event=>{event.preventDefault();if(pending)void update({action:'hostname',sensor:pending.sensor.id,hostname:find('hostname-input').value.trim()||null,previousRevision:pending.sensor.revision},opener);});
  find('import-form').addEventListener('submit',event=>{event.preventDefault();if(pending)void update({action:'import',sensor:pending.sensor.id,token:find('import-token').value.trim(),previousRevision:pending.sensor.revision},opener);});
  find('refresh').addEventListener('click',()=>{feedback('');void load();});
  let ingestURL='';find('endpoint').textContent='Checking configured HTTPS gateway…';find('copy-endpoint').disabled=true;
  async function copy(value,target){try{await navigator.clipboard.writeText(value);target.textContent='Copied';}catch{target.textContent='Copy unavailable; select and copy the value manually.';}}
  find('copy-endpoint').addEventListener('click',()=>void copy(ingestURL,find('copy-endpoint')));
  find('copy-token').addEventListener('click',()=>{if(secret)void copy(secret,find('copy-token'));});
  find('reveal').addEventListener('click',()=>{const show=find('token').type==='password';find('token').type=show?'text':'password';find('reveal').textContent=show?'Hide token':'Show token';find('reveal').setAttribute('aria-pressed',String(show));});
  find('close').addEventListener('click',()=>{if(!busy)closeDialog();});
  dialog.addEventListener('cancel',event=>{if(busy)event.preventDefault();});
  dialog.addEventListener('close',()=>{clearSecret();pending=null;(opener?.isConnected?opener:find('refresh')).focus();});
  const pairDialog=find('pair-dialog'), pairForm=find('pair-form'), pairKey=find('pair-token');
  const pairName=find('pair-sensor'), pairInterface=find('pair-interface');
  const pairTest=find('pair-test'), pairActivate=find('pair-activate'), pairResult=find('pair-result');
  let attempt=0, pairExpiry, pairTimeout, existing=null, pairOpener=null, committing=false;
  function pairMessage(text,state='') {
    pairResult.dataset.state=state;
    pairResult.textContent=text;
  }
  function invalidatePair() {
    attempt++;
    clearTimeout(pairExpiry);
    pairActivate.disabled=true;
    pairTest.disabled=false;
    pairMessage('Test the sensor and interface before activating. Testing creates no alerts.');
  }
  function endPair() {
    invalidatePair();
    clearTimeout(pairTimeout);
    pairForm.reset();
    pairKey.value='';
    existing=null;
    committing=false;
    if(pairDialog.open)pairDialog.close();
  }
  function openPair(sensor,button) {
    if(!data?.pairingAvailable||busy||loading)return;
    endPair();
    feedback('');
    pairOpener=button;
    existing=sensor;
    find('pair-instructions').textContent=sensor
      ? 'Type '+sensor.id+' to confirm. Activation replaces its current key and keeps its alert history.'
      : 'Enter the ID and interface shown in Meercata. Leave the pairing terminal open.';
    find('pair-label').textContent=sensor?'Confirm sensor ID':'Sensor ID';
    pairInterface.value=sensor?.interface||'';
    pairInterface.readOnly=Boolean(sensor);
    pairDialog.showModal();
    pairName.focus();
  }
  function pairPayload(action) {
    const sensor=pairName.value.trim(), iface=pairInterface.value.trim(), token=pairKey.value.trim();
    if(existing && sensor!==existing.id)throw new Error('Type the exact sensor ID to confirm.');
    if(!/^[A-Za-z0-9_-]{43}$/.test(token))throw new Error('Paste the 43-character key from the pairing terminal.');
    return {action,sensor,interface:iface,token,confirmation:sensor,mode:existing?'replace':'new',
            previousRevision:existing?existing.revision:data.revision};
  }
  async function pairRequest(action) {
    return request({method:'POST',headers:{'Content-Type':'application/json','X-SECOPS-Action':'meercata-settings'},
                    body:JSON.stringify(pairPayload(action))});
  }
  pairForm.addEventListener('input',()=>{
    invalidatePair();
    clearTimeout(pairTimeout);
    if(pairKey.value)pairTimeout=setTimeout(()=>{
      if(!committing){ endPair();message('Pairing form cleared after 60 seconds. Paste the key again to retest.'); }
    },60000);
  });
  pairForm.addEventListener('submit',async event=>{
    event.preventDefault();
    if(committing||pairTest.disabled)return;
    invalidatePair();
    const id=attempt;
    pairTest.disabled=true;
    pairMessage('Waiting for Meercata to contact this receiver over HTTPS…');
    try {
      for(let i=0;i<12;i++) {
        if(attempt!==id)return;
        const result=await pairRequest('test-pair');
        if(attempt!==id)return;
        if(result.status==='verified') {
          pairMessage('Connected · '+result.sensor+' · '+result.interface+'. Keep Meercata open and activate to finish.','success');
          pairActivate.disabled=false;
          pairExpiry=setTimeout(invalidatePair,Math.min(30000,result.expiresIn*1000));
          return;
        }
        if(result.status!=='waiting')throw new Error('Unexpected receiver response.');
        await new Promise(resolve=>setTimeout(resolve,800));
      }
      throw new Error('No matching sensor yet. Check the key, endpoint and pairing terminal, then test again.');
    }catch(error){if(id===attempt)pairMessage(error.message,'error');}
    finally{if(id===attempt)pairTest.disabled=false;}
  });
  pairActivate.addEventListener('click',async()=>{
    if(committing||pairActivate.disabled)return;
    committing=true;
    const id=++attempt;
    clearTimeout(pairExpiry);
    clearTimeout(pairTimeout);
    pairActivate.disabled=pairTest.disabled=find('pair-close').disabled=true;
    for(const input of pairForm.querySelectorAll('input'))input.disabled=true;
    try {
      const result=await pairRequest('activate-pair');
      if(id!==attempt)return;
      if(result.status!=='activated')throw new Error('Activation was not confirmed.');
      endPair();
      popup?.dispatchEvent(new Event('meercata-changed'));
      feedback('Receiver activated for '+result.sensor+'. Check the Meercata terminal for local confirmation.');
      void load();
    }catch(error){
      if(id===attempt){
        pairKey.value='';
        pairMessage(error.message+' Check Meercata and reload settings before retrying.','error');
        pairTest.disabled=false;
      }
    }finally{
      committing=false;
      find('pair-close').disabled=false;
      for(const input of pairForm.querySelectorAll('input'))input.disabled=false;
    }
  });
  find('pair-new').addEventListener('click',()=>openPair(null,find('pair-new')));
  find('pair-close').addEventListener('click',endPair);
  pairDialog.addEventListener('cancel',e=>{e.preventDefault();if(!committing)endPair();});
  pairDialog.addEventListener('close',()=>{if(pairOpener?.isConnected)pairOpener.focus();});
  function clearSettings(){endPair();generation++;controller?.abort();busy=false;loading=false;clearPrivate();message('Return to this tab and reload settings to verify access. Tokens are cleared when the tab is hidden.');}
  if (popup) {
    return {
      open(sensor) {
        selected = sensor;
        find('message').removeAttribute('data-loaded');
        message('Loading sensor settings…');
        void load();
      },
      hide() {
        clearSettings();
        selected = opener = pairOpener = null;
        find('register').reset();
        root.querySelector('.meercata-manual').open = false;
        find('confirmation').value = find('hostname-input').value = '';
        find('dialog-description').textContent = find('dialog-message').textContent = '';
        find('pair-instructions').textContent = find('confirm-label').textContent = '';
      }
    };
  }
  window.addEventListener('hashchange',()=>{if(data)focusRequestedSensor();});
  document.addEventListener('visibilitychange',()=>{if(document.hidden)clearSettings();else void load();});window.addEventListener('pagehide',clearSettings);window.addEventListener('pageshow',()=>void load());
  controls();void load();
});
