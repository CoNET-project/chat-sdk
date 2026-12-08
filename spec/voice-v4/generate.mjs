#!/usr/bin/env node
// Deterministic V4 conformance fixtures. All keys are disposable test keys.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Wallet, verifyMessage } from 'ethers';
import * as openpgp from 'openpgp';
import { makeMediaVectors } from './media-vectors.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const check = process.argv.includes('--check');
const fixture = JSON.parse(fs.readFileSync(path.join(root, 'fixtures/test-only-pgp.json'), 'utf8'));
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const lines = (...s) => s.join('\n');
const caller = new Wallet('0x' + '11'.repeat(32));
const callee = new Wallet('0x' + '22'.repeat(32));
const low = w => w.address.toLowerCase();
const callId = 'a1'.repeat(16), sessionId = 'b2'.repeat(16);
const createdAt = 1796256000000, expiresAt = createdAt + 900000;
const bytes32 = n => Buffer.alloc(32, n).toString('base64');
const roles = ['cv', 'cV', 'ev', 'eV'];
const keys = new Map();
for (const f of fixture.keys) {
  const publicKey = await openpgp.readKey({ armoredKey: f.publicKey });
  const privateKey = await openpgp.readPrivateKey({ armoredKey: f.privateKey });
  const plaintext = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: f.armor }), decryptionKeys: privateKey, format: 'utf8' });
  if (plaintext.data !== f.plaintext) throw new Error(`PGP fixture failed: ${f.role}`);
  keys.set(f.role, { ...f, fingerprint: publicKey.getFingerprint().toLowerCase() });
}
if (keys.size !== 4 || new Set([...keys.values()].map(x => x.fingerprint)).size !== 4) throw new Error('Four unique test PGP keys required');
const roleWallet = {cv: caller, cV: caller, ev: callee, eV: callee};
const channels = {};
const authVectors = {};
for (const [i, role] of roles.entries()) {
  const owner = roleWallet[role], f = keys.get(role);
  const sid = (i + 1).toString(16).repeat(32);
  const temp = new Wallet('0x' + (i + 3).toString(16).repeat(64)).address.toLowerCase();
  const validUntil = expiresAt;
  const canonical = lines('CoNET voice_pgp_auth_v1', `callId:${callId}`, `sessionId:${sessionId}`, `channel:${role}`, `temp:${temp}`, `tempPgpFpr:${f.fingerprint}`, `from:${low(owner)}`, `validUntil:${validUntil}`);
  const sig = await owner.signMessage(canonical);
  if (verifyMessage(canonical, sig).toLowerCase() !== low(owner)) throw new Error(`Auth signature failed: ${role}`);
  channels[role] = {sid, key:bytes32(i + 1), wk:bytes32(i + 5), temp, tempPgpFpr:f.fingerprint, tempPgpArmor:f.publicKey, auth:{from:low(owner),validUntil,sig}};
  authVectors[role] = {canonical,canonicalUtf8Hex:Buffer.from(canonical).toString('hex'),canonicalSha256:sha(canonical),sig,recovered:verifyMessage(canonical,sig).toLowerCase()};
}
// Test relay labels (fixture values only; no sample node names are defined)
const relayLabel = {cv:'TESTRELAY1', cV:'TESTRELAY2', ev:'TESTRELAY3', eV:'TESTRELAY4'};
const channelLine = (role, withRelay = false) => {const c=channels[role]; return `role:${role} sid:${c.sid} key:${c.key} wk:${c.wk} temp:${c.temp} tempPgpFpr:${c.tempPgpFpr} armorSha256:${sha(c.tempPgpArmor)}${withRelay ? ` relay:${relayLabel[role]}` : ''}`};
const offerChansText = lines(...roles.slice(0,2).map(role => channelLine(role)));
const acceptChansText = lines(...roles.slice(2).map(role => channelLine(role, true)));
const offerText = lines('CoNET voice_call_offer_v4',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(caller)}`,`to:${low(callee)}`,`createdAt:${createdAt}`,`expiresAt:${expiresAt}`,`timestamp:${createdAt}`,'codec:opus',`chansDigest:${sha(offerChansText)}`);
const offer = {type:'voice_call_offer_v1',proto:4,callId,sessionId,from:low(caller),to:low(callee),codec:'opus',createdAt,expiresAt,timestamp:createdAt,cv:channels.cv,cV:channels.cV,sig:await caller.signMessage(offerText)};
const pay = {}, payVectors = {};
for (const role of roles) {
  const temp=channels[role].temp, notAfter=Math.floor(expiresAt/1000);
  const maxBytes=0,maxSeconds=0;
  const canonical=lines('conet.voice.sse.pay.v3',`temp=${temp}`,`notAfter=${notAfter}`,`maxBytes=${maxBytes}`,`maxSeconds=${maxSeconds}`);
  const sig=await callee.signMessage(canonical);
  if (verifyMessage(canonical,sig).toLowerCase() !== low(callee)) throw new Error(`Pay signature failed: ${role}`);
  pay[`${role}_pay`]={role,temp,notAfter,maxBytes,maxSeconds,sig};
  payVectors[role]={canonical,canonicalUtf8Hex:Buffer.from(canonical).toString('hex'),canonicalSha256:sha(canonical),sig,recovered:verifyMessage(canonical,sig).toLowerCase()};
}
const payText=lines(...roles.map(role=>{const p=pay[`${role}_pay`];return `role:${role} temp:${p.temp} notAfter:${p.notAfter} maxBytes:${p.maxBytes} maxSeconds:${p.maxSeconds} sig:${p.sig}`}));
const acceptText=lines('CoNET voice_call_accept_v4',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(callee)}`,`to:${low(caller)}`,`offerSigSha256:${sha(offer.sig)}`,`chansDigest:${sha(acceptChansText)}`,`payDigest:${sha(payText)}`,`createdAt:${createdAt+1000}`,`expiresAt:${expiresAt}`);
const accept={type:'voice_call_accept_v1',proto:4,callId,sessionId,from:low(callee),to:low(caller),createdAt:createdAt+1000,expiresAt,ev:{...channels.ev,relay:relayLabel.ev},eV:{...channels.eV,relay:relayLabel.eV},...pay,sig:await callee.signMessage(acceptText)};
const nativeFixturePath = path.join(root, 'fixtures/native-accept-inner.json');
let nativeAcceptInner = JSON.parse(fs.readFileSync(nativeFixturePath, 'utf8'));
const cvPrivateKey = await openpgp.readPrivateKey({armoredKey:keys.get('cv').privateKey});
let nativeMessage = await openpgp.readMessage({armoredMessage:nativeAcceptInner.armor});
let nativePlaintext = (await openpgp.decrypt({message:nativeMessage,decryptionKeys:cvPrivateKey,format:'utf8'})).data;
if (nativePlaintext !== JSON.stringify(accept)) {
  if (check) throw new Error('Native inner fixture is stale; run node generate.mjs');
  // Re-encrypt only when the plaintext changed; later runs keep the file, so output stays byte-identical.
  const armor = await openpgp.encrypt({message:await openpgp.createMessage({text:JSON.stringify(accept)}),encryptionKeys:await openpgp.readKey({armoredKey:keys.get('cv').publicKey}),format:'armored'});
  nativeAcceptInner = {...nativeAcceptInner, armor};
  fs.writeFileSync(nativeFixturePath, JSON.stringify(nativeAcceptInner, null, 2) + '\n');
  nativeMessage = await openpgp.readMessage({armoredMessage:nativeAcceptInner.armor});
  nativePlaintext = (await openpgp.decrypt({message:nativeMessage,decryptionKeys:cvPrivateKey,format:'utf8'})).data;
}
if (nativePlaintext !== JSON.stringify(accept)) throw new Error('Native inner fixture must decrypt to the complete signed accept');
const recipientIds = nativeMessage.getEncryptionKeyIDs().map(id=>id.toHex());
const matchingRoles=[];
for (const role of ['cv','cV']) {
  const key=await openpgp.readKey({armoredKey:keys.get(role).publicKey});
  const encryptionKey=await key.getEncryptionKey();
  if(recipientIds.includes(encryptionKey.getKeyID().toHex())) matchingRoles.push(role);
}
if(matchingRoles.length!==1 || matchingRoles[0]!=='cv') throw new Error('Native inner recipient must select exactly caller cv');
const frameText=lines('CoNET voice_frame_v2','type:voice_end_v1',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(caller)}`,`at:${createdAt+2000}`,'seq:1');
const frameSig=await caller.signMessage(frameText);
if (verifyMessage(offerText,offer.sig).toLowerCase() !== low(caller) || verifyMessage(acceptText,accept.sig).toLowerCase() !== low(callee) || verifyMessage(frameText,frameSig).toLowerCase() !== low(caller)) throw new Error('Outer signature recovery failed');
const mediaHeader = seq => {
  const b=Buffer.alloc(24);
  b.writeUInt8(2,0); b.writeUInt8(0,1); b.writeUInt8(0,2); b.writeUInt8(0,3);
  b.writeUInt32BE(seq,4); b.writeBigUInt64BE(BigInt(createdAt),8);
  b.writeUInt32BE(7,16); b.writeUInt16BE(0,20); b.writeUInt16BE(1,22);
  return b.toString('hex');
};
const signedAtCases=[];
for (const [id,offset,expect] of [
  ['past-inside-1ms',59999,'accept'],['past-boundary',60000,'accept'],['past-outside-1ms',60001,'discard'],
  ['future-inside-1ms',-4999,'accept'],['future-boundary',-5000,'accept'],['future-outside-1ms',-5001,'discard'],
  ['reconnect-old-frame',60001,'discard']]) {
  const at=createdAt+2000, now=at+offset;
  if ((now-60000<=at && at<=now+5000)!==(expect==='accept'))throw Error('at boundary fixture');
  signedAtCases.push({id,at,now,canonical:frameText,sig:frameSig,recovered:verifyMessage(frameText,frameSig).toLowerCase(),expect});
}
const highText=lines('CoNET voice_frame_v2','type:voice_end_v1',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(caller)}`,`at:${createdAt+2000}`,'seq:999999');
const nextText=lines('CoNET voice_frame_v2','type:voice_end_v1',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(caller)}`,`at:${createdAt+2000}`,'seq:2');
const badHighSig=await callee.signMessage(highText),nextSig=await caller.signMessage(nextText);
if (verifyMessage(highText,badHighSig).toLowerCase()===low(caller)||verifyMessage(nextText,nextSig).toLowerCase()!==low(caller))throw Error('at seq signatures');
const helloRegistry=['identity.provision','signing.local','lifecycle.daemon','inbound.deferAck','inbound.generation.v1','history.v2','call.control','voice.delegated','presence.query','mailbox.command','send.mailboxWrap','history.local.v1','history.page.v1','layout.cache.v1','identity.kpresent.v1','identity.native-keys.v1','wallet.passcode.v1','receipt.delivery.v1','identity.first.status.v1','voiceCallV4','identity.route-register.native.v1','wallet.credential.v1'];
const iosRelease=['identity.provision','signing.local','lifecycle.daemon','inbound.deferAck','inbound.generation.v1','history.v2','call.control','voice.delegated','presence.query','mailbox.command','send.mailboxWrap','history.local.v1','history.page.v1','layout.cache.v1','identity.kpresent.v1','identity.native-keys.v1','receipt.delivery.v1','identity.first.status.v1','voiceCallV4','wallet.credential.v1'], androidRelease=helloRegistry.filter(x=>!['inbound.generation.v1','wallet.passcode.v1','identity.route-register.native.v1'].includes(x));
const makeHelloVectors=()=>({source:'iOS/Android call-v4-sdk BeamioConetChatProtocol source on 2026-12-02',sourceBaseline:{ios:{commit:'76e03b486aab5e7e66c4c28fa331170a24285c27',sha256:'fb8497d7b79cd7296f72b8f95eb6e404ea359ec1218a88762a7d44ea9cb470e2'},android:{commit:'0d93a726c5fc4eb3d16a6e3a97af16fac55a58d1',sha256:'ced7d01481f946e60010b5d432357ed752c314219c3282c568ab0a9d08c58ea1'}},registry:helloRegistry,platforms:{
 ios:{release:iosRelease,qa:[...iosRelease.filter(x=>x!=='wallet.credential.v1'),'identity.route-register.native.v1','wallet.credential.v1'],releaseCount:20,qaCount:21,nativeApp:{platform:'ios',version:'1.5.8',build:'105'}},
 android:{release:androidRelease,qa:[...androidRelease],releaseCount:19,qaCount:19,nativeApp:{platform:'android',version:'1.0.165',build:'184'}}
},samples:{
 iosRelease:{protocolVersion:1,minProtocolVersion:1,sdkVersion:'0.2.3',implementation:'ios',capabilities:iosRelease,nativeApp:{platform:'ios',version:'1.5.8',build:'105'}},
 iosQa:{protocolVersion:1,minProtocolVersion:1,sdkVersion:'0.2.3-qa.1',implementation:'ios',capabilities:[...iosRelease.filter(x=>x!=='wallet.credential.v1'),'identity.route-register.native.v1','wallet.credential.v1'],nativeApp:{platform:'ios',version:'1.5.8',build:'105'}},
 androidRelease:{protocolVersion:1,minProtocolVersion:1,sdkVersion:'0.2.34',implementation:'android',capabilities:androidRelease,nativeApp:{platform:'android',version:'1.0.165',build:'184'}},
 androidQa:{protocolVersion:1,minProtocolVersion:1,sdkVersion:'0.2.34',implementation:'android',capabilities:[...androidRelease],nativeApp:{platform:'android',version:'1.0.165',build:'184'}}
},cases:[
 {id:'ios-release',platform:'ios',capabilities:iosRelease,nativeApp:{platform:'ios',version:'1.5.8',build:'105'},expect:'allow only with proven V4 runtime'},
 {id:'ios-qa',platform:'ios',capabilities:[...iosRelease.filter(x=>x!=='wallet.credential.v1'),'identity.route-register.native.v1','wallet.credential.v1'],nativeApp:{platform:'ios',version:'1.5.8',build:'105'},expect:'allow only with proven V4 runtime'},
 {id:'android-release',platform:'android',capabilities:androidRelease,nativeApp:{platform:'android',version:'1.0.165',build:'184'},expect:'allow only with proven V4 runtime'},
 {id:'android-qa',platform:'android',capabilities:[...androidRelease],nativeApp:{platform:'android',version:'1.0.165',build:'184'},expect:'allow only with proven V4 runtime'},
 {id:'missing-name',capabilities:iosRelease.filter(x=>x!=='voiceCallV4'),nativeApp:{platform:'ios',version:'1.5.8',build:'105'},expect:'old_shell'},
 {id:'wrong-platform',capabilities:androidRelease,nativeApp:{platform:'ios',version:'1.5.8',build:'105'},hostPlatform:'android',expect:'old_shell'},
 {id:'missing-native-app',capabilities:iosRelease,expect:'old_shell'},
 {id:'bad-version',capabilities:iosRelease,nativeApp:{platform:'ios',version:'v1.5.8',build:'105'},expect:'old_shell'},
 {id:'bad-build',capabilities:androidRelease,nativeApp:{platform:'android',version:'1.0.165',build:'10a'},expect:'old_shell'},
 {id:'duplicate-name',capabilities:[...iosRelease,'voiceCallV4'],nativeApp:{platform:'ios',version:'1.5.8',build:'105'},expect:'reject'},
 {id:'browser',environment:'pure browser',expect:'shell gate does not apply'}]});
if (new Set(helloRegistry).size!==helloRegistry.length || iosRelease.length!==20 || androidRelease.length!==19) throw Error('hello registry');
// Relay announcement (CONTRACT-V4 r6, §1–§3)
const relayRe = /^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$/;
const relayCases = [['TESTRELAY1',true],['A',true],['A'.repeat(63),true],['testrelay1',false],['-TESTRELAY',false],['TESTRELAY-',false],['203.0.113.7',false],['TEST_RELAY',false],['A'.repeat(64),false],['',false]];
for (const [value, ok] of relayCases) if (relayRe.test(value) !== ok) throw new Error(`relay regex fixture mismatch: ${value}`);
const readyAt = createdAt + 2000;
const readyText = (w, voiceRelay, videoRelay) => lines('CoNET voice_frame_v2','type:voice_channel_ready_v3',`callId:${callId}`,`sessionId:${sessionId}`,`from:${low(w)}`,`at:${readyAt}`,'seq:1',`voiceRelay:${voiceRelay}`,`videoRelay:${videoRelay}`);
const readyFrame = async (w, voiceRelay, videoRelay) => {
  const text = readyText(w, voiceRelay, videoRelay), sig = await w.signMessage(text);
  if (verifyMessage(text, sig).toLowerCase() !== low(w)) throw new Error('Ready signature failed');
  return {canonical:text, canonicalUtf8Hex:Buffer.from(text).toString('hex'), canonicalSha256:sha(text), sig, recovered:verifyMessage(text, sig).toLowerCase(),
    body:{type:'voice_channel_ready_v3', callId, sessionId, from:low(w), at:readyAt, seq:1, voiceRelay, videoRelay, sig}};
};
const readyCaller = await readyFrame(caller, relayLabel.cv, relayLabel.cV);
const readyCallee = await readyFrame(callee, relayLabel.ev, relayLabel.eV);
const tamperedReadyRecovered = verifyMessage(readyText(caller, 'TESTRELAY9', relayLabel.cV), readyCaller.sig).toLowerCase();
if (tamperedReadyRecovered === low(caller)) throw new Error('Ready relay tamper must break the signature');
const tamperedAcceptText = acceptText.replace(`chansDigest:${sha(acceptChansText)}`, `chansDigest:${sha(acceptChansText.replace('relay:TESTRELAY3', 'relay:TESTRELAY9'))}`);
const tamperedAcceptRecovered = verifyMessage(tamperedAcceptText, accept.sig).toLowerCase();
if (tamperedAcceptRecovered === low(callee)) throw new Error('Accept relay tamper must break the signature');
const relayAnnounce = {
  source:'CONTRACT-V4 r6 §1, §2.2, §2.6, §3; relay labels are test-only fixture values',
  testRelayLabels:relayLabel,
  ready:{caller:readyCaller, callee:readyCallee, expectCaller:'accept when from=caller; verifier checks voiceRelay/videoRelay regex and signature', expectCallee:'accept when from=callee'},
  relayRegex:relayCases.map(([value, ok]) => ({value, expect:ok ? 'accept' : 'reject'})),
  negative:[
   {id:'offer-cv-relay-rejected',mutation:'offer.cv.relay="TESTRELAY1" (and offer.cV.relay)',expect:'reject: offer channel closed set unchanged'},
   {id:'accept-ev-missing-relay',mutation:'delete accept.ev.relay',expect:'reject before callback verified'},
   {id:'accept-eV-missing-relay',mutation:'delete accept.eV.relay',expect:'reject before callback verified'},
   {id:'accept-relay-tamper-signature',mutation:'accept.ev.relay TESTRELAY3 -> TESTRELAY9, digest recomputed, accept.sig kept',recoveredAfterMutation:tamperedAcceptRecovered,expect:'signature fails: recovered != callee'},
   {id:'accept-relay-regex-lowercase',mutation:'accept.ev.relay="testrelay3"',expect:'reject: regex'},
   {id:'ready-relay-tamper-signature',mutation:'ready.voiceRelay TESTRELAY1 -> TESTRELAY9 with sig kept',recoveredAfterMutation:tamperedReadyRecovered,expect:'signature fails: recovered != caller'},
   {id:'ready-missing-voiceRelay',mutation:'delete ready.body.voiceRelay',expect:'reject: closed set'},
   {id:'ready-missing-videoRelay',mutation:'delete ready.body.videoRelay',expect:'reject: closed set'},
   {id:'ready-relay-ip-address',mutation:'ready.voiceRelay="203.0.113.7"',expect:'reject: regex; no IP or public key allowed'},
   {id:'end-with-relay',mutation:'voice_end_v1 body with voiceRelay field',expect:'reject: end closed set has no relay fields'}
  ]
};
const output={
 'wire/relay-announce.json':relayAnnounce,
 'lifecycle/cvc2-bytes.json':makeMediaVectors(channels,createdAt),
 'lifecycle/native-bridge-r4.json':{
  source:'CONTRACT-V4 §7.1–7.3; PWA r4 handoff 66f535b5ee10452946da099f5f0bf0ef50eac156',
  generation:'d4'.repeat(16),
  nativeReady:{event:'voiceV4NativeReady',payload:{eoa:low(callee),ready:true},expect:'fresh current host instance with actual V4 runtime; SDK hello alone insufficient'},
  outgoing:{command:'startSystemCall',payload:{prepareId:'prepare-test',dialId:'dial-test',displayName:'test only',offerCreatedAt:createdAt,dialerProto:4,callId,sessionId,peerAddress:low(callee),offer},expect:'host independently verifies complete signed offer before system call'},
  incoming:{command:'reportIncomingSystemCall',payload:{proto:4,callId,sessionId,peerAddress:low(caller),to:low(callee),offer},expect:'host verifies complete offer before ringing; never V3 fallback'},
  acceptReady:{event:'voiceV4AcceptReady',payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),offerSigSha256:sha(offer.sig),accept},expect:'callee host signs and verifies; PWA revalidates original offer and all four pay before one protected callback'},
  acceptReceived:{command:'voiceV4AcceptReceived',reqId:10,payload:{callId,sessionId,eoa:low(caller),generation:'d4'.repeat(16),offer,accept},ack:{type:'ack',reqId:10,generation:'d4'.repeat(16),ok:true,result:{phase:'verified_accept'}},expect:'caller host rechecks retained original offer and accept/pay before any channel'},
  unlock:{event:'incomingCallUnlockRequest',payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),remainingMs:10000,phase:'load'},shown:{type:'incomingCallUnlockShown',callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16)},reqId:11,ack:{type:'ack',reqId:11,generation:'d4'.repeat(16),ok:true,result:{unlocked:true,eoa:low(callee)}},resume:{command:'voiceV4ResumeAnswer',reqId:12,payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16)},ack:{type:'ack',reqId:12,generation:'d4'.repeat(16),ok:true,result:{phase:'answer_authorized'}},expect:'Shown once; ACK alone never authorizes; resume exact same tuple'}},
  terminal:{event:'voiceV4Terminal',peer:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),cause:'authenticated_peer_end'},local:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),cause:'local_hangup'},loss:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),cause:'connection_lost'},expect:'host sends one terminal after verified peer frame; PWA clears once and never echoes hangup'},
  negative:[
   {id:'outgoing-missing-offer',mutation:'delete outgoing.payload.offer',expect:'reject before chat offer or microphone'},
   {id:'incoming-proto-downgrade',mutation:'incoming.payload.proto=3 while signed offer.proto=4',expect:'reject before ringing'},
   {id:'crossed-offer-account',mutation:'outgoing.payload.peerAddress=offer.from',expect:'reject'},
   {id:'accept-missing-pay',mutation:'delete acceptReady.payload.accept.eV_pay',expect:'no callback, no listen'},
   {id:'accept-pay-wrong-signer',mutation:'replace acceptReady.payload.accept.cv_pay.sig with caller signature',expect:'no callback, no listen'},
   {id:'accept-other-offer',mutation:'replace acceptReceived.payload.offer.sig with another signed offer',expect:'negative ACK; no verified_accept'},
   {id:'unlock-reload-old-generation',mutation:'after WebView reload send old unlock reqId=11 and generation',expect:'ignore old ACK/Shown; no authorize'},
   {id:'unlock-cross-account',mutation:'unlock ACK result.eoa=caller instead of callee',expect:'ignore; no authorize'},
   {id:'unlock-old-ack-same-reqid',mutation:'after reload reuse reqId=11 but old ACK has previous generation',expect:'ignore old ACK; no authorize'},
   {id:'unlock-expired',mutation:'remainingMs=0 before Shown or ACK',expect:'no Shown or authorize'},
   {id:'resume-without-ack',mutation:'send resume before matching successful unlock ACK',expect:'negative ACK; no authorize'},
   {id:'forged-peer-end',mutation:'CVC2 end with invalid peer EIP-191 signature',expect:'no terminal event; remain active'},
   {id:'duplicate-peer-end',mutation:'valid end twice on audio and video receive sid',expect:'one terminal; no echo'},
   {id:'old-generation-terminal',mutation:'terminal event after generation rotated',expect:'ignore old event; current call remains'},
   {id:'single-direction-silence',mutation:'no peer frame for 25s but local uplink accepted',expect:'no connection_lost'},
   {id:'hello-without-native-ready',mutation:'voiceCallV4 in hello but no voiceV4NativeReady',expect:'fail closed before chat offer or answered state'}
  ]
 },
 'lifecycle/native-bridge-r5.json':{
  source:'CONTRACT-V4 §7.1–7.3 r5; PWA native-bridge handoff (r6); test-only signed wire and encrypted inner fixture',
  generation:'e5'.repeat(16),
  transports:{android:{global:'BeamioShell',request:'postMessage(JSON.stringify({action,reqId,args}))',ack:'BeamioShell.onmessage',event:'cashtreesandroid',nestedEvent:'chatModuleEvent'},ios:{global:'CashTreesIOS',request:'CashTreesIOS.<action>({...args,reqId})',ack:'cashtreesios type=ack',event:'cashtreesios'},missingMethod:'not_supported; keep V4 closed; do not install partial BeamioShell on iOS'},
  caller:{command:'voiceV4CreateOffer',reqId:21,payload:{to:low(callee),eoa:low(caller)},ack:{type:'ack',reqId:21,generation:'e5'.repeat(16),ok:true,result:{offer}},expect:'host owns cv/cV and complete signed offer; PWA independently verifies and binds before chat send'},
  decrypt:{outerSigner:low(callee),command:'voiceV4DecryptInner',reqId:22,payload:{callId,sessionId,eoa:low(caller),generation:'e5'.repeat(16),armor:nativeAcceptInner.armor},selectedSid:channels.cv.sid,recipientKeyId:recipientIds[0],ack:{type:'ack',reqId:22,generation:'e5'.repeat(16),ok:true,result:{plaintext:nativePlaintext}},next:{command:'voiceV4AcceptReceived',reqId:23,payload:{callId,sessionId,eoa:low(caller),generation:'e5'.repeat(16),offer,accept},ack:{type:'ack',reqId:23,generation:'e5'.repeat(16),ok:true,result:{phase:'verified_accept'}}},expect:'outer signature first; exact recipient key ID selects cv; PWA then host independently verify accept/pay'},
  coldAnswer:{source:'host retained verified offer and OS answer intent; replay after current WebView bridge ready',direct:{event:'incomingCallUnlockRequest',payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),remainingMs:10000,phase:'load'}},androidNested:{action:'chatModuleEvent',event:{action:'incomingCallUnlockRequest',callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16),remainingMs:10000,phase:'load'}},shown:{command:'incomingCallUnlockShown',reqId:24,payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16)}},unlockAck:{type:'ack',reqId:25,generation:'d4'.repeat(16),ok:true,result:{unlocked:true,eoa:low(callee)}},resume:{command:'voiceV4ResumeAnswer',reqId:26,payload:{callId,sessionId,eoa:low(callee),generation:'d4'.repeat(16)},ack:{type:'ack',reqId:26,generation:'d4'.repeat(16),ok:true,result:{phase:'answer_authorized'}}},expect:'Shown only for operable load; resume after unlock; AcceptReady only after authorize and signed accept/pay'},
  negative:[
   {id:'create-no-native-signer',mutation:'host SDK cannot sign complete offer',expect:'error; forget this call sid; no offer sent'},
   {id:'create-ack-no-generation',mutation:'delete caller.ack.generation',expect:'no offer sent'},
   {id:'create-ack-wrong-account',mutation:'caller.ack.result.offer.from=callee',expect:'no offer sent'},
   {id:'decrypt-outer-signer',mutation:'decrypt.outerSigner=caller',expect:'do not call host decrypt'},
   {id:'decrypt-wrong-recipient',mutation:'encrypt armor to unrelated key ID',expect:'negative ACK; no plaintext'},
   {id:'decrypt-ambiguous-recipient',mutation:'armor names both cv and cV recipient key IDs',expect:'negative ACK; no plaintext'},
   {id:'decrypt-stale-generation',mutation:'decrypt.payload.generation=old WebView generation',expect:'negative ACK; no accept handoff'},
   {id:'decrypt-bad-armor',mutation:'decrypt.payload.armor=malformed PGP',expect:'negative ACK; no plaintext'},
   {id:'decrypt-ack-mismatched-generation',mutation:'decrypt.ack.generation=old generation',expect:'ignore ACK; no accept handoff'},
   {id:'resume-before-unlock',mutation:'send coldAnswer.resume before matching unlock ACK',expect:'negative ACK; no AcceptReady'},
   {id:'resume-stale-intent',mutation:'cancel OS answer intent before resume',expect:'negative ACK; no AcceptReady'},
   {id:'cold-event-no-source',mutation:'push or URL alone supplies incomingCallUnlockRequest',expect:'reject; no Shown or authorize'},
   {id:'bridge-ios-partial-shell',mutation:'install BeamioShell with only V4 methods on iOS',expect:'reject bridge setup; do not reroute existing commands'}
  ]
 },
 'crypto/at-window.json':{source:'r2 now-60000 <= at <= now+5000 inclusive',cases:[...signedAtCases,{id:'duplicate',at:createdAt+2000,now:createdAt+2001,canonical:frameText,sig:frameSig,deliveries:2,expect:'first accept, second discard'},{id:'invalid-high-seq',at:createdAt+2000,now:createdAt+2001,high:{seq:999999,canonical:highText,sig:badHighSig,recovered:verifyMessage(highText,badHighSig).toLowerCase()},next:{seq:2,canonical:nextText,sig:nextSig,recovered:verifyMessage(nextText,nextSig).toLowerCase()},expect:'discard high, accept valid seq 2'}]},
 'lifecycle/route-unlock.json':{source:'r3 contract §3 and §5',unlockPhase:['load','input'],cases:[
  {id:'first-ready-caller',listen:['cv','cV'],sendTo:['ev','eV'],waitForPeerReadyBeforeSend:false,probe:'eligible relays until explicit ok:true',expect:'callee SSE receives ready on ev/eV'},
  {id:'first-ready-callee',listen:['ev','eV'],sendTo:['cv','cV'],waitForPeerReadyBeforeSend:false,probe:'eligible relays until explicit ok:true',expect:'caller SSE receives ready on cv/cV'},
  {id:'migration',sameSid:true,steps:['old route fails','receiver relistens same sid on new relay','sender refreshes candidates and probes with new nonce','explicit ok:true replaces route'],expect:'no mailbox fallback'},
  {id:'cold-unlock',steps:['verify offer','system answer intent','host wait item and incomingCallBind','incomingCallUnlockRequest','same bound account/call/session/generation input becomes operable','send incomingCallUnlockShown once','PWA unlock','matching ack success','PWA resumes same intent','authorize','Prepare and signed accept','four ready','active'],event:{callId,eoa:low(callee),remainingMs:10000,phase:'load'},shown:{type:'incomingCallUnlockShown',callId},ack:{type:'ack',reqId:7,ok:true,result:{unlocked:true,eoa:low(callee)}},expect:'single shown and single accept; shown alone does not authorize'},
  {id:'input-already-shown',event:{callId,eoa:low(callee),remainingMs:10000,phase:'input'},expect:'no second incomingCallUnlockShown; wait for matching unlock ACK and resumed intent'},
  {id:'load-not-operable',event:{callId,eoa:low(callee),remainingMs:10000,phase:'load'},fault:'input control not operable or bound request changed',expect:'no incomingCallUnlockShown; no authorize'},
  {id:'invalid-awaiting-unlock',event:{callId,eoa:low(callee),remainingMs:10000,phase:'awaiting_unlock'},expect:'reject unknown external phase; no shown or authorize'},
  {id:'expired-unlock',event:{callId,eoa:low(callee),remainingMs:0,phase:'load'},expect:'expired; no shown, wait extension or authorize'},
  {id:'prepare-ack',ack:{type:'ack',reqId:8,ok:true,result:{channel:channels.ev}},expect:'reqId maps to bound call; no callId in ACK'},
  {id:'forget-ack',ack:{type:'ack',reqId:9,ok:true,result:{}},expect:'idempotent'},
  {id:'unlock-failure',ack:{type:'ack',reqId:7,ok:false,error:'needs_unlock'},expect:'no signing or uplink'},
  {id:'late-ack',steps:['cancel or account switch','old unlock success ACK'],expect:'no resume; forget own sid'},
  {id:'setup-timeout',deadlineMs:60000,expect:'local end; no active 25s timer'}]},
 'wire/offer-accept.json':{source:'§108, §128–130, §140–145, §157, §173',offer,accept,negative:[
  {id:'offer-missing-proto',mutation:'delete offer.proto',expect:'silent_reject'},
  {id:'offer-proto-3',mutation:'offer.proto=3',expect:'silent_reject'},
  {id:'offer-old-caller-field',mutation:'offer.callerPgp="legacy"',expect:'silent_reject'},
  {id:'offer-tk',mutation:'offer.cv.tk="legacy"',expect:'silent_reject'},
  {id:'offer-wrong-type',mutation:'offer.type="voice_call_offer_v4"',expect:'silent_reject'},
  {id:'offer-bad-key-encoding',mutation:'offer.cv.key=hex(32 bytes)',expect:'silent_reject'},
  {id:'offer-bad-key-type',mutation:'offer.cv.key=42',expect:'silent_reject'},
  {id:'offer-bad-fpr',mutation:'offer.cv.tempPgpFpr=40 zeroes',expect:'silent_reject'},
  {id:'offer-auth-extra',mutation:'offer.cv.auth.tempPgpFpr=offer.cv.tempPgpFpr',expect:'silent_reject'},
  {id:'offer-stale',mutation:'now=offer.expiresAt+1',expect:'silent_reject'},
  {id:'offer-future',mutation:'now=offer.createdAt-300001',expect:'silent_reject'},
  {id:'offer-replay',mutation:'deliver same signed offer twice',expect:'single_ring'},
  {id:'accept-wrong-offer',mutation:'replace retained offer.sig with another signature',expect:'silent_reject'},
  {id:'accept-pay-wrong-payer',mutation:'resign accept.cv_pay with caller account',expect:'silent_reject'},
  {id:'accept-pay-seconds-ms',mutation:'accept.cv_pay.notAfter=expiresAt',expect:'silent_reject'},
  {id:'accept-unknown-payer',mutation:'accept.cv_pay.payer=accept.from',expect:'silent_reject'},
  {id:'envelope-signer-mismatch',mutation:'outer signed envelope from callee but offer.from is caller',expect:'silent_reject'},
  {id:'control-proto-absent',mutation:'delete ringing.proto',expect:'silent_reject'},
  {id:'control-proto-3',mutation:'reject.proto=3',expect:'silent_reject'},
  {id:'reject-reason-invalid',mutation:'reject.reason="other"',expect:'silent_reject'},
  {id:'oversize',mutation:'serialized UTF-8 bytes=16385',expect:'silent_reject'}]},
 'crypto/canonical.json':{source:'§79.3, §96.1, §108.3–108.7',testOnlyAccounts:{caller:low(caller),callee:low(callee)},auth:authVectors,pay:payVectors,offer:{canonical:offerText,canonicalUtf8Hex:Buffer.from(offerText).toString('hex'),canonicalSha256:sha(offerText),sig:offer.sig,recovered:verifyMessage(offerText,offer.sig).toLowerCase(),chansText:offerChansText,chansDigest:sha(offerChansText)},accept:{canonical:acceptText,canonicalUtf8Hex:Buffer.from(acceptText).toString('hex'),canonicalSha256:sha(acceptText),sig:accept.sig,recovered:verifyMessage(acceptText,accept.sig).toLowerCase(),offerSigSha256:sha(offer.sig),chansText:acceptChansText,chansDigest:sha(acceptChansText),payText,payDigest:sha(payText)},endFrame:{canonical:frameText,canonicalUtf8Hex:Buffer.from(frameText).toString('hex'),canonicalSha256:sha(frameText),sig:frameSig,recovered:verifyMessage(frameText,frameSig).toLowerCase()}},
 'crypto/negative.json':{source:'§79.3–79.5, §96.1, §108.7',cases:[
  {id:'auth-channel-swap',mutation:'use cv.auth at cV',expect:'reject'},
  {id:'auth-wrong-from',mutation:'set cv.auth.from to callee without resigning',expect:'reject'},
  {id:'auth-expired',mutation:'now=cv.auth.validUntil+1',expect:'reject'},
  {id:'auth-after-offer',mutation:'cv.auth.validUntil=offer.expiresAt+1',expect:'reject'},
  {id:'armor-tamper',mutation:'replace cv.tempPgpArmor with cV.tempPgpArmor',expect:'reject'},
  {id:'offer-key-tamper',mutation:'replace offer.cv.key with offer.cV.key',expect:'reject'},
  {id:'offer-to-tamper',mutation:'replace offer.to with caller address',expect:'reject'},
  {id:'accept-pay-tamper',mutation:'replace accept.cv_pay.maxBytes with 1',expect:'reject'},
  {id:'frame-replay',mutation:'deliver same authenticated seq=1 twice',expect:'second_discard'},
  {id:'frame-old-seq',mutation:'after accepted seq=2 deliver seq=1',expect:'discard'},
  {id:'frame-wrong-peer',mutation:'sign frame with callee while from remains caller',expect:'discard'},
  {id:'frame-wrong-session',mutation:'replace signed frame.sessionId with another call session',expect:'discard'},
  {id:'frame-wrong-direction',mutation:'replay signed control on opposite channel direction',expect:'discard'},
  {id:'frame-invalid-high-seq',mutation:'submit seq=999999 with invalid sig before valid seq=2',expect:'discard high seq; valid seq=2 remains acceptable'},
  {id:'at-past-inside-1ms',now:createdAt+2000+59999,at:createdAt+2000,expect:'accept'},
  {id:'at-past-boundary',now:createdAt+2000+60000,at:createdAt+2000,expect:'accept'},
  {id:'at-past-minus-1ms',now:createdAt+2000+60001,at:createdAt+2000,expect:'discard'},
  {id:'at-future-inside-1ms',now:createdAt+2000-4999,at:createdAt+2000,expect:'accept'},
  {id:'at-future-boundary',now:createdAt+2000-5000,at:createdAt+2000,expect:'accept'},
  {id:'at-future-plus-1ms',now:createdAt+2000-5001,at:createdAt+2000,expect:'discard'},
  {id:'reconnect-old-frame',now:createdAt+2000+60001,at:createdAt+2000,expect:'discard'},
  {id:'invalid-high-seq-does-not-advance',seq:999999,signature:'invalid',nextValidSeq:2,expect:'discard high; accept valid 2'}]},
 'ephemeral/pgp-cross-language.json':{source:'§94, §107.4, §119, §132',warning:fixture.warning,cases:fixture.keys.map(f=>({role:f.role,fingerprint:keys.get(f.role).fingerprint,publicKey:f.publicKey,privateKey:f.privateKey,armor:f.armor,plaintext:f.plaintext,expect:'decrypt_ok'})),negative:[{id:'wrong-sid-key',mutation:'decrypt cv armor using cV key',expect:'decrypt_failed'},{id:'bad-armor',mutation:'truncate encrypted armor',expect:'decrypt_failed'},{id:'forgotten',mutation:'forget cv then TempSig/DecryptInner',expect:'unknown_sid'}]},
 'ephemeral/api.json':{source:'§83, §119, §123, §132',cases:[
  {id:'prepare-caller',op:'Prepare',input:{role:'caller',sid:channels.cv.sid,needPgp:true},expect:'ok, channel, unique temp and PGP'},
  {id:'prepare-callee',op:'Prepare',input:{role:'callee',sid:channels.ev.sid,needPgp:true},expect:'ok, channel, unique temp and PGP'},
  {id:'duplicate-prepare',op:'Prepare',input:{role:'caller',sid:channels.cv.sid,needPgp:true},expect:'bad_request; original key retained'},
  {id:'concurrent-prepare-same-sid',op:'Prepare',input:{role:'caller',sid:channels.cv.sid,needPgp:true},expect:'exactly one ok, one bad_request; no key replacement'},
  {id:'forget-twice',op:'Forget',input:{sid:channels.cv.sid},expect:'ok both calls'},
  {id:'temp-sig-after-forget',op:'TempSig',input:{sid:channels.cv.sid,text:'test'},expect:'unknown_sid'},
  {id:'decrypt-after-forget',op:'DecryptInner',input:{sid:channels.cv.sid,armor:'test'},expect:'unknown_sid'},
  {id:'need-pgp-failed',op:'Prepare',input:{role:'caller',sid:channels.cV.sid,needPgp:true},fault:'PGP unavailable',expect:'keygen_failed; no partial entry'},
  {id:'late-result',op:'Prepare',input:{role:'caller',sid:channels.cV.sid,needPgp:true},fault:'response after 10s timeout and one retry',expect:'late key forgotten; no call resurrected'},
  {id:'restart',op:'TempSig',input:{sid:channels.ev.sid,text:'test'},fault:'process restarted',expect:'unknown_sid'},
  {id:'account-switch',op:'DecryptInner',input:{sid:channels.ev.sid,armor:'test'},fault:'account switched',expect:'unknown_sid'}]},
 'hello/capability.json':makeHelloVectors(),
 'lifecycle/cvc2-header.json':{source:'voice rule §2.3; §126 and §129.2 behavioral rules; r3 64-position receive window',scope:'Existing 24-byte decrypted CVC2 media header only. §126 proposed extra leading 4 bytes is unresolved; this vector does not assert a second field.',layout:'ver u8, kind u8, role u8, flags u8, seq u32 BE, captureMs u64 BE, frameId u32 BE, fragIdx u16 BE, fragCnt u16 BE',replayWindow:{positions:64,per:'receive channel and sending direction',inclusive:'H-63 <= seq <= H',cases:[
  {id:'inside-minus-one',accepted:[0,163],candidate:101,distance:62,expect:'accept unseen; H remains 163'},
  {id:'inside-edge',accepted:[0,163],candidate:100,distance:63,expect:'accept unseen; H remains 163'},
  {id:'outside-plus-one',accepted:[0,163],candidate:99,distance:64,expect:'discard; H remains 163'},
  {id:'outside-next',accepted:[0,163],candidate:98,distance:65,expect:'discard; H remains 163'},
  {id:'duplicate-edge',accepted:[0,163,100],candidate:100,distance:63,expect:'discard duplicate'},
  {id:'advance-evicts-edge',accepted:[0,163,100,164],candidate:100,distance:64,expect:'discard evicted old seq'},
  {id:'near-wrap-last-valid',accepted:[0,4294967293],candidate:4294967294,expect:'accept; H becomes 4294967294; sender ends before next'},
  {id:'near-wrap-forbidden',accepted:[0,4294967294],candidate:4294967295,expect:'discard reserved seq; H remains 4294967294'},
  {id:'near-wrap-old-zero',accepted:[0,4294967294],candidate:0,expect:'discard old seq; no modular wrap'},
  {id:'invalid-high-no-advance',accepted:[0,163],candidate:300,fault:'authentication or control body invalid',thenCandidate:100,expect:'discard invalid high without advancing H; accept unseen 100'}]},cases:[
  {seq:0,headerHex:mediaHeader(0),expect:'first media frame accepted'},
  {seq:2,headerHex:mediaHeader(2),expect:'out-of-order nonduplicate accepted'},
  {seq:2,headerHex:mediaHeader(2),expect:'duplicate discarded'},
  {seq:1,headerHex:mediaHeader(1),expect:'late nonduplicate accepted within fixed buffer window'},
  {seq:4294967295,headerHex:mediaHeader(4294967295),expect:'reject: sender must end before this seq'}]},
 'lifecycle/state.json':{source:'§40–43, §79, §103–107, §110, §116, §126, voice rule §7, owner 2026-12-02',cases:[
  {id:'offer-to-ringing',steps:['verify signed offer','check expiry and replay key','record durable replay key','ring once'],expect:'ringing'},
  {id:'no-offer-lockscreen',steps:['answer tapped','wait at most 10s for verified offer','none arrives'],expect:'local end; no false connected'},
  {id:'answer-locked',steps:['verify offer','answer tapped while uiUnlocked=false','host wait item + incomingCallBind','PWA unlock','success ACK','resume answer intent','authorize','Prepare and sign accept','four ready'],expect:'no premature uplink'},
  {id:'callback-before-channels',steps:['verified offer','callee signs accept and pay','send callback via chat route','caller verifies','each side listens on own two channels','each side proactively probes peer receive sid and sends first ready','four ready verified'],expect:'connected after channel readiness'},
  {id:'authenticated-hangup',steps:['active','receive CVC2 control voice_end_v1','verify EIP-191 peer, call/session, seq, at','end local and remote system call','forget owned keys'],expect:'immediate peer end'},
  {id:'preconnect-end-after-active',steps:['active','receive valid old chat route voice_end_v1 for same call'],expect:'ignore as stale preconnect control; remain active'},
  {id:'multi-channel-duplicate-end',steps:['active','caller sends to ev and optionally eV','callee receives valid end on ev','receive same intent on eV'],expect:'end and cleanup exactly once'},
  {id:'unauthenticated-hangup',steps:['active','receive bad sig or wrong peer/seq/at control'],expect:'silent discard; remain active'},
  {id:'connection-loss',steps:['active','8s without peer frames: reconnect same session via new random entry','1/2/4/8s backoff','25s no peer frame and no accepted local uplink'],expect:'end connection_lost and forget'},
  {id:'late-hangup',steps:['local ended and keys forgotten','old authenticated hangup arrives'],expect:'no resurrection; no duplicate echo'},
  {id:'reject',steps:['ringing','decline','send authenticated preconnect reject if verified temp key','end CallKit/Telecom','forget own keys'],expect:'no live RINGING'},
  {id:'cancel-before-accept',steps:['offer sent','callee temp PGP unavailable','caller cancels locally','forget own sid'],expect:'no unprotected end sent'},
  {id:'setup-timeout',steps:['offer sent','60s elapsed before accept or ready','end locally','late accept arrives'],expect:'no resurrection; active 25s rule not used'},
  {id:'process-restart',steps:['active','process restart'],expect:'no private key recovery; stale call cannot reconnect'}],mediaSeq:[
  {seq:0,expect:'accept first media frame'},
  {seq:2,expect:'accept out of order after 0; no retransmission request for 1'},
  {seq:2,expect:'discard duplicate'},
  {seq:1,expect:'accept late nonduplicate within fixed buffer window'},
  {seq:4294967295,expect:'sender ends before this seq; no wraparound'}],controlSeq:[
  {seq:1,expect:'accept first authenticated control'},
  {seq:1,expect:'discard duplicate'},
  {seq:2,expect:'accept'},
  {seq:1,expect:'discard rollback'}]}
};
for (const [name,value] of Object.entries(output)) {
  const target=path.join(root,'vectors',name), body=JSON.stringify(value,null,2)+'\n';
  if(check){if(!fs.existsSync(target)||fs.readFileSync(target,'utf8')!==body)throw new Error(`Mismatch ${name}`);}
  else {fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,body);}
}
const entries=Object.keys(output).sort().map(name=>`${sha(fs.readFileSync(path.join(root,'vectors',name)))}  vectors/${name}`);
entries.push(`${sha(fs.readFileSync(path.join(root,'fixtures/test-only-pgp.json')))}  fixtures/test-only-pgp.json`);
entries.push(`${sha(fs.readFileSync(path.join(root,'fixtures/native-accept-inner.json')))}  fixtures/native-accept-inner.json`);
entries.push(`${sha(fs.readFileSync(path.join(root,'generate.mjs')))}  generate.mjs`);
entries.push(`${sha(fs.readFileSync(path.join(root,'media-vectors.mjs')))}  media-vectors.mjs`);
if (fs.existsSync(path.join(root,'vectors/relay/si-interop-result.json'))) entries.push(`${sha(fs.readFileSync(path.join(root,'vectors/relay/si-interop-result.json')))}  vectors/relay/si-interop-result.json`);
if (fs.existsSync(path.join(root,'si-interop.cjs'))) entries.push(`${sha(fs.readFileSync(path.join(root,'si-interop.cjs')))}  si-interop.cjs`);
entries.push(`${sha(fs.readFileSync(path.join(root,'CONTRACT-V4.md')))}  CONTRACT-V4.md`);
const sums=entries.join('\n')+'\n', sumsPath=path.join(root,'SHA256SUMS');
if(check){if(fs.readFileSync(sumsPath,'utf8')!==sums)throw new Error('SHA256SUMS mismatch');}
else fs.writeFileSync(sumsPath,sums);
console.log(`${check?'verified':'generated'} ${Object.keys(output).length} vectors; SHA256SUMS ${sha(sums)}`);
