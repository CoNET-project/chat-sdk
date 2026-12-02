// Deterministic disposable media fixtures. This module is run by generate.mjs.
import crypto from 'node:crypto';
const magic = Buffer.from('CVC2');
const hmac = (key, l, b) => crypto.createHmac('sha256', key).update(l).update(b).digest().subarray(0, 16);
const header = (kind, role, seq, time, frameId=7) => {
  const x=Buffer.alloc(24); x[0]=2; x[1]=kind; x[2]=role;
  x.writeUInt32BE(seq,4); x.writeBigUInt64BE(BigInt(time),8);
  x.writeUInt32BE(frameId,16); x.writeUInt16BE(1,22); return x;
};
export function makeMediaVectors(channels, createdAt) {
  let nonceId=0;
  const make=(id, channel, role, kind, seq, payload) => {
    const c=channels[channel], l=Buffer.from(c.sid,'hex'), key=Buffer.from(c.key,'base64'), wk=Buffer.from(c.wk,'base64');
    const nonce=Buffer.alloc(12); nonce.writeUInt32BE(++nonceId,8);
    const h=header(kind,role,seq,createdAt);
    const len=Buffer.alloc(4); len.writeUInt32BE(payload.length);
    const zeroCount=(256-((12+24+4+payload.length+16)%256))%256;
    const plain=Buffer.concat([h,len,payload,Buffer.alloc(zeroCount)]);
    const aad=Buffer.concat([magic,l]);
    const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce); cipher.setAAD(aad);
    const encrypted=Buffer.concat([cipher.update(plain),cipher.final()]);
    const b=Buffer.concat([nonce,encrypted,cipher.getAuthTag()]);
    const mac=hmac(wk,l,b), literal=Buffer.concat([magic,l,mac,b]);
    const decipher=crypto.createDecipheriv('aes-256-gcm',key,nonce); decipher.setAAD(aad); decipher.setAuthTag(b.subarray(b.length-16));
    if (!Buffer.concat([decipher.update(encrypted),decipher.final()]).equals(plain)) throw Error('AES roundtrip');
    if (b.length>8960 || b.length%256 || literal.length!==b.length+36) throw Error('size');
    return {id,channel,direction:role===0?'caller-to-callee':'callee-to-caller',kind,seq,locatorHex:l.toString('hex'),aadHex:aad.toString('hex'),nonceHex:nonce.toString('hex'),headerHex:h.toString('hex'),payloadLenHex:len.toString('hex'),payloadHex:payload.toString('hex'),zeroPadBytes:zeroCount,plaintextHex:plain.toString('hex'),ciphertextHex:encrypted.toString('hex'),tagHex:b.subarray(b.length-16).toString('hex'),macHex:mac.toString('hex'),blobHex:b.toString('hex'),literalHex:literal.toString('hex'),blobBytes:b.length,literalBytes:literal.length,expect:'accept'};
  };
  const cases=[
    make('caller-audio-to-ev','ev',0,0,0,Buffer.from([0,1,0])),
    make('caller-video-to-eV','eV',0,1,0,Buffer.from([2,0])),
    make('callee-audio-to-cv','cv',1,0,0,Buffer.from([3,0,0])),
    make('callee-video-to-cV','cV',1,1,0,Buffer.from([4,0])),
    make('bucket-256','ev',0,0,1,Buffer.alloc(200,0x51)),
    make('bucket-512','ev',0,0,2,Buffer.alloc(201,0x52)),
    make('maximum-8960','ev',0,0,3,Buffer.alloc(8904,0x53)),
  ];
  if(new Set(cases.map(x=>x.channel+':'+x.nonceHex)).size!==cases.length)throw Error('nonce reuse');
  const first=Buffer.from(cases[0].literalHex,'hex');
  const mutate=(id, source, offset, value, expect) => {const x=Buffer.from(source.literalHex,'hex');x[offset]=value;return {id,from:source.id,literalHex:x.toString('hex'),expect};};
  const malformed=[
    {id:'too-short',literalHex:first.subarray(0,36).toString('hex'),expect:'reject_length'},
    {id:'non-multiple-blob',literalHex:first.subarray(0,-1).toString('hex'),expect:'reject_length'},
    mutate('wrong-sid',cases[0],4,0xff,'reject_locator'),
    mutate('mac-tamper',cases[0],20,first[20]^1,'reject_mac'),
    mutate('ciphertext-tamper',cases[0],48,first[48]^1,'reject_mac'),
    mutate('tag-tamper',cases[0],first.length-1,first.at(-1)^1,'reject_mac'),
  ];
  const semantic=(id, f, expect) => {
    const p=Buffer.from(cases[0].plaintextHex,'hex'); f(p);
    const c=channels.ev, l=Buffer.from(c.sid,'hex'), key=Buffer.from(c.key,'base64'), wk=Buffer.from(c.wk,'base64');
    const nonce=Buffer.alloc(12);nonce.writeUInt32BE(++nonceId,8);
    const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);cipher.setAAD(Buffer.concat([magic,l]));
    const encrypted=Buffer.concat([cipher.update(p),cipher.final()]);
    const b=Buffer.concat([nonce,encrypted,cipher.getAuthTag()]);
    return {id,from:cases[0].id,plaintextHex:p.toString('hex'),literalHex:Buffer.concat([magic,l,hmac(wk,l,b),b]).toString('hex'),expect};
  };
  malformed.push(
    semantic('payload-length-too-large',p=>p.writeUInt32BE(229,24),'reject_payload_length'),
    semantic('nonzero-padding',p=>{p[p.length-1]=1},'reject_padding'),
    semantic('unknown-kind',p=>{p[1]=3},'reject_kind'),
    semantic('unknown-flags',p=>{p[3]=1},'reject_flags'),
    semantic('bad-fragment-count',p=>p.writeUInt16BE(2,22),'reject_fragment'),
    {id:'over-max',literalHex:Buffer.alloc(9252).toString('hex'),blobBytes:9216,literalBytes:9252,expect:'reject_length'},
  );
  const badGcm=Buffer.from(cases[0].literalHex,'hex');
  badGcm[badGcm.length-1]^=1;
  hmac(Buffer.from(channels.ev.wk,'base64'),Buffer.from(channels.ev.sid,'hex'),badGcm.subarray(36)).copy(badGcm,20);
  malformed.push({id:'gcm-tag-tamper-with-valid-mac',from:cases[0].id,literalHex:badGcm.toString('hex'),expect:'reject_gcm'});
  const decode=(hex, channel='ev')=>{
    const x=Buffer.from(hex,'hex'), c=channels[channel], l=Buffer.from(c.sid,'hex');
    if(x.length<292 || x.length>8996 || (x.length-36)%256) return 'reject_length';
    if(!x.subarray(0,4).equals(magic) || !x.subarray(4,20).equals(l)) return 'reject_locator';
    const b=x.subarray(36), wk=Buffer.from(c.wk,'base64'), mac=hmac(wk,l,b);
    if(!crypto.timingSafeEqual(x.subarray(20,36),mac))return 'reject_mac';
    const decipher=crypto.createDecipheriv('aes-256-gcm',Buffer.from(c.key,'base64'),b.subarray(0,12));
    decipher.setAAD(Buffer.concat([magic,l]));decipher.setAuthTag(b.subarray(-16));
    let plain;try{plain=Buffer.concat([decipher.update(b.subarray(12,-16)),decipher.final()]);}catch{return 'reject_gcm'}
    if(plain.length<28)return 'reject_length';
    if(plain[0]!==2 || plain[1]>2 || plain[2]>1)return 'reject_kind';
    if(plain[3]!==0)return 'reject_flags';
    if(plain.readUInt16BE(20)!==0||plain.readUInt16BE(22)!==1)return 'reject_fragment';
    const length=plain.readUInt32BE(24);
    if(length>8904||28+length>plain.length)return 'reject_payload_length';
    if(plain.subarray(28+length).some(v=>v!==0))return 'reject_padding';
    return 'accept';
  };
  for(const c of cases)if(decode(c.literalHex,c.channel)!=='accept')throw Error('bad positive '+c.id);
  for(const c of malformed)if(decode(c.literalHex)!==c.expect)throw Error('bad negative '+c.id+': '+decode(c.literalHex));
  const sse=`data: ${JSON.stringify({t:'c',d:Buffer.from(cases[0].blobHex,'hex').toString('base64')})}\r\n\r\n`;
  return {source:'Astra §1; original SI voiceForward.ts',format:'CVC2[4]|L[16]|MAC[16]|B; B=nonce[12]|ciphertext|tag[16]; plaintext=header[24]|payloadLen[4]|payload|zeroPad',testOnly:true,endianness:{seqOffset:4,seq2Hex:'00000002',seq2BigEndian:2,seq2LittleEndianMisread:33554432,captureMsOffset:8,captureMsHex:cases[0].headerHex.slice(16,32),payloadLenOffset:24,payloadLen200Hex:'000000c8',payloadLen201Hex:'000000c9'},cases,malformed,sequence:[
    {id:'first-zero',channel:'ev',seq:0,expect:'accept'},
    {id:'out-of-order',channel:'ev',seq:2,expect:'accept within receive window'},
    {id:'duplicate',channel:'ev',seq:2,expect:'discard'},
    {id:'late',channel:'ev',seq:1,expect:'accept if within window'},
    {id:'window-exhausted',channel:'ev',seq:0,after:'outside fixed receive window',expect:'discard'},
    {id:'next-ffffffff',channel:'ev',nextSeq:4294967295,expect:'end before send; no wrap'},
    {id:'nonce-reuse',channel:'ev',nonceHex:cases[0].nonceHex,expect:'sender rejects under same AES key'},
  ],sse:{line:sse,decodedBlobHex:cases[0].blobHex,expect:'base64 d decodes B only; bind L from listen sid'}};
}
