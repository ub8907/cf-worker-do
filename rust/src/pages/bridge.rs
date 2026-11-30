use worker::{Headers, Response, Result};

use crate::core::utils::{b64_url_encode, rand_bytes};

pub fn render_bridge_page(host: &str, seed: &str) -> std::result::Result<(String, String), String> {
    let nonce_bytes = rand_bytes(18)?;
    let nonce = b64_url_encode(&nonce_bytes);
    let origin_json = format!("\"https://{host}\"");
    let seed_json = format!("\"{seed}\"");

    let script = r#"<script nonce="__NONCE__">
(()=>{'use strict'; const origin=__ORIGIN__,seed=__BOOTSTRAP__;
const aNonce=/^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1]??''; history.replaceState(null,'',location.pathname);
let init=false,closed=false,port=null,token='',started=false,delSent=false; let qBytes=0,qItems=0,muxWs=null,muxOpened=false,muxTimer=0;
const pending=[],streams=new Set(),lClosed=new Set(),qMax=33554432,iMax=16384,msgMax=2097152;
const state=st=>port&&!closed&&port.postMessage({t:'status',state:st});
const opts=(method,token,body,keepalive)=>({ method,body,keepalive:!!keepalive,mode:'same-origin',credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer', headers:{...(token&&{Authorization:'Bearer '+token}),...(body&&{'Content-Type':'application/octet-stream'})} });
function checkFrame(v){ if(!(v instanceof ArrayBuffer)||!v.byteLength||v.byteLength>msgMax)throw Error(); const view=new DataView(v);let o=0,splitFrames=0; while(o<v.byteLength){ if(v.byteLength-o<8||splitFrames++>=4096)throw Error(); const type=view.getUint8(o),n=view.getUint32(o+4),end=o+8+n; if(n>1048576||end>v.byteLength||(type===2&&!n))throw Error(); o=end; } return v; }
function split(v){ checkFrame(v);const view=new DataView(v),out=[];let o=0; while(o<v.byteLength){ const end=o+8+view.getUint32(o+4); out.push(o===0&&end===v.byteLength?v:v.slice(o,end));o=end; } return out; }
function sid(v){const b=new Uint8Array(v);return (b[1]<<16)|(b[2]<<8)|b[3];}
function hold(v){ const buffered=muxWs?.bufferedAmount??0; if(qBytes+buffered>qMax-v.byteLength||qItems>=iMax)return false; qBytes+=v.byteLength;qItems++;return true; }
function free(v){qBytes-=v.byteLength;qItems--;}
function fail(r){ if(closed)return;state('failed');port?.postMessage({t:'close'});close(true,r||'fail'); }
function drop(r){ if(delSent||!token)return;delSent=true; const q=r?('?r='+encodeURIComponent(r)):''; fetch(origin+'/api/v1/session'+q,opts('DELETE',token,null,true)).catch(()=>{}); }
function pump(){ if(closed||!muxWs||muxWs.readyState!==WebSocket.OPEN||!pending.length)return; if(muxWs.bufferedAmount>=msgMax){muxTimer ||= setTimeout(()=>{muxTimer=0;pump();},10);return;} try{ while(pending.length&&muxWs.bufferedAmount<msgMax){ const v=pending.shift();muxWs.send(v);free(v); port.postMessage({t:'traffic',up:v.byteLength,down:0}); } if(pending.length){muxTimer ||= setTimeout(()=>{muxTimer=0;pump();},10);} }catch{fail('pump');} }
function push(v){ try{for(const frame of split(v))pushFrame(frame); pump();} catch{fail('push');} }
function openMux(){ if(closed||muxWs||!token)return; const target=origin.replace(/^https:/,'wss:')+'/api/v1/ws'; let wsErr=''; const ws=muxWs=new WebSocket(target,['tpr','oxy-lane-v1.'].join('')+token+'.0');ws.binaryType='arraybuffer'; ws.onopen=()=>{if(closed){ws.close();return;}muxOpened=true;state('connected');pump();}; ws.onmessage=e=>{ if(closed)return; try{ const splitFrames=split(e.data); for(const frame of splitFrames){ const id=sid(frame),type=new Uint8Array(frame)[0]; if(!id)throw Error(); if(type===3){streams.delete(id);lClosed.delete(id);} } port.postMessage({t:'traffic',up:0,down:e.data.byteLength});port.postMessage(e.data,[e.data]);state('connected'); }catch{fail('ws_msg');} }; ws.onerror=()=>{wsErr='ws_err';}; ws.onclose=e=>{if(closed)return;fail(wsErr||(muxOpened?'ws_close_'+(e.code||0):'ws_init_'+(e.code||0)));}; }
function pushFrame(v){ const id=sid(v),type=new Uint8Array(v)[0]; if(!id)throw Error(); if(!streams.has(id)){ if(type===2||type===3||type===4)return; if(type!==1||streams.size>=128)throw Error(); streams.add(id);lClosed.delete(id); } if(lClosed.has(id))return; if(!hold(v))throw Error(); pending.push(v); if(type===3){lClosed.add(id);streams.delete(id);} }
async function create(first){ try{ state('connecting'); const res=await fetch(origin+'/api/v1/session',opts('POST',seed,first)); if(res.status!==200||res.headers.get('X-Carrier-Mode')!=='websocket-lanes')throw Error(); token=res.headers.get('X-Session-Token')??''; if(!token)throw Error(); const welcome=await res.arrayBuffer();checkFrame(welcome); if(closed){drop('closed_early');return;} port.postMessage(welcome,[welcome]);openMux(); }catch{fail('create');} }
function close(notify,r){ if(closed)return;closed=true; if(muxTimer){clearTimeout(muxTimer);muxTimer=0;} pending.length=0;qBytes=qItems=0;streams.clear();lClosed.clear(); try{muxWs?.close();}catch{} muxWs=null; if(notify)drop(r); port?.close(); }
function start(next){ init=true;port=next; port.onmessage=msg=>{ const data=msg.data; if(data instanceof ArrayBuffer){ if(!started){ try{checkFrame(data);}catch{fail('first');return;} started=true;create(data); }else push(data); }else if(data&&data.t==='close')close(true,'client_close'); }; port.start();state('connecting'); }
addEventListener('message',e=>{ if(init||e.source!==parent||e.data===null||typeof e.data!=='object')return; const keys=Object.keys(e.data).sort(); if(keys.length!==2||keys[0]!=='t'||keys[1]!=='v'||e.data.t!==['tpr','oxy-init'].join('')||e.data.v!==1||e.ports.length!==1)return; let src;try{src=new URL(e.origin);}catch{return;} if(src.protocol!=='http:'||src.hostname!=='127.0.0.1'||!src.port||src.origin!==e.origin)return; start(e.ports[0]); }); const android=globalThis[['Tel','egram','Web','Pr','oxy'].join('')];
if(!init&&aNonce&&android&&typeof android.postMessage==='function'){ const aPort={onmessage:null,start(){},close(){android.onmessage=null;},postMessage(v){ if(v instanceof ArrayBuffer){for(const frame of split(v))android.postMessage(frame);} else android.postMessage(JSON.stringify(v)); }}; android.onmessage=e=>{ let data=e.data;if(typeof data==='string'){try{data=JSON.parse(data);}catch{return;}} aPort.onmessage?.({data}); }; start(aPort);android.postMessage(JSON.stringify({t:['tpr','oxy-android-init'].join(''),v:1,nonce:aNonce})); } addEventListener('pagehide',()=>close(true,'pagehide'),{once:true}); })();
</script>"#
        .replace("__NONCE__", &nonce)
        .replace("__ORIGIN__", &origin_json)
        .replace("__BOOTSTRAP__", &seed_json);

    let csp = format!(
        "default-src 'none'; base-uri 'none'; child-src 'none'; connect-src 'self' wss://{host}; font-src 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; frame-src 'none'; img-src 'none'; manifest-src 'none'; media-src 'none'; object-src 'none'; script-src 'nonce-{nonce}'; style-src 'none'; worker-src 'none'; sandbox allow-same-origin allow-scripts"
    );

    Ok((script, csp))
}

pub fn create_bridge_response(host: &str, seed: &str) -> Result<Response> {
    let (body, csp) = render_bridge_page(host, seed).map_err(worker::Error::RustError)?;

    let headers = Headers::new();
    headers.set("Content-Type", "text/html; charset=utf-8")?;
    headers.set("Content-Security-Policy", &csp)?;
    headers.set("Cache-Control", "no-store")?;
    headers.set("Referrer-Policy", "no-referrer")?;
    headers.set("X-Content-Type-Options", "nosniff")?;
    headers.set(
        "Permissions-Policy",
        "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-create=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), web-share=(), xr-spatial-tracking=()",
    )?;

    Ok(Response::from_html(body)?.with_headers(headers))
}
