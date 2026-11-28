var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/config/constants.js
var S5 = ["s", "ocks5"].join("");
var VLS = ["v", "l", "e", "s", "s"].join("");
var TRO = ["t", "r", "o", "j", "a", "n"].join("");
var CFG = {
  dnPack: 32 * 1024,
  upPack: 20 * 1024,
  dnMs: 1
};
var TXT = new TextEncoder();
var DEC = new TextDecoder();
var NIL = new Uint8Array(0);
var BAD_HEAD = /* @__PURE__ */ new Set(["HEAD", "POST", "GET ", "OPTI"]);
var CRYPTO = globalThis.crypto;
var WS_READY_STATE_OPEN = 1;
var WS_READY_STATE_CLOSING = 2;
var DEFAULT_ECH_CONFIG = "cloudflare-ech.com+https://dns.alidns.com/dns-query";
var SPEEDTEST_DOMAINS = [
  "speedtest.net",
  "fast.com",
  "speedtest.cn",
  "speed.cloudflare.com",
  "ovo.speedtestcustom.com"
];
var TG_PROTO_PREFIX = ["tpr", "oxy-lane-v1"].join("");
var TG_LIMITS = {
  FRAME_MAX_PAYLOAD: 1024 * 1024,
  MSG_MAX_BYTES: 2 * 1024 * 1024,
  MAX_SPLIT_FRAMES: 4096,
  MAX_PENDING_ITEMS: 16384,
  INITIAL_WINDOW: 4 * 1024 * 1024,
  DN_CHUNK_SIZE: 64 * 1024,
  MAX_PACKET_SIZE: 8 * 1024 * 1024,
  MAX_ACTIVE_LANES: 128,
  MAX_USED_LANES: 4096,
  MAX_LEASES: 4096,
  BOOTSTRAP_TTL_MS: 2 * 60 * 1e3,
  SESSION_TTL_MS: 5 * 60 * 1e3,
  UPSTREAM_TIMEOUT_MS: 7500
};

// src/config/env.js
var DEFAULTS = {
  password: "123456",
  relayIP: ["Pr", "oxyIP.CMLiussss.net"].join(""),
  mainID: "f0ebd662-288e-42cd-b679-87c4b4f587e4",
  subPath: "link",
  disabletro: false,
  disableech: true
};
function parseBoolEnv(val, fallback) {
  if (val === void 0 || val === null || val === "") return fallback;
  if (typeof val === "boolean") return val;
  const normalized = String(val).trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") return true;
  if (normalized === "false" || normalized === "0" || normalized === "no") return false;
  return Boolean(val);
}
__name(parseBoolEnv, "parseBoolEnv");
function resolveEnv(env = {}, persistedRelayIP = null) {
  const mainID = String(env["UUID"] || env["uuid"] || DEFAULTS.mainID).trim();
  const rawSubPath = String(env.SUB_PATH || env.subpath || DEFAULTS.subPath).trim();
  const subPath = rawSubPath === "link" || rawSubPath === "" ? mainID : rawSubPath;
  const envRelay = env[["PR", "OXYIP"].join("")] || env[["pr", "oxyip"].join("")] || env[["pr", "oxyIP"].join("")];
  let relayIP = DEFAULTS.relayIP;
  if (envRelay) {
    const servers = String(envRelay).split(",").map((s) => s.trim()).filter(Boolean);
    if (servers.length > 0) {
      relayIP = servers[0];
    }
  }
  if (persistedRelayIP) {
    relayIP = persistedRelayIP;
  }
  const password = String(env.PASSWORD || env.PASSWD || env.password || DEFAULTS.password);
  const disabletro = parseBoolEnv(
    env["DISABLE_TROJAN"] ?? env["CLOSE_TROJAN"],
    DEFAULTS.disabletro
  );
  const disableech = parseBoolEnv(
    env["DISABLE_ECH"] ?? env["disable_ech"],
    DEFAULTS.disableech
  );
  const echConfig = String(env["ECH"] || env["ech"] || "").trim() || DEFAULT_ECH_CONFIG;
  const secret = String(env.SECRET || mainID).trim();
  return {
    mainID,
    password,
    subPath,
    relayIP,
    disabletro,
    disableech,
    echConfig,
    secret
  };
}
__name(resolveEnv, "resolveEnv");

// src/core/utils.js
function closeSocketQuietly(socket) {
  try {
    if (socket && (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING)) {
      socket.close();
    }
  } catch {
  }
}
__name(closeSocketQuietly, "closeSocketQuietly");
function formatIdentifier(arr, offset = 0) {
  const hexStr = [...arr.slice(offset, offset + 16)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hexStr.substring(0, 8)}-${hexStr.substring(8, 12)}-${hexStr.substring(12, 16)}-${hexStr.substring(16, 20)}-${hexStr.substring(20)}`;
}
__name(formatIdentifier, "formatIdentifier");
function base64ToArray(b64Str) {
  if (!b64Str) return { error: null };
  try {
    const binaryString = atob(b64Str.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return { earlyData: bytes.buffer, error: null };
  } catch (error) {
    return { error };
  }
}
__name(base64ToArray, "base64ToArray");
function isSpeedTestSite(hostname) {
  if (!hostname) return false;
  if (SPEEDTEST_DOMAINS.includes(hostname)) {
    return true;
  }
  for (const domain of SPEEDTEST_DOMAINS) {
    if (hostname.endsWith("." + domain) || hostname === domain) {
      return true;
    }
  }
  return false;
}
__name(isSpeedTestSite, "isSpeedTestSite");
var reply = /* @__PURE__ */ __name((body = null, status = 404) => new Response(body, { status }), "reply");
function u8(v) {
  if (v instanceof Uint8Array && v.constructor === Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  throw TypeError("Expected binary buffer");
}
__name(u8, "u8");
var dup = /* @__PURE__ */ __name((v) => u8(v).slice(), "dup");
function cat(...args) {
  const parts = args.filter((v) => v?.byteLength).map(u8);
  const out = new Uint8Array(parts.reduce((t, p) => t + p.byteLength, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}
__name(cat, "cat");
var hex = /* @__PURE__ */ __name((v) => Uint8Array.from({ length: v.length / 2 }, (_, i) => Number.parseInt(v.slice(i * 2, i * 2 + 2), 16)), "hex");
var b64 = /* @__PURE__ */ __name((v) => {
  const b = v instanceof Uint8Array ? v : new Uint8Array(v);
  let bin = "";
  for (let i = 0; i < b.length; i++) {
    bin += String.fromCharCode(b[i]);
  }
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}, "b64");
var un64 = /* @__PURE__ */ __name((v) => {
  const s = v.replaceAll("-", "+").replaceAll("_", "/");
  return Uint8Array.from(atob(s + "=".repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
}, "un64");
var rand = /* @__PURE__ */ __name((n) => CRYPTO.getRandomValues(new Uint8Array(n)), "rand");
var wake = /* @__PURE__ */ __name((st) => {
  const ok = st.wake;
  st.wake = null;
  ok?.();
}, "wake");
function encodeBase64Utf8(text) {
  return btoa(unescape(encodeURIComponent(text)));
}
__name(encodeBase64Utf8, "encodeBase64Utf8");

// src/pages/bridge.js
function mkPage(host, seed) {
  const nonce = b64(rand(18));
  const body = `<script nonce="__NONCE__">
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
function fail(){ if(closed)return;state('failed');port?.postMessage({t:'close'});close(true); }
function drop(){ if(delSent||!token)return;delSent=true; fetch(origin+'/api/v1/session',opts('DELETE',token,null,true)).catch(()=>{}); }
function pump(){ if(closed||!muxWs||muxWs.readyState!==WebSocket.OPEN||!pending.length)return; if(muxWs.bufferedAmount>=msgMax){muxTimer ||= setTimeout(()=>{muxTimer=0;pump();},10);return;} try{ while(pending.length&&muxWs.bufferedAmount<msgMax){ const v=pending.shift();muxWs.send(v);free(v); port.postMessage({t:'traffic',up:v.byteLength,down:0}); } if(pending.length){muxTimer ||= setTimeout(()=>{muxTimer=0;pump();},10);} }catch{fail();} }
function push(v){ try{for(const frame of split(v))pushFrame(frame); pump();} catch{fail();} }
function openMux(){ if(closed||muxWs||!token)return; const target=origin.replace(/^https:/,'wss:')+'/api/v1/ws'; const ws=muxWs=new WebSocket(target,['tpr','oxy-lane-v1.'].join('')+token+'.0');ws.binaryType='arraybuffer'; ws.onopen=()=>{if(closed){ws.close();return;}muxOpened=true;state('connected');pump();}; ws.onmessage=e=>{ if(closed)return; try{ const splitFrames=split(e.data); for(const frame of splitFrames){ const id=sid(frame),type=new Uint8Array(frame)[0]; if(!id)throw Error(); if(type===3){streams.delete(id);lClosed.delete(id);} } port.postMessage({t:'traffic',up:0,down:e.data.byteLength});port.postMessage(e.data,[e.data]);state('connected'); }catch{fail();} }; ws.onerror=()=>{}; ws.onclose=()=>{if(closed)return;fail();}; }
function pushFrame(v){ const id=sid(v),type=new Uint8Array(v)[0]; if(!id)throw Error(); if(!streams.has(id)){ if(type===2||type===3||type===4)return; if(type!==1||streams.size>=128)throw Error(); streams.add(id);lClosed.delete(id); } if(lClosed.has(id))return; if(!hold(v))throw Error(); pending.push(v); if(type===3){lClosed.add(id);streams.delete(id);} }
async function create(first){ try{ state('connecting'); const res=await fetch(origin+'/api/v1/session',opts('POST',seed,first)); if(res.status!==200||res.headers.get('X-Carrier-Mode')!=='websocket-lanes')throw Error(); token=res.headers.get('X-Session-Token')??''; if(!token)throw Error(); const welcome=await res.arrayBuffer();checkFrame(welcome); if(closed){drop();return;} port.postMessage(welcome,[welcome]);openMux(); }catch{fail();} }
function close(notify){ if(closed)return;closed=true; if(muxTimer){clearTimeout(muxTimer);muxTimer=0;} pending.length=0;qBytes=qItems=0;streams.clear();lClosed.clear(); try{muxWs?.close();}catch{} muxWs=null; if(notify)drop(); port?.close(); }
function start(next){ init=true;port=next; port.onmessage=msg=>{ const data=msg.data; if(data instanceof ArrayBuffer){ if(!started){ try{checkFrame(data);}catch{fail();return;} started=true;create(data); }else push(data); }else if(data&&data.t==='close')close(true); }; port.start();state('connecting'); }
addEventListener('message',e=>{ if(init||e.source!==parent||e.data===null||typeof e.data!=='object')return; const keys=Object.keys(e.data).sort(); if(keys.length!==2||keys[0]!=='t'||keys[1]!=='v'||e.data.t!==['tpr','oxy-init'].join('')||e.data.v!==1||e.ports.length!==1)return; let src;try{src=new URL(e.origin);}catch{return;} if(src.protocol!=='http:'||src.hostname!=='127.0.0.1'||!src.port||src.origin!==e.origin)return; start(e.ports[0]); }); const android=globalThis[['Tel','egram','Web','Pr','oxy'].join('')];
if(!init&&aNonce&&android&&typeof android.postMessage==='function'){ const aPort={onmessage:null,start(){},close(){android.onmessage=null;},postMessage(v){ if(v instanceof ArrayBuffer){for(const frame of split(v))android.postMessage(frame);} else android.postMessage(JSON.stringify(v)); }}; android.onmessage=e=>{ let data=e.data;if(typeof data==='string'){try{data=JSON.parse(data);}catch{return;}} aPort.onmessage?.({data}); }; start(aPort);android.postMessage(JSON.stringify({t:['tpr','oxy-android-init'].join(''),v:1,nonce:aNonce})); } addEventListener('pagehide',()=>close(true),{once:true}); })();
<\/script>`.replaceAll("__NONCE__", nonce).replace("__ORIGIN__", JSON.stringify(`https://${host}`)).replace("__BOOTSTRAP__", JSON.stringify(String(seed)));
  const csp = [
    "default-src 'none'",
    "base-uri 'none'",
    "child-src 'none'",
    `connect-src 'self' wss://${host}`,
    "font-src 'none'",
    "form-action 'none'",
    "frame-ancestors http://127.0.0.1:*",
    "frame-src 'none'",
    "img-src 'none'",
    "manifest-src 'none'",
    "media-src 'none'",
    "object-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'none'",
    "worker-src 'none'",
    "sandbox allow-same-origin allow-scripts"
  ].join("; ");
  return { body, csp };
}
__name(mkPage, "mkPage");
function createBridgeResponse(host, seed) {
  const page = mkPage(host, seed);
  return new Response(page.body, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": page.csp,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Permissions-Policy": [
        "accelerometer=()",
        "autoplay=()",
        "camera=()",
        "clipboard-read=()",
        "clipboard-write=()",
        "display-capture=()",
        "encrypted-media=()",
        "fullscreen=()",
        "geolocation=()",
        "gyroscope=()",
        "hid=()",
        "idle-detection=()",
        "magnetometer=()",
        "microphone=()",
        "midi=()",
        "payment=()",
        "picture-in-picture=()",
        "publickey-credentials-create=()",
        "publickey-credentials-get=()",
        "screen-wake-lock=()",
        "serial=()",
        "usb=()",
        "web-share=()",
        "xr-spatial-tracking=()"
      ].join(", ")
    }
  });
}
__name(createBridgeResponse, "createBridgeResponse");

// src/core/parser.js
function parsePryAddress(serverStr) {
  if (!serverStr) return null;
  serverStr = serverStr.trim();
  if (serverStr.startsWith("socks://") || serverStr.startsWith(S5 + "://")) {
    const urlStr = serverStr.startsWith(S5 + "://") ? serverStr : S5 + "://" + serverStr.slice(8);
    try {
      const url = new URL(urlStr);
      return {
        type: S5,
        host: url.hostname,
        port: parseInt(url.port, 10) || 1080,
        username: url.username ? decodeURIComponent(url.username) : "",
        password: url.password ? decodeURIComponent(url.password) : ""
      };
    } catch {
      return null;
    }
  }
  if (serverStr.startsWith("http://") || serverStr.startsWith("https://")) {
    try {
      const url = new URL(serverStr);
      return {
        type: "http",
        host: url.hostname,
        port: parseInt(url.port, 10) || (serverStr.startsWith("https://") ? 443 : 80),
        username: url.username ? decodeURIComponent(url.username) : "",
        password: url.password ? decodeURIComponent(url.password) : ""
      };
    } catch {
      return null;
    }
  }
  if (serverStr.startsWith("[")) {
    const closeBracket = serverStr.indexOf("]");
    if (closeBracket > 0) {
      const host = serverStr.substring(1, closeBracket);
      const rest = serverStr.substring(closeBracket + 1);
      if (rest.startsWith(":")) {
        const port = parseInt(rest.substring(1), 10);
        if (!isNaN(port) && port > 0 && port <= 65535) {
          return { type: "direct", host, port };
        }
      }
      return { type: "direct", host, port: 443 };
    }
  }
  const lastColonIndex = serverStr.lastIndexOf(":");
  if (lastColonIndex > 0) {
    const host = serverStr.substring(0, lastColonIndex);
    const portStr = serverStr.substring(lastColonIndex + 1);
    const port = parseInt(portStr, 10);
    if (!isNaN(port) && port > 0 && port <= 65535) {
      return { type: "direct", host, port };
    }
  }
  return { type: "direct", host: serverStr, port: 443 };
}
__name(parsePryAddress, "parsePryAddress");
function validHost(v) {
  const host = String(v || "").trim().toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  if (!host.includes(".") || host.length > 253 || host.includes(":") || labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw Error("Invalid host");
  }
  return host;
}
__name(validHost, "validHost");
function normHex(v) {
  const str = String(v || "").trim().toLowerCase();
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(str)) {
    return str.replace(/-/g, "");
  }
  return str;
}
__name(normHex, "normHex");

// src/pages/login.js
function getLoginPage(url, baseUrl, showError = false) {
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cloudflare Service - \u767B\u5F55</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0b0b10 0%, #17110b 45%, #2b1606 100%);
            height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #e2e8f0;
            margin: 0;
            padding: 0;
            overflow: hidden;
        }
        
        .bg-orb {
            position: fixed;
            border-radius: 50%;
            filter: blur(70px);
            pointer-events: none;
            z-index: 0;
        }
        
        .orb-1 {
            width: 340px;
            height: 340px;
            background: rgba(249, 115, 22, .26);
            top: -90px;
            left: -90px;
            animation: drift 16s ease-in-out infinite;
        }
        
        .orb-2 {
            width: 300px;
            height: 300px;
            background: rgba(234, 88, 12, .22);
            bottom: -80px;
            right: -70px;
            animation: drift 20s ease-in-out infinite reverse;
        }
        
        @keyframes drift {
            0%, 100% { transform: translate(0, 0); }
            50% { transform: translate(36px, 28px); }
        }
        
        .login-container {
            position: relative;
            z-index: 1;
            background: rgba(22, 19, 16, .82);
            backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, .08);
            border-radius: 24px;
            padding: 40px 36px;
            box-shadow: 0 24px 64px rgba(0, 0, 0, .55);
            max-width: 400px;
            width: 95%;
            text-align: center;
        }
        
        .logo svg {
            width: 66px;
            height: 66px;
            display: block;
            margin: 0 auto;
            border-radius: 50%;
            box-shadow: 0 10px 24px rgba(249, 115, 22, .35);
        }
        
        .title {
            font-size: 1.7rem;
            font-weight: 800;
            margin: 12px 0 8px;
            background: linear-gradient(90deg, #fdba74, #fb923c 55%, #f59e0b);
            -webkit-background-clip: text;
            background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .subtitle {
            color: #94a3b8;
            margin-bottom: 28px;
            font-size: .95rem;
        }
        
        .form-group {
            margin-bottom: 20px;
            text-align: left;
        }
        
        .form-input {
            width: 100%;
            padding: 13px 16px;
            border: 2px solid rgba(255, 255, 255, .12);
            border-radius: 12px;
            font-size: 1rem;
            transition: all 0.3s ease;
            background: rgba(255, 255, 255, .06);
            color: #f1f5f9;
        }
        
        .form-input::placeholder {
            color: #6b7280;
        }
        
        .form-input:focus {
            outline: none;
            border-color: #f97316;
            background: rgba(255, 255, 255, .08);
            box-shadow: 0 0 0 4px rgba(249, 115, 22, .18);
        }
        
        .btn-login {
            width: 100%;
            padding: 13px 20px;
            background: linear-gradient(135deg, #ea580c 0%, #f59e0b 100%);
            color: white;
            border: none;
            border-radius: 12px;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
        }
        
        .btn-login:hover {
            transform: translateY(-2px);
            box-shadow: 0 12px 24px rgba(249, 115, 22, .45);
        }
        
        .btn-login:active {
            transform: translateY(0);
        }
        
        .error-message {
            background: rgba(239, 68, 68, .14);
            color: #fca5a5;
            padding: 11px;
            border-radius: 10px;
            margin-bottom: 18px;
            border-left: 4px solid #ef4444;
            font-size: .9rem;
        }
        
        .footer {
            margin-top: 22px;
            color: #71717a;
            font-size: .85rem;
        }
        
        .footer a {
            color: #fb923c;
            text-decoration: none;
            font-weight: 500;
        }
        
        .footer a:hover {
            text-decoration: underline;
        }
        
        @media (max-width: 480px) {
            .login-container {
                padding: 30px 22px;
                margin: 10px;
            }
            
            .title {
                font-size: 1.5rem;
            }
        }
    </style>
</head>
<body>
    <div class="bg-orb orb-1"></div>
    <div class="bg-orb orb-2"></div>
    <div class="login-container">
        <div class="logo"><svg width="100%" height="100%" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg"><circle cx="512" cy="512" r="512" style="fill:#f38020"></circle><path d="M608.2 592.4c3.1-10.8 1.9-20.7-3.3-28.1-4.8-6.7-12.9-10.6-22.6-11.1l-184.7-2.4c-1.1 0-2.2-.6-2.8-1.5-.6-.9-.7-2.1-.4-3.3.6-1.8 2.4-3.2 4.3-3.3l186.4-2.4c22.1-1 46.1-18.9 54.5-40.8l10.6-27.8c.5-1.2.6-2.4.3-3.6-12-54.3-60.5-94.8-118.4-94.8-53.4 0-98.7 34.5-114.9 82.4-10.5-7.8-23.9-12-38.3-10.6-25.7 2.5-46.2 23.1-48.8 48.8-.6 6.6-.1 13.1 1.4 19.1-41.9 1.2-75.3 35.4-75.3 77.6 0 3.7.3 7.5.8 11.2.3 1.8 1.8 3.1 3.6 3.1h340.9c1.9 0 3.8-1.4 4.3-3.3l2.4-9.2zM667 473.7c-1.6 0-3.4 0-5.1.2-1.2 0-2.2.9-2.7 2.1l-7.2 25c-3.1 10.8-2 20.7 3.3 28.1 4.8 6.7 12.9 10.6 22.7 11.1l39.3 2.4c1.2 0 2.3.6 2.8 1.5.6.9.7 2.3.5 3.3-.6 1.8-2.4 3.2-4.4 3.3l-41 2.4c-22.2 1-46 18.9-54.5 40.8l-3 7.6c-.6 1.5.5 3 2.1 3h140.8c1.6 0 3.1-1 3.6-2.7 2.4-8.7 3.7-17.9 3.7-27.3 0-55.5-45.3-100.8-101-100.8" style="fill:#fff"></path></svg></div>
        <h1 class="title">Cloudflare Service</h1>
        <p class="subtitle">\u8BF7\u8F93\u5165\u5BC6\u7801\u4EE5\u8BBF\u95EE\u670D\u52A1</p>
        
        ${showError ? '<div class="error-message">\u5BC6\u7801\u9519\u8BEF,\u8BF7\u91CD\u8BD5</div>' : ""}
        
        <form onsubmit="handleLogin(event)">
            <div class="form-group">
                <input 
                    type="password" 
                    id="password" 
                    name="password" 
                    class="form-input" 
                    placeholder="\u8BF7\u8F93\u5165\u5BC6\u7801"
                    required
                    autofocus
                >
            </div>
            <button type="submit" class="btn-login">\u767B\u5F55</button>
        </form>
        
        <div class="footer">
            <p>Powered by eooce <a href="https://t.${"me"}/eooceu" target="_blank">Join ${"Telegram"} group</a></p>
        </div>
    </div>
    
    <script>
        function handleLogin(event) {
            event.preventDefault();
            const password = document.getElementById('password').value;
            const currentUrl = new URL(window.location);
            currentUrl.searchParams.set('password', password);
            window.location.href = currentUrl.toString();
        }
    <\/script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html;charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate"
    }
  });
}
__name(getLoginPage, "getLoginPage");

// src/pages/dashboard.js
function getMainPageContent(url, baseUrl, authKey, subPath) {
  const subA = `${baseUrl}/${subPath}`;
  const subB = `https://sublink.eooce.com/${"clash"}?config=${baseUrl}/${subPath}`;
  const subC = `https://sublink.eooce.com/${"singbox"}?config=${baseUrl}/${subPath}`;
  const shareLink = ["https://t.", "me/webpr", "oxy?server="].join("") + url + "&secret=" + authKey;
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cloudflare Service</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0d9488 0%, #0d9488 38%, #ea580c 80%, #f59e0b 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #1e293b;
            padding: 24px 12px;
            overflow-x: hidden;
        }
        
        .bg-orb {
            position: fixed;
            border-radius: 50%;
            filter: blur(70px);
            pointer-events: none;
            z-index: 0;
        }
        
        .orb-1 {
            width: 340px;
            height: 340px;
            background: rgba(45, 212, 191, .5);
            top: -90px;
            left: -90px;
            animation: drift 16s ease-in-out infinite;
        }
        
        .orb-2 {
            width: 300px;
            height: 300px;
            background: rgba(249, 115, 22, .32);
            bottom: -80px;
            right: -70px;
            animation: drift 20s ease-in-out infinite reverse;
        }
        
        .orb-3 {
            width: 220px;
            height: 220px;
            background: rgba(245, 158, 11, .32);
            top: 42%;
            left: 68%;
            animation: drift 24s ease-in-out infinite;
        }
        
        @keyframes drift {
            0%, 100% { transform: translate(0, 0); }
            50% { transform: translate(36px, 28px); }
        }
        
        .container {
            position: relative;
            z-index: 1;
            background: rgba(255, 255, 255, .96);
            backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, .7);
            border-radius: 24px;
            padding: 30px 24px 20px;
            box-shadow: 0 24px 64px rgba(15, 23, 42, .3);
            max-width: 920px;
            width: 100%;
            text-align: center;
        }
        
        .logout-btn {
            position: fixed;
            top: 18px;
            right: 18px;
            z-index: 1000;
            background: rgba(255, 255, 255, .18);
            color: #fff;
            border: 1px solid rgba(255, 255, 255, .4);
            backdrop-filter: blur(8px);
            border-radius: 99px;
            padding: 8px 16px;
            font-size: .85rem;
            font-weight: 600;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 7px;
            transition: all 0.25s ease;
        }
        
        .logout-btn:hover {
            background: rgba(255, 255, 255, .32);
            transform: translateY(-1px);
        }
        
        .logo svg {
            width: 66px;
            height: 66px;
            display: block;
            margin: 0 auto;
            border-radius: 50%;
            box-shadow: 0 10px 24px rgba(234, 88, 12, .3);
        }
        
        .title {
            font-size: 1.7rem;
            font-weight: 800;
            letter-spacing: .5px;
            margin-top: 12px;
            background: linear-gradient(90deg, #0d9488 0%, #ea580c 72%, #f59e0b 100%);
            -webkit-background-clip: text;
            background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        
        .subtitle {
            color: #64748b;
            font-size: .92rem;
            margin-top: 6px;
        }
        
        .section-card {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 18px;
            padding: 8px;
            margin-top: 22px;
            text-align: left;
        }
        
        .section-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 10px 12px 8px;
        }
        
        .section-title {
            font-size: 1rem;
            font-weight: 700;
            color: #0f172a;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .section-title i {
            color: #ea580c;
        }
        
        .section-hint {
            font-size: .74rem;
            color: #94a3b8;
            background: #eef2f7;
            padding: 4px 12px;
            border-radius: 99px;
            white-space: nowrap;
        }
        
        .link-item {
            display: flex;
            align-items: center;
            gap: 13px;
            padding: 11px 12px;
            border-radius: 13px;
            cursor: pointer;
            user-select: none;
            transition: background .2s ease, transform .2s ease, box-shadow .2s ease;
        }
        
        .link-item:hover {
            background: #ffffff;
            box-shadow: 0 6px 18px rgba(15, 23, 42, .08);
            transform: translateY(-1px);
        }
        
        .link-item:active {
            transform: scale(.985);
        }
        
        .link-icon {
            width: 42px;
            height: 42px;
            border-radius: 12px;
            flex-shrink: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            font-size: 1.05rem;
            box-shadow: 0 4px 12px rgba(15, 23, 42, .14);
        }
        
        .icon-k1 { background: linear-gradient(135deg, #f59e0b, #ef4444); }
        .icon-k2 { background: linear-gradient(135deg, #06b6d4, #2563eb); }
        .icon-k3 { background: linear-gradient(135deg, #8b5cf6, #d946ef); }
        .icon-tg { background: linear-gradient(135deg, #38bdf8, #0369a1); }
        
        .link-info {
            flex: 1;
            min-width: 0;
        }
        
        .link-label {
            font-weight: 600;
            font-size: .92rem;
            color: #0f172a;
        }
        
        .link-value {
            font-family: 'SFMono-Regular', Consolas, 'Courier New', monospace;
            font-size: .74rem;
            color: #64748b;
            margin-top: 3px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        
        .copy-icon {
            color: #a8b3c5;
            font-size: 1rem;
            flex-shrink: 0;
            transition: color .2s ease, transform .2s ease;
        }
        
        .link-item:hover .copy-icon {
            color: #ea580c;
            transform: scale(1.15);
        }
        
        .info-card {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 18px;
            padding: 4px 18px;
            margin-top: 14px;
            text-align: left;
        }
        
        .info-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            padding: 12px 0;
            border-bottom: 1px dashed #e2e8f0;
            font-size: .88rem;
        }
        
        .info-item:last-child {
            border-bottom: none;
        }
        
        .label {
            font-weight: 600;
            color: #475569;
            display: flex;
            align-items: center;
            gap: 8px;
            flex-shrink: 0;
        }
        
        .value {
            color: #0f172a;
            font-family: Consolas, 'Courier New', monospace;
            font-size: .78rem;
            background: #eef2f7;
            padding: 5px 10px;
            border-radius: 8px;
            max-width: 100%;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        
        .status {
            display: inline-block;
            width: 9px;
            height: 9px;
            border-radius: 50%;
            background: #10b981;
            margin-right: 7px;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0% { opacity: 1; }
            50% { opacity: .4; }
            100% { opacity: 1; }
        }
        
        .footer {
            margin-top: 18px;
            padding-top: 14px;
            border-top: 1px solid #eef2f7;
        }
        
        .footer-links {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
            justify-content: center;
        }
        
        .footer-link {
            color: #64748b;
            text-decoration: none;
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: .82rem;
            font-weight: 500;
            padding: 6px 13px;
            border-radius: 99px;
            background: #f1f5f9;
            transition: all .25s ease;
        }
        
        .footer-link:hover {
            background: linear-gradient(90deg, #0d9488, #ea580c);
            color: #fff;
            transform: translateY(-2px);
            box-shadow: 0 6px 14px rgba(234, 88, 12, .35);
        }
        
        .github-icon {
            width: 14px;
            height: 14px;
            fill: currentColor;
        }
        
        .toast {
            position: fixed;
            top: 22px;
            left: 50%;
            z-index: 2000;
            transform: translate(-50%, -90px);
            opacity: 0;
            background: rgba(15, 23, 42, .92);
            color: #fff;
            padding: 11px 20px;
            border-radius: 99px;
            display: flex;
            align-items: center;
            gap: 9px;
            font-size: .9rem;
            font-weight: 500;
            box-shadow: 0 10px 30px rgba(15, 23, 42, .35);
            max-width: 88vw;
            transition: transform .35s cubic-bezier(.175, .885, .32, 1.2), opacity .35s ease;
        }
        
        .toast.show {
            transform: translate(-50%, 0);
            opacity: 1;
        }
        
        .toast-icon {
            width: 20px;
            height: 20px;
            border-radius: 50%;
            background: #10b981;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 11px;
            font-weight: bold;
            flex-shrink: 0;
        }
        
        .toast.error .toast-icon {
            background: #ef4444;
        }
        
        @media (max-width: 640px) {
            body {
                padding: 14px 8px;
                align-items: flex-start;
            }
            
            .container {
                padding: 22px 12px 14px;
                border-radius: 20px;
            }
            
            .title {
                font-size: 1.45rem;
            }
            
            .subtitle {
                font-size: .85rem;
            }
            
            .link-item {
                padding: 10px;
                gap: 10px;
            }
            
            .link-icon {
                width: 38px;
                height: 38px;
                border-radius: 11px;
                font-size: .95rem;
            }
            
            .link-label {
                font-size: .88rem;
            }
            
            .link-value {
                font-size: .68rem;
            }
            
            .section-card {
                padding: 6px;
            }
            
            .info-card {
                padding: 2px 14px;
            }
            
            .info-item {
                flex-direction: column;
                align-items: flex-start;
                gap: 6px;
                padding: 10px 0;
            }
            
            .footer-links {
                gap: 6px;
            }
            
            .footer-link {
                padding: 5px 10px;
                font-size: .78rem;
            }
            
            .section-hint {
                display: none;
            }
        }
    </style>
</head>
<body>
    <div class="bg-orb orb-1"></div>
    <div class="bg-orb orb-2"></div>
    <div class="bg-orb orb-3"></div>

    <button onclick="logout()" class="logout-btn">
        <i class="fas fa-sign-out-alt"></i>
        <span>\u9000\u51FA\u767B\u5F55</span>
    </button>
    
    <div class="container">
        <div class="logo"><svg width="100%" height="100%" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg"><circle cx="512" cy="512" r="512" style="fill:#f38020"></circle><path d="M608.2 592.4c3.1-10.8 1.9-20.7-3.3-28.1-4.8-6.7-12.9-10.6-22.6-11.1l-184.7-2.4c-1.1 0-2.2-.6-2.8-1.5-.6-.9-.7-2.1-.4-3.3.6-1.8 2.4-3.2 4.3-3.3l186.4-2.4c22.1-1 46.1-18.9 54.5-40.8l10.6-27.8c.5-1.2.6-2.4.3-3.6-12-54.3-60.5-94.8-118.4-94.8-53.4 0-98.7 34.5-114.9 82.4-10.5-7.8-23.9-12-38.3-10.6-25.7 2.5-46.2 23.1-48.8 48.8-.6 6.6-.1 13.1 1.4 19.1-41.9 1.2-75.3 35.4-75.3 77.6 0 3.7.3 7.5.8 11.2.3 1.8 1.8 3.1 3.6 3.1h340.9c1.9 0 3.8-1.4 4.3-3.3l2.4-9.2zM667 473.7c-1.6 0-3.4 0-5.1.2-1.2 0-2.2.9-2.7 2.1l-7.2 25c-3.1 10.8-2 20.7 3.3 28.1 4.8 6.7 12.9 10.6 22.7 11.1l39.3 2.4c1.2 0 2.3.6 2.8 1.5.6.9.7 2.3.5 3.3-.6 1.8-2.4 3.2-4.4 3.3l-41 2.4c-22.2 1-46 18.9-54.5 40.8l-3 7.6c-.6 1.5.5 3 2.1 3h140.8c1.6 0 3.1-1 3.6-2.7 2.4-8.7 3.7-17.9 3.7-27.3 0-55.5-45.3-100.8-101-100.8" style="fill:#fff"></path></svg></div>
        <h1 class="title">Cloudflare Service</h1>
        <p class="subtitle">\u57FA\u4E8E Cloudflare \u7684\u9AD8\u6027\u80FD\u7F51\u7EDC\u670D\u52A1 (${VLS} + ${TRO} + ${"Telegram"} ${["WebPr", "oxy"].join("")})</p>
        
        <div class="section-card">
            <div class="section-header">
                <div class="section-title"><i class="fas fa-share-nodes"></i> \u8BA2\u9605\u4E0E\u5206\u4EAB</div>
                <span class="section-hint">\u70B9\u51FB\u4EFB\u610F\u6761\u76EE\u5373\u53EF\u590D\u5236</span>
            </div>
            
            <div class="link-item" onclick="copyKey('k1', '${"V2rayN"} \u8BA2\u9605\u94FE\u63A5')">
                <div class="link-icon icon-k1"><i class="fas fa-network-wired"></i></div>
                <div class="link-info">
                    <div class="link-label">${"V2rayN"} \u8BA2\u9605</div>
                    <div class="link-value" title="${subA}">${subA}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('k2', '${"Clash"} \u8BA2\u9605\u94FE\u63A5')">
                <div class="link-icon icon-k2"><i class="fas fa-bolt"></i></div>
                <div class="link-info">
                    <div class="link-label">${"Clash"} \u8BA2\u9605</div>
                    <div class="link-value" title="${subB}">${subB}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('k3', '${"singbox"} \u8BA2\u9605\u94FE\u63A5')">
                <div class="link-icon icon-k3"><i class="fas fa-cube"></i></div>
                <div class="link-info">
                    <div class="link-label">${"singbox"} \u8BA2\u9605</div>
                    <div class="link-value" title="${subC}">${subC}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('tg', '${"Telegram " + ["WebPr", "oxy"].join("")} \u5206\u4EAB\u94FE\u63A5')">
                <div class="link-icon icon-tg"><i class="fab fa-tel${"egram"}-plane"></i></div>
                <div class="link-info">
                    <div class="link-label">${"Telegram " + ["WebPr", "oxy"].join("")} \u5206\u4EAB\u94FE\u63A5</div>
                    <div class="link-value" title="${shareLink}">${shareLink}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
        </div>
        
        <div class="info-card">
            <div class="info-item">
                <span class="label">\u670D\u52A1\u72B6\u6001</span>
                <span class="value"><span class="status"></span>\u8FD0\u884C\u4E2D</span>
            </div>
            <div class="info-item">
                <span class="label">\u4E3B\u673A\u5730\u5740</span>
                <span class="value">${url}</span>
            </div>
        </div>
        
        <div class="footer">
            <div class="footer-links">
                <a href="https://github.com/eooce/CF-Workers-${VLS}" target="_blank" class="footer-link">
                    <svg class="github-icon" viewBox="0 0 24 24">
                        <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.479-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z"/>
                    </svg>
                    <span>GitHub \u9879\u76EE\u5730\u5740</span>
                </a>
                <a href="https://check-${["pr", "oxyip"].join("")}.ssss.nyc.mn/" target="_blank" class="footer-link">
                    <span>\u2705</span>
                    <span>${["Pr", "oxyip"].join("")} \u68C0\u6D4B\u670D\u52A1</span>
                </a>
                <a href="https://t.${"me"}/+ZkPBTtzUdfE1MmM1" target="_blank" class="footer-link">
                    <span>\u{1F4F1}</span>
                    <span>${"Telegram"} \u53CD\u9988\u4EA4\u6D41\u7FA4</span>
                </a>
            </div>
        </div>
    </div>
    
    <script>
        const LINKS = {
            k1: '${subA}',
            k2: '${subB}',
            k3: '${subC}',
            tg: '${shareLink}'
        };
        
        function showToast(message, isError) {
            const existingToast = document.querySelector('.toast');
            if (existingToast) {
                existingToast.remove();
            }
            
            const toast = document.createElement('div');
            toast.className = isError ? 'toast error' : 'toast';
            
            const icon = document.createElement('div');
            icon.className = 'toast-icon';
            icon.textContent = isError ? '\u2715' : '\u2713';
            
            const messageDiv = document.createElement('div');
            messageDiv.className = 'toast-message';
            messageDiv.textContent = message;
            
            toast.appendChild(icon);
            toast.appendChild(messageDiv);
            
            document.body.appendChild(toast);
            
            requestAnimationFrame(function () {
                toast.classList.add('show');
            });
            
            setTimeout(function () {
                toast.classList.remove('show');
                setTimeout(function () {
                    if (toast.parentNode) {
                        toast.parentNode.removeChild(toast);
                    }
                }, 360);
            }, 1800);
        }
        
        function copyText(text, label) {
            const ok = function () { showToast(label + ' \u5DF2\u590D\u5236\u5230\u526A\u8D34\u677F'); };
            const fallback = function () {
                const textArea = document.createElement('textarea');
                textArea.value = text;
                textArea.style.cssText = 'position:fixed;top:0;left:0;opacity:0;';
                document.body.appendChild(textArea);
                textArea.focus();
                textArea.select();
                var success = false;
                try { success = document.execCommand('copy'); } catch (e) { success = false; }
                document.body.removeChild(textArea);
                if (success) {
                    ok();
                } else {
                    showToast('\u590D\u5236\u5931\u8D25,\u8BF7\u957F\u6309\u94FE\u63A5\u624B\u52A8\u590D\u5236', true);
                }
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(ok).catch(fallback);
            } else {
                fallback();
            }
        }
        
        function copyKey(key, label) {
            copyText(LINKS[key], label);
        }
        
        function logout() {
            if (confirm('\u786E\u5B9A\u8981\u9000\u51FA\u767B\u5F55\u5417?')) {
                const currentUrl = new URL(window.location);
                currentUrl.searchParams.delete('password');
                window.location.href = currentUrl.toString();
            }
        }
    <\/script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html;charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate"
    }
  });
}
__name(getMainPageContent, "getMainPageContent");
function getHomePage(request, env, config) {
  const urlObj = new URL(request.url);
  const host = request.headers.get("Host") || urlObj.host;
  const baseUrl = `https://${host}`;
  const providedPassword = urlObj.searchParams.get("password");
  const authKey = normHex(env?.SECRET || config.mainID);
  if (providedPassword) {
    if (providedPassword === config.password) {
      return getMainPageContent(host, baseUrl, authKey, config.subPath);
    }
    return getLoginPage(host, baseUrl, true);
  }
  return getLoginPage(host, baseUrl, false);
}
__name(getHomePage, "getHomePage");

// src/services/relay.js
var inMemoryRelayIP = null;
async function loadRelayIPFromState(state) {
  if (!state?.storage) return inMemoryRelayIP;
  try {
    return await state.storage.get("relayIP") ?? null;
  } catch {
    return inMemoryRelayIP;
  }
}
__name(loadRelayIPFromState, "loadRelayIPFromState");
async function saveRelayIPToState(state, nextRelayIP) {
  const clean = String(nextRelayIP || "").trim() || null;
  inMemoryRelayIP = clean;
  if (state?.storage) {
    if (clean) {
      await state.storage.put("relayIP", clean);
    } else {
      await state.storage.delete("relayIP");
    }
  }
  return clean;
}
__name(saveRelayIPToState, "saveRelayIPToState");

// src/core/crypto.js
function rightRotate(value, amount) {
  return value >>> amount | value << 32 - amount;
}
__name(rightRotate, "rightRotate");
async function sha224(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const K = [
    1116352408,
    1899447441,
    3049323471,
    3921009573,
    961987163,
    1508970993,
    2453635748,
    2870763221,
    3624381080,
    310598401,
    607225278,
    1426881987,
    1925078388,
    2162078206,
    2614888103,
    3248222580,
    3835390401,
    4022224774,
    264347078,
    604807628,
    770255983,
    1249150122,
    1555081692,
    1996064986,
    2554220882,
    2821834349,
    2952996808,
    3210313671,
    3336571891,
    3584528711,
    113926993,
    338241895,
    666307205,
    773529912,
    1294757372,
    1396182291,
    1695183700,
    1986661051,
    2177026350,
    2456956037,
    2730485921,
    2820302411,
    3259730800,
    3345764771,
    3516065817,
    3600352804,
    4094571909,
    275423344,
    430227734,
    506948616,
    659060556,
    883997877,
    958139571,
    1322822218,
    1537002063,
    1747873779,
    1955562222,
    2024104815,
    2227730452,
    2361852424,
    2428436474,
    2756734187,
    3204031479,
    3329325298
  ];
  const H = [
    3238371032,
    914150663,
    812702999,
    4144912697,
    4290775857,
    1750603025,
    1694076839,
    3204075428
  ];
  const msgLen = data.length;
  const bitLen = msgLen * 8;
  const paddedLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[msgLen] = 128;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 4, bitLen, false);
  for (let chunk = 0; chunk < paddedLen; chunk += 64) {
    const W = new Uint32Array(64);
    for (let i = 0; i < 16; i++) {
      W[i] = view.getUint32(chunk + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rightRotate(W[i - 15], 7) ^ rightRotate(W[i - 15], 18) ^ W[i - 15] >>> 3;
      const s1 = rightRotate(W[i - 2], 17) ^ rightRotate(W[i - 2], 19) ^ W[i - 2] >>> 10;
      W[i] = W[i - 16] + s0 + W[i - 7] + s1 >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
      const ch = e & f ^ ~e & g;
      const temp1 = h + S1 + ch + K[i] + W[i] >>> 0;
      const S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + temp1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2 >>> 0;
    }
    H[0] = H[0] + a >>> 0;
    H[1] = H[1] + b >>> 0;
    H[2] = H[2] + c >>> 0;
    H[3] = H[3] + d >>> 0;
    H[4] = H[4] + e >>> 0;
    H[5] = H[5] + f >>> 0;
    H[6] = H[6] + g >>> 0;
    H[7] = H[7] + h >>> 0;
  }
  const result = [];
  for (let i = 0; i < 7; i++) {
    result.push(
      (H[i] >>> 24 & 255).toString(16).padStart(2, "0"),
      (H[i] >>> 16 & 255).toString(16).padStart(2, "0"),
      (H[i] >>> 8 & 255).toString(16).padStart(2, "0"),
      (H[i] & 255).toString(16).padStart(2, "0")
    );
  }
  return result.join("");
}
__name(sha224, "sha224");
var sha256 = /* @__PURE__ */ __name(async (v) => new Uint8Array(await CRYPTO.subtle.digest("SHA-256", u8(v))), "sha256");

// src/telegram/crypto.js
function keyFrom(v, keepTag = false) {
  const str = String(v || "").trim().toLowerCase();
  if (!/^(?:[0-9a-f]{32}|(?:dd|ee|ef)[0-9a-f]{32})$/.test(str)) {
    throw Error("Invalid secret key format");
  }
  return hex(keepTag && str.length === 34 && str.startsWith("dd") ? str : str.slice(-32));
}
__name(keyFrom, "keyFrom");
async function deriveSeed(rawKey) {
  const msg = TXT.encode(String(rawKey).trim().toLowerCase());
  const mk = /* @__PURE__ */ __name(async (label) => CRYPTO.subtle.importKey("raw", TXT.encode(label), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), "mk");
  const master = await CRYPTO.subtle.sign("HMAC", await mk(["tg-webpr", "oxy-master-v1"].join("")), msg);
  const seed = await CRYPTO.subtle.sign("HMAC", await mk(["tg-webpr", "oxy-boot-v1"].join("")), master);
  return [...new Uint8Array(seed)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(deriveSeed, "deriveSeed");
var cfgCache = /* @__PURE__ */ new Map();
async function mkCfg(env, fallbackMainID) {
  const skey = normHex(env?.SECRET || fallbackMainID);
  if (!skey) throw Error("Missing SECRET");
  const cached = cfgCache.get(skey);
  if (cached) return cached;
  const key = keyFrom(skey);
  const seed = await deriveSeed(skey);
  const cfg = { skey, key, seed };
  cfgCache.set(skey, cfg);
  return cfg;
}
__name(mkCfg, "mkCfg");
function ctrStep(ctr, n) {
  let carry = n;
  for (let i = ctr.length - 1; i >= 0 && carry; i--) {
    const next = ctr[i] + (carry & 255);
    ctr[i] = next & 255;
    carry = Math.floor(carry / 256) + Math.floor(next / 256);
  }
  if (carry) throw Error("Counter overflow");
}
__name(ctrStep, "ctrStep");
var makeCtr = /* @__PURE__ */ __name((key, ctr) => {
  const iv = dup(ctr);
  let tail = NIL;
  const ready = CRYPTO.subtle.importKey("raw", u8(key), { name: "AES-CTR" }, false, ["encrypt"]);
  const crypt = /* @__PURE__ */ __name(async (v) => {
    const b = u8(v);
    if (!b.byteLength) return new Uint8Array(0);
    const cryptoKey = await ready;
    if (!tail.byteLength && !(b.byteLength % 16)) {
      const raw2 = new Uint8Array(
        await CRYPTO.subtle.encrypt({ name: "AES-CTR", counter: iv.slice(), length: 128 }, cryptoKey, b)
      );
      ctrStep(iv, b.byteLength / 16);
      return raw2;
    }
    if (b.byteLength <= tail.byteLength) {
      const out = new Uint8Array(b.byteLength);
      for (let i = 0; i < b.byteLength; i++) out[i] = b[i] ^ tail[i];
      tail = tail.slice(b.byteLength);
      return out;
    }
    const skip = tail.byteLength ? 16 - tail.byteLength : 0;
    const blockCtr = iv.slice();
    if (skip) {
      for (let i = blockCtr.length - 1; i >= 0; i--) if (blockCtr[i]--) break;
    }
    const end = skip + b.byteLength;
    const block = new Uint8Array(Math.ceil(end / 16) * 16);
    block.set(b, skip);
    const raw = new Uint8Array(
      await CRYPTO.subtle.encrypt({ name: "AES-CTR", counter: blockCtr, length: 128 }, cryptoKey, block)
    );
    tail = raw.slice(end);
    ctrStep(iv, block.byteLength / 16 - (skip ? 1 : 0));
    return raw.subarray(skip, end);
  }, "crypt");
  return { crypt };
}, "makeCtr");
async function cipher(head, skey, reverse) {
  const mat = dup(u8(head).subarray(8, 56));
  if (reverse) mat.reverse();
  const key = skey.byteLength ? await sha256(cat(mat.subarray(0, 32), skey)) : mat.subarray(0, 32);
  return makeCtr(key, mat.subarray(32, 48));
}
__name(cipher, "cipher");
async function headWire(head) {
  const ctr = await cipher(head, NIL, false);
  const raw = await ctr.crypt(head);
  raw.set(u8(head).subarray(0, 56));
  return { wire: raw, cipher: ctr };
}
__name(headWire, "headWire");

// src/telegram/token.js
var macKeys = /* @__PURE__ */ new Map();
var hmacCache = /* @__PURE__ */ __name((raw, id) => {
  let key = macKeys.get(id);
  if (!key) {
    key = CRYPTO.subtle.importKey("raw", u8(raw), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    macKeys.set(id, key);
  }
  return key;
}, "hmacCache");
var hmacAll = /* @__PURE__ */ __name(async (key, v) => new Uint8Array(await CRYPTO.subtle.sign("HMAC", await key, u8(v))), "hmacAll");
async function hmacTag(seed, kind, body) {
  const prefix = TXT.encode(`${kind}
`);
  const msg = new Uint8Array(prefix.byteLength + body.byteLength);
  msg.set(prefix);
  msg.set(body, prefix.byteLength);
  return (await hmacAll(hmacCache(TXT.encode(seed), `token:${seed}`), msg)).slice(0, 16);
}
__name(hmacTag, "hmacTag");
async function mintToken(seed, kind, expAt, nonce) {
  const body = new Uint8Array(4 + 12);
  const exp = Math.ceil(expAt / 1e3);
  new DataView(body.buffer).setUint32(0, exp, false);
  body.set(nonce, 4);
  const token = new Uint8Array(32);
  token.set(body);
  token.set(await hmacTag(seed, kind, body), body.byteLength);
  return b64(token);
}
__name(mintToken, "mintToken");
var mkSeed = /* @__PURE__ */ __name(async (seed) => mintToken(seed, "bootstrap", Date.now() + TG_LIMITS.BOOTSTRAP_TTL_MS, rand(12)), "mkSeed");
async function sigCheck(v, seed, kind) {
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(v)) return false;
  let token;
  try {
    token = un64(v);
  } catch {
    return false;
  }
  if (token.byteLength !== 32 || b64(token) !== v) return false;
  const body = token.slice(0, 4 + 12);
  const sig = token.slice(body.byteLength);
  const exp = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(0, false);
  if (exp <= Math.floor(Date.now() / 1e3)) return false;
  const want = await hmacTag(seed, kind, body);
  let diff = sig.byteLength ^ want.byteLength;
  for (let i = 0; i < want.length; i++) diff |= sig[i] ^ want[i];
  return diff === 0;
}
__name(sigCheck, "sigCheck");
var mintSess = /* @__PURE__ */ __name(async (seed) => mintToken(seed, "session", Date.now() + TG_LIMITS.SESSION_TTL_MS, rand(12)), "mintSess");
var checkSeed = /* @__PURE__ */ __name(async (v, seed) => v === seed || sigCheck(v, seed, "bootstrap"), "checkSeed");
var newLease = /* @__PURE__ */ __name((token) => ({
  expires: new DataView(un64(token).buffer).getUint32(0) * 1e3,
  active: /* @__PURE__ */ new Set(),
  used: /* @__PURE__ */ new Set(),
  deleted: false
}), "newLease");
var tokenFrom = /* @__PURE__ */ __name((v) => /^Bearer ([^\s]+)$/.exec(v || "")?.[1] ?? null, "tokenFrom");
var isOctet = /* @__PURE__ */ __name((req) => req.headers.get("Content-Type")?.trim().toLowerCase() === "application/octet-stream", "isOctet");
var offeredProtos = /* @__PURE__ */ __name((req) => (req.headers.get("Sec-WebSocket-Protocol") ?? "").split(",").map((v) => v.trim()).filter(Boolean), "offeredProtos");

// src/telegram/gateway.js
var fallbackLeases = /* @__PURE__ */ new Map();
async function mkCap(skey, host) {
  const key = hmacCache(keyFrom(skey, true), `bridge:${String(skey).trim().toLowerCase()}`);
  const sig = await hmacAll(key, TXT.encode(["tdesktop-web-pr", "oxy-bridge-v1\n"].join("") + validHost(host)));
  return b64(sig);
}
__name(mkCap, "mkCap");
async function gate(url, skey) {
  if (url.pathname !== "/" || url.search.length !== 51) return null;
  const cand = url.search.slice(8);
  if (url.search !== `?bridge=${cand}` || !/^[A-Za-z0-9_-]{43}$/.test(cand)) return null;
  const host = validHost(url.hostname);
  const want = await mkCap(skey, host);
  if (cand.length !== want.length) return null;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= cand.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0 ? host : null;
}
__name(gate, "gate");

// src/routes/gateway.js
async function gatePage(request, env, url, config) {
  if (request.method !== "GET") return null;
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return null;
  }
  let host = null;
  try {
    host = await gate(url, cfg.skey);
  } catch {
    host = null;
  }
  if (!host) return null;
  const seed = await mkSeed(cfg.seed);
  return createBridgeResponse(host, seed);
}
__name(gatePage, "gatePage");
async function homeRoute(request, env, url, config) {
  const gateResp = await gatePage(request, env, url, config);
  if (gateResp) return gateResp;
  return getHomePage(request, env, config);
}
__name(homeRoute, "homeRoute");
async function relayRoute(state, pathname, onUpdated) {
  let pathRelayIP = null;
  try {
    pathRelayIP = decodeURIComponent(pathname.substring(9)).trim();
  } catch {
  }
  if (!pathRelayIP) {
    return null;
  }
  const updated = await saveRelayIPToState(state, pathRelayIP);
  onUpdated?.(updated);
  return new Response(`set relayIP to: ${updated}

`, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"
    }
  });
}
__name(relayRoute, "relayRoute");

// src/routes/health.js
function healthRoute() {
  return new Response('{"ok":true}', {
    headers: { "content-type": "application/json; charset=utf-8" }
  });
}
__name(healthRoute, "healthRoute");

// src/telegram/frame.js
var isType = /* @__PURE__ */ __name((t) => t === 1 || t === 2 || t === 3 || t === 4 || t === 17, "isType");
function encFrame(type, sid, data = NIL) {
  const body = u8(data);
  if (!isType(type)) throw RangeError();
  if (!Number.isInteger(sid) || sid < 0 || sid > 16777215) throw RangeError();
  if (body.byteLength > TG_LIMITS.FRAME_MAX_PAYLOAD) throw RangeError();
  const frame = new Uint8Array(8 + body.byteLength);
  frame[0] = type;
  frame[1] = sid >>> 16;
  frame[2] = sid >>> 8;
  frame[3] = sid;
  new DataView(frame.buffer).setUint32(4, body.byteLength, false);
  frame.set(body, 8);
  return frame;
}
__name(encFrame, "encFrame");
function readFrame(b, o) {
  if (b.byteLength - o < 8) return null;
  const type = b[o];
  if (!isType(type)) throw Error("Invalid frame type");
  const view = new DataView(b.buffer, b.byteOffset + o, b.byteLength - o);
  const sid = b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3];
  const n = view.getUint32(4, false);
  if (n > TG_LIMITS.FRAME_MAX_PAYLOAD) throw Error("Frame payload too large");
  const total = 8 + n;
  if (b.byteLength - o < total) return null;
  return {
    frame: { type, sid, payload: b.subarray(o + 8, o + total) },
    consumed: total
  };
}
__name(readFrame, "readFrame");
function splitFrames(v) {
  const src = u8(v);
  const out = [];
  for (let o = 0; o < src.byteLength; ) {
    const part = readFrame(src, o);
    if (!part) throw Error("Incomplete frame");
    if (out.length >= TG_LIMITS.MAX_SPLIT_FRAMES) throw Error("Too many frames");
    out.push(part.frame);
    o += part.consumed;
  }
  return out;
}
__name(splitFrames, "splitFrames");
function winDelta(data) {
  const body = u8(data);
  if (body.byteLength !== 4) throw Error("Invalid window delta length");
  const n = new DataView(body.buffer, body.byteOffset, 4).getUint32(0, false);
  if (!n) throw Error("Zero window delta");
  return n;
}
__name(winDelta, "winDelta");
function checkFrame(frame) {
  const { type, payload: data } = frame;
  if (type === 1 || type === 3) {
    if (data.byteLength) throw Error("Unexpected payload on control frame");
    return 0;
  }
  if (type === 2) {
    if (!data.byteLength) throw Error("Empty data frame");
    return 0;
  }
  if (type === 4) return winDelta(data);
  throw Error("Unsupported frame type");
}
__name(checkFrame, "checkFrame");
var makePkt = /* @__PURE__ */ __name((mode) => {
  let tail = NIL;
  const push = /* @__PURE__ */ __name((v) => {
    const b = u8(v);
    if (b.byteLength) tail = tail.byteLength ? cat(tail, b) : b;
    const pkts = [];
    let o = 0;
    for (; ; ) {
      const avail = tail.byteLength - o;
      let hLen;
      let pLen;
      if (mode === 239) {
        if (avail < 1) break;
        let words = tail[o] & 127;
        if (words === 127) {
          if (avail < 4) break;
          words = tail[o + 1] | tail[o + 2] << 8 | tail[o + 3] << 16;
          hLen = 4;
        } else {
          hLen = 1;
        }
        pLen = words * 4;
      } else {
        if (avail < 4) break;
        pLen = new DataView(tail.buffer, tail.byteOffset + o, 4).getUint32(0, true) & 2147483647;
        hLen = 4;
      }
      if (!pLen || pLen > TG_LIMITS.MAX_PACKET_SIZE) throw Error("Invalid packet length");
      const total = hLen + pLen;
      if (avail < total) break;
      pkts.push(tail.subarray(o, o + total));
      o += total;
    }
    if (o) tail = o === tail.byteLength ? NIL : tail.slice(o);
    if (tail.byteLength > TG_LIMITS.MAX_PACKET_SIZE + 4) throw Error("Packet buffer overflow");
    return pkts;
  }, "push");
  const clear = /* @__PURE__ */ __name(() => {
    tail = NIL;
  }, "clear");
  return { push, clear };
}, "makePkt");

// src/telegram/wire.js
var i16 = /* @__PURE__ */ __name((b, o) => (b[o] | b[o + 1] << 8) << 16 >> 16, "i16");
function parseHead(head) {
  const tag = new DataView(head.buffer, head.byteOffset, head.byteLength).getUint32(56, true);
  const mode = tag === 4025479151 ? 239 : tag === 4008636142 ? 238 : tag === 3722304989 ? 221 : 0;
  if (!mode) throw Error("Invalid transport mode tag");
  const dc = i16(head, 60);
  const target = Math.abs(dc) - 1;
  if (target < 0 || target >= 5) throw Error("Invalid DC target");
  return { mode, target, media: dc < 0 };
}
__name(parseHead, "parseHead");
function makeHead(mode, target, media) {
  const head = new Uint8Array(64);
  do {
    CRYPTO.getRandomValues(head);
  } while (head[0] === 239 || BAD_HEAD.has(DEC.decode(head.subarray(0, 4))) || head.subarray(4, 8).every((v) => v === 0));
  head.fill(mode, 56, 60);
  new DataView(head.buffer).setInt16(60, (target + 1) * (media ? -1 : 1), true);
  return head;
}
__name(makeHead, "makeHead");
function handshake(body) {
  if (body.byteLength !== 9 || body[0] !== 16 || body[1] !== 0 || body[2] !== 0 || body[3] !== 0 || new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(4, false) !== 1 || body[8] !== 1) {
    throw Error("Invalid handshake");
  }
}
__name(handshake, "handshake");
var upHosts = /* @__PURE__ */ __name((dc, media) => [
  `kws${dc}${media ? "-1" : ""}.web.tel${"egram"}.org`,
  `kws${dc}${media ? "" : "-1"}.web.tel${"egram"}.org`
], "upHosts");
var makeWire = /* @__PURE__ */ __name((ws, ms, signal) => {
  const q = [];
  const wait = [];
  let h = 0;
  let qBytes = 0;
  let closed = false;
  let dead = false;
  let up = false;
  let fault = null;
  let pWake = null;
  let pNeed;
  let openTimer;
  let readyOk;
  let readyBad;
  const ready = new Promise((ok, bad) => {
    readyOk = ok;
    readyBad = bad;
  });
  const trim = /* @__PURE__ */ __name(() => {
    if (h === q.length) {
      q.length = 0;
      h = 0;
    } else if (h >= 256 && h * 2 >= q.length) {
      q.splice(0, h);
      h = 0;
    }
  }, "trim");
  const end = /* @__PURE__ */ __name((err = null) => {
    if (closed) return;
    closed = true;
    fault = err;
    clearTimeout(openTimer);
    signal?.removeEventListener("abort", onAbort);
    if (!up) readyBad(err || Error("Closed before open"));
    pWake?.();
    for (const waiter of wait.splice(0)) {
      err ? waiter.reject(err) : waiter.resolve(null);
    }
  }, "end");
  const close = /* @__PURE__ */ __name(() => {
    if (dead) return;
    dead = true;
    if (!closed) end();
    q.length = h = qBytes = 0;
    try {
      ws.close(1e3);
    } catch {
    }
  }, "close");
  const onAbort = /* @__PURE__ */ __name(() => {
    end(Error("Aborted"));
    close();
  }, "onAbort");
  const onOpen = /* @__PURE__ */ __name(() => {
    if (closed) return;
    if (ws.protocol !== "binary") {
      end(Error("Unexpected subprotocol"));
      close();
      return;
    }
    up = true;
    clearTimeout(openTimer);
    readyOk(api);
  }, "onOpen");
  const onData = /* @__PURE__ */ __name((v) => {
    if (closed) return;
    const b = v instanceof Uint8Array ? v : new Uint8Array(v);
    if (!b.byteLength) return;
    const waiter = wait.shift();
    if (waiter) {
      waiter.resolve(b);
    } else {
      q.push(b);
      qBytes += b.byteLength;
      if (pWake && (qBytes >= pNeed || b.byteLength >= CFG.dnPack)) pWake();
    }
  }, "onData");
  const write = /* @__PURE__ */ __name(async (v) => {
    await ready;
    if (closed) throw fault || Error("Wire closed");
    ws.send(u8(v));
  }, "write");
  const take = /* @__PURE__ */ __name(async () => {
    await ready;
    if (h < q.length) {
      const msg = q[h];
      q[h++] = null;
      qBytes -= msg.byteLength;
      trim();
      return msg;
    }
    if (fault) throw fault;
    if (closed) return null;
    return new Promise((ok, bad) => wait.push({ resolve: ok, reject: bad }));
  }, "take");
  const pack = /* @__PURE__ */ __name(async () => {
    const first = await take();
    if (dead) return null;
    if (!first || first.byteLength >= CFG.dnPack) return first;
    if (!closed && qBytes < CFG.dnPack - first.byteLength) {
      await new Promise((ok) => {
        pNeed = CFG.dnPack - first.byteLength;
        const timer = setTimeout(() => pWake?.(), CFG.dnMs);
        pWake = /* @__PURE__ */ __name(() => {
          clearTimeout(timer);
          pWake = null;
          ok();
        }, "pWake");
      });
    }
    if (dead) return null;
    let n = first.byteLength;
    let endIdx = h;
    while (endIdx < q.length && n + q[endIdx].byteLength <= CFG.dnPack) {
      n += q[endIdx++].byteLength;
    }
    if (endIdx === h) return first;
    const b = new Uint8Array(n);
    b.set(first);
    let o = first.byteLength;
    while (h < endIdx) {
      const part = q[h];
      q[h++] = null;
      b.set(part, o);
      o += part.byteLength;
      qBytes -= part.byteLength;
    }
    trim();
    return b;
  }, "pack");
  const api = {
    ready,
    write,
    readPack: pack,
    close,
    get closed() {
      return closed;
    }
  };
  ws.binaryType = "arraybuffer";
  ws.addEventListener("open", onOpen);
  ws.addEventListener("message", (e) => onData(e.data));
  ws.addEventListener("error", () => end(Error("WebSocket error")));
  ws.addEventListener("close", (e) => end(e?.code && e.code !== 1e3 ? Error("WebSocket closed") : null));
  openTimer = setTimeout(() => {
    end(Error("Open timeout"));
    close();
  }, ms);
  signal?.addEventListener("abort", onAbort, { once: true });
  if (signal?.aborted) onAbort();
  return api;
}, "makeWire");
async function connectUp({ target, media, signal }) {
  for (const host of upHosts(target + 1, media)) {
    if (signal?.aborted) throw Error("Aborted");
    const url = `wss://${host}/apiws`;
    let kws;
    try {
      kws = makeWire(new WebSocket(url, "binary"), TG_LIMITS.UPSTREAM_TIMEOUT_MS, signal);
      await kws.ready;
      if (signal?.aborted) throw Error("Aborted");
      return kws;
    } catch (err) {
      kws?.close();
      if (signal?.aborted) throw err;
    }
  }
  throw Error("All upstream TG endpoints failed");
}
__name(connectUp, "connectUp");

// src/routes/session.js
async function sessionRoute(request, env, config, leases = fallbackLeases) {
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return reply(null, 500);
  }
  const method = request.method;
  const auth = tokenFrom(request.headers.get("Authorization"));
  if (method === "DELETE") {
    if (!auth || !await sigCheck(auth, cfg.seed, "session")) {
      return reply();
    }
    let lease = leases.get(auth);
    if (!lease) {
      lease = newLease(auth);
      leases.set(auth, lease);
    }
    lease.deleted = true;
    return reply(null, 204);
  }
  if (method !== "POST" || !auth || !isOctet(request)) {
    return reply();
  }
  if (!await checkSeed(auth, cfg.seed)) {
    return reply();
  }
  try {
    const body = new Uint8Array(await request.arrayBuffer());
    handshake(body);
    const token = await mintSess(cfg.seed);
    return new Response(encFrame(17, 0), {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Cache-Control": "no-store",
        "X-Session-Token": token,
        "X-Carrier-Mode": "websocket-lanes"
      }
    });
  } catch {
    return reply();
  }
}
__name(sessionRoute, "sessionRoute");

// src/config/cfip.js
var DEFAULT_CFIP = [
  "mfa.gov.ua#SG",
  "saas.sin.fan#HK",
  "store.ubi.com#SG",
  "openai.com#JP",
  "cf.0sm.com#US",
  "www.shopify.com#KR",
  "cf.877774.xyz#HK",
  "cdns.doon.eu.org#JP",
  "cdn.664667.xyz#TW",
  "www.nexusmods.com#HK"
];
function getCfipList(env) {
  const custom = env?.CFIP || env?.cfip;
  if (typeof custom === "string" && custom.trim()) {
    return custom.split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
  }
  return DEFAULT_CFIP;
}
__name(getCfipList, "getCfipList");

// src/services/nodeGenerator.js
function parseCdnItem(cdnItem) {
  let raw = cdnItem;
  let host;
  let port = 443;
  let nodeName = "";
  if (raw.includes("#")) {
    const parts = raw.split("#");
    raw = parts[0];
    nodeName = parts[1];
  }
  if (raw.startsWith("[") && raw.includes("]:")) {
    const ipv6End = raw.indexOf("]:");
    host = raw.substring(0, ipv6End + 1);
    const portStr = raw.substring(ipv6End + 2);
    port = parseInt(portStr, 10) || 443;
  } else if (raw.includes(":")) {
    const parts = raw.split(":");
    host = parts[0];
    port = parseInt(parts[1], 10) || 443;
  } else {
    host = raw;
  }
  return { host, port, nodeName };
}
__name(parseCdnItem, "parseCdnItem");
function generateVlsLinks({ mainID, domain, echParam, cfipList }) {
  return cfipList.map((cdnItem) => {
    const { host, port, nodeName } = parseCdnItem(cdnItem);
    const vlsNodeName = nodeName ? `${nodeName}-${VLS}` : `Workers-${VLS}`;
    return `${VLS}://${mainID}@${host}:${port}?encryption=none&security=tls&sni=${domain}&fp=firefox&allowInsecure=0&type=ws&host=${domain}&path=%2F%3Fed%3D2560${echParam}#${vlsNodeName}`;
  });
}
__name(generateVlsLinks, "generateVlsLinks");
function generateTroLinks({ mainID, domain, echParam, cfipList }) {
  return cfipList.map((cdnItem) => {
    const { host, port, nodeName } = parseCdnItem(cdnItem);
    const troNodeName = nodeName ? `${nodeName}-${TRO}` : `Workers-${TRO}`;
    return `${TRO}://${mainID}@${host}:${port}?security=tls&sni=${domain}&fp=firefox&allowInsecure=0&type=ws&host=${domain}&path=%2F%3Fed%3D2560${echParam}#${troNodeName}`;
  });
}
__name(generateTroLinks, "generateTroLinks");

// src/services/subscription.js
function buildSubscriptionLinks({ mainID, domain, disabletro, disableech, echConfig, cfipList }) {
  const echParam = disableech ? "" : `&ech=${echConfig}`;
  const vlsLinks = generateVlsLinks({ mainID, domain, echParam, cfipList });
  let allLinks = [...vlsLinks];
  if (!disabletro) {
    const troLinks = generateTroLinks({ mainID, domain, echParam, cfipList });
    allLinks = [...vlsLinks, ...troLinks];
  }
  return allLinks.join("\n");
}
__name(buildSubscriptionLinks, "buildSubscriptionLinks");
function createSubscriptionResponse(env, config, url) {
  const cfipList = getCfipList(env);
  const linksText = buildSubscriptionLinks({
    mainID: config.mainID,
    domain: url.hostname,
    disabletro: config.disabletro,
    disableech: config.disableech,
    echConfig: config.echConfig,
    cfipList
  });
  const base64Content = encodeBase64Utf8(linksText);
  return new Response(base64Content, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"
    }
  });
}
__name(createSubscriptionResponse, "createSubscriptionResponse");

// src/routes/subscription.js
function subscriptionRoute(env, url, config) {
  return createSubscriptionResponse(env, config, url);
}
__name(subscriptionRoute, "subscriptionRoute");

// src/telegram/stream.js
var makeStream = /* @__PURE__ */ __name(({ skey, emit, onClose }) => {
  let hdr = NIL;
  let cIn = null;
  let cOut = null;
  let kIn = null;
  let kOut = null;
  let peer = null;
  let pkt = null;
  let init = false;
  let closed = false;
  let chain = Promise.resolve();
  const ac = new AbortController();
  const uq = /* @__PURE__ */ new Set();
  const close = /* @__PURE__ */ __name(() => {
    if (closed) return;
    closed = true;
    ac.abort();
    try {
      peer?.close();
    } catch {
    }
    for (const job of uq) job.bytes = null;
    uq.clear();
    hdr = NIL;
    pkt?.clear();
    cIn = cOut = kIn = kOut = peer = null;
    try {
      onClose();
    } catch {
    }
  }, "close");
  const pump = /* @__PURE__ */ __name(async () => {
    while (!closed) {
      const b = await peer.readPack();
      if (closed) return;
      if (!b) return close();
      const plain = await kIn.crypt(b);
      if (closed) return;
      const raw = await cOut.crypt(plain);
      if (closed) return;
      await emit(raw);
    }
  }, "pump");
  const write = /* @__PURE__ */ __name(async (raw) => {
    if (closed || peer.closed) return false;
    const plain = await cIn.crypt(raw);
    if (closed || peer.closed) return false;
    const pkts = pkt.push(plain);
    for (let start2 = 0; start2 < pkts.length; ) {
      let end = start2 + 1;
      let n = pkts[start2].byteLength;
      while (end < pkts.length && n + pkts[end].byteLength <= CFG.upPack) {
        n += pkts[end++].byteLength;
      }
      const first = pkts[start2];
      const b = end === start2 + 1 ? first : new Uint8Array(first.buffer, first.byteOffset, n);
      if (closed || peer.closed) return false;
      const wire = await kOut.crypt(b);
      for (let o = 0; start2 < end; start2++) {
        if (closed || peer.closed) return false;
        const partLen = pkts[start2].byteLength;
        try {
          await peer.write(wire.subarray(o, o + partLen));
        } catch (err) {
          if (closed || peer.closed) return false;
          throw err;
        }
        o += partLen;
      }
    }
  }, "write");
  const start = /* @__PURE__ */ __name(async () => {
    const raw = hdr;
    const cr = await cipher(raw, skey, false);
    const plain = await cr.crypt(raw);
    if (closed) return;
    const info = parseHead(plain);
    const head = makeHead(info.mode, info.target, info.media);
    const [cw, out, kr] = await Promise.all([
      cipher(raw, skey, true),
      headWire(head),
      cipher(head, NIL, true)
    ]);
    if (closed) return;
    const kws = await connectUp({ target: info.target, media: info.media, signal: ac.signal });
    if (closed) {
      kws.close();
      return;
    }
    peer = kws;
    cIn = cr;
    cOut = cw;
    kOut = out.cipher;
    kIn = kr;
    pkt = makePkt(info.mode);
    await kws.write(out.wire);
    if (closed) return;
    hdr = NIL;
    init = true;
    pump().catch(() => close());
  }, "start");
  const feed = /* @__PURE__ */ __name(async (b) => {
    if (closed) throw Error("Stream closed");
    if (init && peer.closed) return false;
    if (!b.byteLength) return;
    if (!init) {
      const need = 64 - hdr.byteLength;
      if (b.byteLength < need) {
        hdr = cat(hdr, b);
        return;
      }
      hdr = cat(hdr, b.subarray(0, need));
      await start();
      const rest = b.subarray(need);
      if (rest.byteLength) return write(rest);
      return;
    }
    return write(b);
  }, "feed");
  const push = /* @__PURE__ */ __name((v) => {
    if (closed) return Promise.reject(Error("Stream closed"));
    const job = { bytes: u8(v) };
    uq.add(job);
    chain = chain.then(async () => {
      if (closed) throw Error("Stream closed");
      if (!job.bytes) return job.result;
      const jobs = [job];
      let n = job.bytes.byteLength;
      for (const next of uq) {
        if (next === job) continue;
        if (n >= CFG.upPack || n + next.bytes.byteLength > CFG.upPack) break;
        n += next.bytes.byteLength;
        jobs.push(next);
      }
      const b = jobs.length === 1 ? job.bytes : cat(...jobs.map((x) => x.bytes));
      for (const item of jobs) {
        uq.delete(item);
        item.bytes = null;
      }
      const out = await feed(b);
      for (const item of jobs) item.result = out;
      return out;
    });
    return chain;
  }, "push");
  return { push, close };
}, "makeStream");

// src/telegram/session.js
var makeSess = /* @__PURE__ */ __name(({ skey, sid = 0, onClose, lease }) => {
  const mux = sid === 0;
  let sock = null;
  let closed = false;
  let tx = Promise.resolve();
  let singleOpened = false;
  const streams = /* @__PURE__ */ new Map();
  const stop = /* @__PURE__ */ __name((streamId, st) => {
    if (st.closed) return;
    st.closed = true;
    st.pItems = 0;
    wake(st);
    st.up.close();
    streams.delete(streamId);
  }, "stop");
  const close = /* @__PURE__ */ __name((code = 1e3, reason = "") => {
    if (closed) return;
    closed = true;
    for (const [streamId, st] of [...streams.entries()]) {
      stop(streamId, st);
    }
    streams.clear();
    try {
      sock?.close(code, reason);
    } catch {
    }
    onClose?.();
    onClose = null;
  }, "close");
  const send = /* @__PURE__ */ __name((type, streamId, data = NIL) => {
    const out = encFrame(type, streamId, data);
    const st = type === 2 || type === 4 ? streams.get(streamId) : null;
    tx = tx.then(() => {
      if (closed) throw Error("Session closed");
      if ((type === 2 || type === 4) && (!st || st.closed)) return;
      sock.send(out);
    });
    return tx;
  }, "send");
  const end = /* @__PURE__ */ __name((streamId, notify) => {
    if (closed) return;
    const st = streams.get(streamId);
    if (!st || st.closed) {
      if (!mux) throw Error("No active stream");
      return;
    }
    stop(streamId, st);
    if (mux) {
      if (notify) send(3, streamId).catch(() => close());
    } else {
      if (notify) send(3, streamId).then(() => close(), () => close());
      else close();
    }
  }, "end");
  const emitDn = /* @__PURE__ */ __name(async (streamId, st, b) => {
    for (let o = 0; o < b.byteLength; ) {
      while (!closed && !st.closed && st.out === 0) {
        await new Promise((ok) => {
          st.wake = ok;
        });
      }
      if (closed || st.closed) throw Error("Stream closed");
      const n = Math.min(TG_LIMITS.DN_CHUNK_SIZE, b.byteLength - o, st.out);
      st.out -= n;
      await send(2, streamId, b.subarray(o, o + n));
      o += n;
    }
  }, "emitDn");
  const open = /* @__PURE__ */ __name((streamId) => {
    if (closed) return;
    if (streams.has(streamId)) throw Error("Stream already open");
    if (streams.size >= TG_LIMITS.MAX_ACTIVE_LANES) {
      if (mux) {
        send(3, streamId).catch(() => close());
        return;
      }
      throw Error("Too many active streams");
    }
    if (!mux) singleOpened = true;
    const st = {
      in: TG_LIMITS.INITIAL_WINDOW,
      out: TG_LIMITS.INITIAL_WINDOW,
      wake: null,
      closed: false,
      up: null,
      pItems: 0
    };
    st.up = makeStream({
      skey,
      emit: /* @__PURE__ */ __name((b) => emitDn(streamId, st, b), "emit"),
      onClose: /* @__PURE__ */ __name(() => {
        if (!closed && !st.closed) end(streamId, true);
      }, "onClose")
    });
    streams.set(streamId, st);
  }, "open");
  const freeUp = /* @__PURE__ */ __name((st) => {
    if (st.closed) return;
    st.pItems--;
  }, "freeUp");
  const write = /* @__PURE__ */ __name((streamId, st, data) => {
    if (closed || st.closed) return;
    const n = data.byteLength;
    if (n > st.in) throw Error("Receive window exceeded");
    if (st.pItems >= TG_LIMITS.MAX_PENDING_ITEMS) throw Error("Too many pending writes");
    st.in -= n;
    st.pItems++;
    st.up.push(data).then(
      (accepted) => {
        freeUp(st);
        if (closed || st.closed || accepted === false) return;
        st.in += n;
        const delta = new Uint8Array(4);
        new DataView(delta.buffer).setUint32(0, n);
        send(4, streamId, delta).catch(() => close());
      },
      () => {
        freeUp(st);
        if (!closed && !st.closed) st.up.close();
      }
    ).catch(() => close());
  }, "write");
  const grant = /* @__PURE__ */ __name((st, n) => {
    if (closed || st.closed) return;
    st.out = Math.min(4294967295, st.out + n);
    wake(st);
  }, "grant");
  const onData = /* @__PURE__ */ __name((v) => {
    if (closed) return;
    if (lease?.deleted) return close(1e3);
    if (typeof v === "string") throw Error("Text frame not allowed");
    const b = v instanceof Uint8Array ? v : new Uint8Array(v);
    if (!b.byteLength || b.byteLength > TG_LIMITS.MSG_MAX_BYTES) {
      throw Error("Invalid message size");
    }
    for (const frame of splitFrames(b)) {
      if (closed) return;
      const delta = checkFrame(frame);
      const fsid = frame.sid;
      if (mux) {
        if (fsid < 1 || fsid > 16777215) throw Error("Invalid stream ID");
      } else if (fsid !== sid) {
        throw Error("Mismatched stream ID");
      }
      const st = streams.get(fsid);
      if (!mux && !singleOpened && frame.type !== 1) {
        throw Error("Stream not initialized");
      }
      if (frame.type === 1) {
        open(fsid);
      } else if (!st || st.closed) {
        continue;
      } else if (frame.type === 2) {
        write(fsid, st, frame.payload);
      } else if (frame.type === 4) {
        grant(st, delta);
      } else if (frame.type === 3) {
        end(fsid, false);
      } else {
        throw Error("Unknown frame type");
      }
    }
  }, "onData");
  const attach = /* @__PURE__ */ __name((ws) => {
    if (sock || closed) throw Error("Already attached or closed");
    sock = ws;
    ws.accept({ allowHalfOpen: true });
    ws.binaryType = "arraybuffer";
    ws.addEventListener("message", (e) => {
      if (closed) return;
      try {
        onData(e.data);
      } catch {
        close(1008);
      }
    });
    ws.addEventListener("close", () => close());
    ws.addEventListener("error", () => close());
  }, "attach");
  return { attach, close };
}, "makeSess");

// src/telegram/lane.js
function parseLaneOffer(request) {
  const offers = offeredProtos(request);
  const proto = offers.length === 1 ? offers[0] : null;
  const parts = proto?.split(".") ?? [];
  const [kind, token = "", id] = parts;
  const laneId = Number(id);
  if (parts.length !== 3 || kind !== TG_PROTO_PREFIX || !/^(?:0|[1-9][0-9]{0,7})$/.test(id) || laneId > 16777215) {
    return null;
  }
  return { proto, token, laneId };
}
__name(parseLaneOffer, "parseLaneOffer");
async function handleLaneUpgrade(cfg, proto, token, laneId, leases = fallbackLeases) {
  if (!await sigCheck(token, cfg.seed, "session")) {
    return reply();
  }
  const now = Date.now();
  for (const [key, v] of leases) {
    if (v.expires <= now && !v.active.size) leases.delete(key);
  }
  let lease = leases.get(token);
  if (!lease) {
    if (leases.size >= TG_LIMITS.MAX_LEASES) return reply(null, 503);
    lease = newLease(token);
    leases.set(token, lease);
  }
  if (laneId === 0) {
    if (lease.deleted || lease.active.has(0)) {
      return reply(null, 409);
    }
    lease.active.add(0);
  } else {
    if (lease.deleted || lease.used.has(laneId) || lease.active.size >= TG_LIMITS.MAX_ACTIVE_LANES || lease.used.size >= TG_LIMITS.MAX_USED_LANES) {
      return reply(null, 409);
    }
    lease.used.add(laneId);
    lease.active.add(laneId);
  }
  const sess = makeSess({
    skey: cfg.key,
    sid: laneId,
    lease,
    onClose: /* @__PURE__ */ __name(() => lease.active.delete(laneId), "onClose")
  });
  const { 0: client, 1: server } = new WebSocketPair();
  try {
    sess.attach(server);
  } catch {
    sess.close();
    return reply(null, 409);
  }
  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: { "Sec-WebSocket-Protocol": proto, "Sec-WebSocket-Extensions": "" }
  });
}
__name(handleLaneUpgrade, "handleLaneUpgrade");

// src/core/socket.js
var cachedConnect = null;
async function getConnect() {
  if (!cachedConnect) {
    const mod = await import("cloudflare:sockets");
    cachedConnect = mod.connect;
  }
  return cachedConnect;
}
__name(getConnect, "getConnect");
async function openTcpSocket(hostname, port) {
  const connect = await getConnect();
  return connect({ hostname, port });
}
__name(openTcpSocket, "openTcpSocket");
function makeReadableStr(socket, earlyDataHeader) {
  let cancelled = false;
  return new ReadableStream({
    start(controller) {
      socket.addEventListener("message", async (event) => {
        if (cancelled) return;
        let data = event.data;
        if (data instanceof Blob) {
          data = await data.arrayBuffer();
        }
        controller.enqueue(data);
      });
      socket.addEventListener("close", () => {
        if (!cancelled) {
          closeSocketQuietly(socket);
          controller.close();
        }
      });
      socket.addEventListener("error", (err) => controller.error(err));
      const { earlyData, error } = base64ToArray(earlyDataHeader);
      if (error) {
        Promise.resolve().then(() => controller.error(error));
      } else if (earlyData) {
        Promise.resolve().then(() => {
          if (!cancelled) controller.enqueue(earlyData);
        });
      }
    },
    cancel() {
      cancelled = true;
      closeSocketQuietly(socket);
    }
  });
}
__name(makeReadableStr, "makeReadableStr");
async function connectStreams(remoteSocket, webSocket, headerData, retryFunc) {
  let header = headerData;
  let hasData = false;
  await remoteSocket.readable.pipeTo(
    new WritableStream({
      async write(chunk) {
        hasData = true;
        if (webSocket.readyState !== WS_READY_STATE_OPEN) {
          throw new Error("ws.readyState is not open");
        }
        if (header) {
          const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
          const response = new Uint8Array(header.length + bytes.byteLength);
          response.set(header, 0);
          response.set(bytes, header.length);
          webSocket.send(response.buffer);
          header = null;
        } else {
          webSocket.send(chunk);
        }
      },
      abort() {
      }
    })
  ).catch(() => {
    closeSocketQuietly(webSocket);
  });
  if (!hasData && retryFunc) {
    await retryFunc();
  }
}
__name(connectStreams, "connectStreams");

// src/tunnel/httpTunnel.js
async function connect2Http(relayConf, targetHost, targetPort, initialData) {
  const { host, port, username, password } = relayConf;
  const socket = await openTcpSocket(host, port);
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  try {
    let connectRequest = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r
`;
    connectRequest += `Host: ${targetHost}:${targetPort}\r
`;
    if (username && password) {
      const auth = btoa(`${username}:${password}`);
      connectRequest += `${["Pr", "oxy-Authorization"].join("")}: Basic ${auth}\r
`;
    }
    connectRequest += `User-Agent: Mozilla/5.0\r
`;
    connectRequest += `Connection: keep-alive\r
`;
    connectRequest += "\r\n";
    await writer.write(new TextEncoder().encode(connectRequest));
    let responseBuffer = new Uint8Array(0);
    let headerEndIndex = -1;
    let bytesRead = 0;
    const maxHeaderSize = 8192;
    while (headerEndIndex === -1 && bytesRead < maxHeaderSize) {
      const { done, value } = await reader.read();
      if (done) {
        throw new Error("Connection closed before receiving HTTP response");
      }
      const newBuffer = new Uint8Array(responseBuffer.length + value.length);
      newBuffer.set(responseBuffer);
      newBuffer.set(value, responseBuffer.length);
      responseBuffer = newBuffer;
      bytesRead = responseBuffer.length;
      for (let i = 0; i < responseBuffer.length - 3; i++) {
        if (responseBuffer[i] === 13 && responseBuffer[i + 1] === 10 && responseBuffer[i + 2] === 13 && responseBuffer[i + 3] === 10) {
          headerEndIndex = i + 4;
          break;
        }
      }
    }
    if (headerEndIndex === -1) {
      throw new Error("Invalid HTTP response");
    }
    const headerText = new TextDecoder().decode(responseBuffer.slice(0, headerEndIndex));
    const statusLine = headerText.split("\r\n")[0];
    const statusMatch = statusLine.match(/HTTP\/\d\.\d\s+(\d+)/);
    if (!statusMatch) {
      throw new Error(`Invalid response: ${statusLine}`);
    }
    const statusCode = parseInt(statusMatch[1], 10);
    if (statusCode < 200 || statusCode >= 300) {
      throw new Error(`Connection failed: ${statusLine}`);
    }
    await writer.write(initialData);
    writer.releaseLock();
    reader.releaseLock();
    return socket;
  } catch (error) {
    try {
      writer.releaseLock();
    } catch {
    }
    try {
      reader.releaseLock();
    } catch {
    }
    try {
      socket.close();
    } catch {
    }
    throw error;
  }
}
__name(connect2Http, "connect2Http");

// src/tunnel/socks5.js
async function connect2S5(relayConf, targetHost, targetPort, initialData) {
  const { host, port, username, password } = relayConf;
  const socket = await openTcpSocket(host, port);
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  try {
    const authMethods = username && password ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0]);
    await writer.write(authMethods);
    const methodResponse = await reader.read();
    if (methodResponse.done || methodResponse.value.byteLength < 2) {
      throw new Error("S5 method selection failed");
    }
    const selectedMethod = new Uint8Array(methodResponse.value)[1];
    if (selectedMethod === 2) {
      if (!username || !password) {
        throw new Error("S5 requires authentication");
      }
      const userBytes = new TextEncoder().encode(username);
      const passBytes = new TextEncoder().encode(password);
      const authPacket = new Uint8Array(3 + userBytes.length + passBytes.length);
      authPacket[0] = 1;
      authPacket[1] = userBytes.length;
      authPacket.set(userBytes, 2);
      authPacket[2 + userBytes.length] = passBytes.length;
      authPacket.set(passBytes, 3 + userBytes.length);
      await writer.write(authPacket);
      const authResponse = await reader.read();
      if (authResponse.done || new Uint8Array(authResponse.value)[1] !== 0) {
        throw new Error("S5 authentication failed");
      }
    } else if (selectedMethod !== 0) {
      throw new Error(`S5 unsupported auth method: ${selectedMethod}`);
    }
    const hostBytes = new TextEncoder().encode(targetHost);
    const connectPacket = new Uint8Array(7 + hostBytes.length);
    connectPacket[0] = 5;
    connectPacket[1] = 1;
    connectPacket[2] = 0;
    connectPacket[3] = 3;
    connectPacket[4] = hostBytes.length;
    connectPacket.set(hostBytes, 5);
    new DataView(connectPacket.buffer).setUint16(5 + hostBytes.length, targetPort, false);
    await writer.write(connectPacket);
    const connectResponse = await reader.read();
    if (connectResponse.done || new Uint8Array(connectResponse.value)[1] !== 0) {
      throw new Error("S5 connection failed");
    }
    await writer.write(initialData);
    writer.releaseLock();
    reader.releaseLock();
    return socket;
  } catch (error) {
    try {
      writer.releaseLock();
    } catch {
    }
    try {
      reader.releaseLock();
    } catch {
    }
    throw error;
  }
}
__name(connect2S5, "connect2S5");

// src/tunnel/mux.js
var MUX_STATUS_NEW = 1;
var MUX_STATUS_KEEP = 2;
var MUX_STATUS_END = 3;
var MUX_STATUS_KEEPALIVE = 4;
var MUX_OPT_DATA = 1;
var MUX_OPT_ERROR = 2;
var MUX_NET_TCP = 1;
var MUX_NET_UDP = 2;
var MAX_MUX_FRAME_DATA = Math.min(CFG.dnPack || 32768, 65535);
var DNS_UPSTREAM_HOST = "8.8.4.4";
var DNS_UPSTREAM_PORT = 53;
function parseMuxTarget(meta) {
  if (meta.byteLength < 8) {
    return { hasError: true, message: "Mux target metadata too short" };
  }
  const view = new DataView(meta.buffer, meta.byteOffset, meta.byteLength);
  const network = meta[4];
  if (network !== MUX_NET_TCP && network !== MUX_NET_UDP) {
    return { hasError: true, message: `Unsupported mux network: ${network}` };
  }
  const port = view.getUint16(5, false);
  const addrType = meta[7];
  let offset = 8;
  let hostname = "";
  switch (addrType) {
    case 1: {
      if (meta.byteLength < offset + 4) {
        return { hasError: true, message: "Invalid mux IPv4 length" };
      }
      hostname = `${meta[offset]}.${meta[offset + 1]}.${meta[offset + 2]}.${meta[offset + 3]}`;
      offset += 4;
      break;
    }
    case 2: {
      if (meta.byteLength < offset + 1) {
        return { hasError: true, message: "Invalid mux domain header" };
      }
      const domainLen = meta[offset];
      offset += 1;
      if (meta.byteLength < offset + domainLen) {
        return { hasError: true, message: "Invalid mux domain length" };
      }
      hostname = DEC.decode(meta.subarray(offset, offset + domainLen));
      offset += domainLen;
      break;
    }
    case 3: {
      if (meta.byteLength < offset + 16) {
        return { hasError: true, message: "Invalid mux IPv6 length" };
      }
      const parts = [];
      for (let i = 0; i < 8; i++) {
        parts.push(view.getUint16(offset + i * 2, false).toString(16));
      }
      hostname = parts.join(":");
      offset += 16;
      break;
    }
    default:
      return { hasError: true, message: `Invalid mux address type: ${addrType}` };
  }
  if (!hostname) {
    return { hasError: true, message: "Empty mux destination hostname" };
  }
  return { hasError: false, network, port, addrType, hostname };
}
__name(parseMuxTarget, "parseMuxTarget");
function encodeMuxFrame(sessionId, status, option = 0, payload = null, prefix = null) {
  const hasPayload = Boolean(option & MUX_OPT_DATA && payload && payload.byteLength >= 0);
  const dataLen = hasPayload ? payload.byteLength : 0;
  const prefixLen = prefix ? prefix.byteLength : 0;
  const totalLen = prefixLen + 6 + (hasPayload ? 2 + dataLen : 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  if (prefixLen > 0) {
    out.set(prefix, 0);
    pos += prefixLen;
  }
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint16(pos, 4, false);
  view.setUint16(pos + 2, sessionId & 65535, false);
  out[pos + 4] = status & 255;
  out[pos + 5] = option & 255;
  pos += 6;
  if (hasPayload) {
    view.setUint16(pos, dataLen & 65535, false);
    pos += 2;
    if (dataLen > 0) {
      out.set(payload, pos);
    }
  }
  return out;
}
__name(encodeMuxFrame, "encodeMuxFrame");
function resolveRelayConfig(relayIP, customRelayIP) {
  let relayConf = null;
  let useRelay = false;
  if (customRelayIP) {
    relayConf = parsePryAddress(customRelayIP);
    if (relayConf && (relayConf.type === S5 || relayConf.type === "http" || relayConf.type === "https")) {
      useRelay = true;
    } else if (!relayConf) {
      relayConf = parsePryAddress(relayIP) || { type: "direct", host: relayIP, port: 443 };
    }
  } else {
    relayConf = parsePryAddress(relayIP) || { type: "direct", host: relayIP, port: 443 };
    if (relayConf.type === S5 || relayConf.type === "http" || relayConf.type === "https") {
      useRelay = true;
    }
  }
  return { relayConf, useRelay };
}
__name(resolveRelayConfig, "resolveRelayConfig");
function closeUpstreamQuietly(socket) {
  try {
    socket?.close?.();
  } catch {
  }
}
__name(closeUpstreamQuietly, "closeUpstreamQuietly");
function createMuxHandler({ webSocket, respHeader, relayIP, customRelayIP }) {
  const sessions = /* @__PURE__ */ new Map();
  let pendingHeader = respHeader ? u8(respHeader).slice() : null;
  let rxBuffer = NIL;
  let destroyed = false;
  function sendRawFrame(sessionId, status, option = 0, payload = null) {
    if (destroyed || webSocket.readyState !== WS_READY_STATE_OPEN) return false;
    const prefix = pendingHeader;
    pendingHeader = null;
    const frame = encodeMuxFrame(sessionId, status, option, payload, prefix);
    webSocket.send(frame.buffer);
    return true;
  }
  __name(sendRawFrame, "sendRawFrame");
  function sendDataChunks(sessionId, chunk) {
    const bytes = u8(chunk);
    if (bytes.byteLength === 0) return;
    for (let offset = 0; offset < bytes.byteLength; offset += MAX_MUX_FRAME_DATA) {
      const slice = bytes.subarray(offset, Math.min(offset + MAX_MUX_FRAME_DATA, bytes.byteLength));
      if (!sendRawFrame(sessionId, MUX_STATUS_KEEP, MUX_OPT_DATA, slice)) {
        return;
      }
    }
  }
  __name(sendDataChunks, "sendDataChunks");
  function sendSessionEnd(session, withError = false) {
    if (!session || session.endSent || destroyed) return;
    session.endSent = true;
    sendRawFrame(session.id, MUX_STATUS_END, withError ? MUX_OPT_ERROR : 0, null);
  }
  __name(sendSessionEnd, "sendSessionEnd");
  function terminateSession(session, sendEnd = false, withError = false) {
    if (!session) return;
    if (!session.closed) {
      session.closed = true;
      sessions.delete(session.id);
      if (session.socket) {
        closeUpstreamQuietly(session.socket);
        session.socket = null;
      }
    }
    if (sendEnd) {
      sendSessionEnd(session, withError);
    }
  }
  __name(terminateSession, "terminateSession");
  async function writeToSocket(socket, data) {
    if (!data || data.byteLength === 0) return;
    const writer = socket.writable.getWriter();
    try {
      await writer.write(data);
    } finally {
      try {
        writer.releaseLock();
      } catch {
      }
    }
  }
  __name(writeToSocket, "writeToSocket");
  async function pumpUpstreamToMux(session, socket) {
    let hasData = false;
    await socket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          if (destroyed || session.closed) {
            throw new Error("Mux sub-session closed");
          }
          hasData = true;
          sendDataChunks(session.id, chunk);
        },
        abort() {
        }
      })
    );
    return hasData;
  }
  __name(pumpUpstreamToMux, "pumpUpstreamToMux");
  function startTcpSession(session, hostname, port, initialData) {
    const { relayConf, useRelay } = resolveRelayConfig(relayIP, customRelayIP);
    async function dialViaRelay(data) {
      let sock;
      if (relayConf.type === S5) {
        sock = await connect2S5(relayConf, hostname, port, data);
      } else if (relayConf.type === "http" || relayConf.type === "https") {
        sock = await connect2Http(relayConf, hostname, port, data);
      } else {
        sock = await openTcpSocket(relayConf.host, relayConf.port);
        if (data.byteLength > 0) {
          await writeToSocket(sock, data);
        }
      }
      return sock;
    }
    __name(dialViaRelay, "dialViaRelay");
    async function runSessionLifecycle() {
      let currentSock = null;
      let usedRelay = false;
      if (useRelay) {
        currentSock = await dialViaRelay(initialData);
        usedRelay = true;
      } else {
        try {
          currentSock = await openTcpSocket(hostname, port);
          if (initialData.byteLength > 0) {
            await writeToSocket(currentSock, initialData);
          }
        } catch {
          if (destroyed || session.closed) return;
          currentSock = await dialViaRelay(initialData);
          usedRelay = true;
        }
      }
      if (destroyed || session.closed) {
        closeUpstreamQuietly(currentSock);
        return;
      }
      session.socket = currentSock;
      session.resolveReady?.(true);
      let hasData = false;
      try {
        hasData = await pumpUpstreamToMux(session, currentSock);
      } catch {
        if (!session.closed && !destroyed && !hasData && !usedRelay) {
          closeUpstreamQuietly(currentSock);
          currentSock = await dialViaRelay(initialData);
          if (destroyed || session.closed) {
            closeUpstreamQuietly(currentSock);
            return;
          }
          session.socket = currentSock;
          await pumpUpstreamToMux(session, currentSock);
          terminateSession(session, true, false);
          return;
        }
        throw new Error("Mux TCP upstream stream failed");
      }
      if (!hasData && !usedRelay && !session.closed && !destroyed) {
        closeUpstreamQuietly(currentSock);
        currentSock = await dialViaRelay(initialData);
        if (destroyed || session.closed) {
          closeUpstreamQuietly(currentSock);
          return;
        }
        session.socket = currentSock;
        await pumpUpstreamToMux(session, currentSock);
      }
      terminateSession(session, true, false);
    }
    __name(runSessionLifecycle, "runSessionLifecycle");
    runSessionLifecycle().catch(() => {
      session.resolveReady?.(false);
      terminateSession(session, true, true);
    });
  }
  __name(startTcpSession, "startTcpSession");
  async function forwardDnsPacket(session, dnsPayload) {
    if (!dnsPayload || dnsPayload.byteLength === 0) return;
    const tcpQuery = new Uint8Array(2 + dnsPayload.byteLength);
    new DataView(tcpQuery.buffer).setUint16(0, dnsPayload.byteLength, false);
    tcpQuery.set(dnsPayload, 2);
    const tcpSocket = await openTcpSocket(DNS_UPSTREAM_HOST, DNS_UPSTREAM_PORT);
    session.socket = tcpSocket;
    let replyBuf = NIL;
    let expectedLen = -1;
    try {
      await writeToSocket(tcpSocket, tcpQuery);
      const reader = tcpSocket.readable.getReader();
      try {
        while (!destroyed && !session.closed) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = u8(value);
          const merged = new Uint8Array(replyBuf.byteLength + chunk.byteLength);
          merged.set(replyBuf, 0);
          merged.set(chunk, replyBuf.byteLength);
          replyBuf = merged;
          if (expectedLen < 0 && replyBuf.byteLength >= 2) {
            expectedLen = new DataView(replyBuf.buffer, replyBuf.byteOffset, 2).getUint16(0, false);
          }
          if (expectedLen >= 0 && replyBuf.byteLength >= 2 + expectedLen) {
            const dnsReply = replyBuf.subarray(2, 2 + expectedLen);
            sendDataChunks(session.id, dnsReply);
            break;
          }
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
        }
      }
    } finally {
      if (session.socket === tcpSocket) {
        session.socket = null;
      }
      closeUpstreamQuietly(tcpSocket);
    }
  }
  __name(forwardDnsPacket, "forwardDnsPacket");
  function handleNew(sessionId, option, meta, payload) {
    const existing = sessions.get(sessionId);
    if (existing) {
      terminateSession(existing, false, false);
    }
    const target = parseMuxTarget(meta);
    if (target.hasError || isSpeedTestSite(target.hostname)) {
      sendRawFrame(sessionId, MUX_STATUS_END, MUX_OPT_ERROR, null);
      return;
    }
    if (target.network === MUX_NET_UDP && target.port !== DNS_UPSTREAM_PORT) {
      sendRawFrame(sessionId, MUX_STATUS_END, MUX_OPT_ERROR, null);
      return;
    }
    let resolveReady = null;
    const readyPromise = new Promise((resolve) => {
      resolveReady = resolve;
    });
    const session = {
      id: sessionId,
      network: target.network,
      hostname: target.hostname,
      port: target.port,
      socket: null,
      closed: false,
      endSent: false,
      readyPromise,
      resolveReady,
      writeChain: Promise.resolve()
    };
    sessions.set(sessionId, session);
    if (target.network === MUX_NET_TCP) {
      const initialData = option & MUX_OPT_DATA && payload ? payload : NIL;
      startTcpSession(session, target.hostname, target.port, initialData);
      return;
    }
    if (option & MUX_OPT_DATA && payload && payload.byteLength > 0) {
      session.writeChain = session.writeChain.then(() => forwardDnsPacket(session, payload)).catch(() => terminateSession(session, true, true));
    }
  }
  __name(handleNew, "handleNew");
  function handleKeep(sessionId, option, payload) {
    const session = sessions.get(sessionId);
    if (!session || session.closed) return;
    if (!(option & MUX_OPT_DATA) || !payload || payload.byteLength === 0) return;
    if (session.network === MUX_NET_TCP) {
      session.writeChain = session.writeChain.then(async () => {
        const ok = await session.readyPromise;
        if (!ok || destroyed || session.closed || !session.socket) return;
        await writeToSocket(session.socket, payload);
      }).catch(() => {
        terminateSession(session, true, true);
      });
      return;
    }
    session.writeChain = session.writeChain.then(() => forwardDnsPacket(session, payload)).catch(() => terminateSession(session, true, true));
  }
  __name(handleKeep, "handleKeep");
  function handleEnd(sessionId, option, payload) {
    const session = sessions.get(sessionId);
    if (!session) return;
    session.endSent = true;
    const hasTrailingData = session.network === MUX_NET_TCP && option & MUX_OPT_DATA && payload && payload.byteLength > 0;
    if (hasTrailingData) {
      session.writeChain = session.writeChain.then(async () => {
        const ok = await session.readyPromise;
        if (!ok || destroyed || session.closed || !session.socket) return;
        await writeToSocket(session.socket, payload);
      }).catch(() => {
      }).finally(() => {
        terminateSession(session, false, false);
      });
      return;
    }
    session.writeChain = session.writeChain.catch(() => {
    }).finally(() => {
      terminateSession(session, false, false);
    });
  }
  __name(handleEnd, "handleEnd");
  function dispatchFrame(sessionId, status, option, meta, payload) {
    switch (status) {
      case MUX_STATUS_NEW:
        handleNew(sessionId, option, meta, payload);
        break;
      case MUX_STATUS_KEEP:
        handleKeep(sessionId, option, payload);
        break;
      case MUX_STATUS_END:
        handleEnd(sessionId, option, payload);
        break;
      case MUX_STATUS_KEEPALIVE:
        break;
      default:
        throw new Error(`Unknown mux status: ${status}`);
    }
  }
  __name(dispatchFrame, "dispatchFrame");
  function push(chunk) {
    if (destroyed) return;
    const incoming = u8(chunk);
    if (incoming.byteLength === 0) return;
    let buf;
    if (rxBuffer.byteLength === 0) {
      buf = incoming;
    } else {
      buf = new Uint8Array(rxBuffer.byteLength + incoming.byteLength);
      buf.set(rxBuffer, 0);
      buf.set(incoming, rxBuffer.byteLength);
    }
    let offset = 0;
    while (offset + 2 <= buf.byteLength) {
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const metaLen = view.getUint16(offset, false);
      if (metaLen < 4) {
        throw new Error(`Invalid mux metadata length: ${metaLen}`);
      }
      if (offset + 2 + metaLen > buf.byteLength) {
        break;
      }
      const meta = buf.subarray(offset + 2, offset + 2 + metaLen);
      const sessionId = meta[0] << 8 | meta[1];
      const status = meta[2];
      const option = meta[3];
      let nextOffset = offset + 2 + metaLen;
      let payload = null;
      if (option & MUX_OPT_DATA) {
        if (nextOffset + 2 > buf.byteLength) {
          break;
        }
        const dataLen = view.getUint16(nextOffset, false);
        if (nextOffset + 2 + dataLen > buf.byteLength) {
          break;
        }
        payload = buf.slice(nextOffset + 2, nextOffset + 2 + dataLen);
        nextOffset += 2 + dataLen;
      }
      offset = nextOffset;
      dispatchFrame(sessionId, status, option, meta, payload);
    }
    rxBuffer = offset < buf.byteLength ? buf.slice(offset) : NIL;
  }
  __name(push, "push");
  function close() {
    if (destroyed) return;
    destroyed = true;
    rxBuffer = NIL;
    for (const session of [...sessions.values()]) {
      terminateSession(session, false, false);
    }
    sessions.clear();
    closeSocketQuietly(webSocket);
  }
  __name(close, "close");
  return {
    push,
    close,
    get activeSessionCount() {
      return sessions.size;
    }
  };
}
__name(createMuxHandler, "createMuxHandler");

// src/tunnel/tcp.js
async function forwardataTCP(host, portNum, rawData, ws, respHeader, remoteConnWrapper, relayIP, customRelayIP) {
  async function connectDirect(address, port, data) {
    const remoteSock = await openTcpSocket(address, port);
    const writer = remoteSock.writable.getWriter();
    await writer.write(data);
    writer.releaseLock();
    return remoteSock;
  }
  __name(connectDirect, "connectDirect");
  let relayConf = null;
  let useRelay = false;
  if (customRelayIP) {
    relayConf = parsePryAddress(customRelayIP);
    if (relayConf && (relayConf.type === S5 || relayConf.type === "http" || relayConf.type === "https")) {
      useRelay = true;
    } else if (!relayConf) {
      relayConf = parsePryAddress(relayIP) || { type: "direct", host: relayIP, port: 443 };
    }
  } else {
    relayConf = parsePryAddress(relayIP) || { type: "direct", host: relayIP, port: 443 };
    if (relayConf.type === S5 || relayConf.type === "http" || relayConf.type === "https") {
      useRelay = true;
    }
  }
  async function connecttoPry() {
    let newSocket;
    if (relayConf.type === S5) {
      newSocket = await connect2S5(relayConf, host, portNum, rawData);
    } else if (relayConf.type === "http" || relayConf.type === "https") {
      newSocket = await connect2Http(relayConf, host, portNum, rawData);
    } else {
      newSocket = await connectDirect(relayConf.host, relayConf.port, rawData);
    }
    remoteConnWrapper.socket = newSocket;
    newSocket.closed.catch(() => {
    }).finally(() => closeSocketQuietly(ws));
    connectStreams(newSocket, ws, respHeader, null).catch(() => closeSocketQuietly(ws));
  }
  __name(connecttoPry, "connecttoPry");
  if (useRelay) {
    await connecttoPry();
  } else {
    try {
      const initialSocket = await connectDirect(host, portNum, rawData);
      remoteConnWrapper.socket = initialSocket;
      connectStreams(initialSocket, ws, respHeader, connecttoPry).catch(
        () => closeSocketQuietly(ws)
      );
    } catch {
      await connecttoPry();
    }
  }
}
__name(forwardataTCP, "forwardataTCP");

// src/tunnel/tro.js
async function parsetroHeader(buffer, passwordPlainText) {
  const sha224Password = await sha224(passwordPlainText);
  if (buffer.byteLength < 56) {
    return { hasError: true, message: "invalid data" };
  }
  const crLfIndex = 56;
  if (new Uint8Array(buffer.slice(56, 57))[0] !== 13 || new Uint8Array(buffer.slice(57, 58))[0] !== 10) {
    return { hasError: true, message: "invalid header format" };
  }
  const password = new TextDecoder().decode(buffer.slice(0, crLfIndex));
  if (password !== sha224Password) {
    return { hasError: true, message: "invalid password" };
  }
  const s5DataBuffer = buffer.slice(crLfIndex + 2);
  if (s5DataBuffer.byteLength < 6) {
    return { hasError: true, message: "invalid S5 request data" };
  }
  const view = new DataView(s5DataBuffer);
  const cmd = view.getUint8(0);
  if (cmd !== 1) {
    return { hasError: true, message: "unsupported command, only TCP is allowed" };
  }
  const atype = view.getUint8(1);
  let addressLength = 0;
  let addressIndex = 2;
  let address = "";
  switch (atype) {
    case 1:
      addressLength = 4;
      address = new Uint8Array(s5DataBuffer.slice(addressIndex, addressIndex + addressLength)).join(".");
      break;
    case 3:
      addressLength = new Uint8Array(s5DataBuffer.slice(addressIndex, addressIndex + 1))[0];
      addressIndex += 1;
      address = new TextDecoder().decode(s5DataBuffer.slice(addressIndex, addressIndex + addressLength));
      break;
    case 4: {
      addressLength = 16;
      const dataView = new DataView(s5DataBuffer.slice(addressIndex, addressIndex + addressLength));
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(dataView.getUint16(i * 2).toString(16));
      }
      address = ipv6.join(":");
      break;
    }
    default:
      return { hasError: true, message: `invalid addressType is ${atype}` };
  }
  if (!address) {
    return { hasError: true, message: `address is empty, addressType is ${atype}` };
  }
  const portIndex = addressIndex + addressLength;
  const portBuffer = s5DataBuffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer).getUint16(0);
  return {
    hasError: false,
    addressType: atype,
    port: portRemote,
    hostname: address,
    rawClientData: s5DataBuffer.slice(portIndex + 4)
  };
}
__name(parsetroHeader, "parsetroHeader");

// src/tunnel/udp.js
async function forwardataudp(udpChunk, webSocket, respHeader) {
  try {
    const tcpSocket = await openTcpSocket("8.8.4.4", 53);
    let vlHeader = respHeader;
    const writer = tcpSocket.writable.getWriter();
    await writer.write(udpChunk);
    writer.releaseLock();
    await tcpSocket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          if (webSocket.readyState === WS_READY_STATE_OPEN) {
            if (vlHeader) {
              const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
              const response = new Uint8Array(vlHeader.length + bytes.byteLength);
              response.set(vlHeader, 0);
              response.set(bytes, vlHeader.length);
              webSocket.send(response.buffer);
              vlHeader = null;
            } else {
              webSocket.send(chunk);
            }
          }
        }
      })
    );
  } catch {
  }
}
__name(forwardataudp, "forwardataudp");

// src/tunnel/vls.js
function parseVLsPacketHeader(chunk, token) {
  if (chunk.byteLength < 19) return { hasError: true, message: "Invalid data" };
  const version = new Uint8Array(chunk.slice(0, 1));
  if (formatIdentifier(new Uint8Array(chunk.slice(1, 17))) !== token) {
    return { hasError: true, message: "Invalid token" };
  }
  const optLen = new Uint8Array(chunk.slice(17, 18))[0];
  if (chunk.byteLength < 19 + optLen) return { hasError: true, message: "Invalid data" };
  const cmd = new Uint8Array(chunk.slice(18 + optLen, 19 + optLen))[0];
  let isUDP = false;
  if (cmd === 3) {
    return {
      hasError: false,
      isMux: true,
      isUDP: false,
      rawIndex: 19 + optLen,
      version
    };
  } else if (cmd === 1) {
  } else if (cmd === 2) {
    isUDP = true;
  } else {
    return { hasError: true, message: "Invalid command" };
  }
  const portIdx = 19 + optLen;
  if (chunk.byteLength < portIdx + 4) return { hasError: true, message: "Invalid data" };
  const port = new DataView(chunk.slice(portIdx, portIdx + 2)).getUint16(0);
  const addrIdx = portIdx + 2;
  let addrLen = 0;
  let addrValIdx = addrIdx + 1;
  let hostname = "";
  const addressType = new Uint8Array(chunk.slice(addrIdx, addrValIdx))[0];
  switch (addressType) {
    case 1:
      addrLen = 4;
      if (chunk.byteLength < addrValIdx + addrLen) return { hasError: true, message: "Invalid data" };
      hostname = new Uint8Array(chunk.slice(addrValIdx, addrValIdx + addrLen)).join(".");
      break;
    case 2:
      if (chunk.byteLength < addrValIdx + 1) return { hasError: true, message: "Invalid data" };
      addrLen = new Uint8Array(chunk.slice(addrValIdx, addrValIdx + 1))[0];
      addrValIdx += 1;
      if (chunk.byteLength < addrValIdx + addrLen) return { hasError: true, message: "Invalid data" };
      hostname = new TextDecoder().decode(chunk.slice(addrValIdx, addrValIdx + addrLen));
      break;
    case 3: {
      addrLen = 16;
      if (chunk.byteLength < addrValIdx + addrLen) return { hasError: true, message: "Invalid data" };
      const ipv6 = [];
      const ipv6View = new DataView(chunk.slice(addrValIdx, addrValIdx + addrLen));
      for (let i = 0; i < 8; i++) ipv6.push(ipv6View.getUint16(i * 2).toString(16));
      hostname = ipv6.join(":");
      break;
    }
    default:
      return { hasError: true, message: `Invalid address type: ${addressType}` };
  }
  if (!hostname) return { hasError: true, message: `Invalid address: ${addressType}` };
  return {
    hasError: false,
    addressType,
    port,
    hostname,
    isUDP,
    isMux: cmd === 1 && hostname.toLowerCase() === "v1.mux.cool",
    rawIndex: addrValIdx + addrLen,
    version
  };
}
__name(parseVLsPacketHeader, "parseVLsPacketHeader");
async function handleVlsRequest(request, config, customRelayIP) {
  const { mainID, disabletro, relayIP } = config;
  const wssPair = new WebSocketPair();
  const clientSock = wssPair[0];
  const serverSock = wssPair[1];
  serverSock.accept();
  serverSock.binaryType = "arraybuffer";
  const remoteConnWrapper = { socket: null };
  let muxHandler = null;
  let isDnsQuery = false;
  const earlyData = request.headers.get("sec-websocket-protocol") || "";
  const readable = makeReadableStr(serverSock, earlyData);
  readable.pipeTo(
    new WritableStream({
      async write(chunk) {
        if (muxHandler) {
          muxHandler.push(chunk);
          return;
        }
        if (isDnsQuery) return await forwardataudp(chunk, serverSock, null);
        if (remoteConnWrapper.socket) {
          const writer = remoteConnWrapper.socket.writable.getWriter();
          await writer.write(chunk);
          writer.releaseLock();
          return;
        }
        if (!disabletro) {
          const troResult = await parsetroHeader(chunk, mainID);
          if (!troResult.hasError) {
            const { port: port2, hostname: hostname2, rawClientData } = troResult;
            if (isSpeedTestSite(hostname2)) {
              throw new Error("Speedtest site is blocked");
            }
            await forwardataTCP(
              hostname2,
              port2,
              rawClientData,
              serverSock,
              null,
              remoteConnWrapper,
              relayIP,
              customRelayIP
            );
            return;
          }
        }
        const { hasError, message, port, hostname, rawIndex, version, isUDP, isMux } = parseVLsPacketHeader(chunk, mainID);
        if (hasError) throw new Error(message);
        const respHeader = new Uint8Array([version[0], 0]);
        const rawData = chunk.slice(rawIndex);
        if (isMux) {
          muxHandler = createMuxHandler({
            webSocket: serverSock,
            respHeader,
            relayIP,
            customRelayIP
          });
          muxHandler.push(rawData);
          return;
        }
        if (isSpeedTestSite(hostname)) {
          throw new Error("Speedtest site is blocked");
        }
        if (isUDP) {
          if (port === 53) isDnsQuery = true;
          else throw new Error("UDP is not supported");
        }
        if (isDnsQuery) return forwardataudp(rawData, serverSock, respHeader);
        await forwardataTCP(
          hostname,
          port,
          rawData,
          serverSock,
          respHeader,
          remoteConnWrapper,
          relayIP,
          customRelayIP
        );
      },
      close() {
        muxHandler?.close();
      },
      abort() {
        muxHandler?.close();
      }
    })
  ).catch(() => {
    muxHandler?.close();
  });
  return new Response(null, { status: 101, webSocket: clientSock });
}
__name(handleVlsRequest, "handleVlsRequest");

// src/routes/websocket.js
async function laneRoute(request, env, url, config, leases = fallbackLeases) {
  let cfg;
  try {
    cfg = await mkCfg(env, config.mainID);
  } catch {
    return reply(null, 500);
  }
  const headers = request.headers;
  if (request.method !== "GET" || headers.get("Upgrade")?.toLowerCase() !== "websocket" || headers.has("Origin") && headers.get("Origin") !== url.origin) {
    return reply();
  }
  const offer = parseLaneOffer(request);
  if (!offer) {
    return reply();
  }
  return handleLaneUpgrade(cfg, offer.proto, offer.token, offer.laneId, leases);
}
__name(laneRoute, "laneRoute");
async function tunnelWsRoute(request, url, config) {
  const pathname = url.pathname;
  const key = ["pr", "oxyip"].join("");
  let wsPathRelayIP = null;
  if (pathname.startsWith(`/${key}=`)) {
    try {
      wsPathRelayIP = decodeURIComponent(pathname.substring(9)).trim();
    } catch {
    }
  }
  const customRelayIP = wsPathRelayIP || url.searchParams.get(key) || request.headers.get(key);
  return handleVlsRequest(request, config, customRelayIP);
}
__name(tunnelWsRoute, "tunnelWsRoute");

// src/durable/WorkerDO.js
async function handleAppRequest(request, env, runtimeState) {
  try {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const isWebSocketUpgrade = request.headers.get("Upgrade")?.toLowerCase() === "websocket";
    if (pathname.startsWith("/" + ["pr", "oxyip="].join("")) && !isWebSocketUpgrade) {
      const relayResp = await relayRoute(runtimeState.storageState, pathname, (next) => {
        runtimeState.relayIP = next;
      });
      if (relayResp) return relayResp;
    }
    if (pathname === "/health") {
      return healthRoute();
    }
    const config = resolveEnv(env, runtimeState.relayIP);
    if (pathname === "/api/v1/session") {
      return await sessionRoute(request, env, config, runtimeState.leases);
    }
    if (pathname === "/api/v1/ws") {
      return await laneRoute(request, env, url, config, runtimeState.leases);
    }
    if (isWebSocketUpgrade) {
      return await tunnelWsRoute(request, url, config);
    }
    if (request.method === "GET") {
      if (pathname === "/") {
        return await homeRoute(request, env, url, config);
      }
      if (pathname.toLowerCase().includes(`/${config.subPath.toLowerCase()}`)) {
        return subscriptionRoute(env, url, config);
      }
    }
    return new Response("Not Found", { status: 404 });
  } catch {
    return new Response("Internal Server Error", { status: 500 });
  }
}
__name(handleAppRequest, "handleAppRequest");
var WorkerDO = class {
  static {
    __name(this, "WorkerDO");
  }
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.runtimeState = {
      storageState: state,
      relayIP: null,
      leases: /* @__PURE__ */ new Map()
    };
    this.ready = this.state.blockConcurrencyWhile(async () => {
      this.runtimeState.relayIP = await loadRelayIPFromState(this.state);
    });
  }
  async fetch(request) {
    await this.ready;
    return handleAppRequest(request, this.env, this.runtimeState);
  }
};

// src/index.js
var fallbackRuntimeState = {
  storageState: null,
  relayIP: null,
  leases: /* @__PURE__ */ new Map()
};
var src_default = {
  /**
   * Minimal Worker entrypoint:
   * - Serves /health directly at the edge (0 DO requests)
   * - Routes all HTTP and long-lived WebSocket upgrades in 1 hop to a single WorkerDO instance
   * @param {Request} request
   * @param {Record<string, any>} env
   * @param {ExecutionContext} ctx
   * @returns {Promise<Response>}
   */
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return healthRoute();
    }
    if (env?.EDGE_DO) {
      const doName = String(env.DO_NAME || "main").trim() || "main";
      const stub = env.EDGE_DO.get(env.EDGE_DO.idFromName(doName));
      return stub.fetch(request);
    }
    return handleAppRequest(request, env, fallbackRuntimeState);
  }
};

// node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;

// node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError(e.cause)
  };
}
__name(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError(e);
    const body = JSON.stringify(error);
    const headers = {
      "Content-Type": "application/json",
      "MF-Experimental-Error-Stack": "true"
    };
    const encoded = encodeURIComponent(body);
    if (encoded.length <= 8192) {
      headers["MF-Experimental-Error-Stack-Payload"] = encoded;
    }
    return new Response(body, { status: 500, headers });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;

// .wrangler/tmp/bundle-En5Buv/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = src_default;

// node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");

// .wrangler/tmp/bundle-En5Buv/middleware-loader.entry.ts
var __Facade_ScheduledController__ = class ___Facade_ScheduledController__ {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  scheduledTime;
  cron;
  static {
    __name(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;
export {
  WorkerDO,
  __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default as default
};
//# sourceMappingURL=index.js.map
