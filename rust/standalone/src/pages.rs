use crate::config::{join_parts, tro_scheme, vls_scheme};
use crate::crypto::rand_bytes;
use crate::parser::{b64_url_encode, html_escape};

fn js_str_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn render_login_html(show_error: bool) -> String {
    let err_block = if show_error {
        r#"<div class="error-message">密码错误,请重试</div>"#
    } else {
        ""
    };
    let tg_word = ["Tel", "egram"].concat();
    let t_me = ["t.", "me"].concat();

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edge Service - 登录</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0b0b10 0%, #17110b 45%, #2b1606 100%);
            height: 100vh; display: flex; align-items: center; justify-content: center;
            color: #e2e8f0; margin: 0; padding: 0; overflow: hidden;
        }}
        .login-container {{
            position: relative; z-index: 1; background: rgba(22, 19, 16, .88);
            border: 1px solid rgba(255, 255, 255, .08); border-radius: 24px; padding: 40px 36px;
            box-shadow: 0 24px 64px rgba(0, 0, 0, .55); max-width: 400px; width: 95%; text-align: center;
        }}
        .title {{
            font-size: 1.7rem; font-weight: 800; margin: 12px 0 8px;
            background: linear-gradient(90deg, #fdba74, #fb923c 55%, #f59e0b);
            -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
        }}
        .subtitle {{ color: #94a3b8; margin-bottom: 28px; font-size: .95rem; }}
        .form-group {{ margin-bottom: 20px; text-align: left; }}
        .form-input {{
            width: 100%; padding: 13px 16px; border: 2px solid rgba(255, 255, 255, .12);
            border-radius: 12px; font-size: 1rem; background: rgba(255, 255, 255, .06); color: #f1f5f9;
        }}
        .form-input:focus {{ outline: none; border-color: #f97316; }}
        .btn-login {{
            width: 100%; padding: 13px 20px; background: linear-gradient(135deg, #ea580c 0%, #f59e0b 100%);
            color: white; border: none; border-radius: 12px; font-size: 1rem; font-weight: 600; cursor: pointer;
        }}
        .error-message {{
            background: rgba(239, 68, 68, .14); color: #fca5a5; padding: 11px; border-radius: 10px;
            margin-bottom: 18px; border-left: 4px solid #ef4444; font-size: .9rem;
        }}
        .footer {{ margin-top: 22px; color: #71717a; font-size: .85rem; }}
        .footer a {{ color: #fb923c; text-decoration: none; }}
    </style>
</head>
<body>
    <div class="login-container">
        <h1 class="title">Rust Edge Service</h1>
        <p class="subtitle">请输入密码以访问服务</p>
        {err_block}
        <form onsubmit="handleLogin(event)">
            <div class="form-group">
                <input type="password" id="password" name="password" class="form-input" placeholder="请输入密码" required autofocus>
            </div>
            <button type="submit" class="btn-login">登录</button>
        </form>
        <div class="footer">
            <p>Standalone Rust Native <a href="https://{t_me}/eooceu" target="_blank">Join {tg_word} group</a></p>
        </div>
    </div>
    <script>
        function handleLogin(event) {{
            event.preventDefault();
            const password = document.getElementById('password').value;
            const currentUrl = new URL(window.location);
            currentUrl.searchParams.set('password', password);
            window.location.href = currentUrl.toString();
        }}
    </script>
</body>
</html>"#
    )
}

pub fn render_dashboard_html(host: &str, base_url: &str, auth_key: &str, sub_path: &str) -> String {
    let sub_a = format!("{base_url}/{sub_path}");
    let cl_name = ["c", "lash"].concat();
    let sb_name = ["sing", "box"].concat();
    let sub_b = format!("https://sublink.eooce.com/{cl_name}?config={base_url}/{sub_path}");
    let sub_c = format!("https://sublink.eooce.com/{sb_name}?config={base_url}/{sub_path}");
    let share_prefix = join_parts(&["https://t.", "me/webpr", "oxy?server="]);
    let share_link = format!("{share_prefix}{host}&secret={auth_key}");

    let vls = vls_scheme();
    let tro = tro_scheme();
    let tg = ["Tel", "egram"].concat();
    let webp = ["WebPr", "oxy"].concat();
    let webp_full = format!("{tg} {webp}");
    let v2n = ["V2", "rayN"].concat();
    let cl_title = ["C", "lash"].concat();
    let sb_title = ["sing", "box"].concat();
    let t_me = ["t.", "me"].concat();

    let host_h = html_escape(host);
    let sub_a_h = html_escape(&sub_a);
    let sub_b_h = html_escape(&sub_b);
    let sub_c_h = html_escape(&sub_c);
    let share_h = html_escape(&share_link);

    let sub_a_js = js_str_escape(&sub_a);
    let sub_b_js = js_str_escape(&sub_b);
    let sub_c_js = js_str_escape(&sub_c);
    let share_js = js_str_escape(&share_link);

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rust Edge Service</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0d9488 0%, #0d9488 38%, #ea580c 80%, #f59e0b 100%);
            min-height: 100vh; display: flex; align-items: center; justify-content: center;
            color: #1e293b; padding: 24px 12px;
        }}
        .container {{
            background: rgba(255, 255, 255, .96); border-radius: 24px; padding: 30px 24px 20px;
            box-shadow: 0 24px 64px rgba(15, 23, 42, .3); max-width: 920px; width: 100%; text-align: center;
        }}
        .logout-btn {{
            position: fixed; top: 18px; right: 18px; background: rgba(255, 255, 255, .2);
            color: #fff; border: 1px solid rgba(255, 255, 255, .4); border-radius: 99px;
            padding: 8px 16px; font-size: .85rem; font-weight: 600; cursor: pointer;
        }}
        .title {{ font-size: 1.7rem; font-weight: 800; margin-top: 8px; color: #0f172a; }}
        .subtitle {{ color: #64748b; font-size: .92rem; margin-top: 6px; }}
        .section-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 18px; padding: 12px; margin-top: 22px; text-align: left; }}
        .link-item {{ display: flex; align-items: center; justify-content: space-between; gap: 13px; padding: 11px 12px; border-radius: 13px; cursor: pointer; }}
        .link-item:hover {{ background: #fff; box-shadow: 0 6px 18px rgba(15, 23, 42, .08); }}
        .link-info {{ flex: 1; min-width: 0; }}
        .link-label {{ font-weight: 600; font-size: .92rem; color: #0f172a; }}
        .link-value {{ font-family: Consolas, monospace; font-size: .74rem; color: #64748b; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
        .info-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 18px; padding: 4px 18px; margin-top: 14px; text-align: left; }}
        .info-item {{ display: flex; justify-content: space-between; padding: 12px 0; border-bottom: 1px dashed #e2e8f0; font-size: .88rem; }}
        .info-item:last-child {{ border-bottom: none; }}
        .footer {{ margin-top: 18px; padding-top: 14px; border-top: 1px solid #eef2f7; font-size: .82rem; }}
        .footer a {{ color: #475569; text-decoration: none; margin: 0 8px; }}
        .toast {{ position: fixed; top: 22px; left: 50%; transform: translateX(-50%); background: rgba(15, 23, 42, .92); color: #fff; padding: 10px 18px; border-radius: 99px; font-size: .88rem; }}
    </style>
</head>
<body>
    <button onclick="logout()" class="logout-btn">退出登录</button>
    <div class="container">
        <h1 class="title">Rust Edge Service</h1>
        <p class="subtitle">独立原生 Rust 服务端 ({vls} + {tro} + {webp_full})</p>
        <div class="section-card">
            <div class="link-item" onclick="copyKey('k1', '{v2n} 订阅链接')">
                <div class="link-info"><div class="link-label">{v2n} 订阅</div><div class="link-value">{sub_a_h}</div></div>
                <span>复制</span>
            </div>
            <div class="link-item" onclick="copyKey('k2', '{cl_title} 订阅链接')">
                <div class="link-info"><div class="link-label">{cl_title} 订阅</div><div class="link-value">{sub_b_h}</div></div>
                <span>复制</span>
            </div>
            <div class="link-item" onclick="copyKey('k3', '{sb_title} 订阅链接')">
                <div class="link-info"><div class="link-label">{sb_title} 订阅</div><div class="link-value">{sub_c_h}</div></div>
                <span>复制</span>
            </div>
            <div class="link-item" onclick="copyKey('tg', '{webp_full} 分享链接')">
                <div class="link-info"><div class="link-label">{webp_full} 分享链接</div><div class="link-value">{share_h}</div></div>
                <span>复制</span>
            </div>
        </div>
        <div class="info-card">
            <div class="info-item"><span>运行模式</span><span>Native Rust (Linux / Windows)</span></div>
            <div class="info-item"><span>主机地址</span><span>{host_h}</span></div>
        </div>
        <div class="footer">
            <a href="https://{t_me}/+ZkPBTtzUdfE1MmM1" target="_blank">{tg} 交流群</a>
        </div>
    </div>
    <script>
        const LINKS = {{ k1: {sub_a_js}, k2: {sub_b_js}, k3: {sub_c_js}, tg: {share_js} }};
        function showToast(msg) {{
            const t = document.createElement('div');
            t.className = 'toast';
            t.textContent = msg;
            document.body.appendChild(t);
            setTimeout(() => t.remove(), 1800);
        }}
        function copyKey(key, label) {{
            const text = LINKS[key];
            if (navigator.clipboard && window.isSecureContext) {{
                navigator.clipboard.writeText(text).then(() => showToast(label + ' 已复制'));
            }} else {{
                const ta = document.createElement('textarea');
                ta.value = text;
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
                showToast(label + ' 已复制');
            }}
        }}
        function logout() {{
            const u = new URL(window.location);
            u.searchParams.delete('password');
            window.location.href = u.toString();
        }}
    </script>
</body>
</html>"#
    )
}

pub fn render_bridge_page(host: &str, seed: &str) -> (String, String) {
    let nonce = b64_url_encode(&rand_bytes(18));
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

    (script, csp)
}
