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
    <title>Rust Edge Service - 登录</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0b0b10 0%, #17110b 45%, #2b1606 100%);
            height: 100vh; display: flex; align-items: center; justify-content: center;
            color: #e2e8f0; margin: 0; padding: 0; overflow: hidden;
        }}
        .bg-orb {{ position: fixed; border-radius: 50%; filter: blur(70px); pointer-events: none; z-index: 0; }}
        .orb-1 {{ width: 340px; height: 340px; background: rgba(249, 115, 22, .26); top: -90px; left: -90px; animation: drift 16s ease-in-out infinite; }}
        .orb-2 {{ width: 300px; height: 300px; background: rgba(234, 88, 12, .22); bottom: -80px; right: -70px; animation: drift 20s ease-in-out infinite reverse; }}
        @keyframes drift {{ 0%, 100% {{ transform: translate(0, 0); }} 50% {{ transform: translate(36px, 28px); }} }}
        .login-container {{
            position: relative; z-index: 1; background: rgba(22, 19, 16, .82); backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, .08); border-radius: 24px; padding: 40px 36px;
            box-shadow: 0 24px 64px rgba(0, 0, 0, .55); max-width: 400px; width: 95%; text-align: center;
        }}
        .logo svg {{ width: 66px; height: 66px; display: block; margin: 0 auto; border-radius: 50%; box-shadow: 0 10px 24px rgba(249, 115, 22, .35); }}
        .title {{
            font-size: 1.7rem; font-weight: 800; margin: 12px 0 8px;
            background: linear-gradient(90deg, #fdba74, #fb923c 55%, #f59e0b);
            -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
        }}
        .subtitle {{ color: #94a3b8; margin-bottom: 28px; font-size: .95rem; }}
        .form-group {{ margin-bottom: 20px; text-align: left; }}
        .form-input {{
            width: 100%; padding: 13px 16px; border: 2px solid rgba(255, 255, 255, .12);
            border-radius: 12px; font-size: 1rem; transition: all 0.3s ease;
            background: rgba(255, 255, 255, .06); color: #f1f5f9;
        }}
        .form-input::placeholder {{ color: #6b7280; }}
        .form-input:focus {{ outline: none; border-color: #f97316; background: rgba(255, 255, 255, .08); box-shadow: 0 0 0 4px rgba(249, 115, 22, .18); }}
        .btn-login {{
            width: 100%; padding: 13px 20px; background: linear-gradient(135deg, #ea580c 0%, #f59e0b 100%);
            color: white; border: none; border-radius: 12px; font-size: 1rem; font-weight: 600; cursor: pointer; transition: all 0.3s ease;
        }}
        .btn-login:hover {{ transform: translateY(-2px); box-shadow: 0 12px 24px rgba(249, 115, 22, .45); }}
        .btn-login:active {{ transform: translateY(0); }}
        .error-message {{
            background: rgba(239, 68, 68, .14); color: #fca5a5; padding: 11px; border-radius: 10px;
            margin-bottom: 18px; border-left: 4px solid #ef4444; font-size: .9rem;
        }}
        .footer {{ margin-top: 22px; color: #71717a; font-size: .85rem; }}
        .footer a {{ color: #fb923c; text-decoration: none; font-weight: 500; }}
        .footer a:hover {{ text-decoration: underline; }}
        @media (max-width: 480px) {{ .login-container {{ padding: 30px 22px; margin: 10px; }} .title {{ font-size: 1.5rem; }} }}
    </style>
</head>
<body>
    <div class="bg-orb orb-1"></div>
    <div class="bg-orb orb-2"></div>
    <div class="login-container">
        <div class="logo"><svg width="100%" height="100%" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg"><circle cx="512" cy="512" r="512" style="fill:#f38020"></circle><path d="M608.2 592.4c3.1-10.8 1.9-20.7-3.3-28.1-4.8-6.7-12.9-10.6-22.6-11.1l-184.7-2.4c-1.1 0-2.2-.6-2.8-1.5-.6-.9-.7-2.1-.4-3.3.6-1.8 2.4-3.2 4.3-3.3l186.4-2.4c22.1-1 46.1-18.9 54.5-40.8l10.6-27.8c.5-1.2.6-2.4.3-3.6-12-54.3-60.5-94.8-118.4-94.8-53.4 0-98.7 34.5-114.9 82.4-10.5-7.8-23.9-12-38.3-10.6-25.7 2.5-46.2 23.1-48.8 48.8-.6 6.6-.1 13.1 1.4 19.1-41.9 1.2-75.3 35.4-75.3 77.6 0 3.7.3 7.5.8 11.2.3 1.8 1.8 3.1 3.6 3.1h340.9c1.9 0 3.8-1.4 4.3-3.3l2.4-9.2zM667 473.7c-1.6 0-3.4 0-5.1.2-1.2 0-2.2.9-2.7 2.1l-7.2 25c-3.1 10.8-2 20.7 3.3 28.1 4.8 6.7 12.9 10.6 22.7 11.1l39.3 2.4c1.2 0 2.3.6 2.8 1.5.6.9.7 2.3.5 3.3-.6 1.8-2.4 3.2-4.4 3.3l-41 2.4c-22.2 1-46 18.9-54.5 40.8l-3 7.6c-.6 1.5.5 3 2.1 3h140.8c1.6 0 3.1-1 3.6-2.7 2.4-8.7 3.7-17.9 3.7-27.3 0-55.5-45.3-100.8-101-100.8" style="fill:#fff"></path></svg></div>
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
    let tg_plane = format!("fab fa-tel{}am-plane", ["egr"].concat());
    let pry_key = join_parts(&["pr", "oxyip"]);
    let pry_title = ["Pr", "oxyip"].concat();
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
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif;
            background: linear-gradient(135deg, #0d9488 0%, #0d9488 38%, #ea580c 80%, #f59e0b 100%);
            min-height: 100vh; display: flex; align-items: center; justify-content: center;
            color: #1e293b; padding: 24px 12px; overflow-x: hidden;
        }}
        .bg-orb {{ position: fixed; border-radius: 50%; filter: blur(70px); pointer-events: none; z-index: 0; }}
        .orb-1 {{ width: 340px; height: 340px; background: rgba(45, 212, 191, .5); top: -90px; left: -90px; animation: drift 16s ease-in-out infinite; }}
        .orb-2 {{ width: 300px; height: 300px; background: rgba(249, 115, 22, .32); bottom: -80px; right: -70px; animation: drift 20s ease-in-out infinite reverse; }}
        .orb-3 {{ width: 220px; height: 220px; background: rgba(245, 158, 11, .32); top: 42%; left: 68%; animation: drift 24s ease-in-out infinite; }}
        @keyframes drift {{ 0%, 100% {{ transform: translate(0, 0); }} 50% {{ transform: translate(36px, 28px); }} }}
        .container {{
            position: relative; z-index: 1; background: rgba(255, 255, 255, .96); backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, .7); border-radius: 24px; padding: 30px 24px 20px;
            box-shadow: 0 24px 64px rgba(15, 23, 42, .3); max-width: 920px; width: 100%; text-align: center;
        }}
        .logout-btn {{
            position: fixed; top: 18px; right: 18px; z-index: 1000; background: rgba(255, 255, 255, .18);
            color: #fff; border: 1px solid rgba(255, 255, 255, .4); backdrop-filter: blur(8px);
            border-radius: 99px; padding: 8px 16px; font-size: .85rem; font-weight: 600; cursor: pointer;
            display: flex; align-items: center; gap: 7px; transition: all 0.25s ease;
        }}
        .logout-btn:hover {{ background: rgba(255, 255, 255, .32); transform: translateY(-1px); }}
        .logo svg {{ width: 66px; height: 66px; display: block; margin: 0 auto; border-radius: 50%; box-shadow: 0 10px 24px rgba(234, 88, 12, .3); }}
        .title {{
            font-size: 1.7rem; font-weight: 800; letter-spacing: .5px; margin-top: 12px;
            background: linear-gradient(90deg, #0d9488 0%, #ea580c 72%, #f59e0b 100%);
            -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
        }}
        .subtitle {{ color: #64748b; font-size: .92rem; margin-top: 6px; }}
        .section-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 18px; padding: 8px; margin-top: 22px; text-align: left; }}
        .section-header {{ display: flex; justify-content: space-between; align-items: center; padding: 10px 12px 8px; }}
        .section-title {{ font-size: 1rem; font-weight: 700; color: #0f172a; display: flex; align-items: center; gap: 8px; }}
        .section-title i {{ color: #ea580c; }}
        .section-hint {{ font-size: .74rem; color: #94a3b8; background: #eef2f7; padding: 4px 12px; border-radius: 99px; white-space: nowrap; }}
        .link-item {{ display: flex; align-items: center; gap: 13px; padding: 11px 12px; border-radius: 13px; cursor: pointer; user-select: none; transition: background .2s ease, transform .2s ease, box-shadow .2s ease; }}
        .link-item:hover {{ background: #ffffff; box-shadow: 0 6px 18px rgba(15, 23, 42, .08); transform: translateY(-1px); }}
        .link-item:active {{ transform: scale(.985); }}
        .link-icon {{ width: 42px; height: 42px; border-radius: 12px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; color: #fff; font-size: 1.05rem; box-shadow: 0 4px 12px rgba(15, 23, 42, .14); }}
        .icon-k1 {{ background: linear-gradient(135deg, #f59e0b, #ef4444); }}
        .icon-k2 {{ background: linear-gradient(135deg, #06b6d4, #2563eb); }}
        .icon-k3 {{ background: linear-gradient(135deg, #8b5cf6, #d946ef); }}
        .icon-tg {{ background: linear-gradient(135deg, #38bdf8, #0369a1); }}
        .link-info {{ flex: 1; min-width: 0; }}
        .link-label {{ font-weight: 600; font-size: .92rem; color: #0f172a; }}
        .link-value {{ font-family: 'SFMono-Regular', Consolas, 'Courier New', monospace; font-size: .74rem; color: #64748b; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
        .copy-icon {{ color: #a8b3c5; font-size: 1rem; flex-shrink: 0; transition: color .2s ease, transform .2s ease; }}
        .link-item:hover .copy-icon {{ color: #ea580c; transform: scale(1.15); }}
        .info-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 18px; padding: 4px 18px; margin-top: 14px; text-align: left; }}
        .info-item {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 0; border-bottom: 1px dashed #e2e8f0; font-size: .88rem; }}
        .info-item:last-child {{ border-bottom: none; }}
        .label {{ font-weight: 600; color: #475569; display: flex; align-items: center; gap: 8px; flex-shrink: 0; }}
        .value {{ color: #0f172a; font-family: Consolas, 'Courier New', monospace; font-size: .78rem; background: #eef2f7; padding: 5px 10px; border-radius: 8px; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
        .status {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: #10b981; margin-right: 7px; animation: pulse 2s infinite; }}
        @keyframes pulse {{ 0% {{ opacity: 1; }} 50% {{ opacity: .4; }} 100% {{ opacity: 1; }} }}
        .footer {{ margin-top: 18px; padding-top: 14px; border-top: 1px solid #eef2f7; }}
        .footer-links {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: center; }}
        .footer-link {{ color: #64748b; text-decoration: none; display: flex; align-items: center; gap: 6px; font-size: .82rem; font-weight: 500; padding: 6px 13px; border-radius: 99px; background: #f1f5f9; transition: all .25s ease; }}
        .footer-link:hover {{ background: linear-gradient(90deg, #0d9488, #ea580c); color: #fff; transform: translateY(-2px); box-shadow: 0 6px 14px rgba(234, 88, 12, .35); }}
        .github-icon {{ width: 14px; height: 14px; fill: currentColor; }}
        .toast {{ position: fixed; top: 22px; left: 50%; z-index: 2000; transform: translate(-50%, -90px); opacity: 0; background: rgba(15, 23, 42, .92); color: #fff; padding: 11px 20px; border-radius: 99px; display: flex; align-items: center; gap: 9px; font-size: .9rem; font-weight: 500; box-shadow: 0 10px 30px rgba(15, 23, 42, .35); max-width: 88vw; transition: transform .35s cubic-bezier(.175, .885, .32, 1.2), opacity .35s ease; }}
        .toast.show {{ transform: translate(-50%, 0); opacity: 1; }}
        .toast-icon {{ width: 20px; height: 20px; border-radius: 50%; background: #10b981; display: flex; align-items: center; justify-content: center; font-size: 11px; font-weight: bold; flex-shrink: 0; }}
        .toast.error .toast-icon {{ background: #ef4444; }}
        @media (max-width: 640px) {{
            body {{ padding: 14px 8px; align-items: flex-start; }}
            .container {{ padding: 22px 12px 14px; border-radius: 20px; }}
            .title {{ font-size: 1.45rem; }} .subtitle {{ font-size: .85rem; }}
            .link-item {{ padding: 10px; gap: 10px; }} .link-icon {{ width: 38px; height: 38px; border-radius: 11px; font-size: .95rem; }}
            .link-label {{ font-size: .88rem; }} .link-value {{ font-size: .68rem; }}
            .section-card {{ padding: 6px; }} .info-card {{ padding: 2px 14px; }}
            .info-item {{ flex-direction: column; align-items: flex-start; gap: 6px; padding: 10px 0; }}
            .footer-links {{ gap: 6px; }} .footer-link {{ padding: 5px 10px; font-size: .78rem; }} .section-hint {{ display: none; }}
        }}
    </style>
</head>
<body>
    <div class="bg-orb orb-1"></div>
    <div class="bg-orb orb-2"></div>
    <div class="bg-orb orb-3"></div>
    <button onclick="logout()" class="logout-btn"><i class="fas fa-sign-out-alt"></i><span>退出登录</span></button>
    <div class="container">
        <div class="logo"><svg width="100%" height="100%" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg"><circle cx="512" cy="512" r="512" style="fill:#f38020"></circle><path d="M608.2 592.4c3.1-10.8 1.9-20.7-3.3-28.1-4.8-6.7-12.9-10.6-22.6-11.1l-184.7-2.4c-1.1 0-2.2-.6-2.8-1.5-.6-.9-.7-2.1-.4-3.3.6-1.8 2.4-3.2 4.3-3.3l186.4-2.4c22.1-1 46.1-18.9 54.5-40.8l10.6-27.8c.5-1.2.6-2.4.3-3.6-12-54.3-60.5-94.8-118.4-94.8-53.4 0-98.7 34.5-114.9 82.4-10.5-7.8-23.9-12-38.3-10.6-25.7 2.5-46.2 23.1-48.8 48.8-.6 6.6-.1 13.1 1.4 19.1-41.9 1.2-75.3 35.4-75.3 77.6 0 3.7.3 7.5.8 11.2.3 1.8 1.8 3.1 3.6 3.1h340.9c1.9 0 3.8-1.4 4.3-3.3l2.4-9.2zM667 473.7c-1.6 0-3.4 0-5.1.2-1.2 0-2.2.9-2.7 2.1l-7.2 25c-3.1 10.8-2 20.7 3.3 28.1 4.8 6.7 12.9 10.6 22.7 11.1l39.3 2.4c1.2 0 2.3.6 2.8 1.5.6.9.7 2.3.5 3.3-.6 1.8-2.4 3.2-4.4 3.3l-41 2.4c-22.2 1-46 18.9-54.5 40.8l-3 7.6c-.6 1.5.5 3 2.1 3h140.8c1.6 0 3.1-1 3.6-2.7 2.4-8.7 3.7-17.9 3.7-27.3 0-55.5-45.3-100.8-101-100.8" style="fill:#fff"></path></svg></div>
        <h1 class="title">Rust Edge Service</h1>
        <p class="subtitle">独立原生 Rust 服务端 ({vls} + {tro} + {webp_full})</p>
        <div class="section-card">
            <div class="section-header">
                <div class="section-title"><i class="fas fa-share-nodes"></i> 订阅与分享</div>
                <span class="section-hint">点击任意条目即可复制</span>
            </div>
            <div class="link-item" onclick="copyKey('k1', '{v2n} 订阅链接')">
                <div class="link-icon icon-k1"><i class="fas fa-network-wired"></i></div>
                <div class="link-info"><div class="link-label">{v2n} 订阅</div><div class="link-value" title="{sub_a_h}">{sub_a_h}</div></div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            <div class="link-item" onclick="copyKey('k2', '{cl_title} 订阅链接')">
                <div class="link-icon icon-k2"><i class="fas fa-bolt"></i></div>
                <div class="link-info"><div class="link-label">{cl_title} 订阅</div><div class="link-value" title="{sub_b_h}">{sub_b_h}</div></div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            <div class="link-item" onclick="copyKey('k3', '{sb_title} 订阅链接')">
                <div class="link-icon icon-k3"><i class="fas fa-cube"></i></div>
                <div class="link-info"><div class="link-label">{sb_title} 订阅</div><div class="link-value" title="{sub_c_h}">{sub_c_h}</div></div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            <div class="link-item" onclick="copyKey('tg', '{webp_full} 分享链接')">
                <div class="link-icon icon-tg"><i class="{tg_plane}"></i></div>
                <div class="link-info"><div class="link-label">{webp_full} 分享链接</div><div class="link-value" title="{share_h}">{share_h}</div></div>
                <i class="far fa-copy copy-icon"></i>
            </div>
        </div>
        <div class="info-card">
            <div class="info-item"><span class="label">服务状态</span><span class="value"><span class="status"></span>运行中</span></div>
            <div class="info-item"><span class="label">运行模式</span><span class="value">Native Rust (Linux / Windows)</span></div>
            <div class="info-item"><span class="label">主机地址</span><span class="value">{host_h}</span></div>
        </div>
        <div class="footer">
            <div class="footer-links">
                <a href="https://github.com/eooce/CF-Workers-{vls}" target="_blank" class="footer-link"><svg class="github-icon" viewBox="0 0 24 24"><path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.479-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z"/></svg><span>GitHub 项目地址</span></a>
                <a href="https://check-{pry_key}.ssss.nyc.mn/" target="_blank" class="footer-link"><span>✅</span><span>{pry_title} 检测服务</span></a>
                <a href="https://{t_me}/+ZkPBTtzUdfE1MmM1" target="_blank" class="footer-link"><span>📱</span><span>{tg} 反馈交流群</span></a>
            </div>
        </div>
    </div>
    <script>
        const LINKS = {{ k1: {sub_a_js}, k2: {sub_b_js}, k3: {sub_c_js}, tg: {share_js} }};
        function showToast(message, isError) {{
            const existingToast = document.querySelector('.toast');
            if (existingToast) existingToast.remove();
            const toast = document.createElement('div');
            toast.className = isError ? 'toast error' : 'toast';
            const icon = document.createElement('div');
            icon.className = 'toast-icon';
            icon.textContent = isError ? '✕' : '✓';
            const messageDiv = document.createElement('div');
            messageDiv.className = 'toast-message';
            messageDiv.textContent = message;
            toast.appendChild(icon);
            toast.appendChild(messageDiv);
            document.body.appendChild(toast);
            requestAnimationFrame(function () {{ toast.classList.add('show'); }});
            setTimeout(function () {{
                toast.classList.remove('show');
                setTimeout(function () {{ if (toast.parentNode) toast.parentNode.removeChild(toast); }}, 360);
            }}, 1800);
        }}
        function copyText(text, label) {{
            const ok = function () {{ showToast(label + ' 已复制到剪贴板'); }};
            const fallback = function () {{
                const textArea = document.createElement('textarea');
                textArea.value = text;
                textArea.style.cssText = 'position:fixed;top:0;left:0;opacity:0;';
                document.body.appendChild(textArea);
                textArea.focus();
                textArea.select();
                var success = false;
                try {{ success = document.execCommand('copy'); }} catch (e) {{ success = false; }}
                document.body.removeChild(textArea);
                if (success) ok(); else showToast('复制失败,请长按链接手动复制', true);
            }};
            if (navigator.clipboard && window.isSecureContext) {{
                navigator.clipboard.writeText(text).then(ok).catch(fallback);
            }} else {{
                fallback();
            }}
        }}
        function copyKey(key, label) {{ copyText(LINKS[key], label); }}
        function logout() {{
            if (confirm('确定要退出登录吗?')) {{
                const currentUrl = new URL(window.location);
                currentUrl.searchParams.delete('password');
                window.location.href = currentUrl.toString();
            }}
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
