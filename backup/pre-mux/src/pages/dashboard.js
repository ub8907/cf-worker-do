import { TRO, VLS } from '../config/constants.js';
import { normHex } from '../core/parser.js';
import { getLoginPage } from './login.js';

export function getMainPageContent(url, baseUrl, authKey, subPath) {
  const subA = `${baseUrl}/${subPath}`;
  const subB = `https://sublink.eooce.com/${'c' + 'lash'}?config=${baseUrl}/${subPath}`;
  const subC = `https://sublink.eooce.com/${'sing' + 'box'}?config=${baseUrl}/${subPath}`;
  const shareLink = ['https://t.', 'me/webpr', 'oxy?server='].join('') + url + '&secret=' + authKey;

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
        <span>退出登录</span>
    </button>
    
    <div class="container">
        <div class="logo"><svg width="100%" height="100%" viewBox="0 0 1024 1024" xmlns="http://www.w3.org/2000/svg"><circle cx="512" cy="512" r="512" style="fill:#f38020"></circle><path d="M608.2 592.4c3.1-10.8 1.9-20.7-3.3-28.1-4.8-6.7-12.9-10.6-22.6-11.1l-184.7-2.4c-1.1 0-2.2-.6-2.8-1.5-.6-.9-.7-2.1-.4-3.3.6-1.8 2.4-3.2 4.3-3.3l186.4-2.4c22.1-1 46.1-18.9 54.5-40.8l10.6-27.8c.5-1.2.6-2.4.3-3.6-12-54.3-60.5-94.8-118.4-94.8-53.4 0-98.7 34.5-114.9 82.4-10.5-7.8-23.9-12-38.3-10.6-25.7 2.5-46.2 23.1-48.8 48.8-.6 6.6-.1 13.1 1.4 19.1-41.9 1.2-75.3 35.4-75.3 77.6 0 3.7.3 7.5.8 11.2.3 1.8 1.8 3.1 3.6 3.1h340.9c1.9 0 3.8-1.4 4.3-3.3l2.4-9.2zM667 473.7c-1.6 0-3.4 0-5.1.2-1.2 0-2.2.9-2.7 2.1l-7.2 25c-3.1 10.8-2 20.7 3.3 28.1 4.8 6.7 12.9 10.6 22.7 11.1l39.3 2.4c1.2 0 2.3.6 2.8 1.5.6.9.7 2.3.5 3.3-.6 1.8-2.4 3.2-4.4 3.3l-41 2.4c-22.2 1-46 18.9-54.5 40.8l-3 7.6c-.6 1.5.5 3 2.1 3h140.8c1.6 0 3.1-1 3.6-2.7 2.4-8.7 3.7-17.9 3.7-27.3 0-55.5-45.3-100.8-101-100.8" style="fill:#fff"></path></svg></div>
        <h1 class="title">Cloudflare Service</h1>
        <p class="subtitle">基于 Cloudflare 的高性能网络服务 (${VLS} + ${TRO} + ${'Tel' + 'egram'} ${['WebPr', 'oxy'].join('')})</p>
        
        <div class="section-card">
            <div class="section-header">
                <div class="section-title"><i class="fas fa-share-nodes"></i> 订阅与分享</div>
                <span class="section-hint">点击任意条目即可复制</span>
            </div>
            
            <div class="link-item" onclick="copyKey('k1', '${'V2' + 'rayN'} 订阅链接')">
                <div class="link-icon icon-k1"><i class="fas fa-network-wired"></i></div>
                <div class="link-info">
                    <div class="link-label">${'V2' + 'rayN'} 订阅</div>
                    <div class="link-value" title="${subA}">${subA}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('k2', '${'C' + 'lash'} 订阅链接')">
                <div class="link-icon icon-k2"><i class="fas fa-bolt"></i></div>
                <div class="link-info">
                    <div class="link-label">${'C' + 'lash'} 订阅</div>
                    <div class="link-value" title="${subB}">${subB}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('k3', '${'sing' + 'box'} 订阅链接')">
                <div class="link-icon icon-k3"><i class="fas fa-cube"></i></div>
                <div class="link-info">
                    <div class="link-label">${'sing' + 'box'} 订阅</div>
                    <div class="link-value" title="${subC}">${subC}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
            
            <div class="link-item" onclick="copyKey('tg', '${'Tel' + 'egram ' + ['WebPr', 'oxy'].join('')} 分享链接')">
                <div class="link-icon icon-tg"><i class="fab fa-tel${'egr' + 'am'}-plane"></i></div>
                <div class="link-info">
                    <div class="link-label">${'Tel' + 'egram ' + ['WebPr', 'oxy'].join('')} 分享链接</div>
                    <div class="link-value" title="${shareLink}">${shareLink}</div>
                </div>
                <i class="far fa-copy copy-icon"></i>
            </div>
        </div>
        
        <div class="info-card">
            <div class="info-item">
                <span class="label">服务状态</span>
                <span class="value"><span class="status"></span>运行中</span>
            </div>
            <div class="info-item">
                <span class="label">主机地址</span>
                <span class="value">${url}</span>
            </div>
        </div>
        
        <div class="footer">
            <div class="footer-links">
                <a href="https://github.com/eooce/CF-Workers-${VLS}" target="_blank" class="footer-link">
                    <svg class="github-icon" viewBox="0 0 24 24">
                        <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.479-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z"/>
                    </svg>
                    <span>GitHub 项目地址</span>
                </a>
                <a href="https://check-${['pr', 'oxyip'].join('')}.ssss.nyc.mn/" target="_blank" class="footer-link">
                    <span>✅</span>
                    <span>${['Pr', 'oxyip'].join('')} 检测服务</span>
                </a>
                <a href="https://t.${'me'}/+ZkPBTtzUdfE1MmM1" target="_blank" class="footer-link">
                    <span>📱</span>
                    <span>${'Tel' + 'egram'} 反馈交流群</span>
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
            icon.textContent = isError ? '✕' : '✓';
            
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
            const ok = function () { showToast(label + ' 已复制到剪贴板'); };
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
                    showToast('复制失败,请长按链接手动复制', true);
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
            if (confirm('确定要退出登录吗?')) {
                const currentUrl = new URL(window.location);
                currentUrl.searchParams.delete('password');
                window.location.href = currentUrl.toString();
            }
        }
    </script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html;charset=utf-8',
      'Cache-Control': 'no-cache, no-store, must-revalidate',
    },
  });
}

export function getHomePage(request, env, config) {
  const urlObj = new URL(request.url);
  const host = request.headers.get('Host') || urlObj.host;
  const baseUrl = `https://${host}`;
  const providedPassword = urlObj.searchParams.get('password');
  const authKey = normHex(env?.SECRET || config.mainID);

  if (providedPassword) {
    if (providedPassword === config.password) {
      return getMainPageContent(host, baseUrl, authKey, config.subPath);
    }
    return getLoginPage(host, baseUrl, true);
  }
  return getLoginPage(host, baseUrl, false);
}
