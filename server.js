const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const url = require('url');

// ==================== 配置区 ====================

// 广告主链接（{clickid} 会被替换为实际的 click ID）
const OFFER_URL = 'https://united.seniordiscount.us/click.php?key=yu4mj26g6qerov83eri0&external_id={clickid}';

// IP 频率限制
const RATE_LIMIT_WINDOW = 300; // 5 分钟（秒）
const RATE_LIMIT_MAX = 5;      // 最多 5 次

// 端口（Railway 会自动设置 PORT 环境变量）
const PORT = process.env.PORT || 3000;

// ==================== 内存存储 ====================

// IP 频率记录（内存中，重启会清零，对于这个场景够用）
const rateData = new Map();

// 点击日志（内存中保留最近 10000 条，也写文件）
const clickLogs = [];
const MAX_LOGS = 10000;

// ==================== 工具函数 ====================

function generateClickId() {
    return crypto.randomBytes(12).toString('hex');
}

function getVisitorIP(req) {
    // Railway / Cloudflare 等会设置这些 header
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
        return forwarded.split(',')[0].trim();
    }
    return req.headers['x-real-ip'] || req.socket.remoteAddress || '0.0.0.0';
}

function logClick(clickId, ip, ua, status, reason = '') {
    const time = new Date().toISOString();
    const entry = { time, clickId, ip, status, reason, ua: ua.substring(0, 200) };
    clickLogs.push(entry);
    if (clickLogs.length > MAX_LOGS) {
        clickLogs.splice(0, clickLogs.length - MAX_LOGS);
    }
    // 也输出到 console（Railway 的日志里能看到）
    console.log(`[${status}] ${ip} | ${reason} | ${clickId}`);
}

// ==================== 检测 1: User-Agent 黑名单 ====================

const BOT_KEYWORDS = [
    // 搜索引擎爬虫
    'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
    'yandexbot', 'sogou', 'exabot', 'facebot', 'ia_archiver',
    // SEO / 分析工具
    'semrushbot', 'ahrefsbot', 'mj12bot', 'dotbot', 'rogerbot',
    'screaming frog', 'seokicks', 'sistrix', 'linkdexbot',
    // 通用 bot 标识
    'bot', 'spider', 'crawl', 'scraper', 'fetch', 'wget', 'curl',
    'python-requests', 'python-urllib', 'java/', 'httpclient',
    'go-http-client', 'perl', 'ruby', 'libwww',
    // 安全扫描
    'nmap', 'sqlmap', 'nikto', 'masscan',
    // 自动化工具
    'phantomjs', 'headlesschrome', 'selenium', 'puppeteer',
];

function isBotUA(ua) {
    if (!ua || ua.trim() === '') return 'empty_ua';
    const lower = ua.toLowerCase();
    for (const keyword of BOT_KEYWORDS) {
        if (lower.includes(keyword)) return keyword;
    }
    return false;
}

// ==================== 检测 2: IP 频率限制 ====================

function isRateLimited(ip) {
    const now = Date.now();
    let record = rateData.get(ip);

    if (!record) {
        rateData.set(ip, { timestamps: [now] });
        return false;
    }

    // 只保留窗口内的记录
    record.timestamps = record.timestamps.filter(t => (now - t) < RATE_LIMIT_WINDOW * 1000);

    if (record.timestamps.length >= RATE_LIMIT_MAX) {
        return true;
    }

    record.timestamps.push(now);
    return false;
}

// 定期清理过期的频率数据（每 10 分钟）
setInterval(() => {
    const now = Date.now();
    for (const [ip, record] of rateData.entries()) {
        record.timestamps = record.timestamps.filter(t => (now - t) < RATE_LIMIT_WINDOW * 1000);
        if (record.timestamps.length === 0) {
            rateData.delete(ip);
        }
    }
}, 10 * 60 * 1000);

// ==================== HTML 页面 ====================

// JS 检测中间页
function getRedirectPage(clickId) {
    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Redirecting...</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            display: flex; align-items: center; justify-content: center;
            min-height: 100vh; background: #f5f5f5; color: #333;
        }
        .container { text-align: center; padding: 40px; }
        .spinner {
            width: 40px; height: 40px;
            border: 4px solid #ddd; border-top-color: #4a90d9;
            border-radius: 50%; animation: spin 0.8s linear infinite;
            margin: 0 auto 20px;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        p { font-size: 16px; color: #666; }
    </style>
</head>
<body>
    <div class="container">
        <div class="spinner"></div>
        <p>Please wait, redirecting you...</p>
    </div>
    <script>
    (function() {
        var clickId = ${JSON.stringify(clickId)};
        var pageLoadTime = Date.now();
        var hasInteraction = false;
        var redirected = false;
        var minDelay = 1500;
        var delayPassed = false;

        function onHumanInteraction() {
            hasInteraction = true;
            tryRedirect();
        }

        document.addEventListener('mousemove', onHumanInteraction);
        document.addEventListener('touchstart', onHumanInteraction);
        document.addEventListener('scroll', onHumanInteraction);
        document.addEventListener('click', onHumanInteraction);
        document.addEventListener('keydown', onHumanInteraction);

        setTimeout(function() {
            delayPassed = true;
            tryRedirect();
        }, minDelay);

        function isWebDriver() {
            return (
                navigator.webdriver === true ||
                window.__selenium_unwrapped !== undefined ||
                window.callPhantom !== undefined ||
                window._phantom !== undefined
            );
        }

        function tryRedirect() {
            if (redirected || !hasInteraction || !delayPassed) return;
            if (isWebDriver()) return;
            redirected = true;

            var xhr = new XMLHttpRequest();
            xhr.open('GET', '/verify?cid=' + encodeURIComponent(clickId), true);
            xhr.onreadystatechange = function() {
                if (xhr.readyState === 4 && xhr.status === 200) {
                    try {
                        var resp = JSON.parse(xhr.responseText);
                        if (resp.url) window.location.href = resp.url;
                    } catch(e) {}
                }
            };
            xhr.send();
        }

        // 8 秒 fallback（移动端用户可能没有 mousemove）
        setTimeout(function() {
            if (!redirected && delayPassed && !isWebDriver()) {
                hasInteraction = true;
                tryRedirect();
            }
        }, 8000);
    })();
    </script>
</body>
</html>`;
}

// Bot 看到的假页面
const BLOCKED_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Senior Discounts & Savings Tips</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, sans-serif; background: #f9f9f9; color: #333; line-height: 1.6; }
        .wrapper { max-width: 700px; margin: 60px auto; padding: 40px 30px; background: #fff; border-radius: 8px; box-shadow: 0 2px 12px rgba(0,0,0,0.08); }
        h1 { font-size: 24px; margin-bottom: 16px; color: #2c3e50; }
        p { margin-bottom: 14px; font-size: 16px; color: #555; }
    </style>
</head>
<body>
    <div class="wrapper">
        <h1>Welcome to Senior Savings Tips</h1>
        <p>Thank you for your interest! We provide helpful savings tips and discount information for seniors.</p>
        <p>Please check back later for updated content and resources.</p>
    </div>
</body>
</html>`;

// 统计面板
function getStatsPage(token) {
    const stats = { total: 0, passed: 0, blocked: 0, js_check: 0, byReason: {}, byIP: {}, byHour: {} };

    for (const log of clickLogs) {
        stats.total++;
        if (log.status === 'PASS') stats.passed++;
        else if (log.status === 'BLOCKED') stats.blocked++;
        else if (log.status === 'JS_CHECK') stats.js_check++;

        if (log.reason) stats.byReason[log.reason] = (stats.byReason[log.reason] || 0) + 1;
        stats.byIP[log.ip] = (stats.byIP[log.ip] || 0) + 1;
        const hour = log.time.substring(0, 13);
        stats.byHour[hour] = (stats.byHour[hour] || 0) + 1;
    }

    const passRate = stats.total > 0 ? (stats.passed / stats.total * 100).toFixed(1) : 0;
    const blockRate = stats.total > 0 ? (stats.blocked / stats.total * 100).toFixed(1) : 0;

    // Top IPs
    const topIPs = Object.entries(stats.byIP).sort((a, b) => b[1] - a[1]).slice(0, 20);
    const reasons = Object.entries(stats.byReason).sort((a, b) => b[1] - a[1]);
    const hours = Object.entries(stats.byHour).slice(-24);

    const maxReason = reasons.length > 0 ? reasons[0][1] : 1;
    const maxIP = topIPs.length > 0 ? topIPs[0][1] : 1;
    const maxHour = hours.length > 0 ? Math.max(...hours.map(h => h[1])) : 1;

    return `<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Traffic Stats</title>
<style>
    *{margin:0;padding:0;box-sizing:border-box}
    body{font-family:monospace;background:#1a1a2e;color:#e0e0e0;padding:30px}
    h1{color:#00d4ff;margin-bottom:20px}
    h2{color:#ff6b6b;margin:24px 0 12px;font-size:16px}
    .card{background:#16213e;border-radius:8px;padding:20px;margin-bottom:16px;border:1px solid #0f3460}
    .stat-row{display:flex;gap:20px;flex-wrap:wrap}
    .stat-box{background:#0f3460;border-radius:6px;padding:16px 24px;text-align:center;min-width:150px}
    .stat-box .num{font-size:32px;font-weight:bold;color:#00d4ff}
    .stat-box .label{font-size:12px;color:#888;margin-top:4px}
    .stat-box.green .num{color:#2ecc71}
    .stat-box.red .num{color:#e74c3c}
    table{width:100%;border-collapse:collapse;margin-top:8px}
    th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #0f3460}
    th{color:#00d4ff;font-size:12px;text-transform:uppercase}
    .bar{background:#00d4ff;height:8px;border-radius:4px;display:inline-block}
</style></head><body>
<h1>Traffic Filter Stats</h1>
<div class="card"><div class="stat-row">
    <div class="stat-box"><div class="num">${stats.total}</div><div class="label">Total Clicks</div></div>
    <div class="stat-box green"><div class="num">${stats.passed}</div><div class="label">Passed (${passRate}%)</div></div>
    <div class="stat-box red"><div class="num">${stats.blocked}</div><div class="label">Blocked (${blockRate}%)</div></div>
    <div class="stat-box"><div class="num">${stats.js_check}</div><div class="label">In JS Check</div></div>
</div></div>
<h2>Block Reasons</h2>
<div class="card"><table><tr><th>Reason</th><th>Count</th><th></th></tr>
${reasons.map(([r, c]) => `<tr><td>${r}</td><td>${c}</td><td><span class="bar" style="width:${Math.round(c/maxReason*200)}px"></span></td></tr>`).join('')}
</table></div>
<h2>Top IPs</h2>
<div class="card"><table><tr><th>IP</th><th>Clicks</th><th></th></tr>
${topIPs.map(([ip, c]) => `<tr><td>${ip}</td><td>${c}</td><td><span class="bar" style="width:${Math.round(c/maxIP*200)}px"></span></td></tr>`).join('')}
</table></div>
<h2>Clicks by Hour</h2>
<div class="card"><table><tr><th>Hour</th><th>Clicks</th><th></th></tr>
${hours.map(([h, c]) => `<tr><td>${h}</td><td>${c}</td><td><span class="bar" style="width:${Math.round(c/maxHour*200)}px"></span></td></tr>`).join('')}
</table></div>
</body></html>`;
}

// ==================== HTTP 服务器 ====================

// 统计面板密钥（部署后通过 Railway 环境变量设置）
const STATS_TOKEN = process.env.STATS_TOKEN || 'change_me_123';

const server = http.createServer((req, res) => {
    const parsedUrl = url.parse(req.url, true);
    const pathname = parsedUrl.pathname;
    const query = parsedUrl.query;
    const ip = getVisitorIP(req);
    const ua = req.headers['user-agent'] || '';

    // -------- 路由 1: JS 验证回调 --------
    if (pathname === '/verify' && query.cid) {
        const clickId = query.cid;
        if (!/^[a-f0-9]{24}$/.test(clickId)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid' }));
            return;
        }

        const finalUrl = OFFER_URL.replace('{clickid}', clickId);
        logClick(clickId, ip, ua, 'PASS', 'js_verified');

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ url: finalUrl }));
        return;
    }

    // -------- 路由 2: 统计面板 --------
    if (pathname === '/stats') {
        if (query.token !== STATS_TOKEN) {
            res.writeHead(403, { 'Content-Type': 'text/plain' });
            res.end('Access denied.');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(getStatsPage(query.token));
        return;
    }

    // -------- 路由 3: 健康检查（Railway 需要）--------
    if (pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OK');
        return;
    }

    // -------- 路由 4: 主页面（点击跳转入口）--------
    const clickId = generateClickId();

    // 检测 1: UA 黑名单
    const botMatch = isBotUA(ua);
    if (botMatch !== false) {
        logClick(clickId, ip, ua, 'BLOCKED', `bot_ua:${botMatch}`);
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(BLOCKED_PAGE);
        return;
    }

    // 检测 2: IP 频率限制
    if (isRateLimited(ip)) {
        logClick(clickId, ip, ua, 'BLOCKED', 'rate_limited');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(BLOCKED_PAGE);
        return;
    }

    // 服务器检测通过 → 发送 JS 检测页面
    logClick(clickId, ip, ua, 'JS_CHECK', 'server_passed');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(getRedirectPage(clickId));
});

server.listen(PORT, () => {
    console.log(`\n🛡️  Bot Filter running on port ${PORT}`);
    console.log(`📊 Stats: /stats?token=${STATS_TOKEN}`);
    console.log(`🔗 Offer URL: ${OFFER_URL}\n`);
});
