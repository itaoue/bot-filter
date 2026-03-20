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

// ==================== 检测 3: 数据中心/Hosting IP 检测 ====================

// 主要云服务商和数据中心的 IP 段（CIDR 格式）
// 这些 IP 段来自各大云服务商的公开 IP 范围文档
// 覆盖了你 Voluum 里看到的绝大多数 "hosting" 流量
const DC_CIDRS = [
    // === AWS（最大来源之一）===
    '3.0.0.0/8',
    '13.0.0.0/8',
    '15.0.0.0/8',
    '16.0.0.0/8',
    '18.0.0.0/8',
    '23.20.0.0/14',
    '34.0.0.0/8',
    '35.0.0.0/8',
    '44.192.0.0/10',
    '50.16.0.0/14',
    '52.0.0.0/8',
    '54.0.0.0/8',
    '67.202.0.0/18',
    '72.44.32.0/19',
    '75.101.128.0/17',
    '99.77.0.0/16',
    '107.20.0.0/14',
    '174.129.0.0/16',
    '176.32.64.0/18',
    '184.72.0.0/15',
    '204.236.128.0/17',

    // === Google Cloud ===
    '8.34.208.0/20',
    '8.35.192.0/20',
    '23.236.48.0/20',
    '23.251.128.0/19',
    '34.64.0.0/10',
    '34.128.0.0/10',
    '35.184.0.0/13',
    '35.192.0.0/11',
    '35.224.0.0/12',
    '35.240.0.0/13',
    '104.154.0.0/15',
    '104.196.0.0/14',
    '107.167.160.0/19',
    '107.178.192.0/18',
    '108.59.80.0/20',
    '108.170.192.0/18',
    '130.211.0.0/16',
    '146.148.0.0/17',
    '162.216.148.0/22',
    '162.222.176.0/21',
    '173.255.112.0/20',
    '199.192.112.0/22',
    '199.223.232.0/21',
    '209.85.128.0/17',

    // === Microsoft Azure ===
    '13.64.0.0/11',
    '13.96.0.0/13',
    '13.104.0.0/14',
    '20.0.0.0/8',
    '23.96.0.0/13',
    '40.64.0.0/10',
    '42.159.0.0/16',
    '51.4.0.0/14',
    '51.8.0.0/13',
    '51.16.0.0/12',
    '51.32.0.0/11',
    '51.64.0.0/10',
    '51.128.0.0/9',
    '52.0.0.0/8',
    '57.150.0.0/15',
    '65.52.0.0/14',
    '70.37.0.0/17',
    '70.37.128.0/18',
    '104.40.0.0/13',
    '104.146.0.0/15',
    '104.208.0.0/13',
    '111.221.16.0/20',
    '131.253.0.0/16',
    '134.170.0.0/16',
    '137.116.0.0/14',
    '137.135.0.0/16',
    '138.91.0.0/16',
    '157.55.0.0/16',
    '157.56.0.0/14',
    '168.61.0.0/16',
    '168.62.0.0/15',
    '191.232.0.0/13',
    '199.30.16.0/20',
    '207.46.0.0/16',
    '209.240.192.0/19',

    // === DigitalOcean（你的数据里 143.244.x.x 就是这家）===
    '24.199.0.0/16',
    '64.225.0.0/16',
    '67.205.128.0/17',
    '68.183.0.0/16',
    '104.131.0.0/16',
    '104.236.0.0/16',
    '128.199.0.0/16',
    '134.122.0.0/16',
    '134.209.0.0/16',
    '137.184.0.0/16',
    '138.68.0.0/16',
    '138.197.0.0/16',
    '139.59.0.0/16',
    '142.93.0.0/16',
    '143.110.0.0/16',
    '143.198.0.0/16',
    '143.244.128.0/17',
    '146.190.0.0/16',
    '147.182.0.0/16',
    '157.230.0.0/16',
    '159.65.0.0/16',
    '159.89.0.0/16',
    '159.203.0.0/16',
    '161.35.0.0/16',
    '162.243.0.0/16',
    '164.90.0.0/16',
    '164.92.0.0/16',
    '165.22.0.0/16',
    '165.227.0.0/16',
    '167.71.0.0/16',
    '167.99.0.0/16',
    '167.172.0.0/16',
    '170.64.0.0/16',
    '174.138.0.0/16',
    '178.128.0.0/16',
    '178.62.0.0/16',
    '188.166.0.0/16',
    '192.241.128.0/17',
    '198.199.64.0/18',
    '204.48.16.0/20',
    '206.189.0.0/16',
    '209.97.128.0/17',

    // === OVH ===
    '37.59.0.0/16',
    '37.187.0.0/16',
    '46.105.0.0/16',
    '51.38.0.0/15',
    '51.68.0.0/15',
    '51.75.0.0/16',
    '51.77.0.0/16',
    '51.79.0.0/16',
    '51.81.0.0/16',
    '51.83.0.0/16',
    '51.89.0.0/16',
    '51.91.0.0/16',
    '51.161.0.0/16',
    '51.178.0.0/16',
    '51.195.0.0/16',
    '51.210.0.0/16',
    '51.222.0.0/16',
    '54.36.0.0/14',
    '57.128.0.0/14',
    '91.121.0.0/16',
    '92.222.0.0/16',
    '135.125.0.0/16',
    '137.74.0.0/16',
    '139.99.0.0/16',
    '141.94.0.0/16',
    '141.95.0.0/16',
    '142.4.192.0/18',
    '144.217.0.0/16',
    '145.239.0.0/16',
    '147.135.0.0/16',
    '149.56.0.0/16',
    '149.202.0.0/16',
    '151.80.0.0/16',
    '158.69.0.0/16',
    '164.132.0.0/16',
    '167.114.0.0/16',
    '176.31.0.0/16',
    '178.32.0.0/15',
    '185.12.32.0/22',
    '188.165.0.0/16',
    '192.95.0.0/16',
    '192.99.0.0/16',
    '193.70.0.0/16',
    '198.27.64.0/18',
    '198.100.144.0/20',
    '198.245.48.0/20',
    '213.32.0.0/16',
    '213.186.32.0/19',
    '213.251.128.0/17',

    // === Hetzner ===
    '5.9.0.0/16',
    '23.88.0.0/16',
    '46.4.0.0/16',
    '49.12.0.0/16',
    '49.13.0.0/16',
    '65.21.0.0/16',
    '78.46.0.0/15',
    '88.198.0.0/16',
    '88.99.0.0/16',
    '95.216.0.0/16',
    '95.217.0.0/16',
    '116.202.0.0/16',
    '116.203.0.0/16',
    '128.140.0.0/16',
    '135.181.0.0/16',
    '136.243.0.0/16',
    '138.201.0.0/16',
    '142.132.0.0/16',
    '144.76.0.0/16',
    '148.251.0.0/16',
    '157.90.0.0/16',
    '159.69.0.0/16',
    '162.55.0.0/16',
    '167.235.0.0/16',
    '168.119.0.0/16',
    '176.9.0.0/16',
    '178.63.0.0/16',
    '185.12.64.0/22',
    '188.40.0.0/16',
    '195.201.0.0/16',
    '213.133.96.0/19',
    '213.239.192.0/18',

    // === Linode / Akamai Cloud ===
    '23.92.16.0/20',
    '23.239.0.0/16',
    '45.33.0.0/17',
    '45.56.0.0/16',
    '45.79.0.0/16',
    '50.116.0.0/18',
    '64.62.128.0/17',
    '66.175.208.0/20',
    '69.164.192.0/18',
    '72.14.176.0/20',
    '74.207.224.0/19',
    '85.159.208.0/21',
    '96.126.96.0/19',
    '97.107.128.0/17',
    '103.3.60.0/22',
    '139.144.0.0/16',
    '139.162.0.0/16',
    '143.42.0.0/16',
    '170.187.128.0/17',
    '172.104.0.0/15',
    '172.232.0.0/14',
    '173.230.128.0/19',
    '173.255.192.0/18',
    '178.79.128.0/17',
    '192.46.208.0/20',
    '194.195.208.0/20',
    '198.58.96.0/19',

    // === Vultr ===
    '45.32.0.0/16',
    '45.63.0.0/16',
    '45.76.0.0/16',
    '45.77.0.0/16',
    '64.176.0.0/16',
    '64.237.32.0/19',
    '66.42.0.0/16',
    '67.219.96.0/19',
    '78.141.192.0/18',
    '95.179.128.0/17',
    '104.156.224.0/19',
    '104.207.128.0/17',
    '108.61.0.0/16',
    '136.244.64.0/18',
    '140.82.0.0/16',
    '141.164.0.0/16',
    '149.28.0.0/16',
    '149.248.0.0/16',
    '155.138.128.0/17',
    '207.148.0.0/16',
    '209.250.224.0/19',
    '216.128.128.0/17',
    '217.69.0.0/16',

    // === Cloudflare（Workers / Pages）===
    '103.21.244.0/22',
    '103.22.200.0/22',
    '103.31.4.0/22',
    '104.16.0.0/12',
    '108.162.192.0/18',
    '131.0.72.0/22',
    '141.101.64.0/18',
    '162.158.0.0/15',
    '172.64.0.0/13',
    '173.245.48.0/20',
    '188.114.96.0/20',
    '190.93.240.0/20',
    '197.234.240.0/22',
    '198.41.128.0/17',

    // === 邮件安全扫描服务（这些是扫描邮件里链接的服务）===
    // Barracuda
    '64.235.144.0/20',
    '209.222.0.0/16',
    // Proofpoint
    '67.231.148.0/22',
    '148.163.128.0/17',
    // Mimecast
    '91.220.42.0/24',
    '207.211.30.0/23',

    // === 其他常见数据中心 ===
    // Contabo
    '38.242.128.0/17',
    '62.171.128.0/17',
    '161.97.0.0/16',
    '167.86.64.0/18',
    '173.212.192.0/18',
    '178.238.224.0/19',
    '193.26.156.0/22',
    '194.163.128.0/17',
    // Scaleway
    '51.15.0.0/16',
    '51.158.0.0/15',
    '62.210.0.0/16',
    '163.172.0.0/16',
    '195.154.0.0/16',
    '212.47.224.0/19',
    // Oracle Cloud
    '129.146.0.0/16',
    '129.150.0.0/15',
    '129.152.0.0/14',
    '130.35.0.0/16',
    '130.61.0.0/16',
    '132.145.0.0/16',
    '134.65.0.0/16',
    '138.1.0.0/16',
    '140.204.0.0/16',
    '141.144.0.0/14',
    '144.24.0.0/14',
    '146.56.0.0/14',
    '147.154.0.0/15',
    '150.136.0.0/13',
    '152.67.0.0/16',
    '152.70.0.0/15',
    '155.248.0.0/14',
    '158.101.0.0/16',
    '168.138.0.0/15',
    '192.29.0.0/16',
    '193.122.0.0/15',
    '193.123.0.0/16',
    '199.253.0.0/16',
];

// 将 CIDR 转换为可快速匹配的格式
function cidrToRange(cidr) {
    const [ip, bits] = cidr.split('/');
    const mask = bits ? parseInt(bits) : 32;
    const ipNum = ip.split('.').reduce((sum, octet) => (sum << 8) + parseInt(octet), 0) >>> 0;
    const maskNum = (0xFFFFFFFF << (32 - mask)) >>> 0;
    return { start: (ipNum & maskNum) >>> 0, end: ((ipNum & maskNum) | (~maskNum >>> 0)) >>> 0 };
}

// 预计算所有范围（启动时一次性计算）
const DC_RANGES = DC_CIDRS.map(cidrToRange).sort((a, b) => a.start - b.start);

function ipToNum(ip) {
    return ip.split('.').reduce((sum, octet) => (sum << 8) + parseInt(octet), 0) >>> 0;
}

// 用二分查找加速匹配
function isDataCenterIP(ip) {
    const num = ipToNum(ip);

    // 二分查找
    let low = 0, high = DC_RANGES.length - 1;
    while (low <= high) {
        const mid = (low + high) >>> 1;
        if (num < DC_RANGES[mid].start) {
            high = mid - 1;
        } else if (num > DC_RANGES[mid].end) {
            low = mid + 1;
        } else {
            return true; // 命中
        }
    }
    return false;
}



// JS 检测中间页（优化版：真人体感 < 1 秒）
function getRedirectPage(clickId) {
    // 服务器端直接构建最终 URL，省掉 AJAX 往返
    const finalUrl = OFFER_URL.replace('{clickid}', clickId);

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
        <p>Please wait...</p>
    </div>
    <script>
    (function() {
        var dest = ${JSON.stringify(finalUrl)};
        var redirected = false;

        // ---- WebDriver 检测（Selenium/Puppeteer 等自动化工具）----
        function isWebDriver() {
            return (
                navigator.webdriver === true ||
                window.__selenium_unwrapped !== undefined ||
                window.callPhantom !== undefined ||
                window._phantom !== undefined
            );
        }

        function go() {
            if (redirected) return;
            if (isWebDriver()) return;
            redirected = true;
            window.location.href = dest;
        }

        // ---- 策略：如果检测到真人交互，立刻跳转（0 延迟）----
        function onHuman() {
            go();
        }
        document.addEventListener('mousemove', onHuman);
        document.addEventListener('touchstart', onHuman);
        document.addEventListener('scroll', onHuman);
        document.addEventListener('click', onHuman);

        // ---- 自动 fallback：0.8 秒后无论如何跳转 ----
        // 能执行 JS 本身就说明不是最简单的 bot
        // 0.8 秒的延迟足以过滤掉不执行 JS 的 bot
        setTimeout(go, 800);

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

    // 检测 3: 数据中心/Hosting IP
    if (isDataCenterIP(ip)) {
        logClick(clickId, ip, ua, 'BLOCKED', 'datacenter_ip');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(BLOCKED_PAGE);
        return;
    }

    // 服务器检测通过 → 发送 JS 检测页面（JS 端 0.8 秒后自动跳转）
    logClick(clickId, ip, ua, 'PASS', 'server_passed');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(getRedirectPage(clickId));
});

server.listen(PORT, () => {
    console.log(`\n🛡️  Bot Filter running on port ${PORT}`);
    console.log(`📊 Stats: /stats?token=${STATS_TOKEN}`);
    console.log(`🔗 Offer URL: ${OFFER_URL}\n`);
});
