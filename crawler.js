const puppeteer = require('puppeteer');
const fs = require('fs');
const path = require('path');
const urls = fs.readFileSync('tranco-at-200.txt', 'utf-8')
    .split('\n')
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#') && !l.startsWith('//'))
    .map(l => l.startsWith('http') ? l : `https://${l}`);
const dns = require('dns').promises;

function getScriptName(scriptUrl) {
    if (!scriptUrl || scriptUrl === 'unknown') return 'Inline-Script / Unknown';
    try {
        const parsed = new URL(scriptUrl);
        // Gibt z.B. "cdn.pl7.com/core120.js" zurück
        return parsed.hostname + parsed.pathname;
    } catch (e) {
        return scriptUrl;
    }
}

const cnameCache = new Map();
async function resolveCname(hostname) {
    if (!hostname) return null;
    if (cnameCache.has(hostname)) return cnameCache.get(hostname);

    try {
        const records = await dns.resolveCname(hostname);
        if (records && records.length > 0) {
            cnameCache.set(hostname, records[0]);
            return records[0];
        }
    } catch (e) {
        // Ignorieren (kein CNAME oder Fehler)
    }
    cnameCache.set(hostname, null);
    return null;
}

const blocklistRules = new Set();
try {
    const listContent = fs.readFileSync('easyprivacy.txt', 'utf-8');
    listContent.split('\n').forEach(line => {
        line = line.trim();
        if (!line || line.startsWith('!') || line.startsWith('[')) return;

        // Cleanup AdBlock Plus Syntax
        let rule = line.split('$')[0];

        // 2. Remove blocking syntax like ||, ^, @@
        rule = rule.replace(/\|\|/g, '').replace(/\^/g, '').replace(/@@/g, '');

        // 3. Filter out root CDN domains that cause overblocking
        const ignoreList = ['cloudfront.net', 'fastly.net', 'edgekey.net', 'akamai.net', 'akamaihd.net', 'vimeo.com', 'azureedge.net'];
        if (ignoreList.includes(rule) || rule.length <= 2) {
            return;
        }

        blocklistRules.add(rule);
    });
    console.log(`🛡️  EasyPrivacy geladen: ${blocklistRules.size} Regeln (bereinigt)`);
} catch (e) {
    console.error("⚠️  Konnte easyprivacy.txt nicht laden!", e.message);
}

const vendorPatterns = {
    SECURITY: {
        name: 'SECURITY / ANTI-BOT',
        pattern: /edgekey\.net|akamai\.net|\/akam\/|datadome|shopify|cloudflare|impervadns\.net|incapdns\.net|awswaf\.com|cloudfront\.net|fastly\.net|azureedge\.net|azure\.com|greylabeldelivery\.com/i
    },
    ANALYTICS: {
        name: 'ANALYTICS',
        pattern: /google-analytics\.com|analytics\.google\.com|hotjar\.com|matomo|piwik|amplitude\.com|mixpanel\.com|newrelic\.com|segment\.io|oraclecloud\.com|adobedtm\.com|omtrdc\.net/i
    },
    SOCIAL: {
        name: 'SOCIAL MEDIA',
        pattern: /facebook\.net|fbcdn\.net|linkedin\.com|twitter\.com|instagram\.com|tiktok\.com|pinterest\.com/i
    },
    WORDPRESS_FUNCTIONAL: {
        name: 'WORDPRESS FUNCTIONAL',
        pattern: /wp-emoji-release\.min\.js|wp-includes\/js\/wp-emoji/i
    }
};

function getClassification(scriptUrl, cname, visitedUrl, reason = "") {
    let result = { classification: 'Nicht automatisch klassifizierbar', isCnameCloaked: false };

    if (!scriptUrl || scriptUrl === 'unknown') return result;

    // Wurde durch Scoring bereits etwas Eindeutiges gefunden?
    if (reason && reason.includes("WordPress Emoji Polyfill suspected")) {
        result.classification = 'Legitim';
        return result;
    }

    // THIRD-PARTY LOGIC (Blocklist Check)
    for (const rule of blocklistRules) {
        if (scriptUrl.includes(rule)) {
            result.classification = 'Tracking';
            return result;
        }
    }
    // Check CNAME against Blocklist
    if (cname) {
        for (const rule of blocklistRules) {
            if (cname.includes(rule)) {
                result.classification = 'Tracking';
                return result;
            }
        }
    }

    // Category Checks (Analytics, Security, Social)
    for (const cat in vendorPatterns) {
        const vendor = vendorPatterns[cat];
        const scriptMatch = vendor.pattern.test(scriptUrl);
        const cnameMatch = cname && vendor.pattern.test(cname);

        if (scriptMatch || cnameMatch) {
            if (cat === 'SECURITY' || cat === 'WORDPRESS_FUNCTIONAL') result.classification = 'Legitim';
            else if (cat === 'ANALYTICS' || cat === 'SOCIAL') result.classification = 'Tracking';
            return result;
        }
    }

    const bankPattern = /bank|sparkasse|volksbank|raiffeisen|bawag|easybank|dad|oberbank/i;
    try {
        if (visitedUrl) {
            const visitedHostname = new URL(visitedUrl).hostname;
            if (bankPattern.test(visitedHostname)) {
                result.classification = 'Legitim';
                return result;
            }
        }
    } catch (e) { }

    return result;
}


const rawEvents = [];
const failedUrls = new Set();

process.on('SIGINT', async () => {
    console.log("\n\n🛑 ABBRUCH ERKANNT (CTRL+C). Speichere gesammelte Daten...");
    await saveResults();
    process.exit();
});

async function saveResults() {
    const validEvents = rawEvents.filter(e => !failedUrls.has(e.visited_page));

    if (validEvents.length === 0 && failedUrls.size === 0) {
        console.log("⚠️  Keine Daten zum Speichern gefunden.");
        return;
    }

    console.log("\n==================================================");
    console.log("🔎 CNAME AUFLÖSUNG ...");
    console.log("==================================================");

    const hostnames = new Set();
    validEvents.forEach(e => {
        try {
            if (e.script_url && e.script_url !== 'unknown') {
                hostnames.add(new URL(e.script_url).hostname);
            }
        } catch (e) { }
    });

    console.log(`⏳ Löse CNAMES für ${hostnames.size} Domains auf...`);

    const hostnameArray = Array.from(hostnames);
    const BATCH_SIZE = 50;
    for (let i = 0; i < hostnameArray.length; i += BATCH_SIZE) {
        const chunk = hostnameArray.slice(i, i + BATCH_SIZE);
        await Promise.all(chunk.map(h => resolveCname(h)));
    }


    console.log("\n==================================================");
    console.log("📊 GENERIERE STATISTIK ...");
    console.log("==================================================");

    const stats = {};

    validEvents.forEach(event => {
        const scriptKey = getScriptName(event.script_url);
        let hostname = null;
        try { hostname = new URL(event.script_url).hostname; } catch { }

        const cname = hostname ? cnameCache.get(hostname) : null;

        if (!stats[scriptKey]) {
            stats[scriptKey] = {
                script_name: scriptKey,
                cname: cname,
                total_calls: 0,
                unique_sites: new Set(),
                methods: new Set(),
                classifications: new Set(),
                confidence_levels: new Set(),
                scores: [],
                reasons: new Set(),
                sample_texts: new Set()
            };
        }

        const entry = stats[scriptKey];
        entry.total_calls++;
        entry.unique_sites.add(event.visited_page);
        entry.methods.add(event.method);

        const classificationResult = getClassification(event.script_url, cname, event.visited_page, event.reason);
        entry.classifications.add(classificationResult.classification);

        entry.confidence_levels.add(event.confidence);
        if (event.score !== undefined) entry.scores.push(event.score);
        if (event.reason) entry.reasons.add(event.reason);

        if (event.texts && event.texts.length > 0) {
            event.texts.forEach(t => entry.sample_texts.add(t));
        }
    });

    const activeSites = new Set(validEvents.map(e => e.visited_page));
    const cleanSites = urls.filter(u => !activeSites.has(u) && !failedUrls.has(u));

    if (cleanSites.length > 0) {
        stats["[CLEAN / NO CANVAS ACTIVITY]"] = {
            script_name: "[NO CANVAS ACTIVITY]",
            cname: "-",
            total_calls: 0,
            unique_sites: new Set(cleanSites),
            methods: new Set(["-"]),
            classifications: new Set(["Keine Canvas-Aktivität"]),
            confidence_levels: new Set(["LEGITIMATE"]),
            scores: [0],
            reasons: new Set(["No suspicious API calls detected"]),
            sample_texts: new Set()
        };
    }

    if (failedUrls.size > 0) {
        stats["[TIMEOUT / UNREACHABLE]"] = {
            script_name: "[TIMEOUT / UNREACHABLE]",
            cname: "-",
            total_calls: 0,
            unique_sites: new Set(failedUrls),
            methods: new Set(["-"]),
            classifications: new Set(["Nicht erreichbar / Timeout"]),
            confidence_levels: new Set(["LEGITIMATE"]),
            scores: [0],
            reasons: new Set(["Page load failed or timed out"]),
            sample_texts: new Set()
        };
    }

    const tableData = Object.values(stats)
        .sort((a, b) => b.unique_sites.size - a.unique_sites.size)
        .map(s => {
            const maxScore = s.scores.length > 0 ? Math.max(...s.scores).toFixed(1) : '0.0';
            const avgScore = s.scores.length > 0 ? (s.scores.reduce((a, b) => a + b, 0) / s.scores.length).toFixed(1) : '0.0';

            const hierarchy = ["CONFIRMED", "PROBABLE", "AMBIGUOUS", "LEGITIMATE"];
            const bestCategory = hierarchy.find(h => s.confidence_levels.has(h)) || "UNKNOWN";

            return {
                "Script Name": s.script_name.length > 40 ? '...' + s.script_name.slice(-37) : s.script_name,
                "CNAME": s.cname ? s.cname : '-',
                "Classification": Array.from(s.classifications).join(', ').substring(0, 20),
                "Sites": s.unique_sites.size,
                "Avg Score": avgScore,
                "Max Score": maxScore,
                "Category": bestCategory,
                "Reason": Array.from(s.reasons).join('|').substring(0, 30) + "...",
                "Sample Text": Array.from(s.sample_texts).slice(0, 1).join('').substring(0, 20) + (s.sample_texts.size > 0 ? "..." : "")
            };
        });

    console.table(tableData);

    const siteToWorstCategory = new Map();
    const categoryPriority = {
        'Tracking': 4,
        'Legitim': 3,
        'Nicht automatisch klassifizierbar': 2,
        'Keine Canvas-Aktivität': 1,
        'Nicht erreichbar / Timeout': 0
    };

    Object.values(stats).forEach(s => {
        s.classifications.forEach(cls => {
            const currentPriority = categoryPriority[cls] || 0;

            s.unique_sites.forEach(site => {
                const existingCategory = siteToWorstCategory.get(site) || 'Keine Canvas-Aktivität';
                const existingPriority = categoryPriority[existingCategory] || 0;

                if (currentPriority > existingPriority) {
                    siteToWorstCategory.set(site, cls);
                } else if (!siteToWorstCategory.has(site)) {
                    siteToWorstCategory.set(site, cls);
                }
            });
        });
    });

    const siteStats = {
        'Tracking': 0,
        'Legitim': 0,
        'Nicht automatisch klassifizierbar': 0,
        'Keine Canvas-Aktivität': 0,
        'Nicht erreichbar / Timeout': 0
    };

    for (const [site, cat] of siteToWorstCategory.entries()) {
        if (siteStats[cat] !== undefined) {
            siteStats[cat]++;
        }
    }

    console.log(`\n==================================================`);
    console.log(`📈 KLASSIFIZIERUNGS-ÜBERSICHT (NACH WEBSEITEN) ...`);
    console.log(`==================================================`);
    console.log(`Von ${urls.length} insgesamt untersuchten Webseiten nutzen:`);
    console.log(`   - ${siteStats['Tracking']} Seiten Canvas API für invasives Tracking (Analytics / Ads)`);
    console.log(`   - ${siteStats['Legitim']} Seiten Canvas API für legitime Zwecke (Security / Anti-Bot)`);
    console.log(`   - ${siteStats['Nicht automatisch klassifizierbar']} Seiten Canvas API für nicht automatisch klassifizierbare Zwecke (Functional, unklar)`);
    console.log(`   - ${siteStats['Keine Canvas-Aktivität']} Seiten zeigten überhaupt keine überwachte Canvas-Aktivität`);
    console.log(`   - ${siteStats['Nicht erreichbar / Timeout']} Seiten waren nicht erreichbar oder verursachten einen Timeout`);

    fs.writeFileSync('h-cfad_raw_data.json', JSON.stringify(validEvents, null, 2));

    const csvHeader = "Script Name;Resolved CNAME;Classification;Visited Domains;Unique Sites Count;Total Calls;Methods;Avg Score;Max Score;Category;Reason;Sample Texts\n";
    const csvRows = Object.values(stats).map(s => {
        const textSample = Array.from(s.sample_texts).join(' | ').replace(/(\r\n|\n|\r|;)/gm, " ");
        const cnameStr = s.cname || "";
        const reasonsStr = Array.from(s.reasons).join(' | ').replace(/(\r\n|\n|\r|;)/gm, " ");
        const maxScore = s.scores.length > 0 ? Math.max(...s.scores).toFixed(1) : "0.0";
        const avgScore = s.scores.length > 0 ? (s.scores.reduce((a, b) => a + b, 0) / s.scores.length).toFixed(1) : "0.0";
        const visitedDomains = Array.from(s.unique_sites).join(' | ');

        const hierarchy = ["CONFIRMED", "PROBABLE", "AMBIGUOUS", "LEGITIMATE"];
        const bestCategory = hierarchy.find(h => s.confidence_levels.has(h)) || "UNKNOWN";

        return `${s.script_name};${cnameStr};${Array.from(s.classifications).join(',')};"${visitedDomains}";${s.unique_sites.size};${s.total_calls};${Array.from(s.methods).join(',')};${avgScore};${maxScore};${bestCategory};"${reasonsStr}";"${textSample.substring(0, 100)}"`;
    }).join("\n");

    fs.writeFileSync('h-cfad_analysis_table.csv', csvHeader + csvRows);

    console.log(`✅ Analyse fertig!`);
    console.log(`   - Rohdaten: h-cfad_raw_data.json`);
    console.log(`   - Tabelle (Excel): h-cfad_analysis_table.csv`);
}

async function startCrawler() {
    console.log(`
 /$$   /$$          /$$$$$$  /$$$$$$$$ /$$$$$$  /$$$$$$$ 
| $$  | $$         /$$__  $$| $$_____//$$__  $$| $$__  $$
| $$  | $$        | $$  \\__/| $$     | $$  \\ $$| $$  \\ $$
| $$$$$$$$ /$$$$$$| $$      | $$$$$  | $$$$$$$$| $$  | $$
| $$__  $$|______/| $$      | $$__/  | $$__  $$| $$  | $$
| $$  | $$        | $$    $$| $$     | $$  | $$| $$  | $$
| $$  | $$        |  $$$$$$/| $$     | $$  | $$| $$$$$$$/
|__/  |__/         \\______/ |__/     |__/  |__/|_______/ 
                                                         
Der Scan startet in kürze.
`);

    const browser = await puppeteer.launch({
        headless: "new",
        args: ['--no-sandbox', '--disable-setuid-sandbox']
    });

    for (const url of urls) {
        console.log(`\n🔎 Analysiere: ${url}`);
        let page;

        try {
            page = await browser.newPage();
            await page.setViewport({ width: 1920, height: 1080 });
            await page.setUserAgent({
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
                userAgentMetadata: {
                    brands: [
                        { brand: 'Google Chrome', version: '119' },
                        { brand: 'Chromium', version: '119' },
                        { brand: 'Not?A_Brand', version: '24' }
                    ],
                    fullVersionList: [
                        { brand: 'Google Chrome', version: '119.0.0.0' },
                        { brand: 'Chromium', version: '119.0.0.0' },
                        { brand: 'Not?A_Brand', version: '24.0.0.0' }
                    ],
                    platform: 'Windows',
                    platformVersion: '10.0',
                    architecture: 'x86',
                    model: '',
                    mobile: false,
                    bitness: '64',
                    wow64: false,
                }
            });

            await page.evaluateOnNewDocument(() => {
                Object.defineProperty(navigator, 'webdriver', {
                    get: () => false,
                });

                Object.defineProperty(navigator, 'plugins', {
                    get: () => [1, 2, 3, 4, 5],
                });

                Object.defineProperty(navigator, 'languages', {
                    get: () => ['de-DE', 'de', 'en-US', 'en'],
                });

                const canvasHistory = new WeakMap();

                const POINTS = {
                    READBACK: 5,
                    TEXT: 3,
                    SUSPICIOUS_TEXT: 5,
                    FONT_MEASURE: 2,
                    GAME_PENALTY: -5,
                    SMALL_CANVAS_PENALTY: -5,
                    WP_EMOJI_PENALTY: -10
                };

                const SUSPICIOUS_TEXTS = [
                    'Cwm fjordbank',
                    'glyph',
                    'unprotected'
                ];

                const getMeta = (canvas) => {
                    if (!canvasHistory.has(canvas)) {
                        canvasHistory.set(canvas, {
                            textLog: [],
                            measureTextCalls: 0,
                            usesSaveRestore: false,
                            width: canvas.width,
                            height: canvas.height
                        });
                    }
                    return canvasHistory.get(canvas);
                };

                const hookMethod = (prototype, funcName, callback) => {
                    const originalFunc = prototype[funcName];
                    prototype[funcName] = function (...args) {
                        callback(this, args);
                        return originalFunc.apply(this, args);
                    };
                };

                const textHook = (ctx, args) => {
                    const meta = getMeta(ctx.canvas);
                    const textContent = args[0] || "";
                    if (typeof textContent === 'string' && textContent.trim().length > 0) {
                        if (meta.textLog.length < 3) {
                            meta.textLog.push(textContent.substring(0, 40));
                        }
                    }
                };
                hookMethod(CanvasRenderingContext2D.prototype, 'fillText', textHook);
                hookMethod(CanvasRenderingContext2D.prototype, 'strokeText', textHook);

                hookMethod(CanvasRenderingContext2D.prototype, 'measureText', (ctx, args) => {
                    const meta = getMeta(ctx.canvas);
                    meta.measureTextCalls++;
                });

                const stateHook = (ctx, args) => {
                    const meta = getMeta(ctx.canvas);
                    meta.usesSaveRestore = true;
                };
                hookMethod(CanvasRenderingContext2D.prototype, 'save', stateHook);
                hookMethod(CanvasRenderingContext2D.prototype, 'restore', stateHook);

                const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
                HTMLCanvasElement.prototype.toDataURL = function (...args) {
                    const meta = getMeta(this);
                    const format = args[0] || 'image/png';

                    let score = POINTS.READBACK;
                    let reasons = ["Extraction (toDataURL)"];

                    if (meta.textLog.length > 0) {
                        score += POINTS.TEXT;
                        reasons.push("Text rendered");

                        const isSuspicious = meta.textLog.some(t =>
                            SUSPICIOUS_TEXTS.some(s => t.toLowerCase().includes(s.toLowerCase())) || t.length > 40
                        );
                        if (isSuspicious) {
                            score += POINTS.SUSPICIOUS_TEXT;
                            reasons.push("Suspicious text detected");
                        }
                    }

                    if (meta.measureTextCalls > 10) {
                        score += POINTS.FONT_MEASURE;
                        reasons.push("Multiple font measurements");
                    }

                    if (meta.usesSaveRestore) {
                        score += POINTS.GAME_PENALTY;
                        reasons.push("Excluded: save/restore used (legit context)");
                    }

                    if (format.includes('jpeg') || format.includes('webp')) {
                        score -= 5;
                        reasons.push(`Format: ${format} (non-standard for tracking)`);
                    }

                    if (window._wpemojiSettings) {
                        score += POINTS.WP_EMOJI_PENALTY;
                        reasons.push("WordPress Emoji Polyfill suspected");
                    }

                    let category = "LEGITIMATE";
                    if (score >= 10) category = "CONFIRMED";
                    else if (score >= 6) category = "PROBABLE";
                    else if (score >= 1) category = "AMBIGUOUS";

                    const payload = JSON.stringify({
                        confidence: category,
                        score: score,
                        reason: reasons.join(' | '),
                        texts: meta.textLog
                    });

                    if (meta.textLog.length > 0) {
                        console.log('__DETECTED_JSON__::toDataURL::' + payload);
                    }
                    return originalToDataURL.apply(this, args);
                };

                const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData;
                CanvasRenderingContext2D.prototype.getImageData = function (...args) {
                    const width = args[2];
                    const height = args[3];
                    const meta = getMeta(this.canvas);
                    const area = width * height;

                    let score = POINTS.READBACK;
                    let reasons = ["Extraction (getImageData)"];

                    if (area < 256) {
                        score += POINTS.SMALL_CANVAS_PENALTY;
                        reasons.push(`Small area (${width}x${height})`);
                    }

                    if (meta.textLog.length > 0) {
                        score += POINTS.TEXT;
                        reasons.push("Text rendered");
                    }

                    if (meta.usesSaveRestore) {
                        score += POINTS.GAME_PENALTY;
                        reasons.push("Excluded: save/restore used (legit context)");
                    }

                    let category = "LEGITIMATE";
                    if (score >= 10) category = "CONFIRMED";
                    else if (score >= 6) category = "PROBABLE";
                    else if (score >= 1) category = "AMBIGUOUS";

                    const payload = JSON.stringify({
                        confidence: category,
                        score: score,
                        reason: reasons.join(' | '),
                        texts: meta.textLog
                    });

                    if (meta.textLog.length > 0) {
                        console.log('__DETECTED_JSON__::getImageData::' + payload);
                    }
                    return originalGetImageData.apply(this, args);
                };
            });

            page.on('console', async msg => {
                const text = msg.text();
                if (text.startsWith('__DETECTED_JSON__')) {
                    const parts = text.split('::');
                    if (parts.length < 3) return;

                    const method = parts[1];
                    const jsonStr = parts[2];

                    const stack = msg.stackTrace();
                    let initiator = 'unknown';
                    if (stack && stack.length > 0) {
                        for (let s of stack) { if (s.url) { initiator = s.url; break; } }
                    }

                    try {
                        const data = JSON.parse(jsonStr);
                        rawEvents.push({
                            visited_page: url,
                            script_url: initiator,
                            method: method,
                            confidence: data.confidence,
                            score: data.score,
                            reason: data.reason,
                            texts: data.texts,
                            timestamp: new Date().toISOString()
                        });
                    } catch (e) { }
                }
            });

            await page.goto(url, { waitUntil: 'networkidle2', timeout: 35000 });

        } catch (e) {
            console.log(`   ❌ Timeout/Fehler: ${url}`);
            failedUrls.add(url);
        } finally {
            if (page) {
                try {
                    await page.close();
                } catch (e) {
                }
            }
        }
    }

    await browser.close();

    await saveResults();
}

startCrawler().catch(console.error);