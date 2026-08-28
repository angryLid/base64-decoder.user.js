// ==UserScript==
// @name         base64 decode
// @namespace    http://tampermonkey.net/
// @version      0.3
// @description  解码 V2EX 回复中隐藏的 base64 内容（含 URL-safe 变体），并过滤掉误判的普通英文单词
// @author       You
// @match        https://*.v2ex.com/t/*
// @icon         https://www.google.com/s2/favicons?sz=64&domain=v2ex.com
// @grant        none
// ==/UserScript==

(function () {
    'use strict';

    // ============================================================
    // 判定逻辑
    //
    // 难点：任何合法的 base64 串同时也是一段普通文字，"Cloudflare"
    // 和 "subscription" 都能被 atob() 解开。所以判据不能只看输入的
    // 形状，必须看「解码结果像不像有意义的数据」——这一点上真正的
    // base64 载荷和英文单词差异极大。
    //
    // 分三层，从便宜到贵：
    //   1. 结构必要条件（零误杀的硬过滤）
    //   2. 解码结果取证（决定性证据：魔数 / UTF-8 合法性 / 协议头）
    //   3. 输入串统计特征（熵、字符类混排，给第 2 层兜底）
    // ============================================================

    const MIN_LENGTH = 8;          // 短于此长度，信息量不足以判断
    const YES_THRESHOLD = 8;       // 总分 >= 8 判定为 base64
    const MAYBE_THRESHOLD = 4;     // 4 ~ 7 为疑似，不自动展示

    const STANDARD_ALPHABET = /^[A-Za-z0-9+/]+={0,2}$/;
    const URLSAFE_ALPHABET = /^[A-Za-z0-9\-_]+={0,2}$/;

    /**
     * 第 1 层：结构必要条件。不满足直接否，O(n) 且不会误杀真样本。
     * @param {string} str
     * @returns {boolean}
     */
    function structurallyValid(str) {
        if (str.length < MIN_LENGTH) return false;
        if (!STANDARD_ALPHABET.test(str) && !URLSAFE_ALPHABET.test(str)) return false;

        const body = str.replace(/=+$/, '');
        // 每 4 个字符编码 3 字节，余数为 1 在数学上不可能出现
        if (body.length % 4 === 1) return false;
        // 一旦使用了填充符，总长度必须 4 字节对齐
        if (str.indexOf('=') !== -1 && str.length % 4 !== 0) return false;

        return true;
    }

    /**
     * 把 URL-safe 变体归一化成标准字母表，并补齐填充符。
     * @param {string} str
     * @returns {string}
     */
    function normalize(str) {
        // 必须先剥掉已有的填充符再重新补齐，否则会给本来就对齐的串多加一轮 '='
        const body = str.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
        const remainder = body.length % 4;
        return remainder === 0 ? body : body + '='.repeat(4 - remainder);
    }

    /**
     * 解码为字节数组，失败返回 null。
     * @param {string} str
     * @returns {Uint8Array|null}
     */
    function decodeToBytes(str) {
        try {
            const binary = atob(normalize(str));
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
            return bytes;
        } catch {
            return null;
        }
    }

    /**
     * 字节数组按 UTF-8 严格解码，非法序列返回 null。
     * 这是最有用的单一特征：随机字节几乎必然构成非法 UTF-8，因为多字节
     * 前导码要求后续字节都落在 0x80-0xBF，随机撞中的概率极低。
     * @param {Uint8Array} bytes
     * @returns {string|null}
     */
    function decodeUtf8Strict(bytes) {
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch {
            return null;
        }
    }

    /**
     * 香农熵，单位 bit/字符。base64 载荷约 4.5-6（上限 log2(64)=6），
     * 英文单词通常只有 2.8-3.3。
     * @param {string} str
     * @returns {number}
     */
    function entropy(str) {
        const freq = Object.create(null);
        for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;

        let bits = 0;
        for (const key in freq) {
            const p = freq[key] / str.length;
            bits -= p * Math.log2(p);
        }
        return bits;
    }

    /** 常见文件魔数，命中即可定案 */
    const MAGIC_NUMBERS = [
        [[0x89, 0x50, 0x4e, 0x47], 'PNG'],
        [[0xff, 0xd8, 0xff], 'JPEG'],
        [[0x47, 0x49, 0x46, 0x38], 'GIF'],
        [[0x50, 0x4b, 0x03, 0x04], 'ZIP'],
        [[0x1f, 0x8b], 'GZIP'],
        [[0x25, 0x50, 0x44, 0x46], 'PDF'],
    ];

    /**
     * 可以安全渲染成链接的协议白名单（包含尾部冒号，与 URL.protocol 格式一致）。
     *
     * 不包含 data:——data:text/html 作为 href 相当于把第三方内容当页面执行，
     * 也不包含 javascript:。它们只作为判定证据，不参与链接渲染。
     *
     * 注意 magnet: / vmess: / trojan: 等点击后会唤起外部应用，后果超出浏览器
     * 沙箱。这是本脚本使用场景下的有意选择；若要收紧，删掉对应条目即可，
     * 它们会自动退化成不可点的纯文本。
     */
    const LINK_SCHEMES = [
        'http:', 'https:', 'ftp:', 'mailto:',
        'vmess:', 'vless:', 'trojan:', 'ss:', 'ssr:', 'magnet:',
    ];
    /** 参与打分的协议表，比可渲染集合宽 */
    const SCHEME_PATTERN = /^(https?|ftp|vmess|vless|trojan|ssr?|magnet|data|mailto):/i;
    /**
     * 邮箱地址。必须锥定整串匹配：随机字节里碰巧出现 `@` 很容易，
     * 但整个解码结果恰好是一个完整邮箱的概率极低，所以能当强正证用。
     */
    const EMAIL_PATTERN = /^[\w.!#$%&'*+/=?^`{|}~-]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/;
    const ENGLISH_AFFIX = /(tion|sion|ing|ment|ness|able|ible|ough|ledge)/i;

    /**
     * 不可见与双向文本控制符：零宽字符、LTR/RTL override、isolate、BOM。
     * HTML 转义拦不住它们，但它们能让显示文本与实际 href 不一致（钓鱼）。
     */
    const INVISIBLE_PATTERN = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

    /** 展示文本长度上限，防止巨大载荷整块塞进 DOM 卡死页面 */
    const MAX_DISPLAY_LENGTH = 512;

    /**
     * 第 2 层：解码结果是否像有意义的数据。
     * @param {Uint8Array} bytes
     * @returns {Array<[number, string]>} [权重, 理由] 列表
     */
    function decodedEvidence(bytes) {
        const evidence = [];

        // 2a. 文件魔数：二进制文件本就不该是合法 UTF-8，命中后直接返回，
        //     避免被后面的 invalid-utf8 扣分
        for (const [signature, name] of MAGIC_NUMBERS) {
            if (signature.every((byte, i) => bytes[i] === byte)) {
                return [[12, 'magic:' + name]];
            }
        }

        // 2b. UTF-8 合法性
        const text = decodeUtf8Strict(bytes);
        if (text === null) {
            evidence.push([-3, 'invalid-utf8']);
            return evidence;
        }

        // 2c. 可打印字符占比
        const printable = Array.from(text)
            .filter((ch) => ch >= ' ' || ch === '\n' || ch === '\r' || ch === '\t').length;
        const ratio = printable / text.length;
        evidence.push([ratio > 0.95 ? 4 : -2, 'printable=' + ratio.toFixed(2)]);

        // 2d. 协议头 / 邮箱 / JSON 形状 / CJK —— 最强的正证
        if (SCHEME_PATTERN.test(text)) evidence.push([8, 'scheme']);
        // 在 V2EX 上用 base64 藏邮箱防爬虫是典型用法，而邮箱普遍较短，
        // 光靠长度和熵的通用特征会让 a@b.cn 这种短地址掸不到阈值
        if (EMAIL_PATTERN.test(text.trim())) evidence.push([8, 'email']);
        if (/^\s*[[{]/.test(text) && /[\]}]\s*$/.test(text)) evidence.push([4, 'json-ish']);
        if (/[\u4e00-\u9fa5]/.test(text)) evidence.push([3, 'cjk']);

        return evidence;
    }

    /**
     * 第 3 层：输入串自身的统计特征，用来区分「英文单词」和「编码载荷」。
     * @param {string} str
     * @returns {Array<[number, string]>}
     */
    function inputEvidence(str) {
        const evidence = [];

        // 大小写混排 + 数字 + 符号，自然语言单词里几乎不出现
        const classes = [
            /[A-Z]/.test(str) && /[a-z]/.test(str),
            /[0-9]/.test(str),
            /[+/\-_]/.test(str),
        ].filter(Boolean).length;
        evidence.push([classes >= 2 ? 3 : classes === 1 ? 0 : -3, 'charmix=' + classes]);

        const bits = entropy(str);
        evidence.push([bits > 4.4 ? 3 : bits < 3.5 ? -3 : 0, 'H=' + bits.toFixed(2)]);

        // 填充符是代价很高的巧合
        if (str.endsWith('=')) evidence.push([4, 'padded']);
        if (str.length >= 24) evidence.push([2, 'long']);
        // 命中英文词缀，说明这大概只是个普通单词
        if (ENGLISH_AFFIX.test(str)) evidence.push([-4, 'eng-suffix']);

        return evidence;
    }

    /**
     * 综合判定一段文字是否为 base64。
     * @param {string} str
     * @returns {{verdict: 'yes'|'maybe'|'no', confidence: number, text: string|null, why: string[]}}
     */
    function inspect(str) {
        if (!structurallyValid(str)) {
            return { verdict: 'no', confidence: 0, text: null, why: ['structure'] };
        }

        const bytes = decodeToBytes(str);
        if (!bytes) {
            return { verdict: 'no', confidence: 0, text: null, why: ['decode-failed'] };
        }

        const evidence = decodedEvidence(bytes).concat(inputEvidence(str));
        const confidence = evidence.reduce((sum, [weight]) => sum + weight, 0);
        const verdict = confidence >= YES_THRESHOLD ? 'yes'
            : confidence >= MAYBE_THRESHOLD ? 'maybe'
            : 'no';

        return {
            verdict,
            confidence,
            text: decodeUtf8Strict(bytes),
            why: evidence
                .filter(([weight]) => weight !== 0)
                .map(([weight, reason]) => (weight > 0 ? '+' : '') + weight + ' ' + reason),
        };
    }

    /**
     * 从任意文本中找出所有判定为 base64 的片段。
     *
     * 两套字母表分别扫描：URL-safe 那一遍会在 `+` `/` 处把标准 base64 串
     * 切断，产生一个同样能解开的短前缀。所以按长度降序取用，并丢弃与
     * 已采纳片段位置重叠的候选，避免同一处内容被报告两次。
     * @param {string} text
     * @returns {Array<{raw: string, decoded: string|null, confidence: number}>}
     */
    function findBase64InText(text) {
        /** @type {Array<{raw: string, start: number, end: number}>} */
        const candidates = [];
        const seen = new Set();

        for (const pattern of [/[A-Za-z0-9+/]{8,}={0,2}/g, /[A-Za-z0-9\-_]{8,}={0,2}/g]) {
            pattern.lastIndex = 0;
            let match;
            while ((match = pattern.exec(text)) !== null) {
                const key = match.index + ':' + match[0];
                if (seen.has(key)) continue;
                seen.add(key);
                candidates.push({
                    raw: match[0],
                    start: match.index,
                    end: match.index + match[0].length,
                });
            }
        }

        // 长的优先，等长时靠前的优先，保证结果稳定
        candidates.sort((a, b) => (b.raw.length - a.raw.length) || (a.start - b.start));

        const accepted = [];
        const hits = [];
        const emitted = new Set();

        for (const candidate of candidates) {
            const overlaps = accepted.some(
                (span) => candidate.start < span.end && span.start < candidate.end
            );
            if (overlaps) continue;

            const result = inspect(candidate.raw);
            if (result.verdict !== 'yes') continue;

            accepted.push(candidate);
            // 同一个串在回复里贴了多次，只展示一次
            if (emitted.has(candidate.raw)) continue;
            emitted.add(candidate.raw);
            hits.push({
                raw: candidate.raw,
                decoded: result.text,
                confidence: result.confidence,
                start: candidate.start,
            });
        }

        return hits
            .sort((a, b) => a.start - b.start)
            .map(({ raw, decoded, confidence }) => ({ raw, decoded, confidence }));
    }

    // ============================================================
    // 页面渲染
    // ============================================================

    const PROCESSED_FLAG = 'b64Decoded';

    const decode = () => {
        const replies = document.querySelectorAll('.reply_content');

        Array.from(replies).forEach((item) => {
            // 手动重复调用 window.$$decode() 时不再重复追加
            if (item.dataset[PROCESSED_FLAG]) return;

            const hits = findBase64InText(item.innerText);
            if (hits.length === 0) return;

            item.dataset[PROCESSED_FLAG] = '1';
            hits.forEach(({ decoded }) => {
                if (!decoded) return;
                appendResult(item, decoded);
            });
        });
    };

    /**
     * 把一条解码结果追加到回复末尾。
     *
     * 全程不拼接 HTML 字符串：文本走 textContent（文本节点天然免疫标签注入），
     * 地址走属性赋值（天然免疫属性逆转义）。这比「每个插值点都记得转义」
     * 更难写错，也天然兼容启用了 Trusted Types 的站点。
     * @param {Element} item
     * @param {string} decoded
     */
    function appendResult(item, decoded) {
        const { href, text } = buildDisplay(decoded);

        item.appendChild(document.createElement('br'));

        const node = document.createElement(href ? 'a' : 'code');
        node.style.color = '#369';
        node.textContent = text;
        if (href) {
            node.href = href;
            node.target = '_blank';
            node.rel = 'noopener noreferrer';
        }
        item.appendChild(node);
    }

    /**
     * 决定一条解码结果怎么展示。纯函数，不触碰 DOM，方便单测。
     * @param {string} decoded
     * @returns {{href: string|null, text: string}} href 为 null 表示不可点击
     */
    function buildDisplay(decoded) {
        // 先剔掉不可见字符，且显示文本与 href 共用同一份清洗结果。否则
        // U+202E 这类控制符能让显示文本看起来指向 good.com，实际 href 却是 evil.com
        const value = decoded.replace(INVISIBLE_PATTERN, '').trim();

        return { href: resolveHref(value), text: truncate(value) };
    }

    /**
     * 把文本解析成安全的可点击地址，不合格则返回 null。
     *
     * 用 `new URL()` 而不自己 encodeURI：encodeURI 不认识已有的转义序列，会把
     * `%2F` 二次编码成 `%252F`，直接弄坏带 percent-encoding 的订阅链接。URL
     * 构造函数做的是浏览器级规范化，顺带还能拦掉 `https:javascript:…` 这类畸形 URL。
     * @param {string} value 已清洗、已 trim 的文本
     * @returns {string|null}
     */
    function resolveHref(value) {
        let candidate = value;
        // 裸邮箱补上 mailto: 才能点击。local part 里的 & ? # 都是合法字符，
        // 不编码会被当成 query / fragment 分隔符
        if (EMAIL_PATTERN.test(value)) {
            const at = value.lastIndexOf('@');
            candidate = 'mailto:' + encodeURIComponent(value.slice(0, at)) + value.slice(at);
        }

        let url;
        try {
            url = new URL(candidate);
        } catch {
            return null;
        }
        return LINK_SCHEMES.indexOf(url.protocol.toLowerCase()) === -1 ? null : url.href;
    }

    /**
     * 截断过长的展示文本。解码结果可能有几十 KB（整份订阅内容就是），整块
     * 塞进 DOM 足以卡死页面。href 不受此限，仍保留完整地址。
     * @param {string} str
     * @returns {string}
     */
    function truncate(str) {
        return str.length <= MAX_DISPLAY_LENGTH ? str : str.slice(0, MAX_DISPLAY_LENGTH) + '…';
    }

    // Node（测试）环境下只导出纯逻辑，不触碰 DOM
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = {
            inspect, findBase64InText, structurallyValid, entropy, normalize,
            buildDisplay, resolveHref, EMAIL_PATTERN, MAX_DISPLAY_LENGTH,
        };
        return;
    }

    decode();
    window.$$decode = decode;
})();
