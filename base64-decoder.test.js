#!/usr/bin/env node
/**
 * base64-decoder.user.js 判定逻辑的测试。
 *
 * 用 node 直接运行，无需依赖：
 *   node base64-decoder.test.js
 *
 * 用户脚本在 Node 下会走 module.exports 分支导出纯判定函数，不触碰 DOM。
 */

const assert = require('node:assert/strict');
const { inspect, findBase64InText, structurallyValid, normalize, buildDisplay, resolveHref,
    EMAIL_PATTERN, MAX_DISPLAY_LENGTH } = require('./base64-decoder.user.js');

const b64 = (str) => Buffer.from(str, 'utf8').toString('base64');
const b64url = (str) => b64(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const bytesToB64 = (arr) => Buffer.from(arr).toString('base64');

let passed = 0;
let failed = 0;

function check(name, fn) {
    try {
        fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (err) {
        failed++;
        console.log(`  FAIL ${name}\n       ${err.message.split('\n')[0]}`);
    }
}

function group(title, body) {
    console.log(`\n${title}`);
    body();
}

// ------------------------------------------------------------------
group('真样本应判定为 base64', () => {
    const positives = [
        ['订阅链接', b64('https://example.com/api/v1/client/subscribe?token=2c9b1349b1b7f508')],
        ['vmess 节点', b64('vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6NDQzfQ==')],
        ['trojan 节点', b64('trojan://password@example.com:443#HK-01')],
        ['中文文本', b64('这是一段藏在回复里的中文密语')],
        ['JSON 配置', b64(JSON.stringify({ ps: 'node-01', port: 443, tls: true }))],
        ['PNG 字节', bytesToB64([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4])],
        ['GZIP 字节', bytesToB64([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3, 4, 5, 6])],
        ['URL-safe 无填充', b64url('https://example.com/path?a=1&b=2+3/4')],
    ];

    for (const [label, sample] of positives) {
        check(`${label}`, () => {
            const result = inspect(sample);
            assert.equal(result.verdict, 'yes',
                `期望 yes，实际 ${result.verdict} (score=${result.confidence}) [${result.why.join(' ')}]`);
        });
    }
});

// ------------------------------------------------------------------
group('普通英文单词不应误判（旧版 atob 裸奔会全部误报）', () => {
    const negatives = [
        'Cloudflare', 'subscription', 'JavaScript', 'Tampermonkey',
        'understanding', 'kubernetes', 'GitHubActions', 'ILoveProgramming',
        'configuration', 'DisplayName', 'baseurl', '0123456789',
    ];

    for (const word of negatives) {
        check(`"${word}"`, () => {
            const result = inspect(word);
            assert.notEqual(result.verdict, 'yes',
                `误判为 base64 (score=${result.confidence}) [${result.why.join(' ')}]`);
        });
    }
});

// ------------------------------------------------------------------
group('结构过滤（第 1 层，零误杀的硬条件）', () => {
    check('长度 4n+1 在数学上不可能', () => {
        assert.equal(structurallyValid('abcdefghi'), false);       // 9 = 4*2+1
        assert.equal(structurallyValid('abcdefghijkla'), false);   // 13 = 4*3+1
    });

    check('短串直接放弃', () => {
        assert.equal(structurallyValid('abcd'), false);
    });

    check('填充符只能在末尾', () => {
        assert.equal(structurallyValid('ab=defghij'), false);
    });

    check('有填充则必须 4 字节对齐', () => {
        assert.equal(structurallyValid('abcdefghij='), false);     // 11 不对齐
        assert.equal(structurallyValid('abcdefgh'), true);         // 8，无填充
    });

    check('字符表外的字符被拒绝', () => {
        assert.equal(structurallyValid('abcdef!@#$'), false);
        assert.equal(structurallyValid('中文中文中文中文'), false);
    });

    check('结构不合法时不进入解码，score 为 0', () => {
        assert.deepEqual(inspect('abcdefghi').why, ['structure']);
    });
});

// ------------------------------------------------------------------
group('URL-safe 变体（旧版正则完全漏掉这一类）', () => {
    check('- _ 归一化为 + /', () => {
        assert.equal(normalize('ab-d_fgh'), 'ab+d/fgh');
    });

    check('自动补齐缺失的填充符', () => {
        assert.equal(normalize('abcdefghij').length % 4, 0);
    });

    check('URL-safe 编码的链接能正确解出原文', () => {
        const original = 'https://example.com/s?q=a+b/c&r=1';
        const result = inspect(b64url(original));
        assert.equal(result.verdict, 'yes');
        assert.equal(result.text, original);
    });
});

// ------------------------------------------------------------------
group('在真实回复文本中定位片段', () => {
    const secret = b64('https://example.com/api/v1/client/subscribe?token=abcdef123456');

    check('从中英混排的段落里只挑出真正的 base64', () => {
        const reply = `我用的是 Cloudflare Workers 部署的，subscription ` +
            `地址在这里 ${secret} ，configuration 都写好了不用改。`;
        const hits = findBase64InText(reply);
        assert.equal(hits.length, 1, `期望 1 个命中，实际 ${hits.length}：${hits.map(h => h.raw).join(', ')}`);
        assert.equal(hits[0].raw, secret);
        assert.match(hits[0].decoded, /^https:\/\/example\.com/);
    });

    check('一段回复里的多个 base64 都能找到', () => {
        const a = b64('https://a.example.com/sub?token=111111');
        const b = b64('vmess://eyJhZGQiOiJiLmV4YW1wbGUuY29tIn0=');
        const hits = findBase64InText(`节点一 ${a} 节点二 ${b} 自己挑`);
        assert.equal(hits.length, 2);
    });

    check('纯英文段落不产生任何命中', () => {
        const reply = 'The configuration of this Tampermonkey userscript is straightforward, ' +
            'just install it and the subscription will work immediately.';
        assert.deepEqual(findBase64InText(reply), []);
    });

    check('去重：同一个串出现两次只报一次', () => {
        assert.equal(findBase64InText(`${secret} 重复贴一次 ${secret}`).length, 1);
    });

    check('含 / 的串不会被 URL-safe 正则切成多个命中', () => {
        // URL 里的 `?` 编码后会产生 `/`，URL-safe 那遍扫描会在此处断开，
        // 产生几个同样能解开的短片段，重叠过滤必须把它们压掉
        const sample = b64('https://example.com/sub?token=abcdef123456789');
        assert.ok(sample.includes('/'), '样本应含 / 以触发切分');
        const hits = findBase64InText(`节点地址 ${sample} 拿去用`);
        assert.equal(hits.length, 1,
            `期望 1 个命中，实际 ${hits.length}：${hits.map((h) => h.raw).join(' | ')}`);
        assert.equal(hits[0].raw, sample);
    });

    check('命中结果按在原文中出现的顺序返回', () => {
        const first = b64('https://first.example.com/sub?token=111111');
        const second = b64('https://second.example.com/sub?token=222222');
        const hits = findBase64InText(`先 ${first} 后 ${second}`);
        assert.equal(hits.length, 2);
        assert.match(hits[0].decoded, /first/);
        assert.match(hits[1].decoded, /second/);
    });
});

// ------------------------------------------------------------------
group('邮箱地址：base64 编码后应能识别并解开', () => {
    // 把邮箱 base64 后贴出来防爬虫，是 V2EX 上最典型的用法之一
    const emails = [
        'contact@example.com',
        'zhangsan.lisi@qq.com',
        'i.am.angrylid@outlook.com',
        'noreply1234@protonmail.ch',
        'admin+v2ex@sub.domain.co.uk',
        'a@b.cn',                          // 极短地址，长度与熵特征全部失效
        'x1@y2.io',
        'user_name-tag@mail-server.net',
    ];

    for (const email of emails) {
        check(`编码后识别 "${email}"`, () => {
            const result = inspect(b64(email));
            assert.equal(result.verdict, 'yes',
                `期望 yes，实际 ${result.verdict} (score=${result.confidence}) [${result.why.join(' ')}]`);
            assert.equal(result.text, email, '解码结果应与原文一致');
        });
    }

    check('mailto: 开头的邮箱同样识别', () => {
        const result = inspect(b64('mailto:contact@example.com'));
        assert.equal(result.verdict, 'yes');
        assert.equal(result.text, 'mailto:contact@example.com');
    });

    check('URL-safe 编码的邮箱', () => {
        const result = inspect(b64url('firstname.lastname@company.example.org'));
        assert.equal(result.verdict, 'yes');
        assert.equal(result.text, 'firstname.lastname@company.example.org');
    });

    check('从中英混排回复里提取被编码的邮箱', () => {
        const encoded = b64('contact@example.com');
        const hits = findBase64InText(`有需求发邮件给我 ${encoded} ，不要在 comment 里问。`);
        assert.equal(hits.length, 1,
            `期望 1 个命中，实际 ${hits.length}：${hits.map((h) => h.raw).join(' | ')}`);
        assert.equal(hits[0].decoded, 'contact@example.com');
    });

    check('多个编码邮箱都能找到', () => {
        const hits = findBase64InText(
            `工作 ${b64('work@example.com')} 私人 ${b64('personal@example.org')}`);
        assert.equal(hits.length, 2);
        assert.deepEqual(hits.map((h) => h.decoded), ['work@example.com', 'personal@example.org']);
    });
});

// ------------------------------------------------------------------
group('邮箱地址：未编码的明文不应被当成 base64', () => {
    // @ 和 . 不在 base64 字母表内，local part 会被切成独立候选，
    // 必须确认这些碎片不会自己凑成误报
    const plaintext = [
        'contact@example.com',
        'verylongusername@gmail.com',
        'zhangsan.lisi@qq.com',
        'i.am.angrylid@outlook.com',
        'noreply1234@protonmail.ch',
        'firstnamelastname@company.io',
        // local part 大小写 + 数字混排，最接近 base64 载荷的对抗样本
        'John2Smith9x@gmail.com',
        'aB3dE7gH1jK9@outlook.com',
        'User1234Test@163.com',
    ];

    for (const email of plaintext) {
        check(`明文 "${email}" 不误报`, () => {
            const hits = findBase64InText(`有事联系我 ${email} 谢谢`);
            assert.deepEqual(hits, [],
                `误报：${hits.map((h) => `${h.raw} => ${JSON.stringify(h.decoded)}`).join(' | ')}`);
        });
    }
});

// ------------------------------------------------------------------
group('邮箱正则边界', () => {
    check('接受常见合法形式', () => {
        for (const ok of ['a@b.cn', 'a.b+c@d-e.f.org', "o'brien@example.com", 'x_1@y.co.uk']) {
            assert.ok(EMAIL_PATTERN.test(ok), `应接受 ${ok}`);
        }
    });

    check('拒绝残缺形式（否则随机字节里的 @ 就能白拿 +8）', () => {
        const bad = [
            'no-at-sign.com', '@example.com', 'user@', 'user@@example.com',
            'user@example', 'user@.com', 'user@-example.com', 'user@example-.com',
            'user name@example.com', 'user@exa mple.com',
        ];
        for (const str of bad) {
            assert.equal(EMAIL_PATTERN.test(str), false, `应拒绝 ${str}`);
        }
    });

    check('含 @ 但不成邮箱的解码结果不拿 email 加分', () => {
        const result = inspect(b64('@@@@@@@@@@@@'));
        assert.ok(!result.why.some((reason) => reason.includes('email')),
            `不应命中 email：${result.why.join(' ')}`);
    });
});

// ------------------------------------------------------------------
group('邮箱渲染为可点击链接', () => {
    check('裸邮箱自动补上 mailto:', () => {
        const { href, text } = buildDisplay('contact@example.com');
        assert.equal(href, 'mailto:contact@example.com');
        assert.equal(text, 'contact@example.com');
    });

    check('已带 mailto: 的不重复拼接', () => {
        assert.equal(buildDisplay('mailto:contact@example.com').href, 'mailto:contact@example.com');
    });

    check('local part 里的 & ? # 被编码，不破坏 URL 结构', () => {
        assert.equal(buildDisplay('a&b?c#d@example.com').href,
            'mailto:a%26b%3Fc%23d@example.com');
    });

    check('含单引号的邮箱仍能渲染', () => {
        const { href, text } = buildDisplay("o'brien@example.com");
        assert.equal(text, "o'brien@example.com");
        assert.ok(href.startsWith('mailto:'), `期望 mailto:，实际 ${href}`);
    });

    check('非链接非邮箱 href 为 null', () => {
        assert.equal(buildDisplay('这只是一段普通中文').href, null);
    });

    check('data: 不渲染为链接（data:text/html 等于在页面执行第三方内容）', () => {
        assert.equal(buildDisplay('data:text/html,<script>alert(1)</script>').href, null);
    });
});

// ------------------------------------------------------------------
group('危险协议与畸形 URL', () => {
    check('javascript: 不产生 href', () => {
        for (const payload of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)']) {
            assert.equal(resolveHref(payload), null, `应拒绝 ${payload}`);
        }
    });

    check('畸形 URL 被 URL 构造函数拦下', () => {
        // 旧版（正则 + encodeURI）会为它生成一个点不开的 href
        assert.equal(resolveHref('https:javascript:alert(1)'), null);
    });

    check('白名单外的协议一律拒绝', () => {
        for (const payload of ['file:///etc/passwd', 'chrome://settings', 'about:blank']) {
            assert.equal(resolveHref(payload), null, `应拒绝 ${payload}`);
        }
    });

    check('白名单内的协议正常渲染', () => {
        for (const payload of [
            'https://example.com/sub',
            'trojan://pw@host:443',
            'magnet:?xt=urn:btih:aaaa',
        ]) {
            assert.ok(resolveHref(payload), `应接受 ${payload}`);
        }
    });

    check('大写协议头被规范化为小写', () => {
        assert.match(resolveHref('HTTPS://Example.com/X'), /^https:\/\//);
    });
});

// ------------------------------------------------------------------
group('不可见字符：防视觉欺骗', () => {
    check('RTL override 被剔除，显示文本不再可被反转', () => {
        // U+202E 让尾部字符反向渲染，能把 evil.com 的链接看起来像 good.com
        const { href, text } = buildDisplay('https://evil.com/\u202Emoc.doog//:sptth');
        assert.ok(!text.includes('\u202E'), '显示文本不应保留 U+202E');
        assert.ok(!href.includes('%E2%80%AE'), 'href 不应保留 U+202E');
    });

    check('零宽空格被剔除，不能用来伪装域名', () => {
        const { href, text } = buildDisplay('https://exa\u200Bmple.com/sub');
        assert.equal(text, 'https://example.com/sub');
        assert.equal(href, 'https://example.com/sub');
    });

    check('显示文本与 href 域名一致', () => {
        const { href, text } = buildDisplay('https://ex\u200Bam\u202Aple.com/\uFEFFpath');
        assert.ok(text.includes('example.com'), `显示文本：${text}`);
        assert.ok(href.includes('example.com'), `href：${href}`);
    });

    check('各类不可见字符都被覆盖', () => {
        for (const ch of ['\u00AD', '\u200B', '\u200E', '\u202E', '\u2060', '\u2066', '\uFEFF']) {
            const { text } = buildDisplay(`https://exam${ch}ple.com/`);
            assert.equal(text, 'https://example.com/',
                `U+${ch.charCodeAt(0).toString(16).toUpperCase()} 未被剔除`);
        }
    });
});

// ------------------------------------------------------------------
group('percent-encoding 不被二次编码', () => {
    check('订阅链接里的 %2F %2B 原样保留', () => {
        // 旧版用 encodeURI，会把 % 再编码成 %25，直接弄坏链接
        const url = 'https://sub.example.com/link?token=a%2Fb%2Bc';
        assert.equal(resolveHref(url), url);
        assert.ok(!resolveHref(url).includes('%25'), '不应出现 %25');
    });

    check('未编码的空格仍会被规范化', () => {
        assert.equal(resolveHref('https://example.com/a b'), 'https://example.com/a%20b');
    });

    check('中文域名转为 punycode', () => {
        assert.match(resolveHref('https://例子.com/路径'), /^https:\/\/xn--/);
    });
});

// ------------------------------------------------------------------
group('长度上限：防大载荷卡死页面', () => {
    check(`展示文本截断到 ${MAX_DISPLAY_LENGTH} 字符`, () => {
        const { text } = buildDisplay('https://example.com/' + 'a'.repeat(200000));
        assert.equal(text.length, MAX_DISPLAY_LENGTH + 1, '应为上限加一个省略号');
        assert.ok(text.endsWith('…'), '应以省略号结尾');
    });

    check('href 不受截断影响，保留完整地址', () => {
        const long = 'https://example.com/' + 'a'.repeat(2000);
        assert.equal(buildDisplay(long).href, long);
    });

    check('短文本不加省略号', () => {
        assert.ok(!buildDisplay('https://example.com/sub').text.includes('…'));
    });
});

// ------------------------------------------------------------------
group('安全性', () => {
    check('HTML payload 不产生 href，文本原样交给 textContent', () => {
        // 现在走 textContent + 属性赋值，不拼接 HTML，标签注入天然不成立
        const payload = '<img src=x onerror=alert(1)>';
        const { href, text } = buildDisplay(payload);
        assert.equal(href, null, 'HTML payload 不应成为链接');
        assert.equal(text, payload, 'textContent 自行处理转义，文本应原样保留');
    });

    check('属性逆转义 payload 不产生可执行的标记', () => {
        for (const payload of [
            'https://e.com/"><img src=x onerror=alert(1)>',
            "https://e.com/' onfocus=alert(1) autofocus='",
        ]) {
            const { href } = buildDisplay(payload);
            if (!href) continue;
            // URL 会把尖括号和双引号 percent-encode。单引号会被保留，但现在
            // href 是通过 node.href = … 赋值的，不过 HTML 解析器，引号无害
            assert.ok(!/[<>"]/.test(href), `href 含未编码的 <>" ：${href}`);
        }
    });

    check('超长随机字节不会崩溃', () => {
        const random = require('node:crypto').randomBytes(4096).toString('base64');
        assert.doesNotThrow(() => inspect(random));
    });
});

// ------------------------------------------------------------------
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
