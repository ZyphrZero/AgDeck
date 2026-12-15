// [LA-CONSOLE-MANAGED:LA-VPS-ONLY]
// flclash-la-routing-vps-only.js（兼容 FlClash 与 Clash Verge Rev）
// 设计目标：被勾选的服务，出口只能是你的「专属出口通道」（SSH 隧道 或 SOCKS5）。
//   - 通道未连上 / 中途断开 => 直接阻断（Fail-Closed），绝不回落机场节点，防止 IP 跳变导致封号
//   - 单节点 LA-EXIT（udp: false）+ 单成员 select 组 LA-VPS-ONLY（无 fallback / url-test）
//   - 所有受管域名、进程与 ASN 均同步前置拦截 UDP/QUIC，杜绝 WebRTC / HTTP3 旁路漏流
//
// 以下常量由 AgDeck 自动覆盖；手动导入 FlClash / Clash Verge Rev 时也可直接修改：
const EXIT_MODE = "ssh";        // "ssh" = 本机隧道 127.0.0.1:LOCAL_PORT；"socks5" = 外部/本机 socks5
const EXIT_HOST = "127.0.0.1";  // socks5 模式的地址（家宽 / 独享节点 / 另一台机器）
const EXIT_PORT = 1080;         // socks5 模式的端口
const EXIT_USER = "";
const EXIT_PASS = "";
const VPS_SERVER = "";          // ssh 模式专用：VPS 的 IPv4 / IPv6 或域名（自动生成直连规则防回环）
const VPS_PORT = 22;            // ssh 模式专用：SSH 端口（配合域名型 VPS 确保 ssh.exe 直连不入环）
const LOCAL_PORT = 17891;       // ssh 模式的本机监听端口

// 勾选：true = 强制只走专属出口（不通即断）；false = 交回原机场订阅分流
const PIN_GOOGLE = true;
const PIN_CLAUDE = true;
const PIN_CHATGPT = true;
const PIN_SHARED_SAAS = false;  // Claude / ChatGPT 内嵌的共享第三方遥测/客服/搜索域名（默认关闭）
const BYPASS_TELEMETRY = true;  // Antigravity / Google Clearcut 遥测（play.googleapis.com）强制直连，不消耗通道流量

const NODE = "LA-EXIT";
const GROUP = "LA-VPS-ONLY";

// ---- Antigravity / Google Clearcut 遥测直连绕过（防止上下文与日志上报消耗专属出口流量） ----
const TELEMETRY_DIRECT_RULES = [
  "DOMAIN,play.googleapis.com,DIRECT",
];

// ---- 出口 IP 探针（任一服务勾选时即走专属出口，确保状态与 ipforai 体检反映真实出口 IP） ----
const PROBE_SELECTORS = [
  "DOMAIN-SUFFIX,ipify.org",
  "DOMAIN-SUFFIX,ipforai.cc",
];

// ---- Claude 与 ChatGPT 共用的验证与实验网关（防止人机验证/特性开关与主站出口 IP 不一致） ----
const SHARED_AUTH_SELECTORS = [
  "DOMAIN,challenges.cloudflare.com",
  "DOMAIN-SUFFIX,statsig.com",
  "DOMAIN-SUFFIX,statsigapi.net",
];

// ---- Google / Gemini / Antigravity（显式排除 YouTube，避免视频流消耗 VPS 流量） ----
const GOOGLE_SELECTORS = [
  "DOMAIN-SUFFIX,antigravity.google",
  "GEOSITE,google-gemini",
  "GEOSITE,googlefcm",
  "AND,((DOMAIN-SUFFIX,googleapis.com),(NOT,((GEOSITE,youtube))))",
  "AND,((DOMAIN-SUFFIX,googleusercontent.com),(NOT,((GEOSITE,youtube))))",
  "AND,((DOMAIN-SUFFIX,gstatic.com),(NOT,((GEOSITE,youtube))))",
  "AND,((GEOSITE,google),(NOT,((GEOSITE,youtube))))",
  "AND,((GEOSITE,google-cn),(NOT,((GEOSITE,youtube))))",
  String.raw`PROCESS-NAME-REGEX,(?i)^antigravity(-x64)?(\.exe)?$`,
  String.raw`PROCESS-PATH-REGEX,(?i)[\\/]antigravity[\\/](?:.*[\\/])?language_server[^\\/]*$`,
  String.raw`PROCESS-PATH-REGEX,(?i)/Antigravity\.app/Contents/`,
];
const GOOGLE_EXCL_YOUTUBE_ASNS = ["15169"]; // Google LLC（排除 GEOSITE,youtube）

// ---- Claude / Anthropic ----
const CLAUDE_SELECTORS = [
  "DOMAIN-SUFFIX,anthropic.com",
  "DOMAIN-SUFFIX,claude.ai",
  "DOMAIN-SUFFIX,claude.com",
  "DOMAIN-SUFFIX,claudeusercontent.com",
  "DOMAIN-SUFFIX,clau.de",
  "DOMAIN-SUFFIX,withpersona.com",
  String.raw`PROCESS-NAME-REGEX,(?i)^claude(\.exe)?$`,
];
const CLAUDE_ASNS = ["399358"]; // Anthropic, PBC

// ---- OpenAI / ChatGPT / Codex / Sora（已合并可被关键词/后缀完全覆盖的重复子域名与进程名） ----
const CHATGPT_SELECTORS = [
  "GEOSITE,openai",
  "DOMAIN-SUFFIX,openai.com",
  "DOMAIN-SUFFIX,chatgpt.com",
  "DOMAIN-SUFFIX,chat.com",
  "DOMAIN-SUFFIX,sora.com",
  "DOMAIN-SUFFIX,oaistatic.com",
  "DOMAIN-SUFFIX,oaiusercontent.com",
  "DOMAIN-SUFFIX,crixet.com",
  "DOMAIN-SUFFIX,auth0.com",
  "DOMAIN-SUFFIX,workos.com",
  "DOMAIN-SUFFIX,featuregates.org",
  "DOMAIN-SUFFIX,featureassets.org",
  "DOMAIN-SUFFIX,host.livekit.cloud",
  "DOMAIN-SUFFIX,turn.livekit.cloud",
  "DOMAIN-KEYWORD,openai",
  "DOMAIN-KEYWORD,chatgpt",
  "DOMAIN-KEYWORD,oaiuser",
  "DOMAIN-KEYWORD,oaistatic",
  "DOMAIN-KEYWORD,arkoselabs",
  String.raw`PROCESS-NAME-REGEX,(?i)^(chatgpt|codex)(\.exe)?$`,
];
// Claude Code 与 ChatGPT 共用的第三方日志/异常/搜索域名（覆盖 http-intake.logs.datadoghq.com 等）
const SHARED_SAAS_SELECTORS = [
  "DOMAIN-SUFFIX,datadoghq.com",
  "DOMAIN,browser-intake-datadoghq.com",
  "DOMAIN-SUFFIX,sentry.io",
  "DOMAIN-SUFFIX,intercom.io",
  "DOMAIN-SUFFIX,intercomcdn.com",
  "DOMAIN-SUFFIX,algolia.net",
  "DOMAIN,static.cloudflareinsights.com",
];
const CHATGPT_ASNS = ["401518"]; // OpenAI OpCo, LLC

const LEGACY_SELECTORS = [
  "DOMAIN-SUFFIX,googleapis.com",
  "DOMAIN-SUFFIX,googleusercontent.com",
  "DOMAIN-SUFFIX,gstatic.com",
  "GEOSITE,google",
  "GEOSITE,google-cn",
  "GEOSITE,youtube",
];
const ALL_KNOWN_SELECTORS = [
  ...PROBE_SELECTORS,
  ...SHARED_AUTH_SELECTORS,
  ...GOOGLE_SELECTORS,
  ...CLAUDE_SELECTORS,
  ...CHATGPT_SELECTORS,
  ...SHARED_SAAS_SELECTORS,
  ...LEGACY_SELECTORS,
];
const ALL_KNOWN_ASNS = [...GOOGLE_EXCL_YOUTUBE_ASNS, ...CLAUDE_ASNS, ...CHATGPT_ASNS];

const isIpv4 = (s) => {
  const parts = s.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
};

const normalizeHost = (rawHost) => String(rawHost || "").trim().replace(/^\[|\]$/g, "");

const buildDirectRules = (isSocks) => {
  const h = normalizeHost(isSocks ? EXIT_HOST : VPS_SERVER);
  if (!h || h === "127.0.0.1" || h === "::1" || h.toLowerCase() === "localhost") {
    return [];
  }
  if (isIpv4(h)) {
    return ["IP-CIDR," + h + "/32,DIRECT,no-resolve"];
  }
  if (h.includes(":")) {
    return ["IP-CIDR6," + h + "/128,DIRECT,no-resolve"];
  }
  const out = ["DOMAIN," + h + ",DIRECT"];
  // SSH 模式下若填写域名且开启了 TUN，ssh.exe 握手无 TLS SNI，补充进程+端口直连防止被 ASN 规则误吸回隧道
  if (!isSocks && Number.isInteger(VPS_PORT) && VPS_PORT > 0) {
    out.push("AND,((PROCESS-NAME,ssh.exe),(DST-PORT," + VPS_PORT + ")),DIRECT");
  }
  return out;
};

function main(config, profileName) {
  if (!config || typeof config !== "object") return config;
  // Clash Verge Rev 若此前已有自定义全局扩展脚本，先链式执行原脚本，再前置写入防漏规则确保最高优先级
  if (typeof __laRunPrevGlobalScript === "function") {
    try {
      const prevConfig = __laRunPrevGlobalScript(config, profileName);
      if (prevConfig && typeof prevConfig === "object") {
        config = prevConfig;
      }
    } catch (_err) {
      // 原脚本异常时继续执行防漏规则，保证 Fail-Closed 不因第三方脚本报错而失效
    }
  }
  const isSocks = EXIT_MODE === "socks5";
  const anyPinned = Boolean(PIN_GOOGLE || PIN_CLAUDE || PIN_CHATGPT);

  // 幂等第一步：移除上一次注入的同名节点与代理组
  const rawProxies = Array.isArray(config.proxies) ? config.proxies : [];
  const rawGroups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const baseProxies = rawProxies.filter((p) => p && p.name !== NODE && p.name !== GROUP);
  const baseGroups = rawGroups.filter((g) => g && g.name !== GROUP && g.name !== NODE);

  // 防拨号成环：拒绝被其他代理组嵌套引用
  const loops = baseGroups.filter((g) => Array.isArray(g.proxies) && g.proxies.includes(GROUP));
  if (loops.length) {
    throw new Error(
      "已有代理组引用 " + GROUP + "：" + loops.map((g) => g.name).join(", ") +
      " —— 请先在代理客户端（FlClash / Clash Verge Rev）中移除这些引用，否则会导致代理成环"
    );
  }

  const cleanExitHost = normalizeHost(EXIT_HOST);
  const node = isSocks
    ? (() => {
        const n = { name: NODE, type: "socks5", server: cleanExitHost, port: EXIT_PORT, udp: false };
        if (EXIT_USER) n.username = EXIT_USER;
        if (EXIT_PASS) n.password = EXIT_PASS;
        return n;
      })()
    : { name: NODE, type: "socks5", server: "127.0.0.1", port: LOCAL_PORT, udp: false };

  const directRules = buildDirectRules(isSocks);
  const rules = [...directRules];
  if (BYPASS_TELEMETRY) {
    rules.push(...TELEMETRY_DIRECT_RULES);
  }

  const toUdpReject = (selector) => {
    if (selector.startsWith("AND,((") && selector.endsWith("))")) {
      return "AND,((NETWORK,UDP)," + selector.slice(5, -1) + "),REJECT";
    }
    return "AND,((NETWORK,UDP),(" + selector + ")),REJECT";
  };

  const addSelectors = (list) => {
    for (const selector of list) {
      rules.push(toUdpReject(selector), selector + "," + GROUP);
    }
  };
  const addAsns = (asns, excludeYoutube = false) => {
    for (const asn of asns) {
      if (excludeYoutube) {
        rules.push(
          "AND,((NETWORK,UDP),(IP-ASN," + asn + ",no-resolve),(NOT,((GEOSITE,youtube)))),REJECT",
          "AND,((IP-ASN," + asn + ",no-resolve),(NOT,((GEOSITE,youtube))))," + GROUP
        );
      } else {
        rules.push(
          "AND,((NETWORK,UDP),(IP-ASN," + asn + ",no-resolve)),REJECT",
          "IP-ASN," + asn + "," + GROUP + ",no-resolve"
        );
      }
    }
  };

  if (anyPinned) {
    addSelectors(PROBE_SELECTORS);
  }
  if (PIN_CLAUDE || PIN_CHATGPT) {
    addSelectors(SHARED_AUTH_SELECTORS);
    if (PIN_SHARED_SAAS) {
      addSelectors(SHARED_SAAS_SELECTORS);
    }
  }
  if (PIN_GOOGLE) {
    addSelectors(GOOGLE_SELECTORS);
    addAsns(GOOGLE_EXCL_YOUTUBE_ASNS, true);
  }
  if (PIN_CLAUDE) {
    addSelectors(CLAUDE_SELECTORS);
    addAsns(CLAUDE_ASNS);
  }
  if (PIN_CHATGPT) {
    addSelectors(CHATGPT_SELECTORS);
    addAsns(CHATGPT_ASNS);
  }

  config.proxies = [...baseProxies, node];
  config["proxy-groups"] = [...baseGroups, { name: GROUP, type: "select", proxies: [NODE] }];

  // 幂等第二步：仅精确剥离本脚本管理的规则，绝不误删原订阅自带的 UDP/QUIC 规则
  const managedUdpSet = new Set([
    ...ALL_KNOWN_SELECTORS.map((s) => toUdpReject(s)),
    ...ALL_KNOWN_ASNS.map((a) => "AND,((NETWORK,UDP),(IP-ASN," + a + ",no-resolve)),REJECT"),
    ...GOOGLE_EXCL_YOUTUBE_ASNS.map(
      (a) => "AND,((NETWORK,UDP),(IP-ASN," + a + ",no-resolve),(NOT,((GEOSITE,youtube)))),REJECT"
    ),
  ]);
  const directSet = new Set(directRules);
  const telemetryDirectSet = new Set(TELEMETRY_DIRECT_RULES);

  const isManagedRule = (r) => {
    if (typeof r !== "string") return false;
    if (directSet.has(r)) return true;
    if (telemetryDirectSet.has(r)) return true;
    if (r.endsWith("," + GROUP) || r.indexOf("," + GROUP + ",") !== -1) return true;
    if (managedUdpSet.has(r)) return true;
    if (/^AND,\(\(PROCESS-NAME,ssh\.exe\),\(DST-PORT,\d+\)\),DIRECT$/.test(r)) return true;
    return false;
  };

  const dedupedRules = Array.from(new Set(rules));
  const rawRules = Array.isArray(config.rules) ? config.rules : [];
  config.rules = [...dedupedRules, ...rawRules.filter((r) => !isManagedRule(r))];
  return config;
}

