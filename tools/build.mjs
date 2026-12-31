// msrouter-rules 构建流水线：fetch → merge → compile → verify → manifest
// 依赖：node >= 18、curl、sing-box 二进制（环境变量 SING_BOX 指定）
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  encodeGeoSiteList, encodeGeoIpList, decodeGeoSiteList, decodeGeoIpList,
  cidrToWire, cidrContains, matchDomain,
} from './dat.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const CACHE = path.join(ROOT, 'cache');
const DIST = path.join(ROOT, 'dist');
const SING_BOX = process.env.SING_BOX || 'sing-box';
const CFG = JSON.parse(fs.readFileSync(path.join(ROOT, 'sources.json'), 'utf8'));
const DROP = new Set(CFG.options?.drop_types || []);
const TYPES = ['domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'ip_cidr'];

const log = (...a) => console.log(...a);
const mkdir = d => fs.mkdirSync(d, { recursive: true });

const fetchedThisRun = new Set();

export function curl(url, out, opts = {}) {
  const fetchedSet = opts.fetchedSet || fetchedThisRun;
  const forceFetch = opts.forceFetch ?? (process.env.FORCE_FETCH === '1');
  const runner = opts.execFileSync || execFileSync;
  const dedupKey = `${url}\0${path.resolve(out)}`;

  if (fetchedSet.has(dedupKey) && fs.existsSync(out)) return out;
  if (fs.existsSync(out) && !forceFetch) {
    fetchedSet.add(dedupKey);
    return out;
  }

  mkdir(path.dirname(out));
  const tmp = `${out}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    runner('curl', ['-fsSL', '--retry', '3', '--max-time', '120', '-o', tmp, url], { stdio: 'pipe' });
    fs.renameSync(tmp, out);
    fetchedSet.add(dedupKey);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
  return out;
}
// rule-set match 专用：区分「命中」与「命令失败」。
// sing-box 命中时退出码 0 并打印匹配项；文件损坏/参数错误时退出码非 0 并打印错误文本。
// 旧实现只判断输出非空，会把错误文本误当成命中。
function matchRuleSet(file, domain) {
  const r = spawnSync(SING_BOX, ['rule-set', 'match', '-f', 'binary', file, domain], { encoding: 'utf8' });
  const out = ((r.stdout || '') + (r.stderr || '')).trim();
  if (r.status !== 0) return { ok: false, reason: out.split('\n')[0] || ('exit ' + r.status) };
  return { ok: true, hit: out.length > 0 };
}

function singbox(args, opts = {}) {
  // 注意：sing-box rule-set match 的结果打印在 stderr，必须合并两路
  const r = spawnSync(SING_BOX, args, { encoding: 'utf8' });
  const out = (r.stdout || '') + (r.stderr || '');
  if (r.status !== 0 && !opts.allowFail) throw new Error(`sing-box ${args.join(' ')} 失败: ${out}`);
  return out;
}
const strip = v => String(v).replace(/^\+\./, '').replace(/^\*\./, '').replace(/^\./, '').toLowerCase();
const blank = () => ({ domain: new Set(), domain_suffix: new Set(), domain_keyword: new Set(), ip_cidr: new Set() });

/** Apply declarative deny filters to a rule set (exact, exact_suffix, keyword, or domain+subtree suffix). */
export function applyDenyRules(set, denyList = []) {
  let removed = 0;
  for (const rawRule of denyList) {
    const item = String(rawRule || '').trim();
    if (!item) continue;
    const colon = item.indexOf(':');
    const mode = colon === -1 ? 'subtree' : item.slice(0, colon).toLowerCase();
    const target = strip(colon === -1 ? item : item.slice(colon + 1));
    if (!target) continue;

    if (mode === 'exact' || mode === 'domain') {
      if (set.domain.delete(target)) removed++;
    } else if (mode === 'exact_suffix') {
      if (set.domain_suffix.delete(target)) removed++;
    } else if (mode === 'keyword') {
      if (set.domain_keyword.delete(target)) removed++;
    } else if (mode === 'subtree' || mode === 'suffix') {
      const matchSubtree = v => v === target || v.endsWith(`.${target}`);
      for (const d of [...set.domain]) {
        if (matchSubtree(d)) { set.domain.delete(d); removed++; }
      }
      for (const s of [...set.domain_suffix]) {
        if (matchSubtree(s)) { set.domain_suffix.delete(s); removed++; }
      }
      if (set.domain_keyword.delete(target)) removed++;
    } else {
      throw new Error(`未知 deny 规则前缀: ${rawRule}`);
    }
  }
  return removed;
}

/** Return true if domain matches any exact or parent-suffix rule across ruleSets (plus optional keyword). */
export function matchesDomainSets(domain, ruleSets, checkKeyword = false) {
  for (const rs of ruleSets) {
    if (rs.domain?.has(domain)) return true;
    const parts = domain.split('.');
    for (let i = 0; i < parts.length; i++) {
      if (rs.domain_suffix?.has(parts.slice(i).join('.'))) return true;
    }
    if (checkKeyword && rs.domain_keyword) {
      for (const kw of rs.domain_keyword) if (domain.includes(kw)) return true;
    }
  }
  return false;
}

/** Prune domains/suffixes covered by keywords or ancestor suffixes via a reversed-label trie. */
export function pruneDomains(set) {
  const keywords = [...set.domain_keyword];
  const isKeywordCovered = d => keywords.some(kw => d.includes(kw));

  const candidateSuffixes = [...set.domain_suffix]
    .filter(s => s && !isKeywordCovered(s))
    .sort((a, b) => a.split('.').length - b.split('.').length || (a < b ? -1 : a > b ? 1 : 0));

  const root = { terminal: false, children: new Map() };
  const keptSuffixes = new Set();
  for (const s of candidateSuffixes) {
    const rev = s.split('.').reverse();
    let node = root;
    let covered = false;
    for (const label of rev) {
      if (node.terminal) { covered = true; break; }
      let next = node.children.get(label);
      if (!next) { next = { terminal: false, children: new Map() }; node.children.set(label, next); }
      node = next;
    }
    if (covered || node.terminal) continue;
    node.terminal = true;
    keptSuffixes.add(s);
  }

  const keptDomains = new Set();
  for (const d of set.domain) {
    if (!d || isKeywordCovered(d)) continue;
    const rev = d.split('.').reverse();
    let node = root;
    let covered = false;
    for (const label of rev) {
      if (node.terminal) { covered = true; break; }
      node = node.children.get(label);
      if (!node) break;
    }
    if (covered || node?.terminal) continue;
    keptDomains.add(d);
  }

  return { domain: keptDomains, domain_suffix: keptSuffixes, domain_keyword: new Set(keywords) };
}

function formatBigIntIp(val, bits) {
  if (bits === 32) {
    return [24n, 16n, 8n, 0n].map(shift => Number((val >> shift) & 0xffn)).join('.');
  }
  const groups = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) { curStart = i; curLen = 1; } else curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.map(g => g.toString(16)).join(':');
  const left = groups.slice(0, bestStart).map(g => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map(g => g.toString(16)).join(':');
  return `${left}::${right}`;
}

/** Aggregate IPv4/IPv6 CIDRs via a BigInt binary prefix tree (drop covered + merge siblings). */
export function aggregateCidrs(cidrSet) {
  if (!cidrSet.size) return new Set();
  const roots = { 32: { leaf: false, c0: null, c1: null }, 128: { leaf: false, c0: null, c1: null } };
  for (const text of cidrSet) {
    const { ip, prefix } = cidrToWire(text);
    const bits = ip.length * 8;
    let val = 0n;
    for (const b of ip) val = (val << 8n) | BigInt(b);
    let cur = roots[bits];
    let covered = false;
    for (let i = 0; i < prefix; i++) {
      if (cur.leaf) { covered = true; break; }
      const bit = (val >> BigInt(bits - 1 - i)) & 1n;
      if (bit === 0n) {
        if (!cur.c0) cur.c0 = { leaf: false, c0: null, c1: null };
        cur = cur.c0;
      } else {
        if (!cur.c1) cur.c1 = { leaf: false, c0: null, c1: null };
        cur = cur.c1;
      }
    }
    if (!covered) { cur.leaf = true; cur.c0 = null; cur.c1 = null; }
  }
  const compress = node => {
    if (!node || node.leaf) return;
    compress(node.c0);
    compress(node.c1);
    if (node.c0?.leaf && node.c1?.leaf) { node.leaf = true; node.c0 = null; node.c1 = null; }
  };
  const out = [];
  const emit = (node, prefix, val, bits) => {
    if (!node) return;
    if (node.leaf) { out.push(`${formatBigIntIp(val, bits)}/${prefix}`); return; }
    if (node.c0) emit(node.c0, prefix + 1, val, bits);
    if (node.c1) emit(node.c1, prefix + 1, val | (1n << BigInt(bits - 1 - prefix)), bits);
  };
  for (const bits of [32, 128]) {
    compress(roots[bits]);
    emit(roots[bits], 0, 0n, bits);
  }
  return new Set(out);
}

/** Strip leading/inline `#` comments from Clash list/payload lines. */
export function stripInlineComment(line) {
  let l = String(line || '').trim();
  if (!l || l.startsWith('#') || l.startsWith(';') || l.startsWith('!') || l.startsWith('//')) return '';
  const hashIdx = l.indexOf('#');
  if (hashIdx !== -1) l = l.slice(0, hashIdx).trim();
  return l;
}

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const FORBIDDEN_KEYWORD_RE = /['"\s\u0000-\u001f\u007f]/;

/** Unquote a single matching outer pair of `'...'` or `"..."`, failing closed on malformed quotes. */
function unquoteClashValue(raw, label, lineNo, rawLine) {
  const val = String(raw);
  if (!val) {
    throw new Error(`${label} 第 ${lineNo} 行为空值: ${JSON.stringify(rawLine)}`);
  }
  const first = val[0];
  const last = val[val.length - 1];
  if (first === "'" || first === '"') {
    if (val.length < 2 || last !== first) {
      throw new Error(`${label} 第 ${lineNo} 行引号未闭合或不成对: ${JSON.stringify(rawLine)}`);
    }
    const inner = val.slice(1, -1);
    if (!inner) {
      throw new Error(`${label} 第 ${lineNo} 行引号内为空: ${JSON.stringify(rawLine)}`);
    }
    return inner;
  }
  if (last === "'" || last === '"') {
    throw new Error(`${label} 第 ${lineNo} 行存在孤立结尾引号: ${JSON.stringify(rawLine)}`);
  }
  return val;
}

/** Strip at most one leading `+.`, `*.`, or `.` prefix, lowercase, and validate hostname fail-closed. */
function normalizeClashDomain(raw, label, lineNo, rawLine) {
  const unquoted = unquoteClashValue(raw, label, lineNo, rawLine);
  const domain = unquoted.replace(/^(?:\+\.|\*\.|\.)/, '').toLowerCase();
  if (
    !domain
    || domain.length > 253
    || /['"+*\s\u0000-\u001f\u007f]/.test(domain)
    || !DOMAIN_RE.test(domain)
  ) {
    throw new Error(`${label} 第 ${lineNo} 行域名非法（解析结果 ${JSON.stringify(domain)}）: ${JSON.stringify(rawLine)}`);
  }
  return domain;
}

/** Parse Clash payload YAML list text with paired-quote stripping and fail-closed domain validation. */
export function parseClashPayloadText(text) {
  const out = blank();
  const lines = String(text || '').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const l = stripInlineComment(rawLine);
    if (!l || l === 'payload:' || l === '---') continue;
    const item = l.replace(/^-\s*/, '');
    out.domain_suffix.add(normalizeClashDomain(item, 'clash-payload', lineNo, rawLine));
  }
  return out;
}

/** Parse Clash rule list text (DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD) with inline comment stripping. */
export function parseClashListText(text) {
  const out = blank();
  const lines = String(text || '').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const l = stripInlineComment(rawLine);
    if (!l) continue;
    const parts = l.split(',').map(s => s.trim());
    const kind = parts[0];
    const val = parts[1];
    if (!val) continue;
    if (kind === 'DOMAIN') {
      out.domain.add(normalizeClashDomain(val, 'clash-list', lineNo, rawLine));
    } else if (kind === 'DOMAIN-SUFFIX') {
      out.domain_suffix.add(normalizeClashDomain(val, 'clash-list', lineNo, rawLine));
    } else if (kind === 'DOMAIN-KEYWORD') {
      const kw = unquoteClashValue(val, 'clash-list', lineNo, rawLine).toLowerCase();
      if (!kw || FORBIDDEN_KEYWORD_RE.test(kw)) {
        throw new Error(`clash-list 第 ${lineNo} 行关键字非法（解析结果 ${JSON.stringify(kw)}）: ${JSON.stringify(rawLine)}`);
      }
      out.domain_keyword.add(kw);
    }
  }
  return out;
}

/**
 * Compute deterministic aggregate SHA256 over all compiled rule artifacts (.dat + .srs),
 * completely ignoring volatile fields like `generated_at` or `sing_box` version banners.
 */
export function computeArtifactsHash(manifest) {
  const dat = manifest?.dat || {};
  const rs = manifest?.rule_sets || {};
  const lines = [
    `dat:geosite:${dat.geosite?.sha256 || ''}`,
    `dat:geoip:${dat.geoip?.sha256 || ''}`,
  ];
  for (const tag of Object.keys(rs).sort()) {
    lines.push(`srs:${tag}:${rs[tag]?.srs_sha256 || ''}`);
  }
  return crypto.createHash('sha256').update(lines.join('\n') + '\n').digest('hex');
}

export const OXIDNS_DIRECT_GUARD_TAGS = Object.freeze([
  'private',
  'fakeip-filter',
  'force-direct',
  'direct-extra',
]);

export const OXIDNS_PROXY_PURE_17_TAGS = Object.freeze([
  'ai', 'google', 'github', 'youtube', 'telegram',
  'netflix', 'disney', 'hbo', 'hulu', 'primevideo', 'appletv',
  'tiktok', 'twitter', 'facebook', 'instagram', 'spotify', 'paypal',
]);

export const OXIDNS_PURE_AND_FORCE_PROXY_TAGS = Object.freeze([
  ...OXIDNS_PROXY_PURE_17_TAGS,
  'force-proxy',
]);

export const LANDSCAPE_PHYSICAL_LD_TAGS = Object.freeze([
  'ld-ecmp-cdn',
  'ld-wan2-bulk',
  'ld-nat1-direct',
]);

// Explicitly audited dual-homed shared CDN streaming subdomain allowlist in ld-ecmp-cdn.
// Only these 7 exact streaming entries (`type:domain`) under `akamaized.net` may receive
// Stage 2b FakeIP (`index 100 -> sing-box`); any unreviewed 8th `*.akamaized.net` proxy
// entry or `domain_keyword` immediately fails the orthogonality gate.
export const AUDITED_SHARED_CDN_PROXY_ALLOWLIST = Object.freeze({
  'ld-ecmp-cdn': Object.freeze({
    'akamaized.net': Object.freeze([
      'domain:live-mediashield-ava-hulustream-com.akamaized.net',
      'domain_suffix:abematv.akamaized.net',
      'domain_suffix:hboasialive.akamaized.net',
      'domain_suffix:hbogoprod-vod.akamaized.net',
      'domain_suffix:hsprepack.akamaized.net',
      'domain_suffix:linear-abematv.akamaized.net',
      'domain_suffix:vod-abematv.akamaized.net',
    ]),
  }),
});

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'co.jp', 'ne.jp', 'or.jp', 'co.uk', 'org.uk', 'com.hk', 'com.tw',
]);

function extractRegistrableLabel(domain) {
  const labels = String(domain || '').toLowerCase().split('.').filter(Boolean);
  if (labels.length < 2) return null;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const idx = MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo) ? labels.length - 3 : labels.length - 2;
  if (idx < 0) return null;
  return labels[idx].length >= 4 ? labels[idx] : null;
}

/**
 * Return a concrete domain belonging to `ldEntry` (`domain` or `domain_suffix`)
 * when `kw` (`domain_keyword`) structurally overlaps or spans into `ldEntry`,
 * or null when `kw` and `ldEntry` are disjoint.
 */
export function findKeywordLdWitness(kw, ldEntry, isSuffix) {
  const normKw = String(kw || '').toLowerCase();
  const normLd = String(ldEntry || '').toLowerCase();
  if (!normKw || !normLd) return null;

  if (!isSuffix) {
    return normLd.includes(normKw) ? normLd : null;
  }

  if (normLd.includes(normKw)) {
    return normLd;
  }
  if (normKw.includes(normLd)) {
    if (normKw === normLd || normKw.endsWith(`.${normLd}`)) {
      return normKw.replace(/^\.+/, '__kw_probe__.');
    }
    const cleanKw = normKw.replace(/^\.+|\.+$/g, '') || '__kw_probe__';
    return `${cleanKw}-edge.${normLd}`;
  }
  for (let k = normLd.length; k >= 0; k--) {
    const dotPref = `.${normLd.slice(0, k)}`;
    if (normKw.endsWith(dotPref)) {
      const rawLeft = normKw.slice(0, normKw.length - dotPref.length);
      const left = rawLeft.replace(/^\.+/, '');
      return `${left || '__kw_probe__'}.${normLd}`;
    }
  }
  const sld = extractRegistrableLabel(normLd);
  if (sld && normKw.includes(sld)) {
    const cleanKw = normKw.replace(/^\.+|\.+$/g, '') || '__kw_probe__';
    return `${cleanKw}-edge.${normLd}`;
  }
  return null;
}

function normalizeRuleSet(raw) {
  return {
    domain: raw?.domain instanceof Set ? raw.domain : new Set(raw?.domain || []),
    domain_suffix: raw?.domain_suffix instanceof Set ? raw.domain_suffix : new Set(raw?.domain_suffix || []),
    domain_keyword: raw?.domain_keyword instanceof Set ? raw.domain_keyword : new Set(raw?.domain_keyword || []),
  };
}

/** Return the first matching rule descriptor (`domain:x` / `suffix:x` / `keyword:x`) or null. */
export function findRuleMatchDetail(domain, rs, checkKeyword = true) {
  const norm = String(domain || '').toLowerCase();
  if (!norm) return null;
  if (rs.domain?.has(norm)) return `domain:${norm}`;
  const parts = norm.split('.');
  for (let i = 0; i < parts.length; i++) {
    const suf = parts.slice(i).join('.');
    if (rs.domain_suffix?.has(suf)) return `suffix:${suf}`;
  }
  if (checkKeyword && rs.domain_keyword) {
    for (const kw of rs.domain_keyword) {
      if (norm.includes(kw)) return `keyword:${kw}`;
    }
  }
  return null;
}

/**
 * Verify cross-layer split-routing orthogonality between Landscape physical routing sets
 * (`ld-ecmp-cdn`, `ld-wan2-bulk`, `ld-nat1-direct`) and OxiDNS pure-overseas FakeIP sets
 * (`geosite_proxy_pure` 17 categories + `force-proxy`) guarded by Stage 2 direct allowlists
 * (`private`, `fakeip-filter`, `force-direct`, `direct-extra`).
 */
export function verifyLdCrossLayerOrthogonality(rulesByTag, opts = {}) {
  const ldTags = opts.ldTags || LANDSCAPE_PHYSICAL_LD_TAGS;
  const proxyTags = opts.proxyTags || OXIDNS_PURE_AND_FORCE_PROXY_TAGS;
  const directGuardTags = opts.directGuardTags || OXIDNS_DIRECT_GUARD_TAGS;
  const auditedAllowlist = opts.auditedSharedCdnProxyAllowlist || AUDITED_SHARED_CDN_PROXY_ALLOWLIST;

  const ldMap = new Map(ldTags.map(t => [t, normalizeRuleSet(rulesByTag[t])]));
  const proxyMap = new Map(proxyTags.map(t => [t, normalizeRuleSet(rulesByTag[t])]));
  const guardEntries = directGuardTags.map(t => [t, normalizeRuleSet(rulesByTag[t])]);

  const findGuard = dom => {
    for (const [gTag, gSet] of guardEntries) {
      const m = findRuleMatchDetail(dom, gSet, true);
      if (m) return `${gTag}(${m})`;
    }
    return null;
  };

  const conflicts = [];
  let checkedEntries = 0;
  let checkedProxyKeywords = 0;
  let reverseSharedCdnBypassed = 0;

  for (const [ldTag, ldSet] of ldMap.entries()) {
    for (const kw of ldSet.domain_keyword) {
      conflicts.push({
        kind: 'forbidden_ld_keyword',
        ldTag,
        ldRuleType: 'domain_keyword',
        domain: kw,
        proxyTag: '*',
        proxyMatch: `keyword:${kw}`,
        detail: `${ldTag}(domain_keyword:${kw}) is forbidden in physical routing sets`,
      });
    }

    for (const d of ldSet.domain) {
      checkedEntries++;
      for (const [pTag, pSet] of proxyMap.entries()) {
        const pMatch = findRuleMatchDetail(d, pSet, true);
        if (!pMatch) continue;
        if (!findGuard(d)) {
          conflicts.push({
            kind: 'forward_domain_hijacked',
            ldTag,
            ldRuleType: 'domain',
            domain: d,
            proxyTag: pTag,
            proxyMatch: pMatch,
            detail: `${ldTag}(domain:${d}) hijacked by ${pTag}(${pMatch}) without Stage 2 direct whitelist`,
          });
        }
      }
    }

    for (const s of ldSet.domain_suffix) {
      checkedEntries++;
      const subProbe = `__ld_ortho_probe__.${s}`;
      for (const [pTag, pSet] of proxyMap.entries()) {
        const rootHit = findRuleMatchDetail(s, pSet, true);
        const subHit = findRuleMatchDetail(subProbe, pSet, true);
        if (!rootHit && !subHit) continue;
        const rootGuard = rootHit ? findGuard(s) : 'not-hit';
        const subGuard = subHit ? findGuard(subProbe) : 'not-hit';
        if (!rootGuard) {
          conflicts.push({
            kind: 'forward_suffix_hijacked',
            ldTag,
            ldRuleType: 'domain_suffix',
            domain: s,
            proxyTag: pTag,
            proxyMatch: rootHit || subHit,
            detail: `${ldTag}(domain_suffix:${s}) hijacked by ${pTag}(${rootHit || subHit}) without Stage 2 direct whitelist`,
          });
        } else if (!subGuard) {
          conflicts.push({
            kind: 'forward_suffix_subtree_unprotected',
            ldTag,
            ldRuleType: 'domain_suffix',
            domain: s,
            proxyTag: pTag,
            proxyMatch: subHit || rootHit,
            detail: `${ldTag}(domain_suffix:${s}) child subdomains hijacked by ${pTag}(${subHit || rootHit}) (Stage 2 direct only guards exact root via ${rootGuard})`,
          });
        }
      }
    }
  }

  // Reverse check: ensure no pure-proxy domain, domain_suffix, or domain_keyword
  // injects an unguarded child domain inside an ld-* set outside the exact audited allowlist.
  for (const [pTag, pSet] of proxyMap.entries()) {
    for (const [pType, entries] of [['domain', pSet.domain], ['domain_suffix', pSet.domain_suffix]]) {
      for (const pDom of entries) {
        const pSubProbe = pType === 'domain_suffix' ? `__ld_ortho_probe__.${pDom}` : null;
        for (const [ldTag, ldSet] of ldMap.entries()) {
          const ldHit = findRuleMatchDetail(pDom, ldSet, true);
          if (!ldHit) continue;
          if (ldHit.startsWith('suffix:')) {
            const matchedRoot = ldHit.slice('suffix:'.length);
            const allowedEntries = new Set(auditedAllowlist[ldTag]?.[matchedRoot] || []);
            if (pDom !== matchedRoot && allowedEntries.has(`${pType}:${pDom}`)) {
              reverseSharedCdnBypassed++;
              continue;
            }
          }
          const guardedRoot = Boolean(findGuard(pDom));
          const guardedSub = pSubProbe ? Boolean(findGuard(pSubProbe)) : true;
          if (!guardedRoot || !guardedSub) {
            conflicts.push({
              kind: 'reverse_proxy_child_inside_ld_suffix',
              ldTag,
              ldRuleType: ldHit.startsWith('suffix:') ? 'domain_suffix' : 'domain',
              domain: pDom,
              proxyTag: pTag,
              proxyMatch: `${pType}:${pDom}`,
              detail: `${pTag}(${pType}:${pDom}) intercepts ${ldTag}(${ldHit}) to FakeIP without full Stage 2 direct subtree guard`,
            });
          }
        }
      }
    }

    for (const kw of pSet.domain_keyword) {
      checkedProxyKeywords++;
      for (const [ldTag, ldSet] of ldMap.entries()) {
        for (const d of ldSet.domain) {
          const witness = findKeywordLdWitness(kw, d, false);
          if (!witness) continue;
          if (!findGuard(witness)) {
            conflicts.push({
              kind: 'reverse_proxy_keyword_intercepts_ld',
              ldTag,
              ldRuleType: 'domain',
              domain: witness,
              proxyTag: pTag,
              proxyMatch: `keyword:${kw}`,
              detail: `${pTag}(keyword:${kw}) intercepts ${ldTag}(domain:${d}) via ${witness} to FakeIP without Stage 2 direct guard`,
            });
          }
        }

        for (const s of ldSet.domain_suffix) {
          const witness = findKeywordLdWitness(kw, s, true);
          if (!witness) continue;
          const guardedRoot = Boolean(findGuard(witness));
          const guardedSub = Boolean(findGuard(`__ld_ortho_probe__.${witness}`));
          if (!guardedRoot || !guardedSub) {
            conflicts.push({
              kind: 'reverse_proxy_keyword_intercepts_ld',
              ldTag,
              ldRuleType: 'domain_suffix',
              domain: witness,
              proxyTag: pTag,
              proxyMatch: `keyword:${kw}`,
              detail: `${pTag}(keyword:${kw}) intercepts ${ldTag}(suffix:${s}) via ${witness} to FakeIP without full Stage 2 direct subtree guard`,
            });
          }
        }
      }
    }
  }

  return {
    ok: conflicts.length === 0,
    conflicts,
    stats: {
      checkedLdTags: ldTags.length,
      checkedProxyTags: proxyTags.length,
      checkedEntries,
      checkedProxyKeywords,
      reverseSharedCdnBypassed,
    },
  };
}

function collectAncestorSuffixes(domain, includeSelf = true) {
  const parts = String(domain || '').toLowerCase().split('.').filter(Boolean);
  const out = [];
  const start = includeSelf ? 0 : 1;
  for (let i = start; i < parts.length; i++) {
    out.push(parts.slice(i).join('.'));
  }
  return out;
}

/**
 * Verify pairwise mutual exclusion among Landscape physical routing sets
 * (`ld-ecmp-cdn`, `ld-wan2-bulk`, `ld-nat1-direct`), rejecting any exact domain/suffix
 * duplication or parent-child subdomain tree overlap across groups.
 */
export function verifyLdIntraGroupMutualExclusion(rulesByTag, opts = {}) {
  const ldTags = opts.ldTags || LANDSCAPE_PHYSICAL_LD_TAGS;
  const ldEntries = ldTags.map(tag => {
    const norm = normalizeRuleSet(rulesByTag[tag]);
    return [
      tag,
      {
        domain: new Set([...norm.domain].map(strip).filter(Boolean)),
        domain_suffix: new Set([...norm.domain_suffix].map(strip).filter(Boolean)),
        domain_keyword: new Set([...norm.domain_keyword].map(v => String(v || '').toLowerCase()).filter(Boolean)),
      },
    ];
  });

  const conflicts = [];
  let checkedPairs = 0;
  let checkedEntries = 0;
  for (const [, s] of ldEntries) {
    checkedEntries += s.domain.size + s.domain_suffix.size + s.domain_keyword.size;
  }

  for (let i = 0; i < ldEntries.length; i++) {
    const [tagA, setA] = ldEntries[i];
    for (let j = i + 1; j < ldEntries.length; j++) {
      const [tagB, setB] = ldEntries[j];
      checkedPairs++;

      // 1) Exact domain overlap: A.domain ∩ B.domain
      for (const d of setA.domain) {
        if (setB.domain.has(d)) {
          conflicts.push({
            kind: 'exact_domain_overlap',
            tagA,
            ruleA: `domain:${d}`,
            tagB,
            ruleB: `domain:${d}`,
            witness: d,
            detail: `${tagA}(domain:${d}) overlaps ${tagB}(domain:${d})`,
          });
        }
      }

      // 2) Exact suffix overlap: A.domain_suffix ∩ B.domain_suffix
      for (const s of setA.domain_suffix) {
        if (setB.domain_suffix.has(s)) {
          conflicts.push({
            kind: 'exact_suffix_overlap',
            tagA,
            ruleA: `domain_suffix:${s}`,
            tagB,
            ruleB: `domain_suffix:${s}`,
            witness: s,
            detail: `${tagA}(domain_suffix:${s}) overlaps ${tagB}(domain_suffix:${s})`,
          });
        }
      }

      // 3) Exact domain covered by another group's domain_suffix (both directions)
      for (const d of setA.domain) {
        for (const anc of collectAncestorSuffixes(d, true)) {
          if (setB.domain_suffix.has(anc)) {
            conflicts.push({
              kind: 'domain_under_suffix_overlap',
              tagA,
              ruleA: `domain:${d}`,
              tagB,
              ruleB: `domain_suffix:${anc}`,
              witness: d,
              detail: `${tagA}(domain:${d}) is covered by ${tagB}(domain_suffix:${anc})`,
            });
          }
        }
      }
      for (const d of setB.domain) {
        for (const anc of collectAncestorSuffixes(d, true)) {
          if (setA.domain_suffix.has(anc)) {
            conflicts.push({
              kind: 'domain_under_suffix_overlap',
              tagA,
              ruleA: `domain_suffix:${anc}`,
              tagB,
              ruleB: `domain:${d}`,
              witness: d,
              detail: `${tagB}(domain:${d}) is covered by ${tagA}(domain_suffix:${anc})`,
            });
          }
        }
      }

      // 4) Parent-child domain_suffix subtree overlap (both directions, strictly distinct suffixes)
      for (const sa of setA.domain_suffix) {
        for (const anc of collectAncestorSuffixes(sa, false)) {
          if (setB.domain_suffix.has(anc)) {
            conflicts.push({
              kind: 'suffix_subtree_overlap',
              tagA,
              ruleA: `domain_suffix:${sa}`,
              tagB,
              ruleB: `domain_suffix:${anc}`,
              witness: sa,
              detail: `${tagA}(domain_suffix:${sa}) is a subdomain tree inside ${tagB}(domain_suffix:${anc})`,
            });
          }
        }
      }
      for (const sb of setB.domain_suffix) {
        for (const anc of collectAncestorSuffixes(sb, false)) {
          if (setA.domain_suffix.has(anc)) {
            conflicts.push({
              kind: 'suffix_subtree_overlap',
              tagA,
              ruleA: `domain_suffix:${anc}`,
              tagB,
              ruleB: `domain_suffix:${sb}`,
              witness: sb,
              detail: `${tagB}(domain_suffix:${sb}) is a subdomain tree inside ${tagA}(domain_suffix:${anc})`,
            });
          }
        }
      }

      // 5) Defense-in-depth: keyword overlap if a caller passes domain_keyword in an ld-* set
      for (const [kTag, kSet, oTag, oSet] of [
        [tagA, setA, tagB, setB],
        [tagB, setB, tagA, setA],
      ]) {
        for (const kw of kSet.domain_keyword) {
          for (const d of oSet.domain) {
            const w = findKeywordLdWitness(kw, d, false);
            if (w) {
              conflicts.push({
                kind: 'keyword_overlap',
                tagA: kTag,
                ruleA: `domain_keyword:${kw}`,
                tagB: oTag,
                ruleB: `domain:${d}`,
                witness: w,
                detail: `${kTag}(domain_keyword:${kw}) overlaps ${oTag}(domain:${d}) via ${w}`,
              });
            }
          }
          for (const s of oSet.domain_suffix) {
            const w = findKeywordLdWitness(kw, s, true);
            if (w) {
              conflicts.push({
                kind: 'keyword_overlap',
                tagA: kTag,
                ruleA: `domain_keyword:${kw}`,
                tagB: oTag,
                ruleB: `domain_suffix:${s}`,
                witness: w,
                detail: `${kTag}(domain_keyword:${kw}) overlaps ${oTag}(domain_suffix:${s}) via ${w}`,
              });
            }
          }
        }
      }
    }
  }

  return {
    ok: conflicts.length === 0,
    conflicts,
    stats: {
      checkedLdTags: ldTags.length,
      checkedPairs,
      checkedEntries,
    },
  };
}

// ── 上游适配器：返回 blank() 形状的集合 ──────────────────────────
const adapters = {
  'singbox-json': (up, cat, file) => {
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    const out = blank();
    for (const t of TYPES) if (out[t] && !DROP.has(t)) for (const v of d.rules?.[0]?.[t] || []) out[t].add(strip(v));
    return out;
  },
  'clash-list': (up, cat, file) => parseClashListText(fs.readFileSync(file, 'utf8')),
  'clash-payload': (up, cat, file) => parseClashPayloadText(fs.readFileSync(file, 'utf8')),
  'local': (up, cat, file) => adapters['clash-list'](up, cat, file),
  'cidr-list': (up, cat, file) => {
    const out = blank();
    for (let l of fs.readFileSync(file, 'utf8').split('\n')) {
      l = l.trim();
      if (!l || l.startsWith('#') || !l.includes('/')) continue;
      if (up.family === 'inet' && l.includes(':')) continue;   // 默认只留 v4
      out.ip_cidr.add(l);
    }
    return out;
  },
  'ripe-asn': (up, cat, file) => {
    const out = blank();
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const p of d.data?.prefixes || []) {
      if (up.family === 'inet' && p.prefix.includes(':')) continue;
      out.ip_cidr.add(p.prefix);
    }
    return out;
  },
  'geosite-db': (up, cat, file) => {
    const json = path.join(CACHE, 'meta', `${cat}.export.json`);
    if (!fs.existsSync(json) || process.env.FORCE_FETCH === '1') {
      mkdir(path.dirname(json));
      singbox(['geosite', '-f', file, 'export', cat, '-o', json]);
    }
    if (!fs.existsSync(json)) throw new Error(`meta geosite 导出缺失: ${cat}`);
    return adapters['singbox-json'](up, cat, json);
  },
};

function fetchRef(ref) {
  const [upName, cat] = ref.split(':');
  const up = CFG.upstreams[upName];
  if (!up) throw new Error(`未知上游: ${upName}`);
  if (up.kind === 'local') { const f = path.join(ROOT, 'supplements', cat + '.list'); return { up, cat, file: f }; }
  const url = up.url.replaceAll('{cat}', encodeURIComponent(cat)).replaceAll('{file}', cat);
  const file = path.join(CACHE, upName, path.extname(url) && up.kind === 'geosite-db'
    ? 'geosite.db' : `${cat}.${up.kind === 'singbox-json' ? 'json' : up.kind === 'clash-list' ? 'list' : 'txt'}`);
  curl(url, file);
  return { up, cat, file };
}

async function main() {
  mkdir(CACHE); mkdir(path.join(DIST, 'json')); mkdir(path.join(DIST, 'srs'));

  const manifest = { generated_at: new Date().toISOString(), sing_box: singbox(['version']).split('\n')[0].trim(), rule_sets: {} };
  const tags = Object.keys(CFG.rule_sets);
  const rawMerged = {};    // Pass 1：原始合并集合（供 exclude 差集与保护校验使用）
  const rawSources = {};   // tag → { refs, sources }
  const builtRules = {};   // tag → 优化后的 rule，.srs 与 .dat 都从这里取，保证同源
  log(`共 ${tags.length} 个 rule_set（两阶段构建：合并 → 差集/Trie 剪枝/CIDR 聚合）`);

  // ── Pass 1：拉取、合并原始集合并执行声明式 deny 剥离 ───────────────
  for (const tag of tags) {
    const recipe = CFG.rule_sets[tag];
    const refs = recipe.union || [recipe.take];
    const merged = blank();
    const sources = [];

    for (const ref of refs) {
      const { up, cat, file } = fetchRef(ref);
      const set = adapters[up.kind](up, cat, file);
      if (!set) throw new Error(`${tag}: 上游 ${ref} 未返回有效规则集`);
      const upSha = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
      sources.push({ ref, url: up.url, upstream_sha256: upSha,
                     counts: Object.fromEntries(TYPES.map(t => [t, set[t]?.size || 0])) });
      for (const t of TYPES) if (merged[t]) for (const v of set[t] || []) merged[t].add(v);
    }

    const preDenyTotal = merged.domain.size + merged.domain_suffix.size + merged.domain_keyword.size + merged.ip_cidr.size;
    const deniedEntries = recipe.deny?.length ? applyDenyRules(merged, recipe.deny) : 0;

    rawMerged[tag] = merged;
    rawSources[tag] = { refs, sources, preDenyTotal, deniedEntries };
  }

  // 受保护的直连白名单（经 deny 清洗后的 force-direct ∪ direct-extra），exclude 差集不得删掉其中的项
  const protectedSets = ['force-direct', 'direct-extra'].map(t => rawMerged[t]).filter(Boolean);

  // ── Pass 2 & Pass 3：exclude 差集 → Trie 剪枝 → CIDR 聚合 → 编译 ──
  for (const tag of tags) {
    const recipe = CFG.rule_sets[tag];
    const { refs, sources, preDenyTotal, deniedEntries } = rawSources[tag];
    const raw = rawMerged[tag];
    const working = {
      domain: new Set(raw.domain),
      domain_suffix: new Set(raw.domain_suffix),
      domain_keyword: new Set(raw.domain_keyword),
      ip_cidr: new Set(raw.ip_cidr),
    };
    const rawTotal = preDenyTotal;

    let excludedDomains = 0;
    let protectedKept = 0;
    if (recipe.exclude?.length) {
      const exSets = recipe.exclude.map(ex => {
        if (!rawMerged[ex]) throw new Error(`${tag}.exclude 引用了不存在的 rule_set: ${ex}`);
        return rawMerged[ex];
      });
      for (const d of [...working.domain]) {
        if (matchesDomainSets(d, exSets, true)) {
          if (matchesDomainSets(d, protectedSets, true)) protectedKept++;
          else { working.domain.delete(d); excludedDomains++; }
        }
      }
      for (const s of [...working.domain_suffix]) {
        if (matchesDomainSets(s, exSets, true)) {
          if (matchesDomainSets(s, protectedSets, true)) protectedKept++;
          else { working.domain_suffix.delete(s); excludedDomains++; }
        }
      }
      for (const kw of [...working.domain_keyword]) {
        const kwHit = exSets.some(rs => rs.domain_keyword?.has(kw) || matchesDomainSets(kw, [rs], false));
        if (kwHit) {
          if (protectedSets.some(rs => rs.domain_keyword?.has(kw) || matchesDomainSets(kw, [rs], false))) protectedKept++;
          else { working.domain_keyword.delete(kw); excludedDomains++; }
        }
      }
    }

    const prePruneDomCount = working.domain.size + working.domain_suffix.size;
    const pruned = pruneDomains(working);
    const prunedDomains = prePruneDomCount - (pruned.domain.size + pruned.domain_suffix.size);

    const preAggCidrCount = working.ip_cidr.size;
    const aggregatedCidrs = aggregateCidrs(working.ip_cidr);
    const collapsedCidrs = preAggCidrCount - aggregatedCidrs.size;

    const rule = {};
    if (pruned.domain.size) rule.domain = [...pruned.domain].sort();
    if (pruned.domain_suffix.size) rule.domain_suffix = [...pruned.domain_suffix].sort();
    if (pruned.domain_keyword.size) rule.domain_keyword = [...pruned.domain_keyword].sort();
    if (aggregatedCidrs.size) rule.ip_cidr = [...aggregatedCidrs];

    const total = Object.values(rule).reduce((a, b) => a + b.length, 0);
    if (!total) throw new Error(`${tag} 合并后为空`);
    builtRules[tag] = rule;

    const jsonPath = path.join(DIST, 'json', `${tag}.json`);
    fs.writeFileSync(jsonPath, JSON.stringify({ version: 2, rules: [rule] }, null, 2) + '\n');

    const srsPath = path.join(DIST, 'srs', `${tag}.srs`);
    singbox(['rule-set', 'compile', jsonPath, '-o', srsPath]);

    manifest.rule_sets[tag] = {
      sources, raw_total: rawTotal, total,
      optimization: {
        denied_entries: deniedEntries,
        excluded_domains: excludedDomains,
        protected_kept: protectedKept,
        pruned_domains: prunedDomains,
        aggregated_cidrs: collapsedCidrs,
      },
      counts: Object.fromEntries(TYPES.filter(t => rule[t]).map(t => [t, rule[t].length])),
      srs_sha256: crypto.createHash('sha256').update(fs.readFileSync(srsPath)).digest('hex'),
      srs_bytes: fs.statSync(srsPath).size,
    };
    const optNotes = [];
    if (deniedEntries) optNotes.push(`-${deniedEntries} deny`);
    if (excludedDomains) optNotes.push(`-${excludedDomains} ex`);
    if (prunedDomains) optNotes.push(`-${prunedDomains} trie`);
    if (collapsedCidrs) optNotes.push(`-${collapsedCidrs} cidr`);
    const optStr = optNotes.length ? ` [${optNotes.join(', ')}]` : '';
    log(`  ✓ ${tag.padEnd(14)} ${String(total).padStart(6)} 条  ${String(manifest.rule_sets[tag].srs_bytes).padStart(7)} B${optStr}  ← ${refs.join(' + ')}`);
  }

  // ── 正交性门禁：cn-domains 关键字/后缀冲突 + Stage 2a 不得无故遮蔽 Stage 2b 纯代理集 + encrypted-dns 边界 ──
  const orthogonalityLeaks = [];
  const cnExcludeTags = CFG.rule_sets['cn-domains']?.exclude || ['force-proxy'];
  const toSetObj = r => ({
    domain: new Set(r?.domain || []),
    domain_suffix: new Set(r?.domain_suffix || []),
    domain_keyword: new Set(r?.domain_keyword || []),
  });

  if (builtRules['cn-domains']) {
    const cnRule = builtRules['cn-domains'];
    const cnExact = new Set(cnRule.domain || []);
    const cnSuffix = new Set(cnRule.domain_suffix || []);
    const cnKeyword = new Set(cnRule.domain_keyword || []);

    for (const exTag of cnExcludeTags) {
      const exRule = builtRules[exTag];
      if (!exRule) continue;
      const exSet = toSetObj(exRule);

      for (const d of cnExact) {
        if (matchesDomainSets(d, [exSet], true) && !matchesDomainSets(d, protectedSets, true)) {
          orthogonalityLeaks.push(`cn-domains.domain=${d}(vs ${exTag})`);
        }
      }
      for (const s of cnSuffix) {
        if (matchesDomainSets(s, [exSet], true) && !matchesDomainSets(s, protectedSets, true)) {
          orthogonalityLeaks.push(`cn-domains.domain_suffix=${s}(vs ${exTag})`);
        }
      }
      for (const kw of cnKeyword) {
        if ((exSet.domain_keyword.has(kw) || matchesDomainSets(kw, [exSet], false))
            && !protectedSets.some(rs => rs.domain_keyword?.has(kw) || matchesDomainSets(kw, [rs], false))) {
          orthogonalityLeaks.push(`cn-domains.domain_keyword=${kw}(vs ${exTag})`);
        }
      }
      for (const entry of [...exSet.domain, ...exSet.domain_suffix]) {
        if (matchesDomainSets(entry, protectedSets, true)) continue;
        if (cnExact.has(entry) || cnSuffix.has(entry)) {
          orthogonalityLeaks.push(`${exTag}-entry-in-cn=${entry}`);
        }
      }
    }
  }
  // 额外校验 1：local:force-proxy 人工审阅代理条目不得被 Stage 2a (force-direct / direct-extra) 抢先拦截
  const localFpPath = path.join(ROOT, 'supplements', 'force-proxy.list');
  if (fs.existsSync(localFpPath)) {
    const localFp = adapters['local'](CFG.upstreams.local, 'force-proxy', localFpPath);
    for (const entry of [...localFp.domain, ...localFp.domain_suffix]) {
      if (matchesDomainSets(entry, protectedSets, true)) {
        orthogonalityLeaks.push(`local:force-proxy-shadowed-by-stage2a=${entry}`);
      }
    }
  }
  // 额外校验 2：Stage 2a 上游合并直连集 (force-direct ∪ direct-extra) 不得遮蔽 Stage 2b 纯代理集（显式本地直连白名单除外）
  const explicitLocalDirect = ['force-direct', 'direct-extra']
    .map(name => path.join(ROOT, 'supplements', `${name}.list`))
    .filter(p => fs.existsSync(p))
    .map(p => adapters['local'](CFG.upstreams.local, path.basename(p, '.list'), p));
  const stage2aBuilt = ['force-direct', 'direct-extra'].map(t => toSetObj(builtRules[t]));
  for (const exTag of cnExcludeTags) {
    const exRule = builtRules[exTag];
    if (!exRule) continue;
    for (const entry of [...(exRule.domain || []), ...(exRule.domain_suffix || [])]) {
      if (matchesDomainSets(entry, stage2aBuilt, true) && !matchesDomainSets(entry, explicitLocalDirect, true)) {
        orthogonalityLeaks.push(`stage2a-shadows-${exTag}=${entry}`);
      }
    }
  }
  // 额外校验 3：encrypted-dns 不得误杀通用整根域或 RFC 9462 iCloud Private Relay
  if (builtRules['encrypted-dns']) {
    const edSet = toSetObj(builtRules['encrypted-dns']);
    for (const forbidden of ['dnspod.com', 'alidns.com', 'mask.icloud.com', 'mask-h2.icloud.com']) {
      if (edSet.domain.has(forbidden) || edSet.domain_suffix.has(forbidden)) {
        orthogonalityLeaks.push(`encrypted-dns-forbidden=${forbidden}`);
      }
    }
  }
  // 额外校验 4 [R3-1]：Landscape 物理选路集 ld-{ecmp-cdn,wan2-bulk,nat1-direct} 跨层分流正交门禁
  // 杜绝任何 ld-* 域名或其子域在未命中 Stage 2 直连白名单的情况下被 OxiDNS 17 类纯代理集 + force-proxy 截胡分配 FakeIP
  const ldOrtho = verifyLdCrossLayerOrthogonality(builtRules);
  for (const c of ldOrtho.conflicts) {
    orthogonalityLeaks.push(`ld-cross-layer[${c.kind}]: ${c.detail}`);
  }
  // 额外校验 5 [P2-1]：Landscape 物理选路集 ld-{ecmp-cdn,wan2-bulk,nat1-direct} 组内两两精确 + 子域名树互斥门禁
  // 杜绝高优先级物理选路规则（如 index=310 ld-ecmp-cdn）永久遮蔽低优先级物理选路规则（如 index=610 ld-nat1-direct）
  const ldIntra = verifyLdIntraGroupMutualExclusion(builtRules);
  for (const c of ldIntra.conflicts) {
    orthogonalityLeaks.push(`ld-intra-group[${c.kind}]: ${c.detail}`);
  }
  manifest.orthogonality = {
    checked: true,
    checked_sets: cnExcludeTags.length,
    leaks: orthogonalityLeaks.length,
    ld_cross_layer: {
      checked: true,
      ld_sets: ldOrtho.stats.checkedLdTags,
      proxy_sets: ldOrtho.stats.checkedProxyTags,
      checked_entries: ldOrtho.stats.checkedEntries,
      checked_proxy_keywords: ldOrtho.stats.checkedProxyKeywords,
      audited_shared_cdn_bypassed: ldOrtho.stats.reverseSharedCdnBypassed,
      conflicts: ldOrtho.conflicts.length,
    },
    ld_intra_group: {
      checked: true,
      ld_sets: ldIntra.stats.checkedLdTags,
      checked_pairs: ldIntra.stats.checkedPairs,
      checked_entries: ldIntra.stats.checkedEntries,
      conflicts: ldIntra.conflicts.length,
    },
  };
  if (orthogonalityLeaks.length) {
    throw new Error(`正交性校验失败（跨集/跨层/组内冲突 ${orthogonalityLeaks.length} 条）: ${orthogonalityLeaks.slice(0, 10).join(' | ')}`);
  }
  log(`  ✓ 正交性门禁通过（cn-domains vs ${cnExcludeTags.length} 个纯代理集 + 3 个 ld-* 跨层与组内互斥冲突 = 0）`);

  // ── v2ray .dat：geosite.dat / geoip.dat，与 .srs 共用同一份合并结果 ──
  // 类型映射按 v2ray 真实语义（v2fly/domain-list-community 的映射，Landscape 的
  // DomainMatcher 也照此实现）：
  //   domain_suffix → RootDomain(2)，domain → Full(3)，domain_keyword → Plain(0)
  // Plain 是子串匹配，正好等价 sing-box 的 domain_keyword，所以 keyword 没有损失。
  const SITE_TYPES = [['domain_suffix', 2], ['domain', 3], ['domain_keyword', 0], ['domain_regex', 1]];
  const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');
  let datState = null;
  if (CFG.dat) {
    const geositeEntries = [];
    for (const [key, tag] of Object.entries(CFG.dat.geosite || {})) {
      const rule = builtRules[tag];
      if (!rule) throw new Error(`dat.geosite 的 ${key} 指向未产出的 rule_set: ${tag}`);
      const domains = [];
      for (const [singboxType, type] of SITE_TYPES)
        for (const value of rule[singboxType] || []) domains.push({ type, value });
      domains.sort((a, b) => a.type - b.type || (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
      if (!domains.length) throw new Error(`dat.geosite 的 ${key}（${tag}）没有域名条目`);
      geositeEntries.push({ countryCode: key, domains });
    }

    const geoipEntries = [];
    for (const [key, tag] of Object.entries(CFG.dat.geoip || {})) {
      const rule = builtRules[tag];
      if (!rule) throw new Error(`dat.geoip 的 ${key} 指向未产出的 rule_set: ${tag}`);
      const cidrs = (rule.ip_cidr || []).map(cidrToWire);
      cidrs.sort((a, b) => a.ip.length - b.ip.length || Buffer.compare(a.ip, b.ip) || a.prefix - b.prefix);
      if (!cidrs.length) throw new Error(`dat.geoip 的 ${key}（${tag}）没有 ip_cidr 条目`);
      geoipEntries.push({ countryCode: key, cidrs });
    }

    const geositeBuf = encodeGeoSiteList(geositeEntries);
    const geoipBuf = encodeGeoIpList(geoipEntries);
    fs.writeFileSync(path.join(DIST, 'geosite.dat'), geositeBuf);
    fs.writeFileSync(path.join(DIST, 'geoip.dat'), geoipBuf);

    // 读回校验：解码 → 重新编码必须与原文件逐字节一致，条目数必须与源一致
    const backSites = decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat')));
    const backIps = decodeGeoIpList(fs.readFileSync(path.join(DIST, 'geoip.dat')));
    if (!encodeGeoSiteList(backSites).equals(geositeBuf)) throw new Error('geosite.dat 读回后重新编码与原文不一致');
    if (!encodeGeoIpList(backIps).equals(geoipBuf)) throw new Error('geoip.dat 读回后重新编码与原文不一致');
    const siteMap = new Map(backSites.map(e => [e.countryCode, e.domains]));
    const ipMap = new Map(backIps.map(e => [e.countryCode, e.cidrs]));
    for (const e of geositeEntries)
      if (siteMap.get(e.countryCode)?.length !== e.domains.length)
        throw new Error(`geosite.dat 的 ${e.countryCode} 条目数与源不一致`);
    for (const e of geoipEntries)
      if (ipMap.get(e.countryCode)?.length !== e.cidrs.length)
        throw new Error(`geoip.dat 的 ${e.countryCode} 条目数与源不一致`);

    const byType = domains => Object.fromEntries(SITE_TYPES
      .map(([name, type]) => [name, domains.filter(d => d.type === type).length])
      .filter(([, n]) => n > 0));

    manifest.dat = {
      geosite: {
        file: 'geosite.dat',
        sha256: sha256(geositeBuf), bytes: geositeBuf.length,
        entries: geositeEntries.length,
        domains: geositeEntries.reduce((a, e) => a + e.domains.length, 0),
        keys: Object.fromEntries(geositeEntries.map(e => [e.countryCode, e.domains.length])),
        by_type: Object.fromEntries(geositeEntries.map(e => [e.countryCode, byType(e.domains)])),
        roundtrip: 'ok',
      },
      geoip: {
        file: 'geoip.dat',
        sha256: sha256(geoipBuf), bytes: geoipBuf.length,
        entries: geoipEntries.length,
        cidrs: geoipEntries.reduce((a, e) => a + e.cidrs.length, 0),
        keys: Object.fromEntries(geoipEntries.map(e => [e.countryCode, e.cidrs.length])),
        families: Object.fromEntries(geoipEntries.map(e => [e.countryCode, {
          v4: e.cidrs.filter(c => c.ip.length === 4).length,
          v6: e.cidrs.filter(c => c.ip.length === 16).length,
        }])),
        roundtrip: 'ok',
      },
    };
    datState = { siteMap, ipMap };
    const gs = manifest.dat.geosite;
    const gi = manifest.dat.geoip;
    log(`  ✓ geosite.dat ${String(gs.domains).padStart(6)} 条 / ${gs.entries} 类  ${String(gs.bytes).padStart(7)} B  ${gs.sha256}`);
    log(`  ✓ geoip.dat   ${String(gi.cidrs).padStart(6)} 条 / ${gi.entries} 类  ${String(gi.bytes).padStart(7)} B  ${gi.sha256}`);
  }

  // ── 条目数阈值：防止上游把某个分类几乎清空却仍能通过域名断言 ──
  const thresholds = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'thresholds.json'), 'utf8'));
  let thin = 0;
  for (const [tag, min] of Object.entries(thresholds)) {
    const got = manifest.rule_sets[tag]?.total;
    if (got === undefined) { log(`  ✗ 阈值表里的 ${tag} 本次没有产出`); thin++; }
    else if (got < min) { log(`  ✗ ${tag} 只有 ${got} 条，低于阈值 ${min}`); thin++; }
  }
  manifest.thresholds = { checked: Object.keys(thresholds).length, failed: thin };
  if (thin) log(`\n⚠ ${thin} 个规则集条目数低于阈值\n`);

  // ── 断言 ──
  const cases = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'cases.json'), 'utf8'));
  let pass = 0, fail = 0;
  for (const c of cases) {
    const file = path.join(DIST, 'srs', `${c.set}.srs`);
    // sing-box 对不存在的文件会在 stderr 打错误，按旧的「输出非空即命中」判断会误判为通过
    if (!fs.existsSync(file)) { fail++; log(`  ✗ 断言引用了未产出的规则集 ${c.set}（${c.domain}）`); continue; }
    const m = matchRuleSet(file, c.domain);
    if (!m.ok) { fail++; log(`  ✗ 断言执行失败 ${c.set}/${c.domain}: ${m.reason}`); continue; }
    const ok = c.expect === 'in' ? m.hit : !m.hit;
    if (ok) pass++; else { fail++; log(`  ✗ ${c.domain} 期望${c.expect === 'in' ? '命中' : '不命中'} ${c.set}`); }
  }
  // ── .dat 断言：读回解码后按 v2ray 语义匹配 ──
  let datPass = 0, datFail = 0;
  const datTestsPath = path.join(ROOT, 'tests', 'dat.json');
  if (datState && fs.existsSync(datTestsPath)) {
    const dat = JSON.parse(fs.readFileSync(datTestsPath, 'utf8'));
    const check = (ok, message) => { if (ok) datPass++; else { datFail++; log(`  ✗ ${message}`); } };

    for (const { key, min } of dat.geosite_keys || []) {
      const domains = datState.siteMap.get(key);
      check(Boolean(domains), `geosite 缺少分类 ${key}`);
      if (domains) check(domains.length >= min, `geosite ${key} 只有 ${domains.length} 条，低于阈值 ${min}`);
    }
    for (const { key, domain, expect } of dat.geosite_cases || []) {
      const hit = matchDomain(domain, datState.siteMap.get(key) || []);
      check(expect === 'in' ? hit : !hit, `geosite ${key} ${domain} 期望${expect === 'in' ? '命中' : '不命中'}`);
    }
    for (const { key, min } of dat.geoip_keys || []) {
      const cidrs = datState.ipMap.get(key);
      check(Boolean(cidrs), `geoip 缺少分类 ${key}`);
      if (cidrs) check(cidrs.length >= min, `geoip ${key} 只有 ${cidrs.length} 条，低于阈值 ${min}`);
    }
    for (const { key, ip, expect } of dat.geoip_cases || []) {
      const hit = (datState.ipMap.get(key) || []).some(cidr => cidrContains(cidr, ip));
      check(expect === 'in' ? hit : !hit, `geoip ${key} ${ip} 期望${expect === 'in' ? '命中' : '不命中'}`);
    }
    manifest.dat_tests = { pass: datPass, fail: datFail };
    log(`\ndat 断言 ${datPass} 通过 / ${datFail} 失败`);
  }

  manifest.tests = { pass, fail };
  manifest.artifacts_sha256 = computeArtifactsHash(manifest);
  fs.writeFileSync(path.join(DIST, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  log(`\n断言 ${pass} 通过 / ${fail} 失败`);
  if (fail || thin || datFail) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(e => { console.error('构建失败:', e.message); process.exit(1); });
}
