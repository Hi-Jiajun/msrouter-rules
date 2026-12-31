import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  applyDenyRules,
  curl,
  matchesDomainSets,
  pruneDomains,
  aggregateCidrs,
  stripInlineComment,
  parseClashPayloadText,
  parseClashListText,
  computeArtifactsHash,
} from '../tools/build.mjs';
import { decodeGeoSiteList, matchDomain } from '../tools/dat.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const HMAC_KEY = Buffer.from('msrouter-rules-desensitize-guard-v1', 'utf8');

// HMAC-SHA256 digests of personal/private domains migrated to infra/oxidns/local_*.txt.
// Stored as keyed hashes so zero personal domain literals exist anywhere in the public repository.
const FORBIDDEN_PRIVATE_DOMAIN_HMACS = new Set([
  'c2337172922b85eb8a9cd90465f1c3f4c92ace6613bc16637296df8e4166040b',
  'c3df4154ac511732d747e2ff2ddc3a5af11852f032a47a0b70626e3e35560ba4',
  'ac0c822438d02f85b7876e46714c3365634448b36a6c1a076aff90b9d6bf10e0',
  '67d0a9e281e4c70fb6988a36619e33bad7462df6b74b97df97c462e50794bedd',
  '862451ec56319d14fba2e774913c15497ded9fcd1d329c9f1c6edcb7eb6b0e66',
  '342d3baa7d31bf854960d8b77985c3b95faa9f6847aeb20d2db686c480d94800',
  '1b7fcfa8dea256ab6506d40c3bac454bcd7500337df67e43e6abdb048db11bbb',
  'b7b100d5a574d4c38758f4a575269d278b713e07de28a603c40f33d80f108cbf',
  'd35c4a628b282e55020355f9f08ccc5c64113113632515ffafd04067f6e35560',
  'e8d76a1a3b0f30277b41a9223606a7bf61def2b7131ee28dc4061fdad9eefc9b',
]);

function hmacDomain(value) {
  return crypto.createHmac('sha256', HMAC_KEY).update(value.toLowerCase()).digest('hex');
}

function loadDistRule(tag) {
  const json = JSON.parse(fs.readFileSync(path.join(DIST, 'json', `${tag}.json`), 'utf8'));
  const r = json.rules[0] || {};
  return {
    domain: new Set(r.domain || []),
    domain_suffix: new Set(r.domain_suffix || []),
    domain_keyword: new Set(r.domain_keyword || []),
    ip_cidr: new Set(r.ip_cidr || []),
  };
}

test('unit: applyDenyRules strips exact_suffix without stripping explicit child domains', () => {
  const set = {
    domain: new Set(['foo.ms', 'voa-lh.akamaihd.net', 'keep.cn']),
    domain_suffix: new Set(['ms', 'bar.ms', 'akamaized.net', 'sub.akamaized.net', 'cn']),
    domain_keyword: new Set(['stripe', 'bilibili']),
  };
  const removed = applyDenyRules(set, [
    'exact_suffix:ms',
    'keyword:stripe',
    'akamaized.net',
    'akamaihd.net',
  ]);
  assert.equal(removed, 5);
  assert.equal(set.domain_suffix.has('ms'), false);
  assert.equal(set.domain_suffix.has('bar.ms'), true);
  assert.equal(set.domain.has('foo.ms'), true);
  assert.equal(set.domain.has('voa-lh.akamaihd.net'), false);
  assert.equal(set.domain_suffix.has('akamaized.net'), false);
  assert.equal(set.domain_suffix.has('sub.akamaized.net'), false);
  assert.equal(set.domain_keyword.has('stripe'), false);
  assert.equal(set.domain_keyword.has('bilibili'), true);
});

test('unit: pruneDomains & aggregateCidrs collapse redundant rules deterministically', () => {
  const pruned = pruneDomains({
    domain: new Set(['a.example.com', 'solo.org']),
    domain_suffix: new Set(['example.com', 'sub.example.com']),
    domain_keyword: new Set([]),
  });
  assert.deepEqual([...pruned.domain_suffix], ['example.com']);
  assert.deepEqual([...pruned.domain], ['solo.org']);

  const cidrs = aggregateCidrs(new Set(['192.0.2.0/25', '192.0.2.128/25', '192.0.2.1/32']));
  assert.deepEqual([...cidrs], ['192.0.2.0/24']);
});

test('contract: cn-domains strips bogus "ms" TLD, stripe, akamai, and pure overseas categories', () => {
  const cn = loadDistRule('cn-domains');
  assert.equal(cn.domain_suffix.has('ms'), false, 'bogus top-level .ms wildcard must not exist in cn-domains');
  assert.equal(cn.domain_suffix.has('in.th'), false, 'bogus .in.th suffix must not exist in cn-domains');
  assert.equal(cn.domain_keyword.has('stripe'), false);

  for (const d of ['aka.ms', 'nyti.ms', '1drv.ms', 'stripe.com', 'akamaized.net', 'akamaihd.net', 'paypal.com', 'spotify.com', 'speedtest.net', 'challenges.cloudflare.com']) {
    assert.equal(matchesDomainSets(d, [cn], true), false, `${d} must not match cn-domains`);
  }
  assert.equal(matchesDomainSets('baidu.com', [cn], true), true);
  assert.equal(matchesDomainSets('www.mi.com', [cn], true), true);
});

test('contract: public repo contains zero personal/private domains across sources, supplements, tests, and dist', () => {
  const textFiles = [
    path.join(ROOT, 'sources.json'),
    path.join(ROOT, 'README.md'),
    ...fs.readdirSync(path.join(ROOT, 'supplements')).map(f => path.join(ROOT, 'supplements', f)),
    ...fs.readdirSync(path.join(ROOT, 'tests')).map(f => path.join(ROOT, 'tests', f)),
  ];
  const tokenRegex = /[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+/gi;

  for (const file of textFiles) {
    const content = fs.readFileSync(file, 'utf8');
    const tokens = content.match(tokenRegex) || [];
    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      const parts = lower.split('.');
      for (let i = 0; i < parts.length - 1; i++) {
        const candidate = parts.slice(i).join('.');
        assert.equal(
          FORBIDDEN_PRIVATE_DOMAIN_HMACS.has(hmacDomain(candidate)),
          false,
          `private domain leak detected in ${path.relative(ROOT, file)}`,
        );
      }
    }
  }

  const siteEntries = decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat')));
  for (const entry of siteEntries) {
    for (const d of entry.domains) {
      const parts = d.value.toLowerCase().split('.');
      for (let i = 0; i < parts.length - 1; i++) {
        assert.equal(
          FORBIDDEN_PRIVATE_DOMAIN_HMACS.has(hmacDomain(parts.slice(i).join('.'))),
          false,
          `private domain leak detected in geosite.dat:${entry.countryCode}`,
        );
      }
    }
  }
});

test('contract: fakeip-filter whitelist shrink & curated direct-extra / force-proxy / ai rules', () => {
  const fakeip = loadDistRule('fakeip-filter');
  for (const removed of ['connectivitycheck.gstatic.com', 'tailscale.com', 'nas.synology.me', 'quickconnect.cn']) {
    assert.equal(matchesDomainSets(removed, [fakeip], true), false, `${removed} must be absent from fakeip-filter`);
  }
  for (const kept of ['time.apple.com', '0.pool.ntp.org', 'msftconnecttest.com', 'captive.apple.com', 'stun.qq.com', 'stun.l.google.com', 'stun1.l.google.com', 'stun.cloudflare.com', 'mcdn.bilivideo.cn', 'home.arpa']) {
    assert.equal(matchesDomainSets(kept, [fakeip], true), true, `${kept} must remain in fakeip-filter`);
  }

  const directExtra = loadDistRule('direct-extra');
  assert.equal(matchesDomainSets('is1-ssl.mzstatic.com', [directExtra], true), true);
  assert.equal(matchesDomainSets('iosapps.itunes.g.aaplimg.com', [directExtra], true), true);
  assert.equal(matchesDomainSets('dispatcher.is.autonavi.com', [directExtra], true), true);
  assert.equal(matchesDomainSets('np-edge.itunes.apple.com', [directExtra], true), false);
  assert.equal(matchesDomainSets('play-edge.itunes.apple.com', [directExtra], true), false);

  const forceDirect = loadDistRule('force-direct');
  assert.equal(matchesDomainSets('cdn.ynuf.aliapp.org', [forceDirect], true), true);
  for (const dirty of ['akamaized.net', 'akamaihd.net', 'stripe.com', 'ifconfig.co', 'ipapi.co', 'tailscale.com', 'nas.synology.me', 'quickconnect.cn']) {
    assert.equal(matchesDomainSets(dirty, [forceDirect], true), false, `${dirty} must be denied from force-direct`);
  }

  const forceProxy = loadDistRule('force-proxy');
  for (const fp of ['challenges.cloudflare.com', 'cloudflarestorage.com', 'home-assistant.io', 'grafana.com', 'np-edge.itunes.apple.com', 'play-edge.itunes.apple.com', 'googleapis.cn']) {
    assert.equal(matchesDomainSets(fp, [forceProxy], true), true, `${fp} must be in force-proxy`);
  }

  const ai = loadDistRule('ai');
  for (const aiDom of ['models.dev', 'api.kilo.ai', 'usemagpie.ai', 'api.tavily.com']) {
    assert.equal(matchesDomainSets(aiDom, [ai], true), true, `${aiDom} must be in ai`);
  }

  const siteMap = new Map(decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat'))).map(e => [e.countryCode, e.domains]));
  assert.equal(matchDomain('aka.ms', siteMap.get('cn') || []), false);
  assert.equal(matchDomain('challenges.cloudflare.com', siteMap.get('force-proxy') || []), true);
  assert.equal(matchDomain('models.dev', siteMap.get('ai') || []), true);
  assert.equal(matchDomain('is1-ssl.mzstatic.com', siteMap.get('direct-extra') || []), true);

  const manifest = JSON.parse(fs.readFileSync(path.join(DIST, 'manifest.json'), 'utf8'));
  assert.equal(manifest.orthogonality?.checked, true);
  assert.equal(manifest.orthogonality?.leaks, 0);
});

test('unit: stripInlineComment & parseClashListText strip trailing # comments cleanly', () => {
  assert.equal(stripInlineComment('DOMAIN-SUFFIX,example.com # inline comment'), 'DOMAIN-SUFFIX,example.com');
  assert.equal(stripInlineComment('  # full line comment'), '');
  const parsed = parseClashListText([
    '# header',
    'DOMAIN,exact.example.com # exact note',
    'DOMAIN,"quoted.example.com" # double quoted',
    "DOMAIN-SUFFIX,'suffix.example.org' # single quoted",
    'DOMAIN-KEYWORD,"mykw" # kw note',
  ].join('\n'));
  assert.deepEqual([...parsed.domain], ['exact.example.com', 'quoted.example.com']);
  assert.deepEqual([...parsed.domain_suffix], ['suffix.example.org']);
  assert.deepEqual([...parsed.domain_keyword], ['mykw']);
  assert.throws(
    () => parseClashListText('DOMAIN,"unclosed.example.com'),
    /第 1 行.*unclosed\.example\.com/,
  );
  assert.throws(
    () => parseClashListText("DOMAIN-KEYWORD,'bad kw'"),
    /第 1 行.*关键字非法/,
  );
});

test('unit: parseClashPayloadText strips paired quotes, prefixes, comments and fails closed on malformed domains', () => {
  const parsed = parseClashPayloadText([
    '---',
    'payload:',
    '# full line comment',
    "  - '+.github.com' # single-quoted wildcard",
    '  - "+.x.ai" # double-quoted wildcard',
    '  - +.example.org',
    '  - *.wild.example',
    '  - .dot.example',
    '  - exact.example.net',
    "  - '+.XN--NGSTR-LRA8J.COM'\r",
  ].join('\n'));
  assert.equal(parsed.domain.size, 0);
  assert.equal(parsed.domain_keyword.size, 0);
  assert.deepEqual([...parsed.domain_suffix], [
    'github.com',
    'x.ai',
    'example.org',
    'wild.example',
    'dot.example',
    'exact.example.net',
    'xn--ngstr-lra8j.com',
  ]);

  const invalidCases = [
    ["  - '+.github.com", /第 1 行.*引号未闭合/],
    ['  - "+.x.ai', /第 1 行.*引号未闭合/],
    ["  - '+.x.ai\"", /第 1 行.*引号未闭合/],
    ['  - +.x.ai"', /第 1 行.*孤立结尾引号/],
    ["  - '+.bad\"host.com'", /第 1 行.*域名非法/],
    ['  - "+.bad\'host.com"', /第 1 行.*域名非法/],
    ['  - ""', /第 1 行.*引号内为空/],
    ["  - ''", /第 1 行.*引号内为空/],
    ['  - "+.+.example.com"', /第 1 行.*域名非法/],
    ['  - "+..example.com"', /第 1 行.*域名非法/],
    ['  - "+.bad*.example.com"', /第 1 行.*域名非法/],
    ['  - "+.bad host.com"', /第 1 行.*域名非法/],
    ['  - " +.github.com "', /第 1 行.*域名非法/],
    ['  - "+.bad\x07host.com"', /第 1 行.*域名非法/],
    ['  - "+.bad_host.com"', /第 1 行.*域名非法/],
    ['  - "+.-bad.com"', /第 1 行.*域名非法/],
    ['  - "+.bad..com"', /第 1 行.*域名非法/],
    ['  - "+."', /第 1 行.*域名非法/],
    ['  - "-"', /第 1 行.*域名非法/],
  ];
  for (const [badLine, pattern] of invalidCases) {
    assert.throws(
      () => parseClashPayloadText(badLine),
      pattern,
      `expected fail-closed throw for ${JSON.stringify(badLine)}`,
    );
  }
  assert.throws(
    () => parseClashPayloadText("payload:\n  - '+.ok.com'\n  - \"+.broken"),
    /第 3 行.*\+\.broken/,
  );
});

test('contract: Phase A dual-region Apple, APNs/NTP fakeip-filter, encrypted-dns precision & 48h public backflow', () => {
  const fakeip = loadDistRule('fakeip-filter');
  for (const kept of ['push.apple.com', '1-courier.push.apple.com', 'time.nist.gov']) {
    assert.equal(matchesDomainSets(kept, [fakeip], true), true, `${kept} must be in fakeip-filter`);
  }

  const directExtra = loadDistRule('direct-extra');
  for (const kept of ['is1-ssl.mzstatic.com', 'iosapps.itunes.g.aaplimg.com', 'cds-cdn.v.aaplimg.com', 'swcdn.apple.com', 'dispatcher.is.autonavi.com']) {
    assert.equal(matchesDomainSets(kept, [directExtra], true), true, `${kept} must remain in direct-extra`);
  }
  const strippedAppleApis = [
    'other.v.aaplimg.com',
    'guzzoni.apple.com', 'guzzoni-apple-com.v.aaplimg.com', 'guzzoni.smoot.apple.com',
    'probe.siri.apple.com', 'seed.siri.apple.com', 'seed-sequoia.siri.apple.com', 'seed-swallow.siri.apple.com',
    'swallow.apple.com', 'swallow-apple-com.v.aaplimg.com', 'sequoia.apple.com',
    'podcasts.apple.com', 'amp-api.podcasts.apple.com', 'podcasts.itunes.apple.com',
    'amp-api.media.apple.com', 'music.apple.com', 'amp-api.music.apple.com',
    'amp-api-edge.music.apple.com', 'play.music.apple.com', 'musicstatus.music.apple.com',
  ];
  for (const denied of strippedAppleApis) {
    assert.equal(matchesDomainSets(denied, [directExtra], true), false, `${denied} must be excluded from direct-extra`);
  }

  const encryptedDns = loadDistRule('encrypted-dns');
  for (const blocked of ['dns.alidns.com', 'doh.pub', 'dot.pub', 'dot.clashmi.app', 'dns.google']) {
    assert.equal(matchesDomainSets(blocked, [encryptedDns], true), true, `${blocked} must remain in encrypted-dns`);
  }
  for (const unblocked of ['dnspod.com', 'www.dnspod.com', 'api.dnspod.com', 'alidns.com', 'www.alidns.com', 'mask.icloud.com', 'mask-h2.icloud.com']) {
    assert.equal(matchesDomainSets(unblocked, [encryptedDns], true), false, `${unblocked} must not be blocked by encrypted-dns`);
  }

  const forceDirect = loadDistRule('force-direct');
  for (const denied of ['adobe.com', 'firefly.adobe.com', 'opera.com', 'bunny.net', 'rewards.bing.com', 'chii.in', 'linux.sb', 'liveperson.net']) {
    assert.equal(matchesDomainSets(denied, [forceDirect], true), false, `${denied} must be denied from force-direct`);
  }

  const forceProxy = loadDistRule('force-proxy');
  for (const added of [
    'apple-relay.cloudflare.com', 'apple-relay.fastly-edge.com', 'apple-relay.apple.com',
    'pypi.org', 'files.pythonhosted.org', 'gitlab.com', 'stripe.com', 'stripe.network',
    'cdnjs.cloudflare.com', 'download.proxmox.com', 'dl.flathub.org', 'r.jina.ai',
  ]) {
    assert.equal(matchesDomainSets(added, [forceProxy], true), true, `${added} must be in force-proxy`);
  }
  for (const excluded of ['cs-123.cloudshell.dev', 'flowercloud.net', 'epdg.epc.mnc002.mcc248.pub.3gppnetwork.org']) {
    assert.equal(matchesDomainSets(excluded, [forceProxy], true), false, `${excluded} must not be added to force-proxy`);
  }

  const siteMap = new Map(decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat'))).map(e => [e.countryCode, e.domains]));
  assert.equal(matchDomain('1-courier.push.apple.com', siteMap.get('fakeip-filter') || []), true);
  assert.equal(matchDomain('time.nist.gov', siteMap.get('fakeip-filter') || []), true);
  assert.equal(matchDomain('guzzoni.apple.com', siteMap.get('direct-extra') || []), false);
  assert.equal(matchDomain('amp-api.podcasts.apple.com', siteMap.get('direct-extra') || []), false);
  assert.equal(matchDomain('cds-cdn.v.aaplimg.com', siteMap.get('direct-extra') || []), true);
  assert.equal(matchDomain('mask.icloud.com', siteMap.get('encrypted-dns') || []), false);
  assert.equal(matchDomain('dnspod.com', siteMap.get('encrypted-dns') || []), false);
  assert.equal(matchDomain('dns.alidns.com', siteMap.get('encrypted-dns') || []), true);
  assert.equal(matchDomain('dot.clashmi.app', siteMap.get('encrypted-dns') || []), true);
  assert.equal(matchDomain('adobe.com', siteMap.get('force-direct') || []), false);
  assert.equal(matchDomain('apple-relay.cloudflare.com', siteMap.get('force-proxy') || []), true);
  assert.equal(matchDomain('pypi.org', siteMap.get('force-proxy') || []), true);
});

test('contract: ROUTING-P1 speedtest precision, STUN fakeip-filter & ld-* orthogonality vs 17 pure-proxy sets + force-proxy', () => {
  const OXIDNS_PROXY_PURE_17 = [
    'ai', 'google', 'github', 'youtube', 'telegram',
    'netflix', 'disney', 'hbo', 'hulu', 'primevideo', 'appletv',
    'tiktok', 'twitter', 'facebook', 'instagram', 'spotify', 'paypal',
  ];
  const stage2bSets = [...OXIDNS_PROXY_PURE_17, 'force-proxy'].map(loadDistRule);
  const stage2DirectGuard = ['fakeip-filter', 'force-direct', 'direct-extra'].map(loadDistRule);

  const cn = loadDistRule('cn-domains');
  const directExtra = loadDistRule('direct-extra');
  const forceDirect = loadDistRule('force-direct');
  const speedtest = loadDistRule('speedtest');
  const ldEcmp = loadDistRule('ld-ecmp-cdn');
  const ldWan2 = loadDistRule('ld-wan2-bulk');
  const ldNat1 = loadDistRule('ld-nat1-direct');

  // 1) Speedtest portal & CN speedtest restored, while ooklaserver.net / fast.com / speed.cloudflare.com stay out of direct sets
  assert.equal(matchesDomainSets('www.speedtest.net', [directExtra], true), true);
  assert.equal(matchesDomainSets('speedtest.cn', [cn], true), true);
  assert.equal(matchesDomainSets('test.speedtest.10086.cn', [cn], true), true);
  for (const nodeDom of ['ooklaserver.net', 'paris1.prod.hosts.ooklaserver.net', 'fast.com', 'speed.cloudflare.com']) {
    assert.equal(matchesDomainSets(nodeDom, [directExtra, forceDirect, cn], true), false, `${nodeDom} must not match static direct sets`);
    assert.equal(matchesDomainSets(nodeDom, [speedtest], true), true, `${nodeDom} must remain in speedtest`);
  }
  assert.equal(matchesDomainSets('paris1.prod.hosts.ooklaserver.net', [ldEcmp], true), true);

  // 2) Pure overseas domains must NEVER appear in ld-* physical routing sets
  const forbiddenEcmp = [
    'docker.io', 'ghcr.io', 'gcr.io', 'quay.io', 'objects.githubusercontent.com',
    'dl.google.com', 'edgedl.me.gvt1.com', 'fast.com', 'speed.cloudflare.com', 'ibytedtos.com',
  ];
  for (const d of forbiddenEcmp) {
    assert.equal(matchesDomainSets(d, [ldEcmp], true), false, `${d} must not be in ld-ecmp-cdn`);
  }
  for (const d of ['steamcommunity.com', 'steampowered.com', 'discord.gg', 'discord.media']) {
    assert.equal(matchesDomainSets(d, [ldNat1], true), false, `${d} must not be in ld-nat1-direct`);
  }

  // 3) Zero unexpected overlap between ld-{ecmp-cdn,wan2-bulk,nat1-direct} and OxiDNS 17 geosite_proxy_pure + force-proxy:
  //    Every entry in ld-* that touches Stage 2b MUST be explicitly protected ahead of Stage 2b by Stage 2.0/2a direct guard.
  for (const [ldTag, ldSet] of [['ld-ecmp-cdn', ldEcmp], ['ld-wan2-bulk', ldWan2], ['ld-nat1-direct', ldNat1]]) {
    assert.equal(ldSet.domain_keyword.size, 0, `${ldTag} must not use broad domain_keyword`);
    for (const entry of [...ldSet.domain, ...ldSet.domain_suffix]) {
      if (matchesDomainSets(entry, stage2bSets, true)) {
        assert.equal(
          matchesDomainSets(entry, stage2DirectGuard, true),
          true,
          `unexpected Stage 2b proxy overlap in ${ldTag}: ${entry} would receive FakeIP in OxiDNS`,
        );
      }
    }
  }

  // 4) Stage A [P2-4]: ld-* orthogonality vs OxiDNS Stage 3 (apple/microsoft mixed proxy) & Stage 4 (gray-zone FakeIP).
  //    - ld-nat1-direct MUST have 100% entries guaranteed real-IP in Stage 2.0/2a/2c static direct sets (zero Stage 3/4 hijack!).
  //    - ld-ecmp-cdn & ld-wan2-bulk MUST NOT hit Stage 3 without prior Stage 2 direct protection, and any Stage 4 dual-homed
  //      entry MUST be explicitly allowlisted (e.g. ooklaserver.net / akamaized.net in ld-ecmp-cdn).
  const staticDirectAll = ['private', 'fakeip-filter', 'force-direct', 'direct-extra', 'cn-domains'].map(loadDistRule);
  const stage3MixedSets = ['apple', 'microsoft'].map(loadDistRule);
  const STAGE4_DUAL_HOMED_ALLOWLIST = {
    'ld-ecmp-cdn': new Set([
      'ooklaserver.net',
      'akamaized.net',
      'atum.hac.lp1.d4c.nintendo.net',
      'ubisoftconnect.com',
    ]),
    'ld-wan2-bulk': new Set(['alipan.net']),
    'ld-nat1-direct': new Set(),
  };

  for (const prunedRoot of [
    'tailscale.com', 'tailscale.io', 'zerotier.com', 'parsec.app',
    'xboxlive.com', 'playstation.net', 'nintendo.net', 'riotgames.com',
    'pvp.net', 'battle.net', 'ea.com', 'ubisoft.com', 'ubisoftconnect.com', 'epicgames.com',
  ]) {
    assert.equal(
      matchesDomainSets(prunedRoot, [ldNat1], true),
      false,
      `${prunedRoot} must not remain in ld-nat1-direct (would be hijacked to FakeIP in OxiDNS Stage 3/4)`,
    );
  }
  for (const alignedStun of ['stun.l.google.com', 'stun.playstation.net', 'stun.chat.bilibili.com', 'steamserver.net', 'ts.net']) {
    assert.equal(matchesDomainSets(alignedStun, [ldNat1], true), true, `${alignedStun} must be present in ld-nat1-direct`);
  }

  for (const [ldTag, ldSet] of [['ld-ecmp-cdn', ldEcmp], ['ld-wan2-bulk', ldWan2], ['ld-nat1-direct', ldNat1]]) {
    const allow = STAGE4_DUAL_HOMED_ALLOWLIST[ldTag];
    for (const entry of [...ldSet.domain, ...ldSet.domain_suffix]) {
      const coveredByStaticDirect = matchesDomainSets(entry, staticDirectAll, true);
      if (coveredByStaticDirect) continue;
      assert.equal(
        matchesDomainSets(entry, stage3MixedSets, true),
        false,
        `${ldTag} entry ${entry} is hijacked by OxiDNS Stage 3 (apple/microsoft) to FakeIP`,
      );
      assert.equal(
        allow.has(entry),
        true,
        `${ldTag} entry ${entry} falls through to OxiDNS Stage 4 gray-zone without explicit dual-homed allowlist`,
      );
    }
  }
});

test('unit: computeArtifactsHash is invariant to volatile generated_at / sing_box metadata', () => {
  const m1 = {
    generated_at: '2026-12-02T04:00:00.000Z',
    sing_box: 'sing-box version 1.14.4',
    dat: {
      geosite: { sha256: 'a'.repeat(64) },
      geoip: { sha256: 'b'.repeat(64) },
    },
    rule_sets: {
      'z-set': { srs_sha256: 'c'.repeat(64) },
      'a-set': { srs_sha256: 'd'.repeat(64) },
    },
  };
  const m2 = {
    generated_at: '2026-12-03T04:00:00.000Z',
    sing_box: 'sing-box version 1.14.7',
    dat: {
      geosite: { sha256: 'a'.repeat(64) },
      geoip: { sha256: 'b'.repeat(64) },
    },
    rule_sets: {
      'a-set': { srs_sha256: 'd'.repeat(64) },
      'z-set': { srs_sha256: 'c'.repeat(64) },
    },
  };
  const m3 = structuredClone(m2);
  m3.rule_sets['a-set'].srs_sha256 = 'e'.repeat(64);

  assert.equal(computeArtifactsHash(m1), computeArtifactsHash(m2));
  assert.notEqual(computeArtifactsHash(m1), computeArtifactsHash(m3));

  const distManifest = JSON.parse(fs.readFileSync(path.join(DIST, 'manifest.json'), 'utf8'));
  assert.equal(distManifest.artifacts_sha256, computeArtifactsHash(distManifest));
});

test('unit: curl writes atomically via tmp+rename, cleans tmp on failure, and deduplicates URLs per run under FORCE_FETCH=1', () => {
  const baseTmp = path.join(process.env.HOME || '/tmp', '.cache', 'dsh-tmp');
  fs.mkdirSync(baseTmp, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(baseTmp, 'msrouter-rules-curl-'));
  try {
    const outFile = path.join(tmpDir, 'meta', 'geosite.db');
    const url = 'https://example.invalid/geosite.db';
    const fetchedSet = new Set();
    let callCount = 0;
    const seenOutputs = [];

    const mockOkRunner = (bin, args) => {
      assert.equal(bin, 'curl');
      callCount += 1;
      const outIdx = args.indexOf('-o');
      assert.notEqual(outIdx, -1);
      const tmpTarget = args[outIdx + 1];
      seenOutputs.push(tmpTarget);
      assert.notEqual(tmpTarget, outFile, 'curl must download to temporary file, never directly to target path');
      assert.ok(tmpTarget.endsWith('.tmp'));
      fs.writeFileSync(tmpTarget, `geosite-payload-call-${callCount}`, 'utf8');
    };

    // Simulate 24 geosite-db references in a single FORCE_FETCH=1 run -> must fetch exactly ONCE
    for (let i = 0; i < 24; i += 1) {
      const got = curl(url, outFile, { forceFetch: true, fetchedSet, execFileSync: mockOkRunner });
      assert.equal(got, outFile);
    }
    assert.equal(callCount, 1, 'identical URL in one run must be deduplicated even when FORCE_FETCH=1');
    assert.equal(fs.readFileSync(outFile, 'utf8'), 'geosite-payload-call-1');
    assert.deepEqual(fs.readdirSync(path.dirname(outFile)), ['geosite.db']);

    // Simulate interrupted download on a fresh run -> existing valid cache stays intact & .tmp is removed
    const mockFailRunner = (_bin, args) => {
      const tmpTarget = args[args.indexOf('-o') + 1];
      fs.writeFileSync(tmpTarget, 'truncated-partial-bytes', 'utf8');
      throw new Error('simulated curl exit 56');
    };
    const freshFetchedSet = new Set();
    assert.throws(
      () => curl(url, outFile, { forceFetch: true, fetchedSet: freshFetchedSet, execFileSync: mockFailRunner }),
      /simulated curl exit 56/,
    );
    assert.equal(fs.readFileSync(outFile, 'utf8'), 'geosite-payload-call-1');
    assert.deepEqual(fs.readdirSync(path.dirname(outFile)), ['geosite.db']);
    assert.equal(freshFetchedSet.size, 0, 'failed fetch must not be recorded in fetchedSet');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('contract: Wave 2A PT direct alignment, MoviePilot metadata force-proxy & Apple Music audio-ssl direct-extra', () => {
  const forceDirect = loadDistRule('force-direct');
  const forceProxy = loadDistRule('force-proxy');
  const directExtra = loadDistRule('direct-extra');
  const cn = loadDistRule('cn-domains');
  const ldWan2 = loadDistRule('ld-wan2-bulk');
  const otherLdSets = [
    ['ld-ecmp-cdn', loadDistRule('ld-ecmp-cdn')],
    ['ld-nat1-direct', loadDistRule('ld-nat1-direct')],
  ];
  const siteMap = new Map(decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat'))).map(e => [e.countryCode, e.domains]));

  // 1) PT single-source alignment (supplements/pt-direct.list -> force-direct & ld-wan2-bulk)
  for (const ptDom of ['m-team.cc', 'm-team.io', 'pttime.org', 'tracker.pttime.org', 'pttime.fun', 'www.pttime.fun']) {
    assert.equal(matchesDomainSets(ptDom, [forceDirect], true), true, `${ptDom} must match force-direct`);
    assert.equal(matchesDomainSets(ptDom, [ldWan2], true), true, `${ptDom} must match ld-wan2-bulk`);
    assert.equal(matchesDomainSets(ptDom, [forceProxy], true), false, `${ptDom} must not match force-proxy`);
    assert.equal(matchDomain(ptDom, siteMap.get('force-direct') || []), true, `${ptDom} must match geosite:force-direct`);
    assert.equal(matchDomain(ptDom, siteMap.get('ld-wan2-bulk') || []), true, `${ptDom} must match geosite:ld-wan2-bulk`);
    assert.equal(matchDomain(ptDom, siteMap.get('force-proxy') || []), false, `${ptDom} must not match geosite:force-proxy`);
    for (const [ldTag, ldSet] of otherLdSets) {
      assert.equal(matchesDomainSets(ptDom, [ldSet], true), false, `${ptDom} must not match ${ldTag}`);
      assert.equal(matchDomain(ptDom, siteMap.get(ldTag) || []), false, `${ptDom} must not match geosite:${ldTag}`);
    }
  }
  for (const ptTimeDom of ['pttime.org', 'tracker.pttime.org', 'pttime.fun', 'www.pttime.fun']) {
    assert.equal(matchesDomainSets(ptTimeDom, [cn], true), false, `${ptTimeDom} must not match cn-domains`);
    assert.equal(matchDomain(ptTimeDom, siteMap.get('cn') || []), false, `${ptTimeDom} must not match geosite:cn`);
  }

  // 2) MoviePilot scraping & artwork metadata domains in force-proxy (eliminating Stage 4 800ms cold probe)
  const moviePilotDomains = [
    'image.tmdb.org',
    'www.themoviedb.org',
    'api.themoviedb.org',
    'webservice.fanart.tv',
    'assets.fanart.tv',
    'api.trakt.tv',
    'api.opensubtitles.com',
  ];
  for (const mpDom of moviePilotDomains) {
    assert.equal(matchesDomainSets(mpDom, [forceProxy], true), true, `${mpDom} must match force-proxy`);
    assert.equal(matchesDomainSets(mpDom, [cn], true), false, `${mpDom} must not match cn-domains`);
    assert.equal(matchesDomainSets(mpDom, [forceDirect, directExtra], true), false, `${mpDom} must not be shadowed by Stage 2a direct`);
    assert.equal(matchDomain(mpDom, siteMap.get('force-proxy') || []), true, `${mpDom} must match geosite:force-proxy`);
  }

  // 3) Apple Music static audio stream CDN direct-extra (while preserving US interactive APIs on proxy)
  assert.equal(matchesDomainSets('audio-ssl.itunes.apple.com', [directExtra], true), true);
  assert.equal(matchesDomainSets('audio-ssl.itunes.apple.com', [forceProxy], true), false);
  assert.equal(matchDomain('audio-ssl.itunes.apple.com', siteMap.get('direct-extra') || []), true);
  for (const keepProxy of ['music.apple.com', 'amp-api.music.apple.com', 'np-edge.itunes.apple.com', 'play-edge.itunes.apple.com']) {
    assert.equal(matchesDomainSets(keepProxy, [directExtra], true), false, `${keepProxy} must remain excluded from direct-extra`);
  }
});
