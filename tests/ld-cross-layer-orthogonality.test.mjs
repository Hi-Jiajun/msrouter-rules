import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  AUDITED_SHARED_CDN_PROXY_ALLOWLIST,
  OXIDNS_DIRECT_GUARD_TAGS,
  OXIDNS_PROXY_PURE_17_TAGS,
  OXIDNS_PURE_AND_FORCE_PROXY_TAGS,
  LANDSCAPE_PHYSICAL_LD_TAGS,
  findKeywordLdWitness,
  findRuleMatchDetail,
  verifyLdCrossLayerOrthogonality,
  verifyLdIntraGroupMutualExclusion,
} from '../tools/build.mjs';
import { decodeGeoSiteList } from '../tools/dat.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const DIST = path.join(ROOT, 'dist');
const OXIDNS_CFG_PATH = path.resolve(ROOT, '..', '..', '..', 'oxidns', 'config.yaml');

function loadDistRulesMap() {
  const tags = new Set([
    ...OXIDNS_DIRECT_GUARD_TAGS,
    ...OXIDNS_PURE_AND_FORCE_PROXY_TAGS,
    ...LANDSCAPE_PHYSICAL_LD_TAGS,
  ]);
  const out = {};
  for (const tag of tags) {
    const raw = JSON.parse(fs.readFileSync(path.join(DIST, 'json', `${tag}.json`), 'utf8'));
    const r = raw.rules?.[0] || {};
    out[tag] = {
      domain: new Set(r.domain || []),
      domain_suffix: new Set(r.domain_suffix || []),
      domain_keyword: new Set(r.domain_keyword || []),
    };
  }
  return out;
}

function cloneRulesMap(mapObj) {
  const out = {};
  for (const [k, v] of Object.entries(mapObj)) {
    out[k] = {
      domain: new Set(v.domain || []),
      domain_suffix: new Set(v.domain_suffix || []),
      domain_keyword: new Set(v.domain_keyword || []),
    };
  }
  return out;
}

function decodeGeositeDatRulesMap() {
  const entries = decodeGeoSiteList(fs.readFileSync(path.join(DIST, 'geosite.dat')));
  const out = {};
  for (const { countryCode, domains } of entries) {
    const bucket = { domain: new Set(), domain_suffix: new Set(), domain_keyword: new Set() };
    for (const d of domains) {
      if (d.type === 3) bucket.domain.add(d.value);
      else if (d.type === 2) bucket.domain_suffix.add(d.value);
      else if (d.type === 0) bucket.domain_keyword.add(d.value);
    }
    out[countryCode] = bucket;
  }
  return out;
}

function parseOxidnsPluginSelectors(yamlText, pluginTag) {
  const lines = yamlText.split('\n');
  let inPlugin = false;
  let inSelectors = false;
  const selectors = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('- tag:')) {
      const tagVal = trimmed.slice('- tag:'.length).trim().replace(/^["']|["']$/g, '');
      if (inPlugin && tagVal !== pluginTag) break;
      inPlugin = tagVal === pluginTag;
      inSelectors = false;
      continue;
    }
    if (!inPlugin) continue;
    if (trimmed === 'selectors:') {
      inSelectors = true;
      continue;
    }
    if (inSelectors) {
      if (trimmed.startsWith('- ')) {
        selectors.push(trimmed.slice(2).trim().replace(/^["']|["']$/g, ''));
      } else if (trimmed && !trimmed.startsWith('#')) {
        break;
      }
    }
  }
  return selectors;
}

test('contract [R3-1]: dist JSON & geosite.dat pass strict cross-layer orthogonality gate for ld-{ecmp-cdn,wan2-bulk,nat1-direct}', () => {
  const jsonMap = loadDistRulesMap();
  const jsonRes = verifyLdCrossLayerOrthogonality(jsonMap);
  assert.equal(
    jsonRes.ok,
    true,
    `dist/json cross-layer FakeIP hijack detected:\n${jsonRes.conflicts.map(c => c.detail).join('\n')}`,
  );
  assert.equal(jsonRes.conflicts.length, 0);
  assert.equal(jsonRes.stats.checkedLdTags, 3);
  assert.equal(jsonRes.stats.checkedProxyTags, 18);
  assert.equal(AUDITED_SHARED_CDN_PROXY_ALLOWLIST['ld-ecmp-cdn']['akamaized.net'].length, 7);
  assert.equal(jsonRes.stats.reverseSharedCdnBypassed, 7);
  assert.ok(jsonRes.stats.checkedProxyKeywords >= 19, `expected >=19 proxy keywords, got ${jsonRes.stats.checkedProxyKeywords}`);

  // Verify the 3 Akamai game download suffixes in ld-ecmp-cdn are protected across full child subtrees
  for (const suffix of ['blzddist1-a.akamaihd.net', 'blzddistkr1-a.akamaihd.net', 'origin-a.akamaihd.net']) {
    assert.ok(jsonMap['ld-ecmp-cdn'].domain_suffix.has(suffix), `${suffix} expected in ld-ecmp-cdn`);
    assert.equal(
      findRuleMatchDetail(`edge.${suffix}`, jsonMap['direct-extra'], true),
      `suffix:${suffix}`,
      `child subdomain edge.${suffix} must match direct-extra suffix before hitting force-proxy(akamaihd.net)`,
    );
  }

  // Verify compiled geosite.dat (consumed directly by OxiDNS & Landscape) passes the exact same gate
  const datMap = decodeGeositeDatRulesMap();
  const datRes = verifyLdCrossLayerOrthogonality(datMap);
  assert.equal(
    datRes.ok,
    true,
    `dist/geosite.dat cross-layer FakeIP hijack detected:\n${datRes.conflicts.map(c => c.detail).join('\n')}`,
  );
  assert.equal(datRes.conflicts.length, 0);
  assert.equal(datRes.stats.reverseSharedCdnBypassed, 7);
  assert.equal(datRes.stats.checkedProxyKeywords, jsonRes.stats.checkedProxyKeywords);

  const manifest = JSON.parse(fs.readFileSync(path.join(DIST, 'manifest.json'), 'utf8'));
  assert.equal(manifest.orthogonality?.ld_cross_layer?.checked, true);
  assert.equal(manifest.orthogonality?.ld_cross_layer?.conflicts, 0);
  assert.equal(manifest.orthogonality?.ld_cross_layer?.checked_proxy_keywords, jsonRes.stats.checkedProxyKeywords);
  assert.equal(manifest.orthogonality?.ld_cross_layer?.audited_shared_cdn_bypassed, 7);
});

test('contract [R3-1]: gate constants stay 100% aligned with workspaces/oxidns/config.yaml when present', (t) => {
  if (!fs.existsSync(OXIDNS_CFG_PATH)) {
    t.skip('standalone msrouter-rules checkout without sibling workspaces/oxidns/config.yaml');
    return;
  }
  const yaml = fs.readFileSync(OXIDNS_CFG_PATH, 'utf8');
  const directSelectors = [
    ...parseOxidnsPluginSelectors(yaml, 'geosite_private'),
    ...parseOxidnsPluginSelectors(yaml, 'geosite_fakeip_filter'),
    ...parseOxidnsPluginSelectors(yaml, 'geosite_direct_high'),
  ];
  const forceProxySelectors = parseOxidnsPluginSelectors(yaml, 'geosite_force_proxy');
  const pure17Selectors = parseOxidnsPluginSelectors(yaml, 'geosite_proxy_pure');

  assert.deepEqual(directSelectors, [...OXIDNS_DIRECT_GUARD_TAGS]);
  assert.deepEqual(forceProxySelectors, ['force-proxy']);
  assert.deepEqual(pure17Selectors, [...OXIDNS_PROXY_PURE_17_TAGS]);

  // Verify seq_main executes all direct guards strictly ahead of geosite_force_proxy and geosite_proxy_pure
  const seqMainStart = yaml.indexOf('- tag: seq_main');
  assert.notEqual(seqMainStart, -1, 'seq_main must exist in oxidns/config.yaml');
  const seqDirectStart = yaml.indexOf('- tag: seq_direct', seqMainStart);
  const seqMainBlock = yaml.slice(seqMainStart, seqDirectStart === -1 ? undefined : seqDirectStart);

  const idxPrivate = seqMainBlock.indexOf('$geosite_private');
  const idxFakeipFilter = seqMainBlock.indexOf('$geosite_fakeip_filter');
  const idxDirectHigh = seqMainBlock.indexOf('$geosite_direct_high');
  const idxForceProxy = seqMainBlock.indexOf('$geosite_force_proxy');
  const idxProxyPure = seqMainBlock.indexOf('$geosite_proxy_pure');

  for (const [name, idx] of [
    ['$geosite_private', idxPrivate],
    ['$geosite_fakeip_filter', idxFakeipFilter],
    ['$geosite_direct_high', idxDirectHigh],
    ['$geosite_force_proxy', idxForceProxy],
    ['$geosite_proxy_pure', idxProxyPure],
  ]) {
    assert.notEqual(idx, -1, `${name} must appear in seq_main`);
  }
  assert.ok(idxPrivate < idxForceProxy && idxPrivate < idxProxyPure);
  assert.ok(idxFakeipFilter < idxForceProxy && idxFakeipFilter < idxProxyPure);
  assert.ok(idxDirectHigh < idxForceProxy && idxDirectHigh < idxProxyPure);
});

test('unit [R3-1]: verifyLdCrossLayerOrthogonality pinpoints exact conflicting domain and proxy category on synthetic drift', () => {
  const base = loadDistRulesMap();

  // Case A: Upstream drift adds an unguarded ld-ecmp-cdn domain into geosite_proxy_pure (`youtube`)
  {
    const drifted = cloneRulesMap(base);
    drifted['youtube'].domain_suffix.add('cdn-drift-test.steamcontent-overseas.example');
    drifted['ld-ecmp-cdn'].domain.add('edge1.cdn-drift-test.steamcontent-overseas.example');
    const res = verifyLdCrossLayerOrthogonality(drifted);
    assert.equal(res.ok, false);
    assert.ok(
      res.conflicts.some(c =>
        c.kind === 'forward_domain_hijacked'
        && c.ldTag === 'ld-ecmp-cdn'
        && c.domain === 'edge1.cdn-drift-test.steamcontent-overseas.example'
        && c.proxyTag === 'youtube'),
      `expected pinpoint report for youtube hijack, got: ${JSON.stringify(res.conflicts)}`,
    );
  }

  // Case B: Partial exact-domain guard leaves child subdomains of an ld-wan2-bulk suffix exposed to `ai`
  {
    const partial = cloneRulesMap(base);
    partial['ai'].domain_suffix.add('cloud-bulk-drift.example');
    partial['ld-wan2-bulk'].domain_suffix.add('dl.cloud-bulk-drift.example');
    partial['direct-extra'].domain.add('dl.cloud-bulk-drift.example'); // exact domain only, NOT suffix!
    const res = verifyLdCrossLayerOrthogonality(partial);
    assert.equal(res.ok, false);
    assert.ok(
      res.conflicts.some(c =>
        c.kind === 'forward_suffix_subtree_unprotected'
        && c.ldTag === 'ld-wan2-bulk'
        && c.domain === 'dl.cloud-bulk-drift.example'
        && c.proxyTag === 'ai'),
      `expected subtree exposure detection, got: ${JSON.stringify(res.conflicts)}`,
    );

    // Once promoted to domain_suffix in Stage 2 direct-extra, full subtree is protected and passes cleanly
    partial['direct-extra'].domain_suffix.add('dl.cloud-bulk-drift.example');
    const fixedRes = verifyLdCrossLayerOrthogonality(partial);
    assert.equal(fixedRes.ok, true, fixedRes.conflicts.map(c => c.detail).join('\n'));
  }

  // Case C: Upstream pure-proxy category (`netflix`) injects a subdomain inside an ld-wan2-bulk suffix (`baidupcs.com`)
  // that relies on Stage 2c `cn-domains` (after Stage 2b pure-proxy) and lacks a Stage 2.0/2a direct guard
  {
    const rev = cloneRulesMap(base);
    rev['netflix'].domain.add('hijack-probe.baidupcs.com');
    const res = verifyLdCrossLayerOrthogonality(rev);
    assert.equal(res.ok, false);
    assert.ok(
      res.conflicts.some(c =>
        c.kind === 'reverse_proxy_child_inside_ld_suffix'
        && c.ldTag === 'ld-wan2-bulk'
        && c.domain === 'hijack-probe.baidupcs.com'
        && c.proxyTag === 'netflix'),
      `expected reverse child hijack detection, got: ${JSON.stringify(res.conflicts)}`,
    );
  }

  // Case D: Subdomain inside an ld-nat1-direct suffix already covered by Stage 2.0 `fakeip-filter` (`stun.miwifi.com`) stays safe
  {
    const guardedRev = cloneRulesMap(base);
    guardedRev['netflix'].domain.add('safe-probe.stun.miwifi.com');
    const res = verifyLdCrossLayerOrthogonality(guardedRev);
    assert.equal(res.ok, true, res.conflicts.map(c => c.detail).join('\n'));
  }

  // Case E [P2-3]: Any unreviewed 8th `*.akamaized.net` proxy entry (or rule-type widening) immediately fails
  {
    const unreviewedSuffix = cloneRulesMap(base);
    unreviewedSuffix['disney'].domain_suffix.add('unreviewed-game-patch.akamaized.net');
    const res1 = verifyLdCrossLayerOrthogonality(unreviewedSuffix);
    assert.equal(res1.ok, false);
    assert.ok(
      res1.conflicts.some(c =>
        c.kind === 'reverse_proxy_child_inside_ld_suffix'
        && c.ldTag === 'ld-ecmp-cdn'
        && c.domain === 'unreviewed-game-patch.akamaized.net'
        && c.proxyTag === 'disney'),
      `expected unreviewed akamaized.net suffix rejection, got: ${JSON.stringify(res1.conflicts)}`,
    );

    // Widening an exact-domain allowlist entry (`hulu`) to `domain_suffix` without review must also fail
    const widenedType = cloneRulesMap(base);
    widenedType['hulu'].domain_suffix.add('live-mediashield-ava-hulustream-com.akamaized.net');
    const res2 = verifyLdCrossLayerOrthogonality(widenedType);
    assert.equal(res2.ok, false);
    assert.ok(
      res2.conflicts.some(c =>
        c.kind === 'reverse_proxy_child_inside_ld_suffix'
        && c.proxyTag === 'hulu'
        && c.proxyMatch === 'domain_suffix:live-mediashield-ava-hulustream-com.akamaized.net'),
      `expected rule-type widening rejection on akamaized.net, got: ${JSON.stringify(res2.conflicts)}`,
    );
  }

  // Case F [P2-3]: Reverse check catches pure-proxy `domain_keyword` collisions against unguarded `ld-*` entries
  {
    // F1: Boundary-spanning keyword (`vip.baidupcs`) missed by forward exact/probe checks is caught in Reverse Check
    assert.equal(findKeywordLdWitness('vip.baidupcs', 'baidupcs.com', true), 'vip.baidupcs.com');
    const kwSpan = cloneRulesMap(base);
    kwSpan['youtube'].domain_keyword.add('vip.baidupcs');
    const res1 = verifyLdCrossLayerOrthogonality(kwSpan);
    assert.equal(res1.ok, false);
    assert.ok(
      res1.conflicts.some(c =>
        c.kind === 'reverse_proxy_keyword_intercepts_ld'
        && c.ldTag === 'ld-wan2-bulk'
        && c.domain === 'vip.baidupcs.com'
        && c.proxyTag === 'youtube'
        && c.proxyMatch === 'keyword:vip.baidupcs'),
      `expected reverse keyword boundary-span detection, got: ${JSON.stringify(res1.conflicts)}`,
    );

    // F2: Brand-label keyword (`bilivideo-overseas`) targeting unguarded `ld-ecmp-cdn` suffixes is caught,
    // and resolves once the target suffixes are guarded by Stage 2 `domain_suffix`
    const kwBrand = cloneRulesMap(base);
    kwBrand['netflix'].domain_keyword.add('bilivideo-overseas');
    const res2 = verifyLdCrossLayerOrthogonality(kwBrand);
    assert.equal(res2.ok, false);
    assert.ok(
      res2.conflicts.some(c =>
        c.kind === 'reverse_proxy_keyword_intercepts_ld'
        && c.ldTag === 'ld-ecmp-cdn'
        && c.proxyTag === 'netflix'
        && c.proxyMatch === 'keyword:bilivideo-overseas'),
      `expected brand keyword collision detection, got: ${JSON.stringify(res2.conflicts)}`,
    );
    kwBrand['direct-extra'].domain_suffix.add('bilivideo.com');
    kwBrand['direct-extra'].domain_suffix.add('bilivideo.cn');
    const res2Guarded = verifyLdCrossLayerOrthogonality(kwBrand);
    assert.equal(res2Guarded.ok, true, res2Guarded.conflicts.map(c => c.detail).join('\n'));

    // F3: Removing Stage 2 `fakeip-filter` guard from `stun.l.google.com` exposes it to `google(keyword:google)`
    const unguardedStun = cloneRulesMap(base);
    unguardedStun['fakeip-filter'].domain_suffix.delete('stun.l.google.com');
    const res3 = verifyLdCrossLayerOrthogonality(unguardedStun);
    assert.equal(res3.ok, false);
    assert.ok(
      res3.conflicts.some(c =>
        c.kind === 'reverse_proxy_keyword_intercepts_ld'
        && c.ldTag === 'ld-nat1-direct'
        && c.domain === 'stun.l.google.com'
        && c.proxyTag === 'google'
        && c.proxyMatch === 'keyword:google'),
      `expected unguarded stun.l.google.com keyword collision, got: ${JSON.stringify(res3.conflicts)}`,
    );
  }
});

test('contract [P2-1]: ld-{ecmp-cdn,wan2-bulk,nat1-direct} pass strict pairwise intra-group mutual exclusion & steamserver.net dedup', () => {
  const jsonMap = loadDistRulesMap();
  const intraJson = verifyLdIntraGroupMutualExclusion(jsonMap);
  assert.equal(
    intraJson.ok,
    true,
    `dist/json ld-* intra-group overlap detected:\n${intraJson.conflicts.map(c => c.detail).join('\n')}`,
  );
  assert.equal(intraJson.conflicts.length, 0);
  assert.equal(intraJson.stats.checkedLdTags, 3);
  assert.equal(intraJson.stats.checkedPairs, 3);

  // steamserver.net must live exclusively in ld-nat1-direct (never shadowed by ld-ecmp-cdn)
  assert.equal(jsonMap['ld-ecmp-cdn'].domain_suffix.has('steamserver.net'), false);
  assert.equal(jsonMap['ld-ecmp-cdn'].domain.has('steamserver.net'), false);
  assert.equal(jsonMap['ld-nat1-direct'].domain_suffix.has('steamserver.net'), true);

  // Compiled geosite.dat must pass the exact same pairwise intra-group gate
  const datMap = decodeGeositeDatRulesMap();
  const intraDat = verifyLdIntraGroupMutualExclusion(datMap);
  assert.equal(
    intraDat.ok,
    true,
    `dist/geosite.dat ld-* intra-group overlap detected:\n${intraDat.conflicts.map(c => c.detail).join('\n')}`,
  );
  assert.equal(intraDat.conflicts.length, 0);
  assert.equal(datMap['ld-ecmp-cdn'].domain_suffix.has('steamserver.net'), false);
  assert.equal(datMap['ld-nat1-direct'].domain_suffix.has('steamserver.net'), true);

  const manifest = JSON.parse(fs.readFileSync(path.join(DIST, 'manifest.json'), 'utf8'));
  assert.equal(manifest.orthogonality?.ld_intra_group?.checked, true);
  assert.equal(manifest.orthogonality?.ld_intra_group?.checked_pairs, 3);
  assert.equal(manifest.orthogonality?.ld_intra_group?.conflicts, 0);
});

test('unit [P2-1]: verifyLdIntraGroupMutualExclusion blocks exact domain/suffix and bidirectional parent-child overlaps', () => {
  const base = loadDistRulesMap();

  // Case 1: Re-introducing exact suffix overlap (`steamserver.net` in both ld-ecmp-cdn & ld-nat1-direct) is blocked
  {
    const dupSuffix = cloneRulesMap(base);
    dupSuffix['ld-ecmp-cdn'].domain_suffix.add('steamserver.net');
    const res = verifyLdIntraGroupMutualExclusion(dupSuffix);
    assert.equal(res.ok, false);
    assert.ok(
      res.conflicts.some(c =>
        c.kind === 'exact_suffix_overlap'
        && c.tagA === 'ld-ecmp-cdn'
        && c.tagB === 'ld-nat1-direct'
        && c.witness === 'steamserver.net'),
      `expected exact_suffix_overlap on steamserver.net, got: ${JSON.stringify(res.conflicts)}`,
    );
  }

  // Case 2: Exact domain overlap across two ld-* sets is blocked
  {
    const dupDomain = cloneRulesMap(base);
    dupDomain['ld-ecmp-cdn'].domain.add('edge-dup.example.test');
    dupDomain['ld-wan2-bulk'].domain.add('edge-dup.example.test');
    const res = verifyLdIntraGroupMutualExclusion(dupDomain);
    assert.equal(res.ok, false);
    assert.ok(
      res.conflicts.some(c =>
        c.kind === 'exact_domain_overlap'
        && c.tagA === 'ld-ecmp-cdn'
        && c.tagB === 'ld-wan2-bulk'
        && c.witness === 'edge-dup.example.test'),
      `expected exact_domain_overlap, got: ${JSON.stringify(res.conflicts)}`,
    );
  }

  // Case 3: Parent-child domain_suffix tree overlap is blocked in BOTH directions
  {
    // 3a: child suffix in ld-ecmp-cdn inside parent suffix in ld-nat1-direct
    const childInEcmp = cloneRulesMap(base);
    childInEcmp['ld-ecmp-cdn'].domain_suffix.add('cm.steamserver.net');
    const resA = verifyLdIntraGroupMutualExclusion(childInEcmp);
    assert.equal(resA.ok, false);
    assert.ok(
      resA.conflicts.some(c =>
        c.kind === 'suffix_subtree_overlap'
        && c.tagA === 'ld-ecmp-cdn'
        && c.ruleA === 'domain_suffix:cm.steamserver.net'
        && c.tagB === 'ld-nat1-direct'
        && c.ruleB === 'domain_suffix:steamserver.net'),
      `expected child-under-parent suffix overlap, got: ${JSON.stringify(resA.conflicts)}`,
    );

    // 3b: parent suffix in ld-wan2-bulk enveloping child suffix in ld-nat1-direct (`stun.qq.com`)
    const parentInWan2 = cloneRulesMap(base);
    parentInWan2['ld-wan2-bulk'].domain_suffix.add('qq.com');
    const resB = verifyLdIntraGroupMutualExclusion(parentInWan2);
    assert.equal(resB.ok, false);
    assert.ok(
      resB.conflicts.some(c =>
        c.kind === 'suffix_subtree_overlap'
        && c.tagA === 'ld-wan2-bulk'
        && c.ruleA === 'domain_suffix:qq.com'
        && c.tagB === 'ld-nat1-direct'
        && c.ruleB === 'domain_suffix:stun.qq.com'),
      `expected parent-over-child suffix overlap, got: ${JSON.stringify(resB.conflicts)}`,
    );
  }

  // Case 4: Exact domain covered by another group's domain_suffix is blocked in BOTH directions
  {
    const domInEcmp = cloneRulesMap(base);
    domInEcmp['ld-ecmp-cdn'].domain.add('cm1.steamserver.net');
    const resA = verifyLdIntraGroupMutualExclusion(domInEcmp);
    assert.equal(resA.ok, false);
    assert.ok(
      resA.conflicts.some(c =>
        c.kind === 'domain_under_suffix_overlap'
        && c.tagA === 'ld-ecmp-cdn'
        && c.ruleA === 'domain:cm1.steamserver.net'
        && c.tagB === 'ld-nat1-direct'
        && c.ruleB === 'domain_suffix:steamserver.net'),
      `expected domain_under_suffix_overlap (A->B), got: ${JSON.stringify(resA.conflicts)}`,
    );

    const domInWan2 = cloneRulesMap(base);
    domInWan2['ld-wan2-bulk'].domain.add('edge.steamcontent.com');
    const resB = verifyLdIntraGroupMutualExclusion(domInWan2);
    assert.equal(resB.ok, false);
    assert.ok(
      resB.conflicts.some(c =>
        c.kind === 'domain_under_suffix_overlap'
        && c.tagA === 'ld-ecmp-cdn'
        && c.ruleA === 'domain_suffix:steamcontent.com'
        && c.tagB === 'ld-wan2-bulk'
        && c.ruleB === 'domain:edge.steamcontent.com'),
      `expected domain_under_suffix_overlap (B->A), got: ${JSON.stringify(resB.conflicts)}`,
    );
  }
});
