"""Replay real profile headers and upstream shards for protected service endpoints.

See tests/services.json::source and the same revision's docs/allowlist-sources.md.
Only the PfAdobe and PfZoho hosts should follow the manual platform overrides.
"""
import json
import re
import sys
from pathlib import Path
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.extensions import ASSETS, _read, _ref, _inline
from tools.release_rules import digest, require
from tools.verify import _lookup, _resolvers, _rules

def suffixes_of(host):
    labels = host.split('.')
    return {'.'.join(labels[i:]) for i in range(len(labels))}

root = Path(sys.argv[1])
adobe = {'assets.adobe.com', 'secure.na2.adobesign.com',
         'dc-genai-access-provisioning-api.adobe.io', 'app.marketo.com'}
zoho = {'analytics.zoho.com', 'analytics.zoho.eu', 'analytics.zoho.in'}
manual = adobe | zoho
# These are the reviewed opt-in filters, not a permanent list of blocked hosts.
devices = {
    'native-xiaomi': {'fr-api.xmpush.global.xiaomi.com', 'idmb-api.xmpush.global.xiaomi.com',
                      'ru-api.xmpush.global.xiaomi.com'},
    'native-huawei': {'honorsearch-drcn.hiboard.hihonorcloud.com'},
    'native-tiktok-extended': {'open.snssdk.com'},
}
hosts = sorted(manual.union(*devices.values()) | {
    'sdkgw.us1.twilio.com', 'amplitude.zendesk.com', 'gethelp.amplitude.com',
    'www.planning-analytics.cloud.ibm.com', 'shouji.sogou.com', 'live-api.immomo.com',
})
services = json.loads(Path(__file__).with_name('services.json').read_bytes())
campus = set(hosts).intersection(services['direct'])
hotspot = set(hosts).intersection(services['proxy'])
require(len(campus) == 7 and len(hotspot) == 11 and campus | hotspot == set(hosts)
        and manual <= hotspot, 'Invalid service matrix')
enhanced = ('balanced-combined', 'phishing-active')
fallback = ('global-pro', 'cn-app-lite')
# Each row names the expected filters and the only platforms switched to campus.
selections = {
    'default': ((), ()),
    'enhanced': (enhanced, ()),
    'expired': (fallback, ()),
    'manual': (enhanced, manual),
    'adobe_only': (enhanced, adobe),
    'zoho_only': (enhanced, zoho),
    'manual_expired': (fallback, manual),
    'plus': (('global-pro-plus',), ()),
    'phishing': (('phishing-active',), ()),
    'devices': ((*enhanced, *devices), ()),
}
# Windows PowerShell may prefix native stdin with a UTF-8 BOM even
# when the producer asks for unmarked UTF-8. Decode exactly one signature.
heads = json.loads(sys.stdin.buffer.read().decode('utf-8-sig'))
require(heads.keys() == selections.keys(), 'Missing service profile')
programs, matchers = {}, {}
for case, head in heads.items():
    dns = _resolvers(head.split('  nameserver-policy:\n')[1].split('\n\nsniffer:')[0])
    filters = re.findall(r'(?m)^    - \'RULE-SET,([^,]+),([a-z-]+)\'$', head)
    rules = _rules(head.split('# @local@\n')[1].split('# @unsupported@')[0])
    routes = [(r[1], r[2]) for r in rules if r[0] == 'RULE-SET' and len(r) == 3]
    require("MATCH,CTExcel热点" in head, 'Unexpected terminal route')
    programs[case] = matchers, routes, dns, filters, 'CTExcel热点'

# Retain only literals and suffixes relevant to these probes. Replay every enabled regex.
names = {*hosts, *('probe.' + h for h in hosts)}
suffixes = set().union(*(suffixes_of(h) for h in names))
active = {k for _, routes, _, _, _ in programs.values() for k, _ in routes}
body = (root / 'data/rules.template').read_text(encoding='utf8').split('\nrule-providers:\n')[1]
quote = chr(39)
blocks = iter(re.split(r'(?m)^  ([a-z0-9_-]+):\n    type: inline\n    behavior: (\w+)\n    payload:\n', body)[1:])
del body
for key, kind, data in zip(blocks, blocks, blocks, strict=True):
    if key not in active:
        continue
    values = {line[9:-1].replace(quote * 2, quote) for line in data.splitlines()}
    if kind == 'classical':
        matchers[key] = set(), set(), [re.compile(v.split(',', 1)[1], re.ASCII) for v in values]
    else:
        matchers[key] = values & names, {s for s in suffixes if '+.' + s in values}, []
require(matchers.keys() == active, 'Missing selected inline provider')

# Use pre-exception shards from this build, since upstream may retire any suffix.
metadata = json.loads((root / 'data/sources.json').read_bytes())
with ZipFile(root.parent / 'dist/source.zip') as source:
    pin = metadata['upstream']
    raw = {k: source.read('source/upstream/' + k) for k in ASSETS}
    require(all(digest(v) == pin['sha256'][k] for k, v in raw.items()), 'Mismatched source.zip')
    index, _, files, _, _ = _read(raw)
original = {}
device_hits = {}
for group in ('balanced-combined', 'global-pro', 'global-pro-plus', 'cn-app-lite', *devices):
    original[group] = set()
    for part in index['groups'][group]['shards']:
        values = _inline(part, files[_ref(part, 'classical-yaml')['path']])['payload']
        original[group].update(set(values) & (names | {'+.' + s for s in suffixes}))
        if group in devices:
            # Match the archive independently of the generated provider or guard projection.
            shard = 'ext-' + part['id']
            for host in hosts:
                if host in values or any('+.' + s in values for s in suffixes_of(host)):
                    require(host in devices[group], f'Unreviewed device filter: {shard} for {host}')
                    device_hits.setdefault(host, set()).add(shard)

parts = {row['id'][4:]: set(row['parts']) for row in metadata['selection']['options']
         if row['id'].startswith('ext:') and row['id'][4:] in original.keys() | {'phishing-active'}}
require(parts.keys() == original.keys() | {'phishing-active'} and all(parts.values()), 'Missing filter option')
for group in (*devices, 'phishing-active'):
    require(parts[group] == {'ext-' + p['id'] for p in index['groups'][group]['shards']},
            f'Wrong filter shards for {group}')
failures = []
observed = {}
for case, program in programs.items():
    groups, overrides = selections[case]
    enabled = {k for k, _ in program[1]}
    for group, shards in parts.items():
        require(shards & enabled == (shards if group in groups else set()), f'{case} wrong {group} selection')
    for host in hosts:
        got = observed[case, host] = _lookup(program, host)
        local = host in campus or host in overrides
        target = ('campus', 'campus_public') if local else ('roaming', 'roaming')
        if case == 'devices' and host in device_hits:
            require(got[0] in device_hits[host] and got[1:] == ('reject', 'blocked', 'real-ip'),
                    f'Selected device filter did not win for {host}: {got}')
        elif (not got[0] or (host in adobe and got[0] != 'pfadobe') or
              (host in zoho and got[0] != 'pfzoho') or
              got[1:] != (*target, 'fake-ip')):
            failures.append(f'{case} {host} expected {target}, got {got}')
        child = 'probe.' + host
        expected = {child, *('+.' + s for s in suffixes_of(child))}
        if any(original[g] & expected for g in groups if g in original):
            require(_lookup(program, child)[1:] == ('reject', 'blocked', 'real-ip'),
                    f'{case} leaked service exception: {child}')

# Inject one exact phishing shard at a time. It must win even over manual choices,
# and must have no effect when disabled or expired, including DNS and Fake-IP.
protected = {case for case, (groups, _) in selections.items() if 'phishing-active' in groups}
for threat in sorted(parts['phishing-active']):
    exact, suffix, patterns = matchers[threat]
    matchers[threat] = exact.union(hosts), suffix, patterns
    for case, program in programs.items():
        for host in hosts:
            expected = (threat, 'reject', 'blocked', 'real-ip') if case in protected else observed[case, host]
            got = _lookup(program, host)
            require(got == expected, f'{case} {threat} priority for {host}: expected {expected}, got {got}')
    matchers[threat] = exact, suffix, patterns
require(not failures, '\n'.join(failures))
print(f'Service profile checks passed for {len(hosts)} hosts, {len(programs)} profiles, '
      f'{len(device_hits)} archived device hits and {len(protected)} threat overrides')
print(f'Each phishing shard left all {len(programs) - len(protected)} disabled or expired profiles unchanged.')
