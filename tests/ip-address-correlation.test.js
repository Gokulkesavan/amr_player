const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
function extract(startMarker, endMarker) {
  const start = html.indexOf(startMarker);
  const end = html.indexOf(endMarker, start);
  assert.notEqual(start, -1, 'missing start marker: ' + startMarker);
  assert.notEqual(end, -1, 'missing end marker: ' + endMarker);
  return html.slice(start, end);
}
const source = extract('function canonicalIpAddress(value){', '/* =====================================================================\n   AMR MODE DETECTION');
const context = vm.createContext({});
vm.runInContext(source + '\nthis.api = { canonicalIpAddress, correlateRTPToSDP };', context);
const api = context.api;

test('IPv6 compressed and expanded representations canonicalize identically', () => {
  assert.equal(
    api.canonicalIpAddress('2001:db8::1'),
    api.canonicalIpAddress('2001:0db8:0000:0000:0000:0000:0000:0001')
  );
});
test('IPv6 embedded IPv4 forms canonicalize consistently', () => {
  assert.equal(
    api.canonicalIpAddress('::ffff:192.0.2.1'),
    api.canonicalIpAddress('0:0:0:0:0:ffff:c000:201')
  );
});
test('IPv4 address with SDP multicast suffix compares by address only', () => {
  assert.equal(api.canonicalIpAddress('239.1.2.3/127/2'), '4:239.1.2.3');
  assert.equal(api.canonicalIpAddress('239.1.2.3'), '4:239.1.2.3');
});
test('IPv4 and IPv4-mapped IPv6 remain distinct address families', () => {
  assert.notEqual(
    api.canonicalIpAddress('192.0.2.1'),
    api.canonicalIpAddress('::ffff:192.0.2.1')
  );
});
test('invalid IP address strings do not canonicalize', () => {
  assert.equal(api.canonicalIpAddress('2001:db8::1::2'), null);
  assert.equal(api.canonicalIpAddress('256.1.1.1'), null);
  assert.equal(api.canonicalIpAddress('not-an-ip'), null);
});
test('expanded SDP IPv6 address confirms correlation with compressed packet address', () => {
  const stream = {
    src: '2001:db8::2', dst: '2001:db8::1',
    sport: 30000, dport: 40000, pt: 96,
    firstTs: 20, lastTs: 25
  };
  const media = [{
    addr: '2001:0db8:0000:0000:0000:0000:0000:0001',
    port: 40000,
    callId: 'call-v6',
    sip: { callId: 'call-v6', ts: 10 },
    codecs: [{ pt: 96, name: 'AMR', rate: 8000, fmtp: '', isAMR: true, isWB: false, isDTMF: false }]
  }];
  api.correlateRTPToSDP([stream], media);
  assert.equal(stream.sdpMatchConfirmed, true);
  assert.equal(stream.sdpMatchStatus, 'confirmed');
  assert.equal(stream.sdpMatch.codec.name, 'AMR');
});
