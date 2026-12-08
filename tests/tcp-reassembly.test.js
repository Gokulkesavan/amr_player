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

const tcpSource = extract('const MAX_TCP_STREAM_BYTES =', '/* =====================================================================\n   SIP / SDP');
const timestampSource = extract('function findPacketTs(stream, byteOffset){', '\nfunction parseSipMessageText');
const context = vm.createContext({});
vm.runInContext(tcpSource + '\n' + timestampSource +
  '\nthis.api = { reassembleTcpStreams, findPacketTs, MAX_TCP_STREAM_BYTES, MAX_TCP_REASSEMBLY_BYTES };', context);
const api = context.api;

const src = '192.0.2.10', dst = '198.51.100.20';
function segment(seq, flags, payload, ts) {
  return {
    no: Math.round(ts * 10) + 1, ts, src, dst, srcPort: 5060, dstPort: 5061,
    tcp: { seq: seq >>> 0, flags, payload: Buffer.from(payload || '', 'ascii') }
  };
}
function bytes(stream) { return Buffer.from(stream.bytes).toString('ascii'); }

test('reused TCP 4-tuple is split into separate SYN generations', () => {
  const first = 'INVITE sip:a@example.test SIP/2.0\r\n';
  const second = 'BYE sip:b@example.test SIP/2.0\r\n';
  const streams = api.reassembleTcpStreams([
    segment(1000, 0x02, '', 0),
    segment(1001, 0x18, first, 0.1),
    segment(1001 + first.length, 0x11, '', 0.2),
    segment(9000, 0x02, '', 5),
    segment(9001, 0x18, second, 5.1)
  ]);
  assert.equal(streams.length, 2);
  assert.equal(bytes(streams[0]), first);
  assert.equal(bytes(streams[1]), second);
  assert.equal(streams[0].baseOffset, 0);
  assert.equal(streams[1].baseOffset, 0);
});

test('retransmitted SYN with the same initial sequence number stays in one generation', () => {
  const streams = api.reassembleTcpStreams([
    segment(2000, 0x02, '', 0),
    segment(2000, 0x02, '', 0.01),
    segment(2001, 0x18, 'SIP/2.0 200 OK\r\n', 0.02)
  ]);
  assert.equal(streams.length, 1);
  assert.equal(bytes(streams[0]), 'SIP/2.0 200 OK\r\n');
});

test('sparse TCP sequence ranges are separate contiguous runs, not zero-filled', () => {
  const farOffset = 0x30000000;
  const streams = api.reassembleTcpStreams([
    segment(3000, 0x02, '', 0),
    segment(3001, 0x18, 'INVITE', 0.1),
    segment(3001 + farOffset, 0x18, 'BYE', 1)
  ]);
  assert.equal(streams.length, 2);
  assert.deepEqual(Array.from(streams, s => s.bytes.length), [6, 3]);
  assert.equal(streams[0].baseOffset, 0);
  assert.equal(streams[1].baseOffset, farOffset);
  assert.equal(bytes(streams[0]), 'INVITE');
  assert.equal(bytes(streams[1]), 'BYE');
  assert.ok(streams.stats.allocatedBytes < 100);
  assert.equal(api.findPacketTs(streams[1], 0), 1);
});

test('conflicting overlapping TCP bytes are discarded rather than mixed', () => {
  const streams = api.reassembleTcpStreams([
    segment(4000, 0x02, '', 0),
    segment(4001, 0x18, 'abcdef', 0.1),
    segment(4004, 0x18, 'ZZ', 0.2)
  ]);
  assert.equal(streams.length, 0);
  assert.equal(streams.stats.conflictingRuns, 1);
});

test('an oversized contiguous TCP run is rejected before buffer allocation', () => {
  const payload = Buffer.alloc(api.MAX_TCP_STREAM_BYTES + 1, 0x41);
  const streams = api.reassembleTcpStreams([
    segment(5000, 0x02, '', 0),
    { no: 2, ts: 0.1, src, dst, srcPort: 5060, dstPort: 5061,
      tcp: { seq: 5001, flags: 0x18, payload } }
  ]);
  assert.equal(streams.length, 0);
  assert.equal(streams.stats.oversizedRuns, 1);
});
