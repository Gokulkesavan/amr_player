const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

function loadFunction(name, signature, endMarker, globals = {}) {
  const start = html.indexOf(signature);
  const end = html.indexOf(endMarker, start);
  assert.notEqual(start, -1, signature + ' must exist in index.html');
  assert.notEqual(end, -1, 'end marker for ' + name + ' must exist');
  const context = vm.createContext(globals);
  vm.runInContext(html.slice(start, end) + '\nthis.__loaded = ' + name + ';', context);
  return context.__loaded;
}

const analyzeRtpStreams = loadFunction(
  'analyzeRtpStreams',
  'function rtpPacketFingerprint(packet){',
  '\n/* =====================================================================\n   STREAM CLASSIFICATION'
);

const canonicalIpAddress = loadFunction(
  'canonicalIpAddress',
  'function canonicalIpAddress(value){',
  'function correlateRTPToSDP'
);

const correlateRTPToSDP = loadFunction(
  'correlateRTPToSDP',
  'function correlateRTPToSDP(streams, sdpMedia){',
  '\n/* =====================================================================\n   AMR MODE DETECTION',
  { canonicalIpAddress }
);

const classifyStream = loadFunction(
  'classifyStream',
  'function classifyStream(g){',
  '\n/* =====================================================================\n   FRAME-TYPE STATISTICS',
  { detectAMRMode: () => ({ accepted: true, confidence: 90, isWB: true, octetAlign: true, evidence: ['synthetic AMR-WB payload evidence'] }), parseAMROctetAligned: () => ({ ok: true, frames: [{ ft: 0 }] }) }
);

function rtpPacket(seq, ts, pt = 96, overrides = {}) {
  return Object.assign({
    ts,
    src: '192.0.2.10',
    dst: '198.51.100.20',
    srcPort: 30000,
    dstPort: 40000,
    rtp: { seq, ssrc: 0x12345678, pt, ts: seq, payload: new Uint8Array([0x00, 0x00]) }
  }, overrides);
}

function oneStream(seqs, pt = 96) {
  return analyzeRtpStreams(seqs.map((seq, i) => rtpPacket(seq, i, pt)))[0];
}

function sdp(callId, ts, codecName = 'AMR', addr = '198.51.100.20', port = 40000, pt = 96) {
  return {
    callId, addr, port,
    sip: { callId, ts },
    codecs: [{
      pt, name: codecName, rate: (codecName === 'EVS' || codecName === 'AMR-WB') ? 16000 : 8000,
      fmtp: '', isAMR: /^AMR/i.test(codecName), isWB: /AMR-WB/i.test(codecName),
      isDTMF: /telephone-event/i.test(codecName), octetAlign: true
    }]
  };
}

function streamForSdp() {
  return {
    key: 'test', ssrc: 0x12345678,
    src: '192.0.2.10', dst: '198.51.100.20',
    sport: 30000, dport: 40000, pt: 96, firstTs: 20, lastTs: 25,
    packets: [{ rtp: { ts: 0, payload: new Uint8Array([0x00, 0x00]) } }]
  };
}

test('compact Call-ID header is retained for SDP dialog correlation', () => {
  const parseSipMessageText = loadFunction(
    'parseSipMessageText',
    'function parseSipMessageText(text, kind){',
    '\n/* SIP over UDP:'
  );
  const msg = parseSipMessageText(
    'INVITE sip:user@example.test SIP/2.0\r\n i: compact-call-id\r\nCSeq: 1 INVITE\r\n\r\n',
    'request'
  );
  assert.equal(msg.callId, 'compact-call-id');
});

test('sequence rollover is extended without false loss', () => {
  const g = oneStream([65534, 65535, 0, 1]);
  assert.equal(g.expected, 4);
  assert.equal(g.uniqueCount, 4);
  assert.equal(g.lost, 0);
  assert.equal(g.duplicates, 0);
});

test('duplicate packets do not hide a missing sequence number', () => {
  const g = oneStream([100, 101, 101, 103]);
  assert.equal(g.count, 4);
  assert.equal(g.uniqueCount, 3);
  assert.equal(g.duplicates, 1);
  assert.equal(g.expected, 4);
  assert.equal(g.lost, 1);
});

test('out-of-order packets are counted but are not reported as loss', () => {
  const g = oneStream([100, 102, 101, 103]);
  assert.equal(g.uniqueCount, 4);
  assert.equal(g.outOfOrder, 1);
  assert.equal(g.lost, 0);
});

test('same SSRC and transport flow retain separate payload-type streams', () => {
  const packets = [rtpPacket(10, 0, 96), rtpPacket(11, 1, 101)];
  const groups = analyzeRtpStreams(packets);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].flowKey, groups[1].flowKey);
  assert.notEqual(groups[0].key, groups[1].key);
});

test('matching RTP evidence across SBC endpoints is one logical stream', () => {
  const first = [100, 101, 102].map((seq, i) => rtpPacket(seq, i));
  const mirrored = [100, 101, 102].map((seq, i) => rtpPacket(seq, i, 96, {
    src: '203.0.113.10', dst: '203.0.113.20',
    srcPort: 51000, dstPort: 52000
  }));
  const groups = analyzeRtpStreams(first.concat(mirrored));
  assert.equal(groups.length, 1);
  assert.equal(groups[0].transportLegs.length, 2);
  assert.equal(groups[0].count, 3);
  assert.equal(groups[0].capturedCount, 6);
  assert.equal(groups[0].transportCopies, 3);
  assert.equal(groups[0].lost, 0);
});

test('SSRC reuse without matching RTP packet evidence remains separate', () => {
  const first = [100, 101, 102].map((seq, i) => rtpPacket(seq, i));
  const unrelated = [500, 501, 502].map((seq, i) => rtpPacket(seq, i, 96, {
    src: '203.0.113.10', dst: '203.0.113.20',
    srcPort: 51000, dstPort: 52000
  }));
  assert.equal(analyzeRtpStreams(first.concat(unrelated)).length, 2);
});

test('mirrored correlation does not erase retransmissions within a transport leg', () => {
  const first = [100, 101, 101, 102].map((seq, i) => rtpPacket(seq, i));
  const mirrored = [100, 101, 102].map((seq, i) => rtpPacket(seq, i, 96, {
    src: '203.0.113.10', dst: '203.0.113.20',
    srcPort: 51000, dstPort: 52000
  }));
  const g = analyzeRtpStreams(first.concat(mirrored))[0];
  assert.equal(g.count, 4);
  assert.equal(g.capturedCount, 7);
  assert.equal(g.transportCopies, 3);
  assert.equal(g.duplicates, 1);
  assert.equal(g.lost, 0);
});

test('same SSRC on different payload types remains separate', () => {
  const a = [rtpPacket(10, 0, 96)];
  const b = [rtpPacket(10, 0, 101, {
    src: '203.0.113.10', dst: '203.0.113.20',
    srcPort: 51000, dstPort: 52000
  })];
  assert.equal(analyzeRtpStreams(a.concat(b)).length, 2);
});

test('time bounds use sorted capture timestamps, not input array order', () => {
  const g = analyzeRtpStreams([rtpPacket(101, 2), rtpPacket(100, 1)])[0];
  assert.equal(g.firstTs, 1);
  assert.equal(g.lastTs, 2);
  assert.equal(g.arrivalSpan, 1);
});

test('unique exact endpoint, port, PT and dialog correlation is confirmed', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 10)]);
  assert.equal(g.sdpMatchConfirmed, true);
  assert.equal(g.sdpMatchStatus, 'confirmed');
  assert.equal(g.sdpMatch.codec.name, 'AMR');
});

test('latest preceding SDP in the same dialog is selected', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [
    sdp('call-a', 5, 'EVS'),
    sdp('call-a', 15, 'AMR-WB')
  ]);
  assert.equal(g.sdpMatchConfirmed, true);
  assert.equal(g.sdpMatch.codec.name, 'AMR-WB');
});

test('same exact media tuple advertised by different active dialogs is ambiguous', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [
    sdp('call-a', 10, 'AMR'),
    sdp('call-b', 11, 'EVS')
  ]);
  assert.equal(g.sdpMatch, null);
  assert.equal(g.sdpMatchConfirmed, false);
  assert.equal(g.sdpMatchStatus, 'ambiguous');
});

test('a later dialog reusing the tuple does not invalidate an earlier active SDP', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [
    sdp('call-a', 10, 'AMR'),
    sdp('call-b', 30, 'EVS')
  ]);
  assert.equal(g.sdpMatchConfirmed, true);
  assert.equal(g.sdpMatch.callId, 'call-a');
  assert.equal(g.sdpMatch.codec.name, 'AMR');
});

test('same-dialog PT remapping during the stream falls back to payload analysis', () => {
  const g = streamForSdp();
  g.lastTs = 40;
  correlateRTPToSDP([g], [
    sdp('call-a', 10, 'AMR'),
    sdp('call-a', 30, 'EVS')
  ]);
  assert.equal(g.sdpMatch, null);
  assert.equal(g.sdpMatchConfirmed, false);
  assert.equal(g.sdpMatchStatus, 'renegotiated-during-stream');
});

test('SDP first observed after RTP stream start is not used retroactively', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 30, 'AMR')]);
  assert.equal(g.sdpMatch, null);
  assert.equal(g.sdpMatchStatus, 'not-active-at-first-packet');
});

test('port/PT-only candidate is retained as weak evidence, not confirmed', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 10, 'EVS', '203.0.113.9', 40000)]);
  assert.equal(g.sdpMatch, null);
  assert.equal(g.sdpMatchConfirmed, false);
  assert.equal(g.sdpMatchStatus, 'weak');
  assert.equal(g.sdpCandidates[0].why, 'port+pt (no addr match)');
});

test('PT-only candidate is retained as weak evidence, not confirmed', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 10, 'EVS', '203.0.113.9', 50000)]);
  assert.equal(g.sdpMatch, null);
  assert.equal(g.sdpMatchStatus, 'weak');
  assert.equal(g.sdpCandidates[0].why, 'pt only');
});

test('unconfirmed SDP evidence cannot suppress payload-based classification', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 10, 'EVS', '203.0.113.9', 40000)]);
  const cls = classifyStream(g);
  assert.equal(cls.source, 'inferred');
  assert.equal(cls.codec, 'AMR-WB');
  assert.equal(cls.isAMR, true);
});

test('confirmed non-AMR SDP remains authoritative over AMR-shaped payloads', () => {
  const g = streamForSdp();
  correlateRTPToSDP([g], [sdp('call-a', 10, 'EVS')]);
  const cls = classifyStream(g);
  assert.equal(cls.source, 'SDP');
  assert.equal(cls.codec, 'EVS');
  assert.equal(cls.isAMR, false);
});
