const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'latin1');
function extract(startMarker, endMarker) {
  const start = html.indexOf(startMarker);
  const end = html.indexOf(endMarker, start);
  assert.notEqual(start, -1, 'missing start marker: ' + startMarker);
  assert.notEqual(end, -1, 'missing end marker: ' + endMarker);
  return html.slice(start, end);
}

const core = extract('const AMR_NB_BITS =', '/* =====================================================================\n   AMR FILE WRITER');
const writer = extract('function ByteBuf(initial){', '/* =====================================================================\n   RTP STREAM GROUPING');
const duration = extract('const MAX_DECODED_AUDIO_SECONDS =', '\nasync function decodeAmrToPCM(bytes){');
const mixer = extract('  const MAX_MIX_STREAMS =', '\n  function refreshSelection(){');

const context = vm.createContext({});
vm.runInContext([
  core,
  writer,
  duration,
  mixer,
  '\nthis.api = { AMR_NB_BITS, buildAMRFile, parseAMROctetAligned, ' +
    'MAX_DECODED_AUDIO_SECONDS, AMR_FRAMES_PER_SECOND, MAX_DECODED_AMR_FRAMES, ' +
    'countAmrFramesForDecode, MAX_MIX_STREAMS, MAX_MIX_DECODED_PCM_BYTES, ' +
    'MAX_MIX_TIMELINE_SECONDS, validateMixBounds };'
].join('\n'), context);
const api = context.api;

function makeAmrNbPayload() {
  const payload = new Uint8Array(14);
  payload[0] = 0xF0;
  payload[1] = 0x04;
  return payload;
}
function packet(payload, seq, ts) {
  return { extSeq: seq, rtp: { seq, ts: ts >>> 0, pt: 96, payload } };
}

test('AMR reconstruction keeps 30-second per-gap and two-hour cumulative limits', () => {
  const payload = makeAmrNbPayload();
  const samplesPerFrame = 160;
  const oneGapMissing = 1501;
  const packets = Array.from({ length: 242 }, (_, i) =>
    packet(payload, i + 1, i * oneGapMissing * samplesPerFrame));
  const built = api.buildAMRFile(packets, false, true, samplesPerFrame);

  assert.equal(built.stats.gapFillLimitFrames, 1500);
  assert.equal(built.stats.gapFillTotalLimitFrames, 360000);
  assert.equal(built.stats.gapFillFramesInserted, 360000);
  assert.equal(built.stats.gapFillFramesOmitted, 1741);
  assert.equal(built.stats.gapFillCapped, 241);
  assert.equal(built.bytes.length, 6 + 242 * 13 + 360000);
});

test('one RTP gap is independently capped at 30 seconds', () => {
  const payload = makeAmrNbPayload();
  const missingFrames = 2000;
  const built = api.buildAMRFile([
    packet(payload, 1, 0),
    packet(payload, 2, (missingFrames + 1) * 160)
  ], false, true, 160);
  assert.equal(built.stats.gapFillFramesInserted, 1500);
  assert.equal(built.stats.gapFillFramesOmitted, 500);
  assert.equal(built.stats.gapFillTotalLimitFrames, 360000);
});

test('decoder preflight allows up to five minutes and rejects longer AMR files', () => {
  const makeFile = count => {
    const bytes = new Uint8Array(6 + count * 4);
    bytes.set([0x23, 0x21, 0x41, 0x4D, 0x52, 0x0A]);
    for (let i = 0; i < count; i++) bytes[6 + i * 4] = 0;
    return bytes;
  };
  assert.equal(api.MAX_DECODED_AUDIO_SECONDS, 300);
  assert.equal(api.AMR_FRAMES_PER_SECOND, 50);
  assert.equal(api.MAX_DECODED_AMR_FRAMES, 15000);
  assert.equal(api.countAmrFramesForDecode(makeFile(15000), 6, [4], 15000), 15000);
  assert.throws(
    () => api.countAmrFramesForDecode(makeFile(15001), 6, [4], 15000),
    /limited to 5 minutes/
  );
});

test('mixer accepts a bounded aligned pair and calculates the PCM timeline', () => {
  const streams = [
    { g: { firstTs: 10 }, pcm: new Float32Array(80000) },
    { g: { firstTs: 10.5 }, pcm: new Float32Array(80000) }
  ];
  const result = api.validateMixBounds(streams, 8000);
  assert.equal(result.total, 84000);
  assert.equal(result.decodedBytes, 640000);
  assert.equal(streams[0].off, 0);
  assert.equal(streams[1].off, 4000);
});

test('mixer rejects timelines longer than five minutes before output allocation', () => {
  const streams = [
    { g: { firstTs: 0 }, pcm: new Float32Array(8000) },
    { g: { firstTs: 300 }, pcm: new Float32Array(8000) }
  ];
  assert.throws(() => api.validateMixBounds(streams, 8000), /5-minute combined timeline/);
});

test('mixer enforces the aggregate decoded-PCM memory budget', () => {
  const streams = [
    { g: { firstTs: 0 }, pcm: { length: 1, byteLength: 48 * 1024 * 1024 } },
    { g: { firstTs: 0 }, pcm: { length: 1, byteLength: 1 } }
  ];
  assert.throws(() => api.validateMixBounds(streams, 8000), /48 MB decoded-PCM budget/);
});

test('mixer rejects more than eight streams', () => {
  const streams = Array.from({ length: 9 }, () =>
    ({ g: { firstTs: 0 }, pcm: new Float32Array(1) }));
  assert.throws(() => api.validateMixBounds(streams, 8000), /2 to 8 selected streams/);
});
