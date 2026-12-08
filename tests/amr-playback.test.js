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
const core = extract('const AMR_NB_BITS =',
  '/* =====================================================================\n   AMR FILE WRITER');
const writer = extract('function ByteBuf(initial){',
  '/* =====================================================================\n   RTP STREAM GROUPING');
const classifier = extract('function getUnsupportedAmrFeatures(codec){',
  '/* =====================================================================\n   FRAME-TYPE STATISTICS');
const context = vm.createContext({});
vm.runInContext(core + '\n' + writer + '\n' + classifier +
  '\nthis.api={AMR_NB_BITS,AMR_WB_BITS,parseAMROctetAligned,' +
  'parseAMRBandwidthEfficient,detectAMRMode,buildAMRFile,classifyStream,' +
  'getUnsupportedAmrFeatures};', context);
const api = context.api;

function bitsOf(value, width) {
  const bits = [];
  for (let i = width - 1; i >= 0; i--) bits.push((value >> i) & 1);
  return bits;
}
function packBits(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  bits.forEach((bit, i) => { if (bit) out[i >> 3] |= 1 << (7 - (i & 7)); });
  return out;
}
function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let off = 0;
  for (const part of parts) { out.set(part, off); off += part.length; }
  return out;
}
function makeFrames(isWB, frameTypes) {
  const table = isWB ? api.AMR_WB_BITS : api.AMR_NB_BITS;
  return frameTypes.map((ft, i) => {
    const nbits = table[ft], speech = new Uint8Array(Math.ceil(nbits / 8));
    for (let bit = 0; bit < nbits; bit++) {
      if (((bit * 7 + i * 11 + 3) % 13) < 6) speech[bit >> 3] |= 1 << (7 - (bit & 7));
    }
    return { ft, q: i % 2, speech, nbits };
  });
}
function makeOA(frames, cmr = 15) {
  const parts = [
    Uint8Array.of(cmr << 4),
    Uint8Array.from(frames.map((f, i) =>
      ((i < frames.length - 1 ? 1 : 0) << 7) | (f.ft << 3) | (f.q << 2)))
  ];
  for (const frame of frames) parts.push(frame.speech);
  return concat(parts);
}
function makeBE(frames, cmr = 15) {
  const bits = bitsOf(cmr, 4);
  frames.forEach((f, i) => bits.push(i < frames.length - 1 ? 1 : 0, ...bitsOf(f.ft, 4), f.q));
  for (const frame of frames) {
    for (let i = 0; i < frame.nbits; i++) bits.push((frame.speech[i >> 3] >> (7 - (i & 7))) & 1);
  }
  return packBits(bits);
}
function storageBytes(frames) {
  const parts = [];
  for (const frame of frames) {
    parts.push(Uint8Array.of((frame.ft << 3) | (frame.q << 2)));
    if (frame.speech.length) parts.push(frame.speech);
  }
  return concat(parts);
}
function packet(payload, seq, ts, pt = 96) {
  return { extSeq: seq, rtp: { seq, ts: ts >>> 0, pt, payload } };
}

for (const isWB of [false, true]) {
  for (const octetAlign of [true, false]) {
    for (const frameCount of [1, 2, 3]) {
      test(
        (isWB ? 'AMR-WB' : 'AMR-NB') + ' ' +
        (octetAlign ? 'octet-aligned' : 'bandwidth-efficient') +
        ' parses ' + frameCount + ' frame(s) and round-trips storage',
        () => {
          const types = frameCount === 1 ? [0] :
            frameCount === 2 ? (isWB ? [0, 9] : [0, 8]) :
            (isWB ? [0, 9, 14] : [0, 8, 15]);
          const frames = makeFrames(isWB, types);
          const payload = octetAlign ? makeOA(frames) : makeBE(frames);
          const parsed = octetAlign
            ? api.parseAMROctetAligned(payload, isWB)
            : api.parseAMRBandwidthEfficient(payload, isWB);
          assert.equal(parsed.ok, true);
          assert.equal(parsed.frames.length, frameCount);
          assert.deepEqual(Array.from(parsed.frames, f => f.ft), types);
          assert.deepEqual(Array.from(parsed.frames, f => f.q), frames.map(f => f.q));
          parsed.frames.forEach((frame, i) => {
            assert.equal(frame.f, i < frameCount - 1 ? 1 : 0);
            assert.deepEqual(Array.from(frame.speech), Array.from(frames[i].speech));
          });
          const built = api.buildAMRFile([packet(payload, 1, 0)], isWB, octetAlign, isWB ? 320 : 160);
          const magicLength = isWB ? 9 : 6;
          assert.equal(built.stats.framesEmitted, frameCount);
          assert.deepEqual(Array.from(built.bytes.subarray(magicLength)), Array.from(storageBytes(frames)));
          let offset = magicLength;
          for (const frame of frames) {
            assert.equal(built.bytes[offset] & 0x80, 0, 'storage format reserved MSB must be zero');
            assert.equal(built.bytes[offset], (frame.ft << 3) | (frame.q << 2));
            offset += 1 + frame.speech.length;
          }
        }
      );
    }
  }
}

test('octet-aligned parser rejects reserved FT, extra bytes and non-zero frame padding', () => {
  const valid = makeOA(makeFrames(false, [0]));
  const reserved = valid.slice();
  reserved[1] = (reserved[1] & 0x87) | (9 << 3);
  assert.equal(api.parseAMROctetAligned(reserved, false).ok, false);
  assert.equal(api.parseAMROctetAligned(concat([valid, Uint8Array.of(0)]), false).ok, false);
  const badPad = valid.slice(); badPad[badPad.length - 1] |= 1;
  assert.equal(api.parseAMROctetAligned(badPad, false).ok, false);
});

test('bandwidth-efficient parser rejects reserved FT, excess bytes and non-zero padding', () => {
  const valid = makeBE(makeFrames(false, [0]));
  assert.equal(api.parseAMRBandwidthEfficient(concat([valid, Uint8Array.of(0)]), false).ok, false);
  const badPad = valid.slice(); badPad[badPad.length - 1] |= 1;
  assert.equal(api.parseAMRBandwidthEfficient(badPad, false).ok, false);
  const invalidFt = packBits([...bitsOf(15, 4), 0, ...bitsOf(9, 4), 1]);
  assert.equal(api.parseAMRBandwidthEfficient(invalidFt, false).ok, false);
});

test('AMR-NB ptime=40 multi-frame stream passes heuristic detection', () => {
  const payload = makeBE(makeFrames(false, [0, 1]));
  const stream = Array.from({length:10}, (_,i) => packet(payload, i+1, i*320));
  const result = api.detectAMRMode(stream);
  assert.equal(result.accepted, true);
  assert.equal(result.isWB, false);
  assert.equal(result.octetAlign, false);
});

test('AMR-WB stream passes heuristic detection', () => {
  const payload = makeOA(makeFrames(true, [0]));
  const stream = Array.from({length:10}, (_,i) => packet(payload, i+1, i*320));
  const result = api.detectAMRMode(stream);
  assert.equal(result.accepted, true);
  assert.equal(result.isWB, true);
  assert.equal(result.octetAlign, true);
});

test('static payload type without SDP cannot be promoted to AMR', () => {
  const payload = makeOA(makeFrames(false, [0]));
  const stream = {
    pt:0, sdpMatchConfirmed:false, sdpMatch:null,
    packets:Array.from({length:6},(_,i)=>packet(payload,i+1,i*160,0))
  };
  const result = api.classifyStream(stream);
  assert.equal(result.isAMR, false);
  assert.match(result.evidence.join(' '), /outside the dynamic RTP\/AVP range/i);
});

test('random dynamic-PT payloads fail strict AMR stream agreement at 20 and 160 bytes', () => {
  let seed = 0x12345678;
  const randomByte = () => { seed = (1664525 * seed + 1013904223) >>> 0; return seed >>> 24; };
  for (const payloadLength of [20, 160]) {
    for (let run=0; run<40; run++) {
      const stream = Array.from({length:12},(_,i)=>
        packet(Uint8Array.from({length:payloadLength},randomByte),i+1,i*160));
      assert.equal(api.detectAMRMode(stream).accepted,false,
        payloadLength+'-byte random stream '+run);
    }
  }
});

test('one- and two-packet no-SDP samples do not pass heuristic probation', () => {
  const payload = makeOA(makeFrames(false,[0]));
  for (const packetCount of [1,2]) {
    const stream = Array.from({length:packetCount},(_,i)=>packet(payload,i+1,i*160));
    assert.equal(api.detectAMRMode(stream).accepted,false);
  }
});

test('unsupported SDP payload options are identified for playback gating', () => {
  const crc = api.getUnsupportedAmrFeatures({
    isAMR:true,ch:1,crc:true,robustSorting:false,interleaving:null
  });
  assert.deepEqual(Array.from(crc),['frame CRC']);
  const stereo = api.getUnsupportedAmrFeatures({
    isAMR:true,ch:2,crc:false,robustSorting:false,interleaving:null
  });
  assert.deepEqual(Array.from(stereo),['multi-channel AMR']);
});

test('RTP timestamp wraparound remains a small forward delta', () => {
  const payload = makeOA(makeFrames(false,[0]));
  const built = api.buildAMRFile([
    packet(payload,1,0xFFFFFFF0),packet(payload,2,0x90)
  ],false,true,160);
  assert.equal(built.stats.timestampDiscontinuities,0);
  assert.equal(built.stats.gapFillFramesInserted,0);
});

test('backward RTP timestamp jump does not synthesize audio', () => {
  const payload = makeOA(makeFrames(false,[0]));
  const built = api.buildAMRFile([
    packet(payload,1,1000),packet(payload,2,840)
  ],false,true,160);
  assert.equal(built.stats.timestampDiscontinuities,1);
  assert.equal(built.stats.gapFillFramesInserted,0);
  assert.equal(built.stats.framesEmitted,2);
});

test('forward timestamp gap fill is capped at 30 seconds per gap and 2 hours cumulatively', () => {
  const payload = makeOA(makeFrames(false,[0]));
  const fiveHoursAt8k = 5*60*60*8000;
  const built = api.buildAMRFile([
    packet(payload,1,0),packet(payload,2,fiveHoursAt8k),
    packet(payload,3,fiveHoursAt8k+160)
  ],false,true,160);
  assert.equal(built.stats.gapFillFramesInserted,1500);
  assert.equal(built.stats.gapFillCapped,1);
  assert.ok(built.stats.gapFillFramesOmitted>800000);
  assert.ok(built.stats.framesEmitted<1600);
});

test('multi-frame packet timestamp advance does not generate a false gap', () => {
  const payload = makeOA(makeFrames(false,[0,1]));
  const built = api.buildAMRFile([
    packet(payload,1,0),packet(payload,2,320)
  ],false,true,160);
  assert.equal(built.stats.gapFillFramesInserted,0);
  assert.equal(built.stats.framesEmitted,4);
});
