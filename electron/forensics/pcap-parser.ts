import { randomUUID } from 'node:crypto';
import {
  FORENSIC_LIMITS,
  type NetworkCaptureRecord,
  type NetworkSessionRecord,
  type ParsingStatus,
} from '@shared/contracts/forensics';
import { redactSecretsText } from '../security/redaction';

const LINKTYPE_LABELS: Readonly<Record<number, string>> = {
  1: 'Ethernet (EN10MB)',
  101: 'Raw IPv4/IPv6',
  113: 'Linux Cooked SLL',
  276: 'Linux Cooked SLL2',
};

interface DecodedPacket {
  timestampIso: string | null;
  byteLen: number;
  protocol: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  tcpFlags: string[];
  dnsQuery?: string;
  dnsAnswers?: string[];
  httpSummary?: string;
  tlsSni?: string;
  tlsVersion?: string;
  observations: string[];
}

export interface ParsedPcapResult {
  capture: NetworkCaptureRecord;
  sessions: NetworkSessionRecord[];
}

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]!}.${buf[offset + 1]!}.${buf[offset + 2]!}.${buf[offset + 3]!}`;
}

function formatIpv6(buf: Buffer, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 8; i++) {
    parts.push(buf.readUInt16BE(offset + i * 2).toString(16));
  }
  return parts.join(':');
}

function readU32(buf: Buffer, offset: number, le: boolean): number {
  return le ? buf.readUInt32LE(offset) : buf.readUInt32BE(offset);
}

function readU16(buf: Buffer, offset: number, le: boolean): number {
  return le ? buf.readUInt16LE(offset) : buf.readUInt16BE(offset);
}

function formatEpochIso(sec: number, subsec: number, nano: boolean): string | null {
  if (!Number.isFinite(sec) || sec <= 0 || sec > 4_102_444_800) return null;
  const ms = sec * 1000 + Math.floor(nano ? subsec / 1_000_000 : subsec / 1000);
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function decodeDnsName(msg: Buffer, start: number): { name: string; nextOffset: number } | null {
  const labels: string[] = [];
  let offset = start;
  let nextOffset = -1;
  let jumps = 0;

  while (offset < msg.length && jumps < 16) {
    const len = msg[offset]!;
    if (len === 0) {
      if (nextOffset === -1) nextOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= msg.length) return null;
      if (nextOffset === -1) nextOffset = offset + 2;
      const ptr = ((len & 0x3f) << 8) | msg[offset + 1]!;
      if (ptr >= msg.length) return null;
      offset = ptr;
      jumps++;
      continue;
    }
    if (len > 63 || offset + 1 + len > msg.length) return null;
    labels.push(msg.subarray(offset + 1, offset + 1 + len).toString('ascii'));
    offset += 1 + len;
  }

  if (labels.length === 0) return null;
  return { name: labels.join('.').slice(0, 253), nextOffset: nextOffset === -1 ? offset : nextOffset };
}

function parseDnsPayload(payload: Buffer): { query?: string; answers: string[]; observations: string[] } {
  const answers: string[] = [];
  const observations: string[] = [];
  if (payload.length < 12) return { answers, observations };
  const qdCount = payload.readUInt16BE(4);
  const anCount = payload.readUInt16BE(6);
  const flags = payload.readUInt16BE(2);
  const isResponse = (flags & 0x8000) !== 0;
  let offset = 12;
  let query: string | undefined;

  if (qdCount > 0 && qdCount <= 8) {
    const nameRes = decodeDnsName(payload, offset);
    if (nameRes && nameRes.nextOffset + 4 <= payload.length) {
      query = nameRes.name;
      const qtype = payload.readUInt16BE(nameRes.nextOffset);
      if (qtype === 16 || qtype === 255) {
        observations.push(`DNS ${qtype === 16 ? 'TXT' : 'ANY'} query observed for ${query}`);
      }
      if (query.length >= 48) {
        observations.push(`Unusually long DNS query label (${query.length} chars) — review for encoded data.`);
      }
      offset = nameRes.nextOffset + 4;
    }
  }

  if (isResponse && anCount > 0 && anCount <= 16) {
    for (let i = 0; i < anCount && offset + 12 <= payload.length; i++) {
      const nameRes = decodeDnsName(payload, offset);
      if (!nameRes || nameRes.nextOffset + 10 > payload.length) break;
      const rtype = payload.readUInt16BE(nameRes.nextOffset);
      const rdlen = payload.readUInt16BE(nameRes.nextOffset + 8);
      const rdataStart = nameRes.nextOffset + 10;
      if (rdataStart + rdlen > payload.length) break;
      if (rtype === 1 && rdlen === 4) {
        answers.push(formatIpv4(payload, rdataStart));
      } else if (rtype === 28 && rdlen === 16) {
        answers.push(formatIpv6(payload, rdataStart));
      }
      offset = rdataStart + rdlen;
    }
  }

  return { query, answers, observations };
}

function parseHttpMetadata(payload: Buffer): { summary?: string; observations: string[] } {
  const observations: string[] = [];
  if (payload.length < 8) return { observations };
  const text = payload.subarray(0, Math.min(payload.length, 1024)).toString('ascii');
  const reqMatch = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S{1,200})\s+HTTP\/(1\.[01])/.exec(text);
  if (reqMatch) {
    const hostMatch = /\r?\nHost:\s*([^\r\n]{1,120})/i.exec(text);
    const host = hostMatch?.[1]?.trim() ?? '';
    if (/\r?\nAuthorization:\s*Basic\b/i.test(text)) {
      observations.push('Cleartext HTTP Basic Authorization header observed (credentials redacted).');
    }
    if (/(\.\.%2f|\.\.\/|union\+select|select%20)/i.test(reqMatch[2]!)) {
      observations.push('HTTP request URI contains traversal or SQL keyword pattern.');
    }
    return {
      summary: redactSecretsText(`${reqMatch[1]} ${host}${reqMatch[2]}`.slice(0, 220)),
      observations,
    };
  }
  const resMatch = /^HTTP\/(1\.[01])\s+(\d{3})\s+([^\r\n]{0,60})/.exec(text);
  if (resMatch) {
    return {
      summary: `HTTP/${resMatch[1]} ${resMatch[2]} ${resMatch[3] ?? ''}`.trim().slice(0, 120),
      observations,
    };
  }
  return { observations };
}

function parseTlsClientHello(payload: Buffer): { sni?: string; version?: string } {
  if (payload.length < 44) return {};
  if (payload[0] !== 0x16 || payload[5] !== 0x01) return {};
  const major = payload[9]!;
  const minor = payload[10]!;
  const version =
    major === 3
      ? minor === 1
        ? 'TLS 1.0'
        : minor === 2
          ? 'TLS 1.1'
          : minor === 3
            ? 'TLS 1.2'
            : minor === 4
              ? 'TLS 1.3'
              : `TLS 3.${minor}`
      : `SSL ${major}.${minor}`;

  let offset = 43;
  if (offset + 1 > payload.length) return { version };
  const sessionIdLen = payload[offset]!;
  offset += 1 + sessionIdLen;
  if (offset + 2 > payload.length) return { version };
  const cipherSuitesLen = payload.readUInt16BE(offset);
  offset += 2 + cipherSuitesLen;
  if (offset + 1 > payload.length) return { version };
  const compLen = payload[offset]!;
  offset += 1 + compLen;
  if (offset + 2 > payload.length) return { version };
  const extTotalLen = payload.readUInt16BE(offset);
  offset += 2;
  const extEnd = Math.min(payload.length, offset + extTotalLen);

  while (offset + 4 <= extEnd) {
    const extType = payload.readUInt16BE(offset);
    const extLen = payload.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + extLen > extEnd) break;
    if (extType === 0 && extLen >= 5) {
      const nameType = payload[offset + 2];
      const nameLen = payload.readUInt16BE(offset + 3);
      if (nameType === 0 && offset + 5 + nameLen <= extEnd) {
        const sni = payload.subarray(offset + 5, offset + 5 + nameLen).toString('ascii').slice(0, 253);
        return { version, sni };
      }
    }
    offset += extLen;
  }
  return { version };
}

function decodeIpPacket(
  frame: Buffer,
  linkType: number,
  timestampIso: string | null,
  originalByteLen: number,
): DecodedPacket | null {
  let l3Offset = 0;
  let etherType = 0x0800;

  if (linkType === 1) {
    if (frame.length < 14) return null;
    etherType = frame.readUInt16BE(12);
    l3Offset = 14;
    if (etherType === 0x8100 && frame.length >= 18) {
      etherType = frame.readUInt16BE(16);
      l3Offset = 18;
    }
  } else if (linkType === 113) {
    if (frame.length < 16) return null;
    etherType = frame.readUInt16BE(14);
    l3Offset = 16;
  } else if (linkType === 101) {
    if (frame.length < 1) return null;
    const ver = (frame[0]! >> 4) & 0x0f;
    etherType = ver === 6 ? 0x86dd : 0x0800;
    l3Offset = 0;
  } else {
    return null;
  }

  let srcIp = '';
  let dstIp = '';
  let ipProto = 0;
  let l4Offset = 0;

  if (etherType === 0x0800) {
    if (l3Offset + 20 > frame.length) return null;
    const ihl = (frame[l3Offset]! & 0x0f) * 4;
    if (ihl < 20 || l3Offset + ihl > frame.length) return null;
    ipProto = frame[l3Offset + 9]!;
    srcIp = formatIpv4(frame, l3Offset + 12);
    dstIp = formatIpv4(frame, l3Offset + 16);
    l4Offset = l3Offset + ihl;
  } else if (etherType === 0x86dd) {
    if (l3Offset + 40 > frame.length) return null;
    ipProto = frame[l3Offset + 6]!;
    srcIp = formatIpv6(frame, l3Offset + 8);
    dstIp = formatIpv6(frame, l3Offset + 24);
    l4Offset = l3Offset + 40;
  } else if (etherType === 0x0806) {
    return {
      timestampIso,
      byteLen: originalByteLen,
      protocol: 'ARP',
      srcIp: 'layer2',
      dstIp: 'layer2',
      srcPort: null,
      dstPort: null,
      tcpFlags: [],
      observations: [],
    };
  } else {
    return null;
  }

  const tcpFlags: string[] = [];
  const observations: string[] = [];
  let srcPort: number | null = null;
  let dstPort: number | null = null;
  let protocol = `IP-${ipProto}`;
  let payload = Buffer.alloc(0);

  if (ipProto === 6 && l4Offset + 20 <= frame.length) {
    protocol = 'TCP';
    srcPort = frame.readUInt16BE(l4Offset);
    dstPort = frame.readUInt16BE(l4Offset + 2);
    const dataOffset = ((frame[l4Offset + 12]! >> 4) & 0x0f) * 4;
    const flagByte = frame[l4Offset + 13]!;
    if (flagByte & 0x02) tcpFlags.push('SYN');
    if (flagByte & 0x10) tcpFlags.push('ACK');
    if (flagByte & 0x01) tcpFlags.push('FIN');
    if (flagByte & 0x04) tcpFlags.push('RST');
    if (flagByte & 0x08) tcpFlags.push('PSH');
    if (dataOffset >= 20 && l4Offset + dataOffset <= frame.length) {
      payload = Buffer.from(frame.subarray(l4Offset + dataOffset));
    }
  } else if (ipProto === 17 && l4Offset + 8 <= frame.length) {
    protocol = 'UDP';
    srcPort = frame.readUInt16BE(l4Offset);
    dstPort = frame.readUInt16BE(l4Offset + 2);
    payload = Buffer.from(frame.subarray(l4Offset + 8));
  } else if (ipProto === 1 || ipProto === 58) {
    protocol = ipProto === 1 ? 'ICMP' : 'ICMPv6';
  }

  let dnsQuery: string | undefined;
  let dnsAnswers: string[] | undefined;
  let httpSummary: string | undefined;
  let tlsSni: string | undefined;
  let tlsVersion: string | undefined;

  if (protocol === 'UDP' && (srcPort === 53 || dstPort === 53)) {
    protocol = 'DNS';
    const dns = parseDnsPayload(payload);
    dnsQuery = dns.query;
    dnsAnswers = dns.answers;
    observations.push(...dns.observations);
  } else if (protocol === 'TCP' && (srcPort === 53 || dstPort === 53) && payload.length > 2) {
    protocol = 'DNS';
    const dns = parseDnsPayload(payload.subarray(2));
    dnsQuery = dns.query;
    dnsAnswers = dns.answers;
    observations.push(...dns.observations);
  } else if (protocol === 'TCP' && payload.length > 0) {
    if (srcPort === 80 || dstPort === 80 || srcPort === 8080 || dstPort === 8080 || /^(GET|POST|PUT|HEAD|HTTP\/)/i.test(payload.subarray(0, 8).toString('ascii'))) {
      const http = parseHttpMetadata(payload);
      if (http.summary) {
        protocol = 'HTTP';
        httpSummary = http.summary;
        observations.push(...http.observations);
      }
    }
    if (!httpSummary && (srcPort === 443 || dstPort === 443 || srcPort === 8443 || dstPort === 8443 || payload[0] === 0x16)) {
      const tls = parseTlsClientHello(payload);
      if (tls.version) {
        protocol = 'TLS';
        tlsVersion = tls.version;
        tlsSni = tls.sni;
        if (tls.version === 'TLS 1.0' || tls.version === 'TLS 1.1') {
          observations.push(`Deprecated protocol version observed (${tls.version}).`);
        }
      }
    }
  }

  if ((protocol === 'TCP' || protocol === 'UDP') && dstPort !== null && (dstPort === 4444 || dstPort === 1337 || dstPort === 9001)) {
    observations.push(`Connection targets uncommon high port ${dstPort} — correlate with host process records.`);
  }

  return {
    timestampIso,
    byteLen: originalByteLen,
    protocol,
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    tcpFlags,
    dnsQuery,
    dnsAnswers,
    httpSummary,
    tlsSni,
    tlsVersion,
    observations,
  };
}

/**
 * Safe, zero-dependency binary PCAP / PCAPNG parser.
 * Bounds-checks every offset, enforces packet/size caps, never executes payloads,
 * and reports unsupported link types / encrypted TLS / protocol limits honestly.
 */
export function parsePcapBuffer(params: {
  caseId: string;
  evidenceId: string;
  buffer: Buffer;
}): ParsedPcapResult {
  const { buffer, caseId, evidenceId } = params;
  const captureId = `cap-${randomUUID()}`;
  const now = new Date().toISOString();

  if (buffer.length > FORENSIC_LIMITS.maxPcapBytes) {
    return {
      capture: {
        id: captureId,
        caseId,
        evidenceId,
        format: 'unsupported',
        linkType: null,
        linkTypeLabel: 'n/a',
        totalPackets: 0,
        parsedPackets: 0,
        truncated: true,
        totalBytes: buffer.length,
        firstPacketAt: null,
        lastPacketAt: null,
        protocolCounts: {},
        observedHosts: [],
        sessionCount: 0,
        unsupportedCount: 0,
        parsingStatus: 'oversized',
        limitations: `Capture exceeds ${FORENSIC_LIMITS.maxPcapBytes} byte limit.`,
        createdAt: now,
      },
      sessions: [],
    };
  }

  if (buffer.length < 24) {
    return {
      capture: {
        id: captureId,
        caseId,
        evidenceId,
        format: 'unsupported',
        linkType: null,
        linkTypeLabel: 'n/a',
        totalPackets: 0,
        parsedPackets: 0,
        truncated: false,
        totalBytes: buffer.length,
        firstPacketAt: null,
        lastPacketAt: null,
        protocolCounts: {},
        observedHosts: [],
        sessionCount: 0,
        unsupportedCount: 0,
        parsingStatus: 'malformed',
        limitations: 'Buffer is too short to contain a valid PCAP or PCAPNG header.',
        createdAt: now,
      },
      sessions: [],
    };
  }

  const magicLe = buffer.readUInt32LE(0);
  const decodedPackets: DecodedPacket[] = [];
  let format: 'pcap' | 'pcapng' | 'unsupported' = 'unsupported';
  let linkType: number | null = null;
  let totalPackets = 0;
  let unsupportedCount = 0;
  let truncated = false;

  if (magicLe === 0xa1b2c3d4 || magicLe === 0xd4c3b2a1 || magicLe === 0xa1b23c4d || magicLe === 0x4d3cb2a1) {
    format = 'pcap';
    const le = magicLe === 0xa1b2c3d4 || magicLe === 0xa1b23c4d;
    const nano = magicLe === 0xa1b23c4d || magicLe === 0x4d3cb2a1;
    linkType = readU32(buffer, 20, le);

    let offset = 24;
    while (offset + 16 <= buffer.length) {
      totalPackets++;
      if (decodedPackets.length >= FORENSIC_LIMITS.maxPcapPackets) {
        truncated = true;
        break;
      }
      const tsSec = readU32(buffer, offset, le);
      const tsSub = readU32(buffer, offset + 4, le);
      const inclLen = readU32(buffer, offset + 8, le);
      const origLen = readU32(buffer, offset + 12, le);
      const dataStart = offset + 16;
      if (inclLen > 262_144 || dataStart + inclLen > buffer.length) {
        truncated = true;
        break;
      }
      const frame = buffer.subarray(dataStart, dataStart + inclLen);
      const pkt = decodeIpPacket(frame, linkType, formatEpochIso(tsSec, tsSub, nano), origLen);
      if (pkt) decodedPackets.push(pkt);
      else unsupportedCount++;
      offset = dataStart + inclLen;
    }
  } else if (magicLe === 0x0a0d0d0a) {
    format = 'pcapng';
    let offset = 0;
    let le = true;
    const interfaces: number[] = [];

    while (offset + 12 <= buffer.length) {
      const blockType = readU32(buffer, offset, le);
      if (blockType === 0x0a0d0d0a && offset + 28 <= buffer.length) {
        const bom = buffer.readUInt32LE(offset + 8);
        le = bom === 0x1a2b3c4d;
      }
      const blockLen = readU32(buffer, offset + 4, le);
      if (blockLen < 12 || offset + blockLen > buffer.length) {
        truncated = true;
        break;
      }
      if (blockType === 0x00000001 && blockLen >= 20) {
        const lt = readU16(buffer, offset + 8, le);
        interfaces.push(lt);
        if (linkType === null) linkType = lt;
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        totalPackets++;
        if (decodedPackets.length >= FORENSIC_LIMITS.maxPcapPackets) {
          truncated = true;
          break;
        }
        const ifId = readU32(buffer, offset + 8, le);
        const tsHigh = readU32(buffer, offset + 12, le);
        const tsLow = readU32(buffer, offset + 16, le);
        const capLen = readU32(buffer, offset + 20, le);
        const origLen = readU32(buffer, offset + 24, le);
        const dataStart = offset + 28;
        if (capLen <= 262_144 && dataStart + capLen <= offset + blockLen) {
          const tsUs = Number(BigInt(tsHigh) * 4294967296n + BigInt(tsLow));
          const tsSec = Math.floor(tsUs / 1_000_000);
          const tsSub = tsUs % 1_000_000;
          const pkt = decodeIpPacket(
            buffer.subarray(dataStart, dataStart + capLen),
            interfaces[ifId] ?? 1,
            formatEpochIso(tsSec, tsSub, false),
            origLen,
          );
          if (pkt) decodedPackets.push(pkt);
          else unsupportedCount++;
        }
      }
      offset += blockLen;
    }
  } else {
    return {
      capture: {
        id: captureId,
        caseId,
        evidenceId,
        format: 'unsupported',
        linkType: null,
        linkTypeLabel: 'n/a',
        totalPackets: 0,
        parsedPackets: 0,
        truncated: false,
        totalBytes: buffer.length,
        firstPacketAt: null,
        lastPacketAt: null,
        protocolCounts: {},
        observedHosts: [],
        sessionCount: 0,
        unsupportedCount: 0,
        parsingStatus: 'unsupported',
        limitations: 'Unrecognized capture magic bytes. Supported formats: classic PCAP (micro/nano) and PCAPNG.',
        createdAt: now,
      },
      sessions: [],
    };
  }

  const protocolCounts: Record<string, number> = {};
  const hostSet = new Set<string>();
  const sessionMap = new Map<string, NetworkSessionRecord>();
  let firstPacketAt: string | null = null;
  let lastPacketAt: string | null = null;

  for (const pkt of decodedPackets) {
    protocolCounts[pkt.protocol] = (protocolCounts[pkt.protocol] ?? 0) + 1;
    if (pkt.srcIp !== 'layer2') hostSet.add(pkt.srcIp);
    if (pkt.dstIp !== 'layer2') hostSet.add(pkt.dstIp);
    if (pkt.timestampIso) {
      if (!firstPacketAt || pkt.timestampIso < firstPacketAt) firstPacketAt = pkt.timestampIso;
      if (!lastPacketAt || pkt.timestampIso > lastPacketAt) lastPacketAt = pkt.timestampIso;
    }

    const endpointA = `${pkt.srcIp}:${pkt.srcPort ?? 0}`;
    const endpointB = `${pkt.dstIp}:${pkt.dstPort ?? 0}`;
    const key = endpointA <= endpointB ? `${pkt.protocol}|${endpointA}|${endpointB}` : `${pkt.protocol}|${endpointB}|${endpointA}`;

    let sess = sessionMap.get(key);
    if (!sess) {
      sess = {
        id: `sess-${randomUUID()}`,
        captureId,
        caseId,
        protocol: pkt.protocol,
        srcIp: pkt.srcIp,
        srcPort: pkt.srcPort,
        dstIp: pkt.dstIp,
        dstPort: pkt.dstPort,
        packetCount: 0,
        byteCount: 0,
        firstSeen: pkt.timestampIso,
        lastSeen: pkt.timestampIso,
        tcpFlags: [],
        dnsQueries: [],
        dnsAnswers: [],
        httpSummaries: [],
        tlsSni: [],
        tlsVersions: [],
        observations: [],
        epistemicClass: 'parsed-fact',
      };
      sessionMap.set(key, sess);
    }

    sess.packetCount += 1;
    sess.byteCount += pkt.byteLen;
    if (pkt.timestampIso) {
      if (!sess.firstSeen || pkt.timestampIso < sess.firstSeen) sess.firstSeen = pkt.timestampIso;
      if (!sess.lastSeen || pkt.timestampIso > sess.lastSeen) sess.lastSeen = pkt.timestampIso;
    }
    for (const f of pkt.tcpFlags) if (!sess.tcpFlags.includes(f)) sess.tcpFlags.push(f);
    if (pkt.dnsQuery && !sess.dnsQueries.includes(pkt.dnsQuery) && sess.dnsQueries.length < 15) {
      sess.dnsQueries.push(pkt.dnsQuery);
    }
    if (pkt.dnsAnswers) {
      for (const a of pkt.dnsAnswers) if (!sess.dnsAnswers.includes(a) && sess.dnsAnswers.length < 15) sess.dnsAnswers.push(a);
    }
    if (pkt.httpSummary && !sess.httpSummaries.includes(pkt.httpSummary) && sess.httpSummaries.length < 10) {
      sess.httpSummaries.push(pkt.httpSummary);
    }
    if (pkt.tlsSni && !sess.tlsSni.includes(pkt.tlsSni) && sess.tlsSni.length < 10) sess.tlsSni.push(pkt.tlsSni);
    if (pkt.tlsVersion && !sess.tlsVersions.includes(pkt.tlsVersion)) sess.tlsVersions.push(pkt.tlsVersion);
    for (const obs of pkt.observations) {
      if (!sess.observations.includes(obs) && sess.observations.length < 10) sess.observations.push(obs);
    }
  }

  const parsingStatus: ParsingStatus =
    truncated || unsupportedCount > 0 ? 'partial' : decodedPackets.length > 0 ? 'parsed' : 'partial';

  return {
    capture: {
      id: captureId,
      caseId,
      evidenceId,
      format,
      linkType,
      linkTypeLabel: linkType !== null ? LINKTYPE_LABELS[linkType] ?? `LinkType ${linkType}` : 'unknown',
      totalPackets,
      parsedPackets: decodedPackets.length,
      truncated,
      totalBytes: buffer.length,
      firstPacketAt,
      lastPacketAt,
      protocolCounts,
      observedHosts: [...hostSet].sort(),
      sessionCount: sessionMap.size,
      unsupportedCount,
      parsingStatus,
      limitations:
        'Bounded pure-TypeScript dissection covering Ethernet/SLL/Raw IP, IPv4/IPv6, TCP/UDP/ICMP, DNS, basic HTTP/1.x metadata, and TLS ClientHello SNI. Encrypted payloads, TCP stream reassembly, and full Wireshark dissectors are not performed.',
      createdAt: now,
    },
    sessions: [...sessionMap.values()],
  };
}
