import type { DefensiveSourceType, FixturePackId } from '@shared/contracts/defensive';

export interface ControlledFixtureLine {
  readonly sourceType: DefensiveSourceType;
  readonly sourceRef: string;
  readonly rawLine: string;
}

export interface ControlledFixturePack {
  readonly packId: FixturePackId;
  readonly title: string;
  readonly description: string;
  readonly disclaimer: string;
  readonly lines: readonly ControlledFixtureLine[];
}

export const CONTROLLED_FIXTURE_PACKS: Readonly<Record<FixturePackId, ControlledFixturePack>> = {
  'auth-bruteforce-compromise': {
    packId: 'auth-bruteforce-compromise',
    title: 'SSH Brute-Force Followed by Login & Sudo Escalation (Fixture)',
    description:
      'Controlled training log sequence showing repeated SSH failures from 172.29.40.88 against ops_admin, followed by a successful login and suspicious sudo invocation.',
    disclaimer:
      'Explicitly labelled controlled Phase 6 training fixture — NOT real container or host telemetry.',
    lines: [
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:01Z web-edge-01 sshd[1401]: Failed password for ops_admin from 172.29.40.88 port 51021 ssh2',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:05Z web-edge-01 sshd[1401]: Failed password for ops_admin from 172.29.40.88 port 51022 ssh2',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:09Z web-edge-01 sshd[1401]: Failed password for ops_admin from 172.29.40.88 port 51023 ssh2',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:13Z web-edge-01 sshd[1401]: Failed password for ops_admin from 172.29.40.88 port 51024 ssh2',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:18Z web-edge-01 sshd[1401]: Failed password for ops_admin from 172.29.40.88 port 51025 ssh2',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:29Z web-edge-01 sshd[1409]: Accepted password for ops_admin from 172.29.40.88 port 51040 ssh2',
      },
      {
        sourceType: 'linux-auth-log',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:15:44Z web-edge-01 sudo: ops_admin : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c id',
      },
      {
        sourceType: 'ssh-auth-events',
        sourceRef: 'fixture://auth-bruteforce/auth.log',
        rawLine:
          '2026-03-14T10:16:02Z web-edge-01 sshd[1415]: Accepted publickey for backup_svc from 172.29.40.12 port 44100 ssh2',
      },
    ],
  },

  'web-attack-access-logs': {
    packId: 'web-attack-access-logs',
    title: 'Web Reconnaissance, Traversal & SQLi Probes (Fixture)',
    description:
      'Controlled HTTP access log sequence showing directory probing, path traversal, SQL injection query strings, and repeated 403/401 denials.',
    disclaimer:
      'Explicitly labelled controlled Phase 6 training fixture — NOT real web server traffic.',
    lines: [
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:01 +0000] "GET /login HTTP/1.1" 200 1420 "-" "Mozilla/5.0"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:04 +0000] "GET /admin HTTP/1.1" 403 312 "-" "sqlmap/1.8"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:06 +0000] "GET /api/users?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1" 500 512 "-" "sqlmap/1.8"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:09 +0000] "GET /static/../../etc/passwd HTTP/1.1" 403 288 "-" "curl/8.5.0"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:11 +0000] "POST /api/token HTTP/1.1" 401 180 "-" "curl/8.5.0"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:13 +0000] "POST /api/token HTTP/1.1" 401 180 "-" "curl/8.5.0"',
      },
      {
        sourceType: 'http-access-log',
        sourceRef: 'fixture://web-attack/access.log',
        rawLine:
          '172.29.50.77 - - [14/Mar/2026:11:02:15 +0000] "POST /api/token HTTP/1.1" 403 180 "-" "curl/8.5.0"',
      },
      {
        sourceType: 'webapp-security-log',
        sourceRef: 'fixture://web-attack/webapp-security.log',
        rawLine:
          '2026-03-14T11:02:16Z webapp[220]: [WARN] blocked path traversal attempt from 172.29.50.77 path=/static/../../etc/passwd Authorization=Bearer super_secret_token_abc123',
      },
    ],
  },

  'suspicious-service-and-dns': {
    packId: 'suspicious-service-and-dns',
    title: 'Unexpected Listener & Suspicious Outbound / DNS Pattern (Fixture)',
    description:
      'Controlled telemetry sequence combining unexpected listening socket observation, suspicious outbound connection attempt, and high-entropy TXT DNS queries.',
    disclaimer:
      'Explicitly labelled controlled Phase 6 training fixture — NOT live network or container state.',
    lines: [
      {
        sourceType: 'network-connections',
        sourceRef: 'fixture://service-dns/ss.txt',
        rawLine:
          '2026-03-14T12:00:02Z LISTEN 0 128 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=881,fd=3))',
      },
      {
        sourceType: 'network-connections',
        sourceRef: 'fixture://service-dns/ss.txt',
        rawLine:
          '2026-03-14T12:00:10Z SYN-SENT 0 1 172.29.60.15:49210 198.51.100.44:8443 users:(("curl",pid=902,fd=4))',
      },
      {
        sourceType: 'process-snapshot',
        sourceRef: 'fixture://service-dns/ps.txt',
        rawLine: '2026-03-14T12:00:11Z 881 nobody nc nc -l -p 4444',
      },
      {
        sourceType: 'dns-activity',
        sourceRef: 'fixture://service-dns/dnsmasq.log',
        rawLine:
          '2026-03-14T12:00:20Z dnsmasq[412]: query[TXT] 9f8a12b4c77e01.exfil-check.invalid from 172.29.60.15',
      },
      {
        sourceType: 'dns-activity',
        sourceRef: 'fixture://service-dns/dnsmasq.log',
        rawLine:
          '2026-03-14T12:00:23Z dnsmasq[412]: query[TXT] 4d77e120ab993f.exfil-check.invalid from 172.29.60.15',
      },
      {
        sourceType: 'dns-activity',
        sourceRef: 'fixture://service-dns/dnsmasq.log',
        rawLine:
          '2026-03-14T12:00:26Z dnsmasq[412]: query[TXT] c0119a8f5e2b77.exfil-check.invalid from 172.29.60.15',
      },
      {
        sourceType: 'service-logs',
        sourceRef: 'fixture://service-dns/service.log',
        rawLine:
          '2026-03-14T12:00:30Z systemd[1]: Unexpected service unit state change: debug-relay.service entered active state',
      },
    ],
  },
};
