#!/usr/bin/env python3
"""
DHCP Lease Pattern Analyzer
Passively monitors DHCP traffic and shows real-time cycle-by-cycle breakdown.
Outputs CSV data for further analysis.

Usage:
  sudo python3 app1.py -i ens5 -o dhcp_analysis
  sudo python3 app1.py --list-interfaces
"""

import scapy.all as scapy
import csv
import datetime
import time
import argparse
import os
import sys
import platform
from collections import defaultdict
from ipaddress import IPv4Address

# ── ANSI colours ─────────────────────────────────────────────────────────────
R  = "\033[0m"          # reset
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BLUE   = "\033[94m"
GREY   = "\033[90m"
BOLD   = "\033[1m"
WHITE  = "\033[97m"

MSG_COLOR = {
    'DHCPDISCOVER': CYAN,
    'DHCPOFFER':    BLUE,
    'DHCPREQUEST':  YELLOW,
    'DHCPACK':      GREEN,
    'DHCPRELEASE':  RED,
    'DHCPNAK':      RED,
    'DHCPDECLINE':  RED,
    'DHCPINFORM':   GREY,
}

MSG_SHORT = {
    'DHCPDISCOVER': 'DISCOVER',
    'DHCPOFFER':    'OFFER   ',
    'DHCPREQUEST':  'REQUEST ',
    'DHCPACK':      'ACK  ✓  ',
    'DHCPRELEASE':  'RELEASE ',
    'DHCPNAK':      'NAK  ✗  ',
    'DHCPDECLINE':  'DECLINE ',
    'DHCPINFORM':   'INFORM  ',
}


class DHCPAnalyzer:
    def __init__(self, interface, output_dir="dhcp_analysis"):
        self.interface  = interface
        self.output_dir = output_dir
        self.start_time = time.time()

        # CSV tracking
        self.leases          = []
        self.clients         = defaultdict(dict)
        self.ip_pool         = defaultdict(list)

        # Display tracking
        self.cycle_count     = 0
        self.active_cycles   = {}   # xid → cycle dict
        self.packet_count    = 0

        os.makedirs(output_dir, exist_ok=True)

        self.leases_file         = os.path.join(output_dir, "dhcp_leases.csv")
        self.renewals_file       = os.path.join(output_dir, "dhcp_renewals.csv")
        self.pool_util_file      = os.path.join(output_dir, "dhcp_pool_utilization.csv")
        self.client_patterns_file = os.path.join(output_dir, "dhcp_client_patterns.csv")

        self._setup_csv_files()

    # ── CSV setup ─────────────────────────────────────────────────────────────

    def _setup_csv_files(self):
        if not os.path.isfile(self.leases_file):
            with open(self.leases_file, 'w', newline='') as f:
                csv.writer(f).writerow([
                    'timestamp','mac_address','assigned_ip','message_type',
                    'lease_duration_seconds','server_ip','transaction_id','hostname'
                ])

        if not os.path.isfile(self.renewals_file):
            with open(self.renewals_file, 'w', newline='') as f:
                csv.writer(f).writerow([
                    'timestamp','mac_address','assigned_ip',
                    'time_since_last_renewal_seconds','renewal_count','lease_duration_seconds'
                ])

        if not os.path.isfile(self.pool_util_file):
            with open(self.pool_util_file, 'w', newline='') as f:
                csv.writer(f).writerow([
                    'timestamp','total_unique_ips','total_active_clients',
                    'ip_address','current_mac','assignment_count'
                ])

        if not os.path.isfile(self.client_patterns_file):
            with open(self.client_patterns_file, 'w', newline='') as f:
                csv.writer(f).writerow([
                    'mac_address','first_seen','last_seen','total_messages',
                    'discover_count','request_count','ack_count',
                    'unique_ips_used','avg_lease_duration','hostname'
                ])

    # ── Packet processing ─────────────────────────────────────────────────────

    def process_dhcp_packet(self, packet):
        if not packet.haslayer(scapy.DHCP):
            return

        timestamp = datetime.datetime.now().isoformat()
        mac       = packet[scapy.Ether].src if packet.haslayer(scapy.Ether) else "unknown"

        assigned_ip = "0.0.0.0"
        if packet.haslayer(scapy.BOOTP):
            yiaddr = packet[scapy.BOOTP].yiaddr
            ciaddr = packet[scapy.BOOTP].ciaddr
            if yiaddr and yiaddr != '0.0.0.0':
                assigned_ip = yiaddr
            elif ciaddr and ciaddr != '0.0.0.0':
                assigned_ip = ciaddr

        dhcp_options = packet[scapy.DHCP].options
        message_type = None
        lease_time   = None
        server_ip    = None
        hostname     = None
        xid = hex(packet[scapy.BOOTP].xid) if packet.haslayer(scapy.BOOTP) else "unknown"

        for opt in dhcp_options:
            if isinstance(opt, tuple):
                if opt[0] == 'message-type':
                    message_type = self._dhcp_type_name(opt[1])
                elif opt[0] == 'lease_time':
                    lease_time = opt[1]
                elif opt[0] == 'server_id':
                    server_ip = opt[1]
                elif opt[0] == 'hostname':
                    hostname = opt[1].decode('utf-8') if isinstance(opt[1], bytes) else opt[1]

        if message_type:
            self._write_lease_csv(timestamp, mac, assigned_ip, message_type,
                                  lease_time, server_ip, xid, hostname)
            self._update_client_patterns(mac, assigned_ip, message_type, lease_time, hostname)
            self._update_display(xid, mac, assigned_ip, message_type,
                                 lease_time, server_ip, timestamp)

    def _dhcp_type_name(self, n):
        return {1:'DHCPDISCOVER',2:'DHCPOFFER',3:'DHCPREQUEST',4:'DHCPDECLINE',
                5:'DHCPACK',6:'DHCPNAK',7:'DHCPRELEASE',8:'DHCPINFORM'}.get(n, f'UNKNOWN({n})')

    # ── Display logic ─────────────────────────────────────────────────────────

    def _update_display(self, xid, mac, ip, msg_type, lease_time, server_ip, ts):
        self.packet_count += 1
        now  = datetime.datetime.now()
        hms  = now.strftime('%H:%M:%S')
        col  = MSG_COLOR.get(msg_type, WHITE)
        short = MSG_SHORT.get(msg_type, msg_type[:8].ljust(8))

        # Start a new cycle entry on DISCOVER or RELEASE
        if msg_type in ('DHCPDISCOVER', 'DHCPRELEASE') and xid not in self.active_cycles:
            if msg_type == 'DHCPDISCOVER':
                self.cycle_count += 1
                self.active_cycles[xid] = {
                    'number': self.cycle_count,
                    'start':  now,
                    'packets': [],
                    'ip':     None,
                    'lease':  None,
                    'server': None,
                }
                # Print cycle header
                print(f"\n{BOLD}{CYAN}{'─'*62}{R}")
                print(f"{BOLD}{CYAN}  Cycle #{self.cycle_count:02d}  │  Transaction {xid}  │  {hms}{R}")
                print(f"{BOLD}{CYAN}{'─'*62}{R}")

        cycle = self.active_cycles.get(xid)

        # Format the packet line
        ip_display  = f"{YELLOW}{ip:<17}{R}" if ip != '0.0.0.0' else f"{GREY}{'(broadcast)':<17}{R}"
        mac_display = f"{GREY}{mac}{R}"
        srv_display = f"{GREY}{server_ip or '─':<15}{R}"

        lease_display = ""
        if lease_time:
            lease_display = f"  {GREY}lease={lease_time}s{R}"

        print(f"  {hms}  {col}{short}{R}  {mac_display}  {ip_display}  srv={srv_display}{lease_display}")

        if cycle is not None:
            cycle['packets'].append(msg_type)
            if ip != '0.0.0.0':
                cycle['ip'] = ip
            if lease_time:
                cycle['lease'] = lease_time
            if server_ip:
                cycle['server'] = server_ip

        # Print cycle summary on ACK
        if msg_type == 'DHCPACK' and cycle is not None:
            duration = (now - cycle['start']).total_seconds()
            ip_got   = cycle.get('ip') or '─'
            lease    = cycle.get('lease') or '─'
            srv      = cycle.get('server') or '─'
            steps    = ' → '.join(MSG_SHORT.get(p, p).strip() for p in cycle['packets'])

            print(f"{CYAN}{'─'*62}{R}")
            print(f"  {GREEN}✅ Cycle #{cycle['number']:02d} complete{R}  "
                  f"IP={YELLOW}{ip_got}{R}  "
                  f"Server={GREY}{srv}{R}  "
                  f"Lease={GREY}{lease}s{R}  "
                  f"Duration={GREY}{duration:.2f}s{R}")
            print(f"  {GREY}Flow: {steps}{R}")
            print(f"{CYAN}{'─'*62}{R}")

            del self.active_cycles[xid]

        # Running stats line (every 10 packets)
        if self.packet_count % 10 == 0:
            elapsed = time.time() - self.start_time
            print(f"\n  {GREY}── {self.packet_count} packets │ {self.cycle_count} cycles │ "
                  f"{elapsed:.0f}s elapsed ──{R}\n")

    # ── CSV writes ────────────────────────────────────────────────────────────

    def _write_lease_csv(self, ts, mac, ip, msg_type, lease_time, server_ip, xid, hostname):
        with open(self.leases_file, 'a', newline='') as f:
            csv.writer(f).writerow([
                ts, mac, ip, msg_type,
                lease_time or '', server_ip or '', xid, hostname or ''
            ])

    def _update_client_patterns(self, mac, ip, msg_type, lease_time, hostname):
        now = datetime.datetime.now()

        if mac not in self.clients:
            self.clients[mac] = {
                'first_seen': now, 'last_seen': now,
                'ips_seen': set(), 'messages': [],
                'last_lease': None, 'hostname': hostname,
                'message_counts': defaultdict(int),
                'renewals': [], 'last_request_time': None
            }

        c = self.clients[mac]
        c['last_seen'] = now

        if ip != '0.0.0.0':
            c['ips_seen'].add(ip)
            self.ip_pool[ip].append({'mac': mac, 'time': now})

        c['messages'].append({'time': now, 'type': msg_type, 'ip': ip})
        c['message_counts'][msg_type] += 1

        if hostname and not c['hostname']:
            c['hostname'] = hostname

        if msg_type == 'DHCPREQUEST':
            if c['last_request_time']:
                gap = (now - c['last_request_time']).total_seconds()
                c['renewals'].append({'time': now, 'ip': ip,
                                       'time_since_last': gap, 'lease_time': lease_time})
                self._write_renewal_csv(now, mac, ip, gap, len(c['renewals']), lease_time)
            c['last_request_time'] = now

        if msg_type == 'DHCPACK' and lease_time:
            c['last_lease'] = lease_time

    def _write_renewal_csv(self, ts, mac, ip, gap, count, lease_time):
        with open(self.renewals_file, 'a', newline='') as f:
            csv.writer(f).writerow([
                ts.isoformat(), mac, ip, gap, count, lease_time or ''
            ])

    # ── Final report ──────────────────────────────────────────────────────────

    def generate_report(self):
        runtime = time.time() - self.start_time
        total_msgs = sum(len(c['messages']) for c in self.clients.values())
        all_ips    = set()
        for c in self.clients.values():
            all_ips.update(c['ips_seen'])

        self._save_client_patterns()
        self._save_pool_utilization()

        report_file = os.path.join(
            self.output_dir,
            f"dhcp_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )

        lines = []
        lines.append(f"\n{'═'*62}")
        lines.append(f"  DHCP CAPTURE SUMMARY")
        lines.append(f"{'═'*62}")
        lines.append(f"  Duration        : {runtime:.1f}s  ({runtime/60:.1f} min)")
        lines.append(f"  Total packets   : {total_msgs}")
        lines.append(f"  Complete cycles : {self.cycle_count}")
        lines.append(f"  Unique clients  : {len(self.clients)}")
        lines.append(f"  Unique IPs seen : {len(all_ips)}")
        lines.append("")

        # Per-client table
        lines.append(f"  {'MAC':<20} {'IPs':>4} {'MSG':>4} {'DISC':>5} {'REQ':>5} {'ACK':>5} {'RENEW':>6}  HOSTNAME")
        lines.append(f"  {'─'*60}")
        for mac, c in sorted(self.clients.items()):
            mc = c['message_counts']
            lines.append(
                f"  {mac:<20} {len(c['ips_seen']):>4} {len(c['messages']):>4} "
                f"{mc.get('DHCPDISCOVER',0):>5} {mc.get('DHCPREQUEST',0):>5} "
                f"{mc.get('DHCPACK',0):>5} {len(c['renewals']):>6}  "
                f"{c['hostname'] or '─'}"
            )

        # IP pool
        if all_ips:
            lines.append("")
            lines.append(f"  IP Pool  ({len(all_ips)} address{'es' if len(all_ips)>1 else ''} used)")
            lines.append(f"  {'─'*40}")
            try:
                sorted_ips = sorted(all_ips, key=lambda x: IPv4Address(x))
            except Exception:
                sorted_ips = sorted(all_ips)
            for ip in sorted_ips:
                assigns = self.ip_pool.get(ip, [])
                macs    = set(a['mac'] for a in assigns)
                lines.append(f"  {ip:<18}  {len(assigns):>2}x assigned  "
                              f"{len(macs)} client(s)")

        lines.append("")
        lines.append(f"  CSV files → {self.output_dir}/")
        lines.append(f"    dhcp_leases.csv          — every packet")
        lines.append(f"    dhcp_renewals.csv         — renewal events")
        lines.append(f"    dhcp_pool_utilization.csv — IP pool stats")
        lines.append(f"    dhcp_client_patterns.csv  — per-client summary")
        lines.append(f"    {os.path.basename(report_file)} — this report")
        lines.append(f"{'═'*62}\n")

        report_text = "\n".join(lines)
        print(report_text)

        with open(report_file, 'w') as f:
            f.write(report_text)

    def _save_client_patterns(self):
        with open(self.client_patterns_file, 'a', newline='') as f:
            w = csv.writer(f)
            for mac, c in sorted(self.clients.items()):
                leases  = [r['lease_time'] for r in c['renewals'] if r.get('lease_time')]
                avg_l   = sum(leases)/len(leases) if leases else (c['last_lease'] or 0)
                mc      = c['message_counts']
                w.writerow([
                    mac,
                    c['first_seen'].isoformat(), c['last_seen'].isoformat(),
                    len(c['messages']),
                    mc.get('DHCPDISCOVER', 0), mc.get('DHCPREQUEST', 0),
                    mc.get('DHCPACK', 0), len(c['ips_seen']), avg_l,
                    c['hostname'] or ''
                ])

    def _save_pool_utilization(self):
        ts      = datetime.datetime.now().isoformat()
        all_ips = set()
        for c in self.clients.values():
            all_ips.update(c['ips_seen'])

        with open(self.pool_util_file, 'a', newline='') as f:
            w = csv.writer(f)
            for ip in sorted(all_ips):
                assigns = self.ip_pool.get(ip, [])
                w.writerow([
                    ts, len(all_ips), len(self.clients),
                    ip, assigns[-1]['mac'] if assigns else '', len(assigns)
                ])

    # ── Start ─────────────────────────────────────────────────────────────────

    def start_monitoring(self):
        print(f"\n{'═'*62}")
        print(f"  {BOLD}DHCP Packet Capture{R}  │  Interface: {CYAN}{self.interface}{R}")
        print(f"  Output: {GREY}{self.output_dir}/{R}")
        print(f"  Press {YELLOW}Ctrl+C{R} to stop and print summary")
        print(f"{'═'*62}\n")
        print(f"  {GREY}Waiting for DHCP traffic ...{R}\n")

        try:
            scapy.sniff(
                iface=self.interface,
                filter="udp port 67 or udp port 68",
                prn=self.process_dhcp_packet,
                store=0
            )
        except PermissionError:
            print(f"\n{RED}[!] Permission denied — run with sudo{R}")
            sys.exit(1)
        except KeyboardInterrupt:
            print(f"\n\n  {YELLOW}Capture stopped.{R}")
            self.generate_report()
        except Exception as e:
            print(f"\n{RED}[!] Error: {e}{R}")
            import traceback; traceback.print_exc()
            sys.exit(1)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='DHCP Lease Pattern Analyzer — passively captures and displays DHCP cycles',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 app1.py -i ens5
  sudo python3 app1.py -i ens5 -o my_capture
  python3 app1.py --list-interfaces
        """
    )
    parser.add_argument('-i', '--interface', help='Network interface to monitor')
    parser.add_argument('-o', '--output', default='dhcp_analysis',
                        help='Output directory for CSV + report (default: dhcp_analysis)')
    parser.add_argument('--list-interfaces', action='store_true',
                        help='List available interfaces and exit')

    args = parser.parse_args()

    if args.list_interfaces:
        print("\nAvailable Network Interfaces:")
        print("─" * 40)
        try:
            for iface in scapy.get_if_list():
                print(f"  - {iface}")
        except Exception as e:
            print(f"  Error: {e}")
        sys.exit(0)

    if not args.interface:
        parser.print_help()
        print(f"\n{RED}[!] -i/--interface is required{R}")
        sys.exit(1)

    DHCPAnalyzer(args.interface, args.output).start_monitoring()


if __name__ == "__main__":
    main()
