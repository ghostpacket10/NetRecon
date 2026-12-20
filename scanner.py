
import argparse
import csv
import ipaddress
import json
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


REPORT_DIR = Path("reports")

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135,
    139, 143, 443, 445, 3306, 3389,
    5432, 8080, 8443
]


def validate_network(network_text):
    network = ipaddress.ip_network(
        network_text, strict=False
    )

    if not network.is_private:
        raise ValueError(
            "Only private networks are allowed."
        )

    if network.num_addresses > 256:
        raise ValueError(
            "For this learning version, use /24 or smaller."
        )

    return network


def ping_host(ip, timeout):
    system = platform.system().lower()

    if system == "windows":
        command = [
            "ping", "-n", "1",
            "-w", str(int(timeout * 1000)),
            str(ip)
        ]
    else:
        command = [
            "ping", "-c", "1",
            "-W", str(max(1, int(timeout))),
            str(ip)
        ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout + 2
        )
        return result.returncode == 0

    except (subprocess.TimeoutExpired, OSError):
        return False


def tcp_host_check(ip, ports, timeout):
    for port in ports:
        try:
            with socket.create_connection(
                (str(ip), port), timeout=timeout
            ):
                return True
        except OSError:
            continue

    return False


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown"


def scan_port(ip, port, timeout):
    try:
        with socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        ) as sock:
            sock.settimeout(timeout)

            if sock.connect_ex((str(ip), port)) == 0:
                try:
                    service = socket.getservbyport(
                        port, "tcp"
                    )
                except OSError:
                    service = "unknown"

                return {
                    "port": port,
                    "state": "open",
                    "service": service
                }

    except OSError:
        pass

    return None


def scan_host(ip, ports, timeout, workers):
    hostname = get_hostname(ip)

    open_ports = []

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        tasks = [
            executor.submit(
                scan_port, ip, port, timeout
            )
            for port in ports
        ]

        for task in as_completed(tasks):
            result = task.result()

            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda item: item["port"])

    return {
        "ip": str(ip),
        "hostname": hostname,
        "status": "active",
        "open_ports": open_ports
    }


def discover_network(
    network, ports, timeout, workers
):
    hosts = list(network.hosts())

    print(f"\nDiscovering network: {network}")
    print(f"Addresses to check: {len(hosts)}")
    print("Starting discovery...\n")

    active_hosts = []

    for ip in hosts:
        alive = ping_host(ip, timeout)

        if not alive:
            alive = tcp_host_check(
                ip, [80, 443, 445, 3389], timeout
            )

        if alive:
            print(f"[+] Active host: {ip}")

            result = scan_host(
                ip, ports, timeout, workers
            )

            active_hosts.append(result)

    return active_hosts


def save_reports(network, results):
    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    json_file = REPORT_DIR / (
        f"network_scan_{timestamp}.json"
    )

    csv_file = REPORT_DIR / (
        f"network_scan_{timestamp}.csv"
    )

    report = {
        "tool": "NetRecon V3",
        "scan_time_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "network": str(network),
        "active_hosts": len(results),
        "results": results
    }

    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    with open(
        csv_file, "w", newline="", encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "IP Address",
            "Hostname",
            "Status",
            "Open Ports"
        ])

        for host in results:
            ports = ", ".join(
                str(item["port"])
                for item in host["open_ports"]
            )

            writer.writerow([
                host["ip"],
                host["hostname"],
                host["status"],
                ports
            ])

    print("\nReports saved:")
    print(json_file)
    print(csv_file)


def main():
    parser = argparse.ArgumentParser(
        description="NetRecon V3 - Network Discovery"
    )

    parser.add_argument(
        "--discover",
        required=True,
        help="Private network in CIDR format"
    )

    parser.add_argument(
        "-p", "--ports",
        default="common",
        help="common, 80,443 or 1-100"
    )

    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0
    )

    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=50
    )

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("Timeout must be greater than zero.")

    if not 1 <= args.workers <= 100:
        parser.error("Workers must be between 1 and 100.")

    try:
        network = validate_network(args.discover)

        if args.ports == "common":
            ports = COMMON_PORTS
        else:
            ports = set()

            for part in args.ports.split(","):
                part = part.strip()

                if "-" in part:
                    start, end = map(int, part.split("-"))

                    if start < 1 or end > 65535 or start > end:
                        raise ValueError("Invalid port range.")

                    ports.update(range(start, end + 1))
                else:
                    port = int(part)

                    if not 1 <= port <= 65535:
                        raise ValueError("Invalid port.")

                    ports.add(port)

            ports = sorted(ports)

        results = discover_network(
            network,
            ports,
            args.timeout,
            args.workers
        )

        print("\n========== SCAN SUMMARY ==========")
        print(f"Network: {network}")
        print(f"Active hosts: {len(results)}")

        save_reports(network, results)

    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
