import socket
import time
from concurrent.futures import ThreadPoolExecutor


def scan_port(target, port):

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:

            s.settimeout(0.5)

            result = s.connect_ex((target, port))

            if result == 0:

                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "Unknown"

                return {
                    "Port": port,
                    "Service": service,
                    "Protocol": "TCP",
                    "Status": "OPEN"
                }

    except socket.error:
        pass

    return None


def scan_ports(target, start_port, end_port):

    # Port validation
    if not (1 <= start_port <= 65535):
        raise ValueError("Invalid starting port")

    if not (1 <= end_port <= 65535):
        raise ValueError("Invalid ending port")

    if start_port > end_port:
        raise ValueError("Start port cannot be greater than end port")

    # Resolve hostname
    try:
        ip_address = socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError("Invalid target IP or hostname")

    results = []

    start_time = time.time()

    ports = range(start_port, end_port + 1)

    with ThreadPoolExecutor(max_workers=100) as executor:

        for result in executor.map(
            lambda port: scan_port(ip_address, port),
            ports
        ):

            if result:
                results.append(result)

    duration = round(time.time() - start_time, 2)

    return {
        "target": target,
        "ip_address": ip_address,
        "total_scanned": end_port - start_port + 1,
        "total_open": len(results),
        "open_ports": results,
        "duration": duration
    }