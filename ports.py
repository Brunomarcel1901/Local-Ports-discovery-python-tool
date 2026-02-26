# Importing python modules

import psutil
import socket
import json

# defining a list of high-interest ports based on common services and known vulnerabilities.

HIGH_INTEREST_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389]

# get services from port numbers using socket module


def get_service_name(port):
    try:
        return socket.getservbyport(port)
    except:
        return "Unknown"

# Get risk label based on local address to determine if the service is exposed or local-only.


def get_risk_label(local_addr):
    if local_addr.startswith("127.") or local_addr == "::1":
        return "Local-only"
    elif local_addr == "0.0.0.0" or local_addr == "::":
        return "Exposed"
    else:
        return "Unknown"

# getting all active network connections and filtering for those in the LISTEN state to identify open ports


def collect_ports():
    connections = psutil.net_connections(kind="inet")
    results = []

    for conn in connections:
        if conn.status == "LISTEN":
            port = conn.laddr.port
            address = conn.laddr.ip
            protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"

            try:
                process = psutil.Process(conn.pid).name()
            except:
                process = "N/A"

            results.append({
                "port": port,
                "protocol": protocol,
                "address": address,
                "pid": conn.pid,
                "process": process,
                "service": get_service_name(port),
                "risk": get_risk_label(address),
                "high_interest": port in HIGH_INTEREST_PORTS
            })

    return sorted(results, key=lambda x: (x["protocol"], x["port"]))

# printing the results in a formatted table for better readability and saving the data to a JSON file for further analysis or reporting.


def print_table(data):
    print(f"{'Proto':<5} {'Port':<6} {'Address':<15} {'PID':<6} {'Process':<20} {'Risk':<12} {'Service'}")
    print("-"*90)
    for item in data:
        print(f"{item['protocol']:<5} {item['port']:<6} {item['address']:<15} {item['pid']:<6} {item['process']:<20} {item['risk']:<12} {item['service']}")


def save_to_file(data):
    with open("Ughaogu_Emmanuel_2024924057_report.json", "w") as f:
        json.dump(data, f, indent=4)

#  listing the top 5 ports that require security attention based on their risk labels and whether they are in the high-interest list.


def top_security_ports(data):
    high = [d for d in data if d["high_interest"]]
    return high[:5]


if __name__ == "__main__":
    ports = collect_ports()
    print_table(ports)
    save_to_file(ports)

    print("\nTop 5 Ports by Security Attention:")
    for port in top_security_ports(ports):
        print(f"Port {port['port']} ({port['service']}) - {port['risk']}")
