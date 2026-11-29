"""Synthetic test-network world: cities and IP blocks with network categories.

All addresses are private (RFC 1918) or reserved for testing and documentation
(RFC 6598, RFC 2544, RFC 5737), never routed on the internet, so the table can be
used safely on the isolated lab network described in Section 3.2.4. Running this module writes
risk_engine/geo_table.csv, which both the simulator and the risk-engine
service load.
"""
from __future__ import annotations

import csv
import ipaddress
import random
from pathlib import Path

# name, country, lat, lon, tz_offset
CITIES = [
    ("Nairobi", "KE", -1.286, 36.817, 3),     # home country cities (index 0-2)
    ("Mombasa", "KE", -4.043, 39.668, 3),
    ("Kisumu", "KE", -0.091, 34.768, 3),
    ("Kampala", "UG", 0.347, 32.582, 3),
    ("Addis Ababa", "ET", 9.030, 38.740, 3),
    ("Dubai", "AE", 25.204, 55.270, 4),
    ("Istanbul", "TR", 41.008, 28.978, 3),
    ("London", "GB", 51.507, -0.128, 0),
    ("Frankfurt", "DE", 50.110, 8.682, 1),
    ("New York", "US", 40.713, -74.006, -5),
    ("Moscow", "RU", 55.756, 37.617, 3),
    ("Beijing", "CN", 39.904, 116.407, 8),
    ("Lagos", "NG", 6.524, 3.379, 1),
    ("Sao Paulo", "BR", -23.550, -46.633, -3),
    ("Singapore", "SG", 1.352, 103.820, 8),
    ("Johannesburg", "ZA", -26.204, 28.047, 2),
]
HOME_CITIES = [0, 1, 2]
DOMESTIC_TRAVEL = HOME_CITIES
FOREIGN = list(range(3, len(CITIES)))
MALICIOUS_CITIES = [10, 11, 12, 13, 14]
TOR_CITY = 8


def blocks():
    """Yield (cidr, city_index, category)."""
    for i in range(len(CITIES)):
        yield f"10.{i}.0.0/16", i, "residential"
        yield f"10.{100 + i}.0.0/16", i, "mobile"
        yield f"172.16.{i}.0/24", i, "hosting"
    yield f"172.20.0.0/16", 0, "corporate"           # university campus network
    yield "192.168.200.0/24", TOR_CITY, "tor"
    for k, c in enumerate(MALICIOUS_CITIES):
        yield f"192.168.{60 + k}.0/24", c, "malicious"
    # Public-looking addresses for the live attack test in the Keycloak lab (simulation/live_attack.py),
    # so that the dashboard shows realistic networks. Reserved ranges, not used by the simulation.
    yield "198.18.0.0/17", 0, "residential"           # Nairobi home broadband
    yield "198.18.128.0/17", 1, "residential"         # Mombasa home broadband
    yield "100.64.0.0/11", 0, "mobile"                # Nairobi mobile network
    yield "100.96.0.0/11", 1, "mobile"                # Mombasa mobile network
    yield "198.19.0.0/17", 12, "residential"          # Lagos home broadband
    yield "198.19.128.0/17", 8, "hosting"             # Frankfurt data centre
    yield "203.0.113.0/24", TOR_CITY, "tor"           # Tor exit nodes
    yield "198.51.100.0/24", 10, "malicious"          # known-bad network, Moscow


def write_geo_table(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cidr", "country", "city", "lat", "lon", "tz_offset", "category"])
        for cidr, i, cat in blocks():
            name, cc, lat, lon, tz = CITIES[i]
            w.writerow([cidr, cc, name, lat, lon, tz, cat])


def random_ip(rng: random.Random, city: int, category: str) -> str:
    if category == "residential":
        net = f"10.{city}.0.0/16"
    elif category == "mobile":
        net = f"10.{100 + city}.0.0/16"
    elif category == "hosting":
        net = f"172.16.{city}.0/24"
    elif category == "corporate":
        net = "172.20.0.0/16"
    elif category == "tor":
        net = "192.168.200.0/24"
    elif category == "malicious":
        net = f"192.168.{60 + MALICIOUS_CITIES.index(city)}.0/24"
    else:
        raise ValueError(category)
    n = ipaddress.ip_network(net)
    return str(n.network_address + rng.randrange(1, n.num_addresses - 1))


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "risk_engine" / "geo_table.csv"
    write_geo_table(out)
    print(f"wrote {out}")
