from dataclasses import dataclass
from random import Random

LABELS = {
    "flood": "Traffic flood",
    "beacon": "Repeated beaconing",
    "dns": "Suspicious DNS activity",
    "encrypted": "Suspicious encrypted session",
    "recon": "Network reconnaissance",
    "exfil": "Possible data exfiltration",
}
NODES = {
    **{f"workstation-{number}": f"Workstation {number}" for number in range(1, 9)},
    "gateway": "Network gateway",
    "dns-resolver": "DNS resolver",
    "app-server": "Application server",
    "external": "External services",
    "internal-services": "Other internal services",
}
FOCUS = {
    "flood": "app-server", "beacon": "workstation-3", "dns": "workstation-5",
    "encrypted": "workstation-6", "recon": "workstation-7", "exfil": "workstation-8",
}


@dataclass(frozen=True, slots=True)
class Flow:
    id: str
    source: str
    destination: str
    endpoint: str = "https"
    requests: int = 1
    bytes_out: int = 400
    bytes_in: int = 1_000
    dns_length: int = 0
    dns_entropy: float = 0.0
    rare_dns_type: bool = False
    rare_tls_fingerprint: bool = False
    packet_size_spread: int = 0
    repeated_tls_sizes: bool = False
    protocol: str = "unknown"
    destination_port: int = 0
    syn_count: int = 0
    dns_bigrams: int = 0
    tls_profile: str = "unknown"
    gap_ms: int = 0


def replay(scenario: str, seed: int, seconds: int = 32, background: int = 14, devices: int = 8):
    """Yield fictional metadata records. No packets or requests are sent."""
    if not 4 <= devices <= 8:
        raise ValueError("Choose 4 to 8 workstations")
    categories = tuple(FOCUS) if scenario == "mixed" else (scenario,)
    rng = Random(seed)
    onset = 8 + seed % 3
    for second in range(seconds):
        rows = []

        def add(source, destination, **metadata):
            rows.append(Flow(f"F{second:02d}-{len(rows) + 1:04d}", source, destination, **metadata))

        for _ in range(background):
            add(f"workstation-{rng.randint(1, devices)}", rng.choice(("gateway", "app-server", "external")),
                bytes_out=rng.randint(80, 2_000), bytes_in=rng.randint(300, 12_000))
        if second % 2 == 0:
            add("workstation-2", "dns-resolver", endpoint="dns",
                dns_length=rng.randint(10, 35), dns_entropy=rng.uniform(2.0, 3.4))
        if second % 3 == 0:
            add("workstation-1", "external", endpoint="tls", rare_tls_fingerprint=second % 2 == 0,
                packet_size_spread=rng.randint(40, 200), repeated_tls_sizes=second % 5 == 0)
        if second in (3, 5, 6, 17):
            add("workstation-4", "external", endpoint="sync", bytes_out=rng.randint(48_000, 100_000),
                bytes_in=rng.randint(30_000, 80_000))

        for category in categories:
            if not onset <= second < onset + 12:
                continue
            source = FOCUS.get(category)
            if source and source.startswith("workstation-"):
                source = f"workstation-{1 + (int(source.split('-')[1]) - 1) % devices}"
            if category == "flood" and second < onset + 6:
                for number in range(rng.randint(13, 23)):
                    add(f"remote-{number}", "app-server", requests=rng.randint(37, 87))
            elif category == "beacon" and (second - onset) % 2 == 0:
                add(source, "external", endpoint="telemetry", bytes_out=rng.randint(170, 195))
            elif category == "dns" and second < onset + 5:
                for _ in range(rng.randint(4, 8)):
                    add(source, "dns-resolver", endpoint="dns", dns_length=rng.randint(63, 110),
                        dns_entropy=rng.uniform(4.1, 5.4), rare_dns_type=rng.random() < 0.7)
            elif category == "encrypted" and second < onset + 5:
                for _ in range(rng.randint(3, 7)):
                    add(source, "external", endpoint="tls", rare_tls_fingerprint=True,
                        packet_size_spread=rng.randint(4, 25), repeated_tls_sizes=True)
            elif category == "recon" and second < onset + 3:
                for number in range(rng.randint(12, 19)):
                    add(source, f"internal-{number}", endpoint=f"service-{number}")
            elif category == "exfil" and second < onset + 5:
                for _ in range(rng.randint(2, 5)):
                    add(source, "external", endpoint="transfer", bytes_out=rng.randint(250_000, 650_000),
                        bytes_in=rng.randint(1_000, 5_000))
        yield second, rows
