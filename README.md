# Basic Firewall Simulator

A command-line packet-filter simulator written in Python. Define 5-tuple rules, push synthetic packets or mock traffic through them, toggle **stateful connection tracking**, and watch the result on a `rich` terminal dashboard.

> **Educational tool.** It never opens sockets, captures traffic, or modifies your system's firewall. It is not a substitute for a real firewall.

## Features

| Area | What you get |
|---|---|
| Rule engine | 5-tuple matching: source IP, destination IP, source port, destination port, protocol (TCP / UDP / ICMP / ANY) |
| Addresses | Single IP, CIDR, explicit range (`10.0.0.1-10.0.0.50`), comma lists, `any`; IPv4 and IPv6 |
| Ports | Single, range, comma lists (`80,443,8000-8100`), `any`; validated to 1–65535 |
| Evaluation | Deterministic top-down, first terminating match wins; `ALLOW` / `DENY` / `LOG`; configurable default policy |
| Stateful mode | Connection-tracking table with TCP states `SYN → SYN-ACK → ESTABLISHED → FIN → CLOSED`, plus UDP/ICMP flows; return traffic is passed automatically |
| Input | Interactive packet builder, one-line `send`, scripted TCP `session`, JSON / JSON-Lines traffic replay |
| Observability | Live log, rule hit counts, allowed/dropped counters, throughput, per-packet processing time, optional JSON-Lines log file |
| UI | `rich` dashboard: rule set, connection table, live log, statistics |

## Setup

Requires **Python 3.10+**.

```bash
cd firewall-simulator
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Quick start

```bash
python main.py demo                       # stateless vs. stateful, side by side
python main.py                            # interactive shell
python main.py init-examples              # writes examples/rules.json + examples/traffic.json
python main.py check examples/rules.json  # validate a rule file
python main.py replay --rules examples/rules.json --traffic examples/traffic.json --stateful
```

`replay` shows an animated dashboard in a real terminal (`--delay 0.25` controls speed). In pipes/CI, or with `--no-live`, it prints plain log lines instead. Add `--log-file fw.jsonl` to append every decision as JSON Lines, and `--default-policy allow|deny` to override the rule file. `--no-color` disables colors.

### Interactive shell

```
fw(stateless)> sample                       # load built-in demo rules
fw(stateless)> stateful on
fw(stateful)>  session 192.168.1.50:51000 198.51.100.7:443
fw(stateful)>  send tcp 203.0.113.9:4000 192.168.1.10:80 SYN
fw(stateful)>  add ALLOW tcp any any any 8080-8090 My app --pos 1
fw(stateful)>  dashboard
```

| Command | Purpose |
|---|---|
| `rules` | Show the rule set |
| `add ACTION PROTO SRC DST SPORT DPORT [--pos N] [text]` | Add a rule (`any` = wildcard) |
| `del N`, `move N M` | Delete / reorder rules (positions are 1-based) |
| `policy allow\|deny` | Set default policy |
| `stateful on\|off` | Toggle connection tracking |
| `send PROTO SRC[:PORT] DST[:PORT] [FLAGS] [size=N]` | Test one packet (TCP defaults to `SYN`; IPv6: `[2001:db8::1]:80`) |
| `packet` | Interactive packet builder |
| `session SRC:PORT DST:PORT` | Full TCP session: handshake, data, teardown |
| `replay FILE\|sample [DELAY]` | Replay JSON/JSONL traffic |
| `conntrack`, `logs [N]`, `stats`, `dashboard` | Inspect state |
| `load FILE`, `save FILE`, `sample` | Rule persistence / built-in rules |
| `flush`, `reset` | Clear connection table / reset counters |

## Firewall concepts

### 5-tuple matching
A packet filter identifies a flow by five header fields: **protocol, source IP, destination IP, source port, destination port**. A rule matches only if *all five* constraints match. ICMP has no ports, so a rule that constrains ports never matches an ICMP packet, and ICMP rules may not specify ports.

### Stateless vs. stateful inspection
NIST SP 800-41 Rev. 1 describes the distinction this way: stateless packet filters do not track the state of each traffic flow, so they cannot associate multiple requests within a session. Stateful inspection firewalls track connections in a state table (source and destination IP, ports, connection state) and block packets that deviate from the expected state ([NIST ITL Bulletin, Oct 2009](https://seclists.org/isn/2009/Oct/110); full text: [SP 800-41 Rev. 1](https://csrc.nist.gov/pubs/sp/800/41/r1/final)).

In this simulator:

* **Stateless mode** judges each packet in isolation against the rules. Return traffic (e.g. a server's SYN-ACK) needs its own explicit `ALLOW` rule, or it is dropped.
* **Stateful mode** first consults the connection table:
  1. Packet belongs to a tracked flow and is valid for its state → **ALLOW** (rules are not re-evaluated; return traffic passes automatically).
  2. Packet belongs to a tracked flow but is invalid for its state → **DENY (INVALID)**.
  3. No flow, TCP packet that is not a plain `SYN` → **DENY (INVALID)**.
  4. No flow, new-connection packet → evaluate rules; if `ALLOW`, create a table entry.
  
  Also dropped in stateful mode: illegal TCP flag combinations (no flags, SYN+FIN, SYN+RST, FIN+RST).

Try `python main.py demo`: the same traffic and rules produce different verdicts, e.g. the server's SYN-ACK is `DENY` statelessly but `ALLOW` statefully, and a NULL-flag packet to an allowed web port is `ALLOW` statelessly but `DENY` statefully.

### TCP state machine used here
Simplified for teaching; it is **not** a faithful implementation of the TCP state diagram in [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) (the current TCP specification, which obsoletes RFC 793).

| State | Entered when | Next |
|---|---|---|
| `SYN` | Originator's SYN accepted by the rules | responder `SYN+ACK` → `SYN-ACK` |
| `SYN-ACK` | Responder's SYN+ACK | originator `ACK` → `ESTABLISHED` |
| `ESTABLISHED` | Handshake complete; any `ACK`-bearing packet passes | any `FIN` → `FIN` |
| `FIN` | A FIN seen from either side | after FINs from both sides, the next `ACK` → `CLOSED` |
| `CLOSED` | Final ACK or any `RST` | expires after a short timeout; a new `SYN` on the same tuple starts a fresh flow |

UDP and ICMP flows are `NEW` until a reply from the responder arrives, then `ESTABLISHED`. Idle timeouts (simulated seconds) are constants near the top of the tracker section in `main.py` (`TCP_TIMEOUTS`, `UDP_TIMEOUTS`, `ICMP_TIMEOUT`). The table is capped (default 4096); when full, new flows are refused rather than evicting live ones.

### Default deny
The **default policy** is the implicit last rule: what happens when no `ALLOW`/`DENY` rule matches. The simulator defaults to `DENY` (implicit deny): anything not explicitly allowed is dropped. It is shown as the final `∞` row in the rule table. Set `"default_policy": "ALLOW"` for the opposite behavior.

### Rule order and actions
Rules are evaluated top to bottom; the **first `ALLOW` or `DENY` match decides**. Put specific rules before general ones.

* `ALLOW` – accept (terminating)
* `DENY` – drop silently (terminating)
* `LOG` – record the match and **keep evaluating** (non-terminating); logged as `+LOG #N` on the final decision

## Rule file format

```json
{
  "default_policy": "DENY",
  "rules": [
    {"action": "DENY",  "protocol": "ANY", "src_ip": "203.0.113.0/24", "description": "Blocklist"},
    {"action": "ALLOW", "protocol": "TCP", "src_ip": "10.0.0.0/24", "dst_port": "22"},
    {"action": "ALLOW", "protocol": "TCP", "dst_ip": "192.168.1.10", "dst_port": "80,443"},
    {"action": "LOG",   "protocol": "TCP", "dst_port": "23"},
    {"action": "DENY",  "protocol": "TCP", "dst_port": "23"},
    {"action": "ALLOW", "protocol": "UDP", "src_ip": "192.168.1.0/24", "dst_ip": "192.0.2.53", "dst_port": "53"},
    {"action": "ALLOW", "protocol": "ICMP", "src_ip": "192.168.1.0/24"}
  ]
}
```

| Field | Required | Values |
|---|---|---|
| `action` | yes | `ALLOW`, `DENY`, `LOG` |
| `protocol` | no (`ANY`) | `TCP`, `UDP`, `ICMP`, `ANY` |
| `src_ip`, `dst_ip` | no (`any`) | `any`, `10.0.0.5`, `10.0.0.0/8`, `10.0.0.1-10.0.0.50`, `2001:db8::/32`, or comma-separated mix |
| `src_port`, `dst_port` | no (`any`) | `any`, `80`, `1024-65535`, `80,443,8000-8100` |
| `description` | no | up to 200 characters |

Validation is strict, and errors name the offending rule (e.g. `rule #3: port 70000 out of range 1-65535`):

* ports must be 1–65535 and ranges ordered; CIDRs must not have host bits set (`10.0.0.5/8` is rejected to catch typos; use `10.0.0.0/8`)
* unknown fields (e.g. a typo like `dst_prot`), unknown protocols/actions, mixed IPv4/IPv6 ranges, and ports on ICMP rules are rejected
* file size (1 MiB) and rule count (10,000) are capped

The example addresses use the documentation ranges reserved by [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so they cannot collide with real hosts.

## Traffic file format

A JSON array, an object with a `"packets"` array, or JSON Lines (`.jsonl`, one packet per line):

```json
{"packets": [
  {"time": 0.0, "protocol": "TCP", "src_ip": "192.168.1.50", "dst_ip": "198.51.100.7",
   "src_port": 51514, "dst_port": 443, "flags": ["SYN"], "size": 60},
  {"time": 0.1, "protocol": "TCP", "src_ip": "198.51.100.7", "dst_ip": "192.168.1.50",
   "src_port": 443, "dst_port": 51514, "flags": "SYN,ACK"},
  {"time": 3.0, "protocol": "ICMP", "src_ip": "192.168.1.50", "dst_ip": "198.51.100.7"}
]}
```

`time` (seconds offset, optional) drives the simulated clock used for connection timeouts; without it the wall clock is used. `flags` (TCP only): `SYN ACK FIN RST PSH URG`. `size` is 1–65535 bytes (default 64). Files up to 25 MiB / 200,000 packets are accepted; errors report the packet number. **PCAP files are not supported**; convert captures to this JSON format.

## Statistics and logging

* **Counters:** packets, allowed, dropped, bytes, per-protocol counts, and which mechanism decided (`rule`, `default`, `conntrack`, `invalid`, `table-full`).
* **Rule hits:** shown per rule in the rule table (LOG rules count too).
* **Throughput:** packets/s and kbit/s over the observed traffic time span, with the window floored at 1 s so short bursts don't report inflated rates. This is traffic-time throughput, not CPU capacity.
* **Avg. processing time:** measured per packet with `time.perf_counter_ns()`; it will vary by machine.
* **Log file:** `--log-file` appends one JSON object per decision (time, action, 5-tuple, flags, size, deciding rule, connection state).

## Architecture

All layers live in `main.py` but are independent classes:

| Layer | Components |
|---|---|
| Parsing & validation | `parse_addr_spec`, `parse_port_spec`, `Rule.from_dict`, `Packet.from_dict`, `RuleSet.from_dict` |
| Matching engine | `Rule.matches`, `RuleSet.evaluate` (pure: no side effects) |
| Stateful tracking | `ConnTracker`, `ConnEntry`, `ConnState` |
| Glue | `Firewall.process`, `Stats`, `TrafficLogger` |
| UI | `rich` panel builders, `FirewallShell`, `argparse` CLI |

Address matching uses Python's standard `ipaddress` module (`address in network`); address lists are collapsed with `ipaddress.collapse_addresses`, and explicit ranges are converted to CIDR blocks with `ipaddress.summarize_address_range`.

## Limitations

* Rule evaluation is a linear scan: fine for simulation, not for line-rate filtering.
* No fragmentation, sequence-number/window checks, NAT, ICMP type/code matching, or application-layer inspection. ICMP flows are tracked by IP pair only.
* A TCP `RST` always closes the tracked flow (real stacks validate it).
* Changing rules does not remove existing tracked connections; use `flush`.

## References

* NIST SP 800-41 Rev. 1, *Guidelines on Firewalls and Firewall Policy* (2009): <https://csrc.nist.gov/pubs/sp/800/41/r1/final>
* RFC 9293, *Transmission Control Protocol (TCP)*: <https://www.rfc-editor.org/rfc/rfc9293>
* RFC 5737, *IPv4 Address Blocks Reserved for Documentation*: <https://www.rfc-editor.org/rfc/rfc5737>
