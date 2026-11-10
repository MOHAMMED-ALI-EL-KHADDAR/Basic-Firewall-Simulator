#!/usr/bin/env python3
"""
Basic Firewall Simulator
========================

A CLI packet-filter simulator with:
  * stateless 5-tuple rule matching (src/dst IP or CIDR or range, src/dst port, protocol)
  * deterministic top-down evaluation with a configurable default policy
  * an optional stateful connection-tracking table (TCP / UDP / ICMP)
  * real-time logging, statistics and a `rich` terminal dashboard

Layers (all in this file, kept strictly separate):
  1. Parsing / validation   -> AddrSpec, PortSpec, Rule, Packet, RuleSet.from_dict
  2. Matching engine        -> Rule.matches, RuleSet.evaluate
  3. Stateful tracking      -> ConnTracker
  4. Firewall (glue)        -> Firewall, Stats, TrafficLogger
  5. UI                     -> render helpers, FirewallShell, argparse CLI

Requires Python 3.10+ and `rich`.  This is an educational simulator: it never
touches the network and never inspects real packets.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import shlex
import sys
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Union

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MIN_PORT, MAX_PORT = 1, 65535
MAX_RULES = 10_000
MAX_RULE_FILE_BYTES = 1 * 1024 * 1024
MAX_TRAFFIC_FILE_BYTES = 25 * 1024 * 1024
MAX_PACKETS = 200_000


# ════════════════════════════════════════════════════════════════════════════
# 1. Errors, enums, parsing & validation
# ════════════════════════════════════════════════════════════════════════════
class FirewallError(ValueError):
    """Base class for every user-facing error raised by this program."""


class RuleError(FirewallError):
    """Invalid firewall rule or rule file."""


class PacketError(FirewallError):
    """Invalid synthetic packet or traffic file."""


class Action(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    LOG = "LOG"  # non-terminating: record the match, keep evaluating

    @classmethod
    def parse(cls, value: Any) -> "Action":
        if isinstance(value, str):
            try:
                return cls(value.strip().upper())
            except ValueError:
                pass
        raise RuleError(f"invalid action {value!r}; expected ALLOW, DENY or LOG")


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ANY = "ANY"  # rules only

    @classmethod
    def parse(cls, value: Any, *, allow_any: bool, exc: type[FirewallError]) -> "Protocol":
        if isinstance(value, str):
            try:
                proto = cls(value.strip().upper())
            except ValueError:
                proto = None
            if proto is not None and (allow_any or proto is not cls.ANY):
                return proto
        names = "TCP, UDP, ICMP" + (", ANY" if allow_any else "")
        raise exc(f"invalid protocol {value!r}; expected one of {names}")


def _port_number(value: Any, exc: type[FirewallError]) -> int:
    """Parse a single port, enforcing 1-65535 without ever raising a raw exception."""
    if isinstance(value, bool):
        raise exc(f"invalid port {value!r}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not (text.isascii() and text.isdecimal()):
            raise exc(f"invalid port {value!r}: not a number")
        if len(text) > 5:  # also guards against huge-integer parsing
            raise exc(f"port {text[:12]!r} out of range {MIN_PORT}-{MAX_PORT}")
        number = int(text)
    else:
        raise exc(f"invalid port {value!r}")
    if not MIN_PORT <= number <= MAX_PORT:
        raise exc(f"port {number} out of range {MIN_PORT}-{MAX_PORT}")
    return number


@dataclass(frozen=True)
class PortSpec:
    """A set of port ranges. Empty `ranges` means "any"."""

    ranges: tuple[tuple[int, int], ...] = ()
    text: str = "any"

    @property
    def is_any(self) -> bool:
        return not self.ranges

    def matches(self, port: int | None) -> bool:
        if not self.ranges:
            return True
        if port is None:  # e.g. ICMP has no ports -> a port-constrained rule cannot match
            return False
        return any(lo <= port <= hi for lo, hi in self.ranges)


def parse_port_spec(value: Any) -> PortSpec:
    """Accepts None, 'any', '*', 80, '80', '1024-65535', '80,443,8000-8100'."""
    if value is None:
        return PortSpec()
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise RuleError(f"invalid port specification {value!r}")
    text = str(value).strip()
    if text.lower() in ("any", "*"):
        return PortSpec()
    ranges: list[tuple[int, int]] = []
    for part in text.split(","):
        part = part.strip()
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = _port_number(lo_s, RuleError), _port_number(hi_s, RuleError)
            if lo > hi:
                raise RuleError(f"invalid port range {part!r}: start is greater than end")
        else:
            lo = hi = _port_number(part, RuleError)
        ranges.append((lo, hi))
    return PortSpec(tuple(ranges), text)


@dataclass(frozen=True)
class AddrSpec:
    """A set of IP networks. Empty `networks` means "any"."""

    networks: tuple[IPNetwork, ...] = ()
    text: str = "any"

    @property
    def is_any(self) -> bool:
        return not self.networks

    def matches(self, ip: IPAddress) -> bool:
        if not self.networks:
            return True
        # `address in network` is False for mismatched IP versions (v4 vs v6).
        return any(ip in net for net in self.networks)


def _addr_item(part: str) -> list[IPNetwork]:
    if "-" in part:  # explicit range: 10.0.0.1-10.0.0.50
        lo_s, hi_s = (s.strip() for s in part.split("-", 1))
        try:
            lo, hi = ipaddress.ip_address(lo_s), ipaddress.ip_address(hi_s)
        except ValueError as exc:
            raise RuleError(f"invalid IP range {part!r}: {exc}") from None
        if lo.version != hi.version:
            raise RuleError(f"invalid IP range {part!r}: mixed IPv4/IPv6")
        if lo > hi:
            raise RuleError(f"invalid IP range {part!r}: start is greater than end")
        return list(ipaddress.summarize_address_range(lo, hi))
    try:  # single IP -> /32 or /128; CIDR must not have host bits set (catches typos)
        return [ipaddress.ip_network(part, strict=True)]
    except ValueError as exc:
        raise RuleError(f"invalid address/CIDR {part!r}: {exc}") from None


def parse_addr_spec(value: Any) -> AddrSpec:
    """Accepts None, 'any', '*', '10.0.0.5', '10.0.0.0/8', '10.0.0.1-10.0.0.50', or a comma list."""
    if value is None:
        return AddrSpec()
    if not isinstance(value, str):
        raise RuleError(f"address must be a string, got {type(value).__name__}")
    text = value.strip()
    if text.lower() in ("any", "*"):
        return AddrSpec()
    if not text:
        raise RuleError("empty address specification")
    nets: list[IPNetwork] = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise RuleError(f"empty item in address list {text!r}")
        nets.extend(_addr_item(part))
    merged: list[IPNetwork] = []
    for version in (4, 6):  # collapse_addresses requires a single IP version
        merged.extend(ipaddress.collapse_addresses([n for n in nets if n.version == version]))
    return AddrSpec(tuple(merged), text)


_RULE_KEYS = {"action", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "description"}


@dataclass(eq=False)  # identity comparison: two identical-looking rules stay distinct
class Rule:
    action: Action
    protocol: Protocol
    src: AddrSpec
    dst: AddrSpec
    sport: PortSpec
    dport: PortSpec
    description: str = ""
    hits: int = 0
    bytes: int = 0

    @classmethod
    def from_dict(cls, data: Any) -> "Rule":
        if not isinstance(data, dict):
            raise RuleError("a rule must be a JSON object")
        unknown = set(data) - _RULE_KEYS
        if unknown:
            raise RuleError(f"unknown field(s): {', '.join(sorted(map(str, unknown)))}")
        if "action" not in data:
            raise RuleError("missing required field 'action'")
        proto = Protocol.parse(data.get("protocol", "ANY"), allow_any=True, exc=RuleError)
        sport = parse_port_spec(data.get("src_port"))
        dport = parse_port_spec(data.get("dst_port"))
        if proto is Protocol.ICMP and not (sport.is_any and dport.is_any):
            raise RuleError("ICMP rules cannot specify ports")
        desc = data.get("description", "")
        if not isinstance(desc, str) or len(desc) > 200:
            raise RuleError("'description' must be a string of at most 200 characters")
        return cls(
            action=Action.parse(data["action"]),
            protocol=proto,
            src=parse_addr_spec(data.get("src_ip")),
            dst=parse_addr_spec(data.get("dst_ip")),
            sport=sport,
            dport=dport,
            description=desc,
        )

    def to_dict(self) -> dict[str, str]:
        out = {
            "action": self.action.value,
            "protocol": self.protocol.value,
            "src_ip": self.src.text,
            "dst_ip": self.dst.text,
            "src_port": self.sport.text,
            "dst_port": self.dport.text,
        }
        if self.description:
            out["description"] = self.description
        return out

    # 5-tuple match: protocol, src IP, dst IP, src port, dst port.
    def matches(self, p: "Packet") -> bool:
        return (
            (self.protocol is Protocol.ANY or self.protocol is p.protocol)
            and self.src.matches(p.src_ip)
            and self.dst.matches(p.dst_ip)
            and self.sport.matches(p.src_port)
            and self.dport.matches(p.dst_port)
        )


TCP_FLAGS = frozenset({"SYN", "ACK", "FIN", "RST", "PSH", "URG"})
_PACKET_KEYS = {"protocol", "src_ip", "dst_ip", "src_port", "dst_port", "flags", "size", "time"}


def _parse_ip(value: Any, label: str) -> IPAddress:
    if not isinstance(value, str):
        raise PacketError(f"{label} must be an IP address string")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        raise PacketError(f"invalid {label} {value!r}") from None


def _parse_flags(value: Any) -> frozenset[str]:
    if value is None:
        return frozenset()
    if isinstance(value, str):
        items = [s for s in value.replace("|", ",").replace(" ", ",").split(",") if s.strip()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise PacketError(f"invalid flags {value!r}")
    flags = set()
    for item in items:
        name = str(item).strip().upper()
        if name not in TCP_FLAGS:
            raise PacketError(f"invalid TCP flag {item!r}; expected any of {', '.join(sorted(TCP_FLAGS))}")
        flags.add(name)
    return frozenset(flags)


@dataclass(frozen=True)
class Packet:
    protocol: Protocol
    src_ip: IPAddress
    dst_ip: IPAddress
    src_port: int | None = None
    dst_port: int | None = None
    flags: frozenset[str] = frozenset()
    size: int = 64
    timestamp: float | None = None  # simulation clock; None -> wall clock at processing

    @classmethod
    def from_dict(cls, data: Any, *, base_time: float | None = None) -> "Packet":
        if not isinstance(data, dict):
            raise PacketError("a packet must be a JSON object")
        unknown = set(data) - _PACKET_KEYS
        if unknown:
            raise PacketError(f"unknown field(s): {', '.join(sorted(map(str, unknown)))}")
        proto = Protocol.parse(data.get("protocol"), allow_any=False, exc=PacketError)
        src, dst = _parse_ip(data.get("src_ip"), "src_ip"), _parse_ip(data.get("dst_ip"), "dst_ip")
        if src.version != dst.version:
            raise PacketError("source and destination must be the same IP version")
        sport, dport = data.get("src_port"), data.get("dst_port")
        if proto is Protocol.ICMP:
            if sport is not None or dport is not None:
                raise PacketError("ICMP packets have no ports")
            sport = dport = None
        else:
            if sport is None or dport is None:
                raise PacketError(f"{proto.value} packets require src_port and dst_port")
            sport, dport = _port_number(sport, PacketError), _port_number(dport, PacketError)
        flags = _parse_flags(data.get("flags"))
        if flags and proto is not Protocol.TCP:
            raise PacketError("flags are only valid for TCP packets")
        size = data.get("size", 64)
        if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 65535:
            raise PacketError("size must be an integer between 1 and 65535")
        ts = None
        if "time" in data:
            t = data["time"]
            if isinstance(t, bool) or not isinstance(t, (int, float)) or t < 0:
                raise PacketError("time must be a non-negative number (seconds offset)")
            ts = (base_time if base_time is not None else time.time()) + float(t)
        return cls(proto, src, dst, sport, dport, flags, size, ts)

    def reversed(self, flags: frozenset[str] | None = None, size: int | None = None) -> "Packet":
        return Packet(self.protocol, self.dst_ip, self.src_ip, self.dst_port, self.src_port,
                      self.flags if flags is None else flags, self.size if size is None else size, None)


def endpoint(ip: IPAddress, port: int | None) -> str:
    if port is None:
        return str(ip)
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def parse_endpoint(text: str, proto: Protocol) -> tuple[str, str | None]:
    """'1.2.3.4:80' / '[2001:db8::1]:80' / '1.2.3.4' (ICMP) -> (host, port-or-None)."""
    text = text.strip()
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise PacketError(f"invalid endpoint {text!r}; expected [addr]:port")
        return host, (rest[1:] or None) if rest else None
    if proto is Protocol.ICMP:
        return text, None
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, port
    raise PacketError(f"invalid endpoint {text!r}; expected IP:PORT (IPv6: [addr]:port)")


# ════════════════════════════════════════════════════════════════════════════
# 2. Rule set & packet-matching engine
# ════════════════════════════════════════════════════════════════════════════
@dataclass
class Verdict:
    action: Action
    rule: Rule | None  # terminating rule (None -> default policy)
    position: int | None  # 1-based
    log_hits: list[tuple[int, Rule]] = field(default_factory=list)


def read_json_file(path: Path, max_bytes: int) -> Any:
    try:
        if path.stat().st_size > max_bytes:
            raise FirewallError(f"{path}: file too large (limit {max_bytes // 1024} KiB)")
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise FirewallError(f"{path}: invalid JSON ({exc})") from None
    except UnicodeDecodeError:
        raise FirewallError(f"{path}: not valid UTF-8 text") from None
    except OSError as exc:
        raise FirewallError(f"cannot read {path}: {exc.strerror or exc}") from None


class RuleSet:
    """Ordered rules + default policy. Evaluation is top-down, first terminating match wins."""

    def __init__(self, default_policy: Action = Action.DENY) -> None:
        self.rules: list[Rule] = []
        self.default_policy = self._check_policy(default_policy)

    @staticmethod
    def _check_policy(value: Any) -> Action:
        action = value if isinstance(value, Action) else Action.parse(value)
        if action is Action.LOG:
            raise RuleError("default policy must be ALLOW or DENY")
        return action

    def set_default_policy(self, value: Any) -> None:
        self.default_policy = self._check_policy(value)

    def add(self, rule: Rule, position: int | None = None) -> int:
        if len(self.rules) >= MAX_RULES:
            raise RuleError(f"rule limit reached ({MAX_RULES})")
        pos = len(self.rules) + 1 if position is None else position
        if not 1 <= pos <= len(self.rules) + 1:
            raise RuleError(f"position must be between 1 and {len(self.rules) + 1}")
        self.rules.insert(pos - 1, rule)
        return pos

    def remove(self, position: int) -> Rule:
        self._check_pos(position)
        return self.rules.pop(position - 1)

    def move(self, position: int, new_position: int) -> None:
        self._check_pos(position)
        self._check_pos(new_position)
        self.rules.insert(new_position - 1, self.rules.pop(position - 1))

    def _check_pos(self, position: int) -> None:
        if not 1 <= position <= len(self.rules):
            raise RuleError(f"no rule at position {position} (have {len(self.rules)})")

    def evaluate(self, packet: Packet) -> Verdict:
        log_hits: list[tuple[int, Rule]] = []
        for pos, rule in enumerate(self.rules, start=1):
            if not rule.matches(packet):
                continue
            if rule.action is Action.LOG:
                log_hits.append((pos, rule))
                continue
            return Verdict(rule.action, rule, pos, log_hits)
        return Verdict(self.default_policy, None, None, log_hits)

    # -- persistence ---------------------------------------------------------
    @classmethod
    def from_dict(cls, data: Any) -> "RuleSet":
        if not isinstance(data, dict):
            raise RuleError("rule file must be a JSON object with 'default_policy' and 'rules'")
        unknown = set(data) - {"default_policy", "rules"}
        if unknown:
            raise RuleError(f"unknown top-level field(s): {', '.join(sorted(map(str, unknown)))}")
        rs = cls(cls._check_policy(data.get("default_policy", "DENY")))
        rules = data.get("rules", [])
        if not isinstance(rules, list):
            raise RuleError("'rules' must be a list")
        if len(rules) > MAX_RULES:
            raise RuleError(f"too many rules (limit {MAX_RULES})")
        for i, raw in enumerate(rules, start=1):
            try:
                rs.rules.append(Rule.from_dict(raw))
            except RuleError as exc:
                raise RuleError(f"rule #{i}: {exc}") from None
        return rs

    def to_dict(self) -> dict[str, Any]:
        return {"default_policy": self.default_policy.value, "rules": [r.to_dict() for r in self.rules]}

    @classmethod
    def load(cls, path: str | Path) -> "RuleSet":
        path = Path(path)
        try:
            return cls.from_dict(read_json_file(path, MAX_RULE_FILE_BYTES))
        except RuleError as exc:
            raise RuleError(f"{path}: {exc}") from None

    def save(self, path: str | Path) -> None:
        path = Path(path)
        try:
            path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            raise FirewallError(f"cannot write {path}: {exc.strerror or exc}") from None


def load_packets(path: str | Path) -> list[Packet]:
    """Load mock traffic: JSON array, {"packets": [...]}, or JSON Lines (.jsonl)."""
    path = Path(path)
    if path.suffix.lower() == ".jsonl":
        try:
            if path.stat().st_size > MAX_TRAFFIC_FILE_BYTES:
                raise PacketError(f"{path}: file too large")
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise PacketError(f"cannot read {path}: {exc.strerror or exc}") from None
        except UnicodeDecodeError:
            raise PacketError(f"{path}: not valid UTF-8 text") from None
        items: list[Any] = []
        for n, line in enumerate(lines, start=1):
            if line.strip():
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise PacketError(f"{path}: line {n}: invalid JSON ({exc})") from None
    else:
        data = read_json_file(path, MAX_TRAFFIC_FILE_BYTES)
        items = data.get("packets") if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise PacketError(f"{path}: expected a JSON array or an object with a 'packets' array")
    return packets_from_items(items, label=str(path))


def packets_from_items(items: list[Any], label: str = "traffic") -> list[Packet]:
    if len(items) > MAX_PACKETS:
        raise PacketError(f"{label}: too many packets (limit {MAX_PACKETS})")
    base = time.time()
    out = []
    for i, item in enumerate(items, start=1):
        try:
            out.append(Packet.from_dict(item, base_time=base))
        except PacketError as exc:
            raise PacketError(f"{label}: packet #{i}: {exc}") from None
    return out


# ════════════════════════════════════════════════════════════════════════════
# 3. Stateful connection tracking (ConnTrack)
# ════════════════════════════════════════════════════════════════════════════
class ConnState(str, Enum):
    NEW = "NEW"  # UDP / ICMP: first packet seen, no reply yet
    SYN = "SYN"  # TCP: SYN seen from originator
    SYN_ACK = "SYN-ACK"  # TCP: SYN-ACK seen from responder
    ESTABLISHED = "ESTABLISHED"
    FIN = "FIN"  # TCP: teardown in progress
    CLOSED = "CLOSED"  # TCP: closed (final ACK or RST); lingers briefly, then expires


STATE_STYLE = {
    ConnState.NEW: "cyan", ConnState.SYN: "yellow", ConnState.SYN_ACK: "yellow",
    ConnState.ESTABLISHED: "green", ConnState.FIN: "magenta", ConnState.CLOSED: "dim",
}

# Idle timeouts in (simulated) seconds.
TCP_TIMEOUTS = {ConnState.SYN: 30, ConnState.SYN_ACK: 30, ConnState.ESTABLISHED: 300,
                ConnState.FIN: 60, ConnState.CLOSED: 10}
UDP_TIMEOUTS = {ConnState.NEW: 30, ConnState.ESTABLISHED: 120}
ICMP_TIMEOUT = 30


def tcp_flags_sane(flags: frozenset[str]) -> bool:
    """Reject flag combinations that no legitimate TCP stack sends (NULL, SYN+FIN, SYN+RST, FIN+RST)."""
    if not flags:
        return False
    return not ({"SYN", "FIN"} <= flags or {"SYN", "RST"} <= flags or {"FIN", "RST"} <= flags)


def is_new_connection(p: Packet) -> bool:
    if p.protocol is Protocol.TCP:
        return "SYN" in p.flags and "ACK" not in p.flags
    return True


@dataclass
class ConnEntry:
    protocol: Protocol
    src_ip: IPAddress  # originator = whoever sent the first packet
    src_port: int | None
    dst_ip: IPAddress
    dst_port: int | None
    state: ConnState
    created: float
    last_seen: float
    packets: int = 1
    bytes: int = 0
    fin_from: set[str] = field(default_factory=set)

    def timeout(self) -> float:
        if self.protocol is Protocol.TCP:
            return TCP_TIMEOUTS[self.state]
        if self.protocol is Protocol.UDP:
            return UDP_TIMEOUTS[self.state]
        return ICMP_TIMEOUT


FlowKey = tuple


class ConnTracker:
    def __init__(self, max_entries: int = 4096) -> None:
        self.max_entries = max_entries
        self.table: dict[FlowKey, ConnEntry] = {}
        self.created = self.expired = 0
        self._last_gc = 0.0

    @staticmethod
    def _key(proto: Protocol, sip: IPAddress, sport: int | None, dip: IPAddress, dport: int | None) -> FlowKey:
        return (proto, sip, sport, dip, dport)

    def lookup(self, p: Packet) -> tuple[ConnEntry | None, bool]:
        """Return (entry, is_reply). The table is keyed by the originator's direction."""
        entry = self.table.get(self._key(p.protocol, p.src_ip, p.src_port, p.dst_ip, p.dst_port))
        if entry:
            return entry, False
        entry = self.table.get(self._key(p.protocol, p.dst_ip, p.dst_port, p.src_ip, p.src_port))
        return (entry, True) if entry else (None, False)

    def create(self, p: Packet, now: float) -> ConnEntry | None:
        if len(self.table) >= self.max_entries:
            self.expire(now, force=True)
            if len(self.table) >= self.max_entries:
                return None  # table full: refuse new flows rather than evict live ones
        state = ConnState.SYN if p.protocol is Protocol.TCP else ConnState.NEW
        entry = ConnEntry(p.protocol, p.src_ip, p.src_port, p.dst_ip, p.dst_port, state, now, now, 1, p.size)
        self.table[self._key(p.protocol, p.src_ip, p.src_port, p.dst_ip, p.dst_port)] = entry
        self.created += 1
        return entry

    def remove(self, entry: ConnEntry) -> None:
        self.table.pop(self._key(entry.protocol, entry.src_ip, entry.src_port, entry.dst_ip, entry.dst_port), None)

    def expire(self, now: float, force: bool = False) -> int:
        if not force and now - self._last_gc < 1.0 and now >= self._last_gc:
            return 0
        self._last_gc = now
        dead = [k for k, e in self.table.items() if now - e.last_seen > e.timeout()]
        for k in dead:
            del self.table[k]
        self.expired += len(dead)
        return len(dead)

    def flush(self) -> int:
        n = len(self.table)
        self.table.clear()
        return n

    def advance(self, e: ConnEntry, p: Packet, is_reply: bool, now: float) -> bool:
        """Apply the packet to the connection's state machine. False -> packet is invalid here."""
        ok = self._transition(e, p, is_reply)
        if ok:
            e.last_seen = now
            e.packets += 1
            e.bytes += p.size
        return ok

    @staticmethod
    def _transition(e: ConnEntry, p: Packet, is_reply: bool) -> bool:
        if e.protocol is not Protocol.TCP:  # UDP / ICMP: a reply makes the flow ESTABLISHED
            if is_reply and e.state is ConnState.NEW:
                e.state = ConnState.ESTABLISHED
            return True
        f = p.flags
        syn, ack, fin, rst = "SYN" in f, "ACK" in f, "FIN" in f, "RST" in f
        side = "reply" if is_reply else "orig"
        s = e.state
        if rst:  # simplified: a RST always tears the connection down
            e.state = ConnState.CLOSED
            return True
        if s is ConnState.SYN:
            if not is_reply and syn and not ack:  # SYN retransmission
                return True
            if is_reply and syn and ack:
                e.state = ConnState.SYN_ACK
                return True
            return False
        if s is ConnState.SYN_ACK:
            if (is_reply and syn and ack) or (not is_reply and syn and not ack):  # retransmissions
                return True
            if not is_reply and ack and not syn and not fin:
                e.state = ConnState.ESTABLISHED
                return True
            return False
        if s is ConnState.ESTABLISHED:
            if syn:
                return False
            if fin:
                e.fin_from.add(side)
                e.state = ConnState.FIN
                return True
            return ack
        if s is ConnState.FIN:
            if syn:
                return False
            if fin:
                e.fin_from.add(side)
                return True
            if ack:
                if len(e.fin_from) == 2:  # both directions closed, final ACK
                    e.state = ConnState.CLOSED
                return True
            return False
        return ack and not syn and not fin  # CLOSED: tolerate trailing ACKs only


# ════════════════════════════════════════════════════════════════════════════
# 4. Firewall core: decisions, statistics, logging
# ════════════════════════════════════════════════════════════════════════════
@dataclass
class Decision:
    action: Action  # ALLOW or DENY
    source: str  # RULE | DEFAULT | CONNTRACK | INVALID | TABLE-FULL
    rule: Rule | None = None
    position: int | None = None
    reason: str = ""
    log_hits: list[int] = field(default_factory=list)
    conn_state: str | None = None

    def summary(self) -> str:
        if self.source == "RULE":
            text = f"rule #{self.position}"
        elif self.source == "DEFAULT":
            text = "default policy"
        elif self.source == "CONNTRACK":
            text = f"conntrack: {self.reason}"
        elif self.source == "INVALID":
            text = f"invalid: {self.reason}"
        else:
            text = "conntrack table full"
        if self.log_hits:
            text += " +LOG " + ",".join(f"#{n}" for n in self.log_hits)
        return text


@dataclass
class LogEntry:
    seq: int
    ts: float
    packet: Packet
    decision: Decision

    def to_dict(self) -> dict[str, Any]:
        p, d = self.packet, self.decision
        return {
            "seq": self.seq,
            "time": datetime.fromtimestamp(self.ts, timezone.utc).isoformat(timespec="milliseconds"),
            "action": d.action.value,
            "protocol": p.protocol.value,
            "src": endpoint(p.src_ip, p.src_port),
            "dst": endpoint(p.dst_ip, p.dst_port),
            "flags": sorted(p.flags),
            "size": p.size,
            "matched_by": d.summary(),
            "rule_position": d.position,
            "conn_state": d.conn_state,
        }


class TrafficLogger:
    """In-memory ring buffer for the dashboard, plus optional JSON-Lines file output."""

    def __init__(self, path: Path | None = None, capacity: int = 500) -> None:
        self.entries: deque[LogEntry] = deque(maxlen=capacity)
        self.path = path
        self._fh = None
        self._seq = 0
        if path is not None:  # fail early on an unwritable path
            self._open()

    def _open(self) -> None:
        try:
            self._fh = open(self.path, "a", encoding="utf-8")  # type: ignore[arg-type]
        except OSError as exc:
            raise FirewallError(f"cannot open log file {self.path}: {exc.strerror or exc}") from None

    def record(self, packet: Packet, decision: Decision, ts: float) -> LogEntry:
        self._seq += 1
        entry = LogEntry(self._seq, ts, packet, decision)
        self.entries.append(entry)
        if self._fh is not None:
            self._fh.write(json.dumps(entry.to_dict()) + "\n")
            self._fh.flush()  # real-time: survive Ctrl+C
        return entry

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    @property
    def last(self) -> LogEntry | None:
        return self.entries[-1] if self.entries else None


class Stats:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.total = self.allowed = self.denied = 0
        self.bytes_allowed = self.bytes_denied = 0
        self.by_proto: Counter[str] = Counter()
        self.by_source: Counter[str] = Counter()
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self.proc_ns = 0

    def record(self, p: Packet, d: Decision, now: float, ns: int) -> None:
        self.total += 1
        if d.action is Action.ALLOW:
            self.allowed += 1
            self.bytes_allowed += p.size
        else:
            self.denied += 1
            self.bytes_denied += p.size
        self.by_proto[p.protocol.value] += 1
        self.by_source[d.source] += 1
        self.first_ts = now if self.first_ts is None else min(self.first_ts, now)
        self.last_ts = now if self.last_ts is None else max(self.last_ts, now)
        self.proc_ns += ns

    @property
    def window(self) -> float:
        """Observed traffic time span, floored at 1 s so tiny bursts don't report absurd rates."""
        span = (self.last_ts - self.first_ts) if self.first_ts is not None and self.last_ts is not None else 0.0
        return max(span, 1.0)

    @property
    def pps(self) -> float:
        return self.total / self.window

    @property
    def bps(self) -> float:
        return (self.bytes_allowed + self.bytes_denied) * 8 / self.window

    @property
    def avg_proc_us(self) -> float:
        return (self.proc_ns / self.total) / 1000 if self.total else 0.0


class Firewall:
    def __init__(self, ruleset: RuleSet | None = None, *, stateful: bool = False,
                 logger: TrafficLogger | None = None, max_conns: int = 4096) -> None:
        self.ruleset = ruleset or RuleSet()
        self.stateful = stateful
        self.conntrack = ConnTracker(max_conns)
        self.logger = logger or TrafficLogger()
        self.stats = Stats()
        self.clock = time.time()

    def process(self, packet: Packet) -> LogEntry:
        t0 = time.perf_counter_ns()
        now = packet.timestamp if packet.timestamp is not None else time.time()
        decision = self._decide(packet, now)
        elapsed = time.perf_counter_ns() - t0
        self.clock = max(self.clock, now)
        self.stats.record(packet, decision, now, elapsed)
        return self.logger.record(packet, decision, now)

    def reset_stats(self) -> None:
        self.stats.reset()
        for rule in self.ruleset.rules:
            rule.hits = rule.bytes = 0

    # -- decision pipeline ---------------------------------------------------
    def _decide(self, p: Packet, now: float) -> Decision:
        if not self.stateful:
            return self._evaluate_rules(p)

        self.conntrack.expire(now)
        if p.protocol is Protocol.TCP and not tcp_flags_sane(p.flags):
            return Decision(Action.DENY, "INVALID", reason="illegal TCP flag combination")

        entry, is_reply = self.conntrack.lookup(p)
        if entry and entry.state is ConnState.CLOSED and not is_reply and is_new_connection(p):
            self.conntrack.remove(entry)  # port reuse after close: start a fresh connection
            entry = None

        if entry:
            before = entry.state.value
            if self.conntrack.advance(entry, p, is_reply, now):
                after = entry.state.value
                arrow = f"{before}→{after}" if before != after else after
                direction = "reply" if is_reply else "original"
                return Decision(Action.ALLOW, "CONNTRACK", reason=f"{direction} dir, {arrow}", conn_state=after)
            return Decision(Action.DENY, "INVALID", reason=f"not valid in state {before}", conn_state=before)

        if p.protocol is Protocol.TCP and not is_new_connection(p):
            return Decision(Action.DENY, "INVALID", reason="TCP packet with no tracked connection")

        decision = self._evaluate_rules(p)
        if decision.action is Action.ALLOW:
            created = self.conntrack.create(p, now)
            if created is None:
                return Decision(Action.DENY, "TABLE-FULL", reason="connection table full", log_hits=decision.log_hits)
            decision.conn_state = created.state.value
        return decision

    def _evaluate_rules(self, p: Packet) -> Decision:
        v = self.ruleset.evaluate(p)
        for _, rule in v.log_hits:
            rule.hits += 1
            rule.bytes += p.size
        logged = [pos for pos, _ in v.log_hits]
        if v.rule is not None:
            v.rule.hits += 1
            v.rule.bytes += p.size
            return Decision(v.action, "RULE", v.rule, v.position, f"matched rule #{v.position}", logged)
        return Decision(v.action, "DEFAULT", reason="no rule matched", log_hits=logged)


# ════════════════════════════════════════════════════════════════════════════
# 5. UI layer (rich)
# ════════════════════════════════════════════════════════════════════════════
ACTION_STYLE = {Action.ALLOW: "bold green", Action.DENY: "bold red", Action.LOG: "bold yellow"}


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GiB"


def rules_table(fw: Firewall, limit: int | None = None) -> Table:
    t = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan", pad_edge=False)
    for col, kw in (("#", {"justify": "right"}), ("Action", {}), ("Proto", {}), ("Source", {}),
                    ("Destination", {}), ("SPort", {}), ("DPort", {}), ("Hits", {"justify": "right"}),
                    ("Description", {"overflow": "ellipsis", "ratio": 1, "min_width": 8})):
        t.add_column(col, **({"no_wrap": True} | kw))
    rules = fw.ruleset.rules if limit is None else fw.ruleset.rules[:limit]
    for pos, r in enumerate(rules, start=1):
        t.add_row(str(pos), Text(r.action.value, style=ACTION_STYLE[r.action]), r.protocol.value,
                  Text(r.src.text), Text(r.dst.text), Text(r.sport.text), Text(r.dport.text),
                  str(r.hits), Text(r.description))
    if limit is not None and len(fw.ruleset.rules) > limit:
        t.add_row("…", Text(f"{len(fw.ruleset.rules) - limit} more", style="dim"), *[""] * 7)
    pol = fw.ruleset.default_policy
    t.add_row("∞", Text(pol.value, style=ACTION_STYLE[pol]), "ANY", "any", "any", "any", "any", "",
              Text("DEFAULT POLICY (implicit last rule)", style="dim"))
    return t


def rules_panel(fw: Firewall, limit: int | None = None) -> Panel:
    return Panel(rules_table(fw, limit), title="[bold]Active Rule Set[/]", border_style="cyan")


def conntrack_panel(fw: Firewall, limit: int | None = 12) -> Panel:
    t = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan", pad_edge=False)
    for col, kw in (("Proto", {}), ("Originator", {}), ("Responder", {}), ("State", {}),
                    ("Pkts", {"justify": "right"}), ("Bytes", {"justify": "right"}),
                    ("TTL", {"justify": "right"})):
        t.add_column(col, **({"no_wrap": True} | kw))
    entries = sorted(fw.conntrack.table.values(), key=lambda e: e.last_seen, reverse=True)
    for e in entries[:limit]:
        ttl = max(0.0, e.timeout() - (fw.clock - e.last_seen))
        t.add_row(e.protocol.value, endpoint(e.src_ip, e.src_port), endpoint(e.dst_ip, e.dst_port),
                  Text(e.state.value, style=STATE_STYLE[e.state]), str(e.packets), _fmt_bytes(e.bytes), f"{ttl:.0f}s")
    if limit is not None and len(entries) > limit:
        t.add_row("…", Text(f"{len(entries) - limit} more", style="dim"), "", "", "", "", "")
    mode = "[green]ON[/]" if fw.stateful else "[yellow]OFF (stateless)[/]"
    return Panel(t, title=f"[bold]Connection Tracking[/] · stateful {mode} · {len(fw.conntrack.table)} flow(s)",
                 border_style="magenta")


def format_log_line(e: LogEntry) -> Text:
    p, d = e.packet, e.decision
    line = Text()
    line.append(datetime.fromtimestamp(e.ts).strftime("%H:%M:%S.%f")[:-3] + " ", style="dim")
    line.append(f"{d.action.value:<5} ", style=ACTION_STYLE[d.action])
    line.append(f"{p.protocol.value:<4} ")
    line.append(f"{endpoint(p.src_ip, p.src_port)} → {endpoint(p.dst_ip, p.dst_port)}")
    if p.flags:
        line.append(f" [{','.join(sorted(p.flags))}]", style="yellow")
    line.append(f" {p.size}B ", style="dim")
    line.append(d.summary(), style="red" if d.source in ("INVALID", "TABLE-FULL") else "cyan")
    return line


def logs_panel(fw: Firewall, n: int = 12) -> Panel:
    t = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan", pad_edge=False)
    for col in ("Time", "Action", "Proto", "Source", "Destination", "Flags", "Size", "Matched by"):
        t.add_column(col, no_wrap=True, overflow="ellipsis")
    for e in list(fw.logger.entries)[-n:]:
        p, d = e.packet, e.decision
        t.add_row(datetime.fromtimestamp(e.ts).strftime("%H:%M:%S.%f")[:-3],
                  Text(d.action.value, style=ACTION_STYLE[d.action]), p.protocol.value,
                  endpoint(p.src_ip, p.src_port), endpoint(p.dst_ip, p.dst_port),
                  ",".join(sorted(p.flags)), str(p.size), Text(d.summary()))
    return Panel(t, title="[bold]Live Traffic Log[/]", border_style="green")


def stats_panel(fw: Firewall) -> Panel:
    s = fw.stats
    pct = (lambda n: f"{100 * n / s.total:.1f}%") if s.total else (lambda n: "-")
    g = Table.grid(padding=(0, 2))
    g.add_column(style="bold")
    g.add_column()
    g.add_row("Mode", "stateful" if fw.stateful else "stateless")
    g.add_row("Packets", str(s.total))
    g.add_row("Allowed", Text(f"{s.allowed} ({pct(s.allowed)}) · {_fmt_bytes(s.bytes_allowed)}", style="green"))
    g.add_row("Dropped", Text(f"{s.denied} ({pct(s.denied)}) · {_fmt_bytes(s.bytes_denied)}", style="red"))
    g.add_row("Decided by", ", ".join(f"{k.lower()}={v}" for k, v in sorted(s.by_source.items())) or "-")
    g.add_row("Protocols", ", ".join(f"{k}={v}" for k, v in sorted(s.by_proto.items())) or "-")
    g.add_row("Throughput", f"{s.pps:.1f} pkt/s · {s.bps / 1000:.1f} kbit/s")
    g.add_row("Avg. proc. time", f"{s.avg_proc_us:.1f} µs/pkt")
    g.add_row("ConnTrack", f"{len(fw.conntrack.table)} live · {fw.conntrack.created} created · {fw.conntrack.expired} expired")
    top = sorted(((r.hits, i) for i, r in enumerate(fw.ruleset.rules, 1) if r.hits), reverse=True)[:3]
    g.add_row("Top rules", ", ".join(f"#{i} ({h} hits)" for h, i in top) or "-")
    return Panel(g, title="[bold]Processing Statistics[/]", border_style="yellow")


def dashboard_layout(fw: Firewall) -> Layout:
    root = Layout()
    root.split_column(Layout(name="head", size=3), Layout(name="body"))
    root["head"].update(Panel(
        Text.from_markup(
            f"[bold]Basic Firewall Simulator[/]   mode: "
            f"{'[green]STATEFUL[/]' if fw.stateful else '[yellow]STATELESS[/]'}   "
            f"default policy: [bold]{fw.ruleset.default_policy.value}[/]   packets: {fw.stats.total}   "
            "[dim]Ctrl+C to stop[/]"), border_style="blue"))
    root["body"].split_row(Layout(name="left", ratio=3), Layout(name="right", ratio=3))
    root["left"].split_column(Layout(rules_panel(fw, 9), ratio=1), Layout(conntrack_panel(fw, 8), ratio=1))
    root["right"].split_column(Layout(logs_panel(fw, 10), ratio=2), Layout(stats_panel(fw), ratio=2))
    return root


def run_replay(fw: Firewall, packets: list[Packet], delay: float, console: Console, live: bool = True) -> None:
    """Feed packets through the firewall, optionally animating the live dashboard."""
    processed = 0
    try:
        if live and console.is_terminal:
            with Live(dashboard_layout(fw), console=console, screen=True, refresh_per_second=10) as lv:
                for pkt in packets:
                    fw.process(pkt)
                    processed += 1
                    lv.update(dashboard_layout(fw))
                    time.sleep(max(delay, 0.0))
        else:
            for pkt in packets:
                console.print(format_log_line(fw.process(pkt)), highlight=False)
                processed += 1
    except KeyboardInterrupt:
        console.print("[yellow]Replay interrupted.[/]")
    console.print(f"[dim]Processed {processed}/{len(packets)} packet(s).[/]")
    console.print(Group(rules_panel(fw), conntrack_panel(fw), stats_panel(fw)))


# ── Built-in sample data (used by `demo`, `init-examples`, shell `sample`) ───
SAMPLE_RULES: dict[str, Any] = {
    "default_policy": "DENY",
    "rules": [
        {"action": "DENY", "protocol": "ANY", "src_ip": "203.0.113.0/24", "description": "Blocklist (TEST-NET-3 range)"},
        {"action": "ALLOW", "protocol": "TCP", "src_ip": "10.0.0.0/24", "dst_port": "22", "description": "SSH from management net"},
        {"action": "ALLOW", "protocol": "TCP", "dst_ip": "192.168.1.10", "dst_port": "80,443", "description": "Public web server"},
        {"action": "LOG", "protocol": "TCP", "dst_port": "23", "description": "Log telnet attempts"},
        {"action": "DENY", "protocol": "TCP", "dst_port": "23", "description": "Block telnet"},
        {"action": "ALLOW", "protocol": "TCP", "src_ip": "192.168.1.0/24", "dst_port": "80,443", "description": "LAN outbound web"},
        {"action": "ALLOW", "protocol": "UDP", "src_ip": "192.168.1.0/24", "dst_ip": "192.0.2.53", "dst_port": "53", "description": "LAN DNS"},
        {"action": "ALLOW", "protocol": "ICMP", "src_ip": "192.168.1.0/24", "description": "Ping outbound"},
    ],
}


def _pk(t: float, proto: str, src: str, dst: str, sport: int | None = None, dport: int | None = None,
        flags: list[str] | None = None, size: int = 60) -> dict[str, Any]:
    d: dict[str, Any] = {"time": t, "protocol": proto, "src_ip": src, "dst_ip": dst, "size": size}
    if sport is not None:
        d["src_port"], d["dst_port"] = sport, dport
    if flags is not None:
        d["flags"] = flags
    return d


_C, _S = "192.168.1.50", "198.51.100.7"  # LAN client, remote server (TEST-NET-2)
SAMPLE_TRAFFIC: list[dict[str, Any]] = [
    # LAN client opens an HTTPS connection (return traffic needs state or an explicit rule)
    _pk(0.0, "TCP", _C, _S, 51514, 443, ["SYN"]),
    _pk(0.1, "TCP", _S, _C, 443, 51514, ["SYN", "ACK"]),
    _pk(0.2, "TCP", _C, _S, 51514, 443, ["ACK"]),
    _pk(0.3, "TCP", _C, _S, 51514, 443, ["PSH", "ACK"], 517),
    _pk(0.5, "TCP", _S, _C, 443, 51514, ["PSH", "ACK"], 1400),
    # blocklisted scanner
    _pk(1.0, "TCP", "203.0.113.9", "192.168.1.10", 40000, 80, ["SYN"]),
    # outside client reaches the public web server
    _pk(1.1, "TCP", "198.51.100.77", "192.168.1.10", 40001, 443, ["SYN"]),
    _pk(1.2, "TCP", "192.168.1.10", "198.51.100.77", 443, 40001, ["SYN", "ACK"]),
    _pk(1.3, "TCP", "198.51.100.77", "192.168.1.10", 40001, 443, ["ACK"]),
    # telnet attempt: LOG + DENY
    _pk(1.5, "TCP", "198.51.100.99", "192.168.1.10", 44444, 23, ["SYN"]),
    # unsolicited ACK to an internal host
    _pk(2.0, "TCP", "198.51.100.50", "192.168.1.50", 55555, 8080, ["ACK"]),
    # SSH from management net
    _pk(2.1, "TCP", "10.0.0.5", "192.168.1.10", 50000, 22, ["SYN"]),
    _pk(2.2, "TCP", "192.168.1.10", "10.0.0.5", 22, 50000, ["SYN", "ACK"]),
    _pk(2.3, "TCP", "10.0.0.5", "192.168.1.10", 50000, 22, ["ACK"]),
    # DNS request/response
    _pk(2.5, "UDP", _C, "192.0.2.53", 53000, 53, None, 74),
    _pk(2.6, "UDP", "192.0.2.53", _C, 53, 53000, None, 120),
    # ping out / unsolicited ping in
    _pk(3.0, "ICMP", _C, _S),
    _pk(3.1, "ICMP", _S, _C),
    _pk(3.5, "ICMP", "198.51.100.200", _C),
    # graceful close of the HTTPS connection
    _pk(4.0, "TCP", _C, _S, 51514, 443, ["FIN", "ACK"]),
    _pk(4.1, "TCP", _S, _C, 443, 51514, ["ACK"]),
    _pk(4.2, "TCP", _S, _C, 443, 51514, ["FIN", "ACK"]),
    _pk(4.3, "TCP", _C, _S, 51514, 443, ["ACK"]),
    # NULL scan (no TCP flags) against the web server
    _pk(4.5, "TCP", "198.51.100.66", "192.168.1.10", 12345, 443, []),
]


# ── Interactive shell ────────────────────────────────────────────────────────
HELP_ROWS = [
    ("rules", "Show the active rule set"),
    ("add ACTION PROTO SRC DST SPORT DPORT [--pos N] [text]", "Add a rule (use 'any' for wildcards). e.g. add ALLOW tcp any 10.0.0.0/8 any 80,443"),
    ("del N", "Delete rule at position N"),
    ("move N M", "Move rule N to position M"),
    ("policy allow|deny", "Set the default policy"),
    ("stateful on|off", "Toggle connection tracking"),
    ("send PROTO SRC[:PORT] DST[:PORT] [FLAGS] [size=N]", "Test one packet. e.g. send tcp 1.2.3.4:5555 192.168.1.10:80 SYN"),
    ("packet", "Build a packet with interactive prompts"),
    ("session SRC:PORT DST:PORT", "Simulate a full TCP session (handshake, data, teardown)"),
    ("replay FILE|sample [DELAY]", "Replay a JSON/JSONL traffic file (live dashboard)"),
    ("conntrack | logs [N] | stats | dashboard", "Show tracking table, last N log lines, statistics, or everything"),
    ("load FILE | save FILE | sample", "Load / save rules, or load the built-in sample rules"),
    ("flush | reset", "Clear the connection table / reset statistics and hit counters"),
    ("help | quit", ""),
]


class FirewallShell:
    def __init__(self, fw: Firewall, console: Console) -> None:
        self.fw, self.console = fw, console
        self.commands = {
            "rules": self.do_rules, "add": self.do_add, "del": self.do_del, "delete": self.do_del,
            "move": self.do_move, "policy": self.do_policy, "stateful": self.do_stateful,
            "send": self.do_send, "packet": self.do_packet, "session": self.do_session,
            "replay": self.do_replay, "conntrack": self.do_conntrack, "ct": self.do_conntrack,
            "logs": self.do_logs, "stats": self.do_stats, "dashboard": self.do_dashboard,
            "load": self.do_load, "save": self.do_save, "sample": self.do_sample,
            "flush": self.do_flush, "reset": self.do_reset, "help": self.do_help, "?": self.do_help,
        }

    def run(self) -> None:
        c = self.console
        c.print(Panel.fit("[bold]Basic Firewall Simulator[/] — interactive shell\n"
                          "Type [cyan]help[/] for commands, [cyan]sample[/] to load demo rules, [cyan]quit[/] to exit.",
                          border_style="blue"))
        while True:
            mode = "stateful" if self.fw.stateful else "stateless"
            try:
                line = Prompt.ask(f"[bold cyan]fw[/][dim]({mode})[/]").strip()
            except (EOFError, KeyboardInterrupt):
                c.print()
                return
            if not line:
                continue
            try:
                parts = shlex.split(line)
            except ValueError as exc:
                c.print(f"[red]Error:[/] {escape(str(exc))}")
                continue
            cmd, args = parts[0].lower(), parts[1:]
            if cmd in ("quit", "exit", "q"):
                return
            handler = self.commands.get(cmd)
            if handler is None:
                c.print(f"[red]Unknown command {escape(cmd)!r}.[/] Type [cyan]help[/].")
                continue
            try:
                handler(args)
            except FirewallError as exc:
                c.print(f"[red]Error:[/] {escape(str(exc))}")
            except KeyboardInterrupt:
                c.print("[yellow]Cancelled.[/]")
            except Exception as exc:  # keep the shell alive on unexpected bugs
                c.print(f"[red]Internal error:[/] {escape(type(exc).__name__)}: {escape(str(exc))}")

    # -- helpers ---------------------------------------------------------------
    @staticmethod
    def _int(text: str, label: str) -> int:
        try:
            return int(text)
        except ValueError:
            raise FirewallError(f"{label} must be an integer, got {text!r}") from None

    def _show_entry(self, entry: LogEntry) -> None:
        self.console.print(format_log_line(entry), highlight=False)

    def _send_packet(self, packet: Packet) -> None:
        self._show_entry(self.fw.process(packet))

    # -- commands --------------------------------------------------------------
    def do_help(self, _: list[str]) -> None:
        t = Table(box=box.SIMPLE, header_style="bold cyan")
        t.add_column("Command")
        t.add_column("Description")
        for cmd, desc in HELP_ROWS:
            t.add_row(Text(cmd, style="cyan"), Text(desc))
        self.console.print(t)

    def do_rules(self, _: list[str]) -> None:
        self.console.print(rules_panel(self.fw))

    def do_add(self, args: list[str]) -> None:
        pos = None
        if "--pos" in args:
            i = args.index("--pos")
            if i + 1 >= len(args):
                raise FirewallError("--pos needs a number")
            pos = self._int(args[i + 1], "--pos")
            args = args[:i] + args[i + 2:]
        if len(args) < 6:
            raise FirewallError("usage: add ACTION PROTO SRC DST SPORT DPORT [--pos N] [description...]")
        action, proto, src, dst, sport, dport, *desc = args
        rule = Rule.from_dict({"action": action, "protocol": proto, "src_ip": src, "dst_ip": dst,
                               "src_port": sport, "dst_port": dport, "description": " ".join(desc)})
        where = self.fw.ruleset.add(rule, pos)
        self.console.print(f"[green]Added rule at position {where}.[/]")

    def do_del(self, args: list[str]) -> None:
        if len(args) != 1:
            raise FirewallError("usage: del N")
        self.fw.ruleset.remove(self._int(args[0], "N"))
        self.console.print("[green]Rule deleted.[/]")

    def do_move(self, args: list[str]) -> None:
        if len(args) != 2:
            raise FirewallError("usage: move N M")
        self.fw.ruleset.move(self._int(args[0], "N"), self._int(args[1], "M"))
        self.console.print("[green]Rule moved.[/]")

    def do_policy(self, args: list[str]) -> None:
        if len(args) != 1:
            raise FirewallError("usage: policy allow|deny")
        self.fw.ruleset.set_default_policy(args[0])
        self.console.print(f"Default policy is now [bold]{self.fw.ruleset.default_policy.value}[/].")

    def do_stateful(self, args: list[str]) -> None:
        if len(args) != 1 or args[0].lower() not in ("on", "off"):
            raise FirewallError("usage: stateful on|off")
        self.fw.stateful = args[0].lower() == "on"
        self.console.print(f"Stateful inspection [bold]{'ON' if self.fw.stateful else 'OFF'}[/].")

    def do_send(self, args: list[str]) -> None:
        if len(args) < 3:
            raise FirewallError("usage: send PROTO SRC[:PORT] DST[:PORT] [FLAGS] [size=N]")
        proto = Protocol.parse(args[0], allow_any=False, exc=PacketError)
        src, sport = parse_endpoint(args[1], proto)
        dst, dport = parse_endpoint(args[2], proto)
        data: dict[str, Any] = {"protocol": proto.value, "src_ip": src, "dst_ip": dst}
        if proto is not Protocol.ICMP:
            data["src_port"], data["dst_port"] = sport, dport
        if proto is Protocol.TCP:
            data["flags"] = "SYN"
        for extra in args[3:]:
            if extra.lower().startswith("size="):
                data["size"] = self._int(extra[5:], "size")
            else:
                data["flags"] = extra
        self._send_packet(Packet.from_dict(data))

    def do_packet(self, _: list[str]) -> None:
        ask = Prompt.ask
        self.console.print("[dim]Interactive packet builder (Ctrl+C to cancel).[/]")
        while True:
            proto = ask("Protocol", default="TCP").strip().upper()
            data: dict[str, Any] = {"protocol": proto, "src_ip": ask("Source IP", default="192.168.1.50"),
                                    "dst_ip": ask("Destination IP", default="192.168.1.10")}
            if proto != "ICMP":
                data["src_port"] = ask("Source port", default="40000")
                data["dst_port"] = ask("Destination port", default="80")
            if proto == "TCP":
                data["flags"] = ask("TCP flags (comma separated)", default="SYN")
            size = ask("Size (bytes)", default="64")
            try:
                data["size"] = int(size)
                self._send_packet(Packet.from_dict(data))
                return
            except (ValueError, FirewallError) as exc:
                self.console.print(f"[red]Invalid packet:[/] {escape(str(exc))} — try again.")

    def do_session(self, args: list[str]) -> None:
        if len(args) != 2:
            raise FirewallError("usage: session SRC:PORT DST:PORT")
        src, sport = parse_endpoint(args[0], Protocol.TCP)
        dst, dport = parse_endpoint(args[1], Protocol.TCP)
        base = Packet.from_dict({"protocol": "TCP", "src_ip": src, "dst_ip": dst,
                                 "src_port": sport, "dst_port": dport, "flags": "SYN"})
        steps = [(False, "SYN", 60), (True, "SYN,ACK", 60), (False, "ACK", 52), (False, "PSH,ACK", 300),
                 (True, "ACK", 52), (True, "PSH,ACK", 1200), (False, "ACK", 52),
                 (False, "FIN,ACK", 52), (True, "ACK", 52), (True, "FIN,ACK", 52), (False, "ACK", 52)]
        for reply, flags, size in steps:
            f = _parse_flags(flags)
            self._send_packet(base.reversed(f, size) if reply else
                              Packet(base.protocol, base.src_ip, base.dst_ip, base.src_port, base.dst_port, f, size))

    def do_replay(self, args: list[str]) -> None:
        if not 1 <= len(args) <= 2:
            raise FirewallError("usage: replay FILE|sample [DELAY]")
        try:
            delay = float(args[1]) if len(args) == 2 else 0.25
        except ValueError:
            raise FirewallError("DELAY must be a number of seconds") from None
        packets = (packets_from_items(SAMPLE_TRAFFIC, "sample") if args[0] == "sample"
                   else load_packets(args[0]))
        run_replay(self.fw, packets, delay, self.console)

    def do_conntrack(self, _: list[str]) -> None:
        self.console.print(conntrack_panel(self.fw, None))

    def do_logs(self, args: list[str]) -> None:
        n = self._int(args[0], "N") if args else 20
        self.console.print(logs_panel(self.fw, max(n, 1)))

    def do_stats(self, _: list[str]) -> None:
        self.console.print(stats_panel(self.fw))

    def do_dashboard(self, _: list[str]) -> None:
        self.console.print(Group(rules_panel(self.fw), conntrack_panel(self.fw), logs_panel(self.fw), stats_panel(self.fw)))

    def do_load(self, args: list[str]) -> None:
        if len(args) != 1:
            raise FirewallError("usage: load FILE")
        self.fw.ruleset = RuleSet.load(args[0])
        self.console.print(f"[green]Loaded {len(self.fw.ruleset.rules)} rule(s).[/]")

    def do_save(self, args: list[str]) -> None:
        if len(args) != 1:
            raise FirewallError("usage: save FILE")
        self.fw.ruleset.save(args[0])
        self.console.print(f"[green]Saved to {escape(args[0])}.[/]")

    def do_sample(self, _: list[str]) -> None:
        self.fw.ruleset = RuleSet.from_dict(SAMPLE_RULES)
        self.console.print("[green]Sample rules loaded.[/] Try: [cyan]replay sample[/] or [cyan]session 192.168.1.50:51000 198.51.100.7:443[/]")

    def do_flush(self, _: list[str]) -> None:
        self.console.print(f"Flushed {self.fw.conntrack.flush()} connection(s).")

    def do_reset(self, _: list[str]) -> None:
        self.fw.reset_stats()
        self.console.print("Statistics and rule hit counters reset.")


# ── CLI commands ─────────────────────────────────────────────────────────────
def _build_firewall(args: argparse.Namespace) -> Firewall:
    ruleset = RuleSet.load(args.rules) if getattr(args, "rules", None) else RuleSet()
    if getattr(args, "default_policy", None):
        ruleset.set_default_policy(args.default_policy)
    log_path = Path(args.log_file) if getattr(args, "log_file", None) else None
    return Firewall(ruleset, stateful=bool(getattr(args, "stateful", False)), logger=TrafficLogger(log_path))


def cmd_shell(args: argparse.Namespace, console: Console) -> int:
    fw = _build_firewall(args)
    try:
        FirewallShell(fw, console).run()
    finally:
        fw.logger.close()
    return 0


def cmd_replay(args: argparse.Namespace, console: Console) -> int:
    fw = _build_firewall(args)
    try:
        run_replay(fw, load_packets(args.traffic), args.delay, console, live=not args.no_live)
    finally:
        fw.logger.close()
    return 0


def cmd_check(args: argparse.Namespace, console: Console) -> int:
    fw = Firewall(RuleSet.load(args.rules_file))
    console.print(f"[green]OK[/] — {len(fw.ruleset.rules)} rule(s), default policy {fw.ruleset.default_policy.value}")
    console.print(rules_panel(fw))
    return 0


def cmd_init_examples(args: argparse.Namespace, console: Console) -> int:
    out = Path(args.directory)
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / "rules.json").write_text(json.dumps(SAMPLE_RULES, indent=2) + "\n", encoding="utf-8")
        (out / "traffic.json").write_text(json.dumps({"packets": SAMPLE_TRAFFIC}, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise FirewallError(f"cannot write examples to {out}: {exc.strerror or exc}") from None
    console.print(f"[green]Wrote[/] {out / 'rules.json'} and {out / 'traffic.json'}")
    return 0


def cmd_demo(args: argparse.Namespace, console: Console) -> int:
    """Run the same sample traffic through a stateless and a stateful firewall and compare."""
    packets = packets_from_items(SAMPLE_TRAFFIC, "sample")
    stateless = Firewall(RuleSet.from_dict(SAMPLE_RULES), stateful=False)
    stateful = Firewall(RuleSet.from_dict(SAMPLE_RULES), stateful=True)
    t = Table(title="Stateless vs. stateful — identical traffic, identical rules", box=box.SIMPLE_HEAVY,
              header_style="bold cyan")
    for col in ("#", "Packet", "Flags", "Stateless", "Stateful", "Stateful reason"):
        t.add_column(col, no_wrap=col in ("#", "Stateless", "Stateful"), overflow="fold")
    for i, pkt in enumerate(packets, start=1):
        a, b = stateless.process(pkt).decision, stateful.process(pkt).decision
        style = "bold yellow" if a.action is not b.action else None
        t.add_row(str(i), f"{pkt.protocol.value} {endpoint(pkt.src_ip, pkt.src_port)} → {endpoint(pkt.dst_ip, pkt.dst_port)}",
                  ",".join(sorted(pkt.flags)), Text(a.action.value, style=ACTION_STYLE[a.action]),
                  Text(b.action.value, style=ACTION_STYLE[b.action]), Text(b.summary(), style=style or ""))
    console.print(t)
    console.print("[dim]Yellow rows differ: stateful inspection passes return traffic and drops invalid packets.[/]")
    console.print(Group(rules_panel(stateful), conntrack_panel(stateful), stats_panel(stateful)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="main.py", description="Basic Firewall Simulator (educational; never touches the network).")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    sub = p.add_subparsers(dest="command")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sp.add_argument("--rules", metavar="FILE", help="JSON rule file to load")
        sp.add_argument("--stateful", action="store_true", help="enable connection tracking")
        sp.add_argument("--default-policy", choices=["allow", "deny"], help="override the rule file's default policy")
        sp.add_argument("--log-file", metavar="FILE", help="append decisions to FILE as JSON Lines")

    sh = sub.add_parser("shell", help="interactive shell (default)")
    common(sh)
    sh.set_defaults(func=cmd_shell)
    rp = sub.add_parser("replay", help="replay a JSON/JSONL traffic file against a rule set")
    common(rp)
    rp.add_argument("--traffic", required=True, metavar="FILE")
    rp.add_argument("--delay", type=float, default=0.25, help="seconds between packets in live mode (default 0.25)")
    rp.add_argument("--no-live", action="store_true", help="plain log output instead of the live dashboard")
    rp.set_defaults(func=cmd_replay)
    ck = sub.add_parser("check", help="validate a rule file and print it")
    ck.add_argument("rules_file")
    ck.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    ck.set_defaults(func=cmd_check)
    ex = sub.add_parser("init-examples", help="write sample rules.json and traffic.json")
    ex.add_argument("directory", nargs="?", default="examples")
    ex.set_defaults(func=cmd_init_examples)
    dm = sub.add_parser("demo", help="stateless vs. stateful comparison on built-in sample data")
    dm.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    dm.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console(no_color=getattr(args, "no_color", False))
    func = getattr(args, "func", None)
    if func is None:  # no subcommand -> interactive shell
        args = parser.parse_args(["shell"] + (argv if argv is not None else sys.argv[1:]))
        func = cmd_shell
    try:
        return func(args, console)
    except FirewallError as exc:
        console.print(f"[red]Error:[/] {escape(str(exc))}")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
