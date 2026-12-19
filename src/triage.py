"""Enrich potential SYN scan findings with observed TCP handshake evidence."""

from scapy.all import IP, TCP

MASK = 0xFFFFFFFF


def _reverse(flow):
    src, dst, sport, dport = flow
    return dst, src, dport, sport


def _observed_attempts(packets):
    """Track regular three-way handshakes in timestamp order.

    This is a conservative offline heuristic, not a complete TCP state machine.
    Retransmitted SYNs with the same flow and sequence are treated as one attempt.
    """
    attempts = []
    active = {}

    for packet in sorted(packets, key=lambda p: float(p.time)):
        if IP not in packet or TCP not in packet:
            continue

        ip, tcp = packet[IP], packet[TCP]
        flow = (ip.src, ip.dst, int(tcp.sport), int(tcp.dport))
        flags = int(tcp.flags)
        seq, ack = int(tcp.seq), int(tcp.ack)
        ts = float(packet.time)
        syn = bool(flags & 0x02)
        ack_set = bool(flags & 0x10)
        rst = bool(flags & 0x04)

        if syn and not ack_set and not rst:
            old = active.get(flow)
            if old and old["client_seq"] == seq and not old["complete"]:
                continue
            attempt = {
                "flow": flow,
                "start": ts,
                "client_seq": seq,
                "server_seq": None,
                "complete": False,
            }
            attempts.append(attempt)
            active[flow] = attempt

        elif syn and ack_set and not rst:
            attempt = active.get(_reverse(flow))
            if (
                attempt
                and not attempt["complete"]
                and ack == ((attempt["client_seq"] + 1) & MASK)
                and 0 <= ts - attempt["start"] <= 10
            ):
                attempt["server_seq"] = seq

        elif ack_set and not syn and not rst:
            attempt = active.get(flow)
            if (
                attempt
                and not attempt["complete"]
                and attempt["server_seq"] is not None
                and seq == ((attempt["client_seq"] + 1) & MASK)
                and ack == ((attempt["server_seq"] + 1) & MASK)
                and 0 <= ts - attempt["start"] <= 10
            ):
                attempt["complete"] = True

        elif rst:
            active.pop(flow, None)
            active.pop(_reverse(flow), None)

    return attempts


def enrich_syn_findings(packets, findings):
    """Return copies of findings with evidence; never remove original alerts."""
    attempts = _observed_attempts(packets)
    enriched = []

    for finding in findings:
        start = finding["window_start_unix"]
        end = start + finding["window_seconds"]
        ports = set(finding["ports"])

        matching = [
            a for a in attempts
            if a["flow"][0] == finding["source"]
            and a["flow"][1] == finding["destination"]
            and a["flow"][3] in ports
            and start <= a["start"] < end
        ]
        completed = [a for a in matching if a["complete"]]
        completed_ports = {a["flow"][3] for a in completed}
        full_evidence = (
            bool(matching)
            and len(matching) == len(completed)
            and ports.issubset(completed_ports)
        )

        enriched.append({
            **finding,
            "triage": {
                "syn_attempts_observed": len(matching),
                "completed_handshakes": len(completed),
                "completed_ports": sorted(completed_ports),
                "review_priority": "context_review" if full_evidence else "review",
                "evidence": (
                    "All observed candidate attempts completed; inspect context."
                    if full_evidence else
                    "Some or all completion evidence is absent; investigate."
                ),
                "limitation": (
                    "Completion does not establish benign intent. "
                    "Missing packets may reflect incomplete capture."
                ),
            },
        })

    return enriched
