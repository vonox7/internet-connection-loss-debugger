// The explanations of the Tests and Load topics (GROUPS in netdiag.py).

export const TOPICS: Record<string, string> = {
  "Real-time": "A call or game stream can't wait for a late packet: later than its buffer (~40 ms game streaming, ~80 ms video call) is as good as lost, and several in a row are a visible freeze. Measured on the STUN probes (else the other UDP probes, else ping): DNS servers add delays of their own. Rounds during a stream test are left out.",
  "Quiet vs load": "Do the probes lose more, or answer slower, while the line carries a stream (the stream tests) or this Mac's own traffic is high? More loss only under load = the line or a queue can't carry it; the same loss either way = it's not about traffic. +ms = slower than the quiet median (p50/p95); a lot = bufferbloat. Red = clearly more loss than quiet.",
  "Stream test": "The probes are too small to fill a queue; a stream does. Regularly a public server and this Mac exchange UDP at a call's or game stream's rate (GeForce Now: 15–75 Mbit/s): down, up or both, a few seconds each, quiet in between. Loss here but not in the probes = the line can't carry that rate cleanly.",
  Direction: "A lost TCP reply is resent by the server, a lost request by macOS (after ~1 s). Servers that resend sooner (Google: ~0.3 s) show which way packets get lost.",
  Protocol: "Video calls and game streaming use UDP and don't resend lost packets. The same destination with ping (ICMP), a TCP handshake and a UDP request (DNS; STUN, what video calls use to set up their connection). Different loss = the ISP treats the protocols differently.",
  "Packet size": "Bit errors on a line hit big packets more often than small ones; an overloaded queue drops both alike.",
  "Priority marking": "Packets can ask for priority with a marking; the ISP's first hop copies it into its reply, so it counts both ways. Different loss = the ISP's traffic management treats them differently.",
  "IPv4 vs IPv6": "IPv6 takes another path through the ISP (no carrier-grade NAT).",
  "Your own traffic": "Was this Mac busy when packets got lost? (The probes' own traffic doesn't count.)",
};

/** the topics of the Tests tab; Real-time, Quiet vs load and Stream test are on the Load tab */
export const TEST_TOPICS = ["Direction", "Protocol", "Packet size", "Priority marking", "IPv4 vs IPv6", "Your own traffic"];
