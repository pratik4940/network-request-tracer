# Network Request Tracer

> **Find out where your HTTP/HTTPS request is actually spending its time.**

Network Request Tracer is a Python CLI tool that combines **HTTP request timing with packet-level network analysis** to identify the source of latency.

When an API is slow, knowing that a request took 800 ms doesn't tell you much. The delay could be DNS, the network, TLS, the backend, or the response transfer.

Network Request Tracer captures the request while it happens and breaks the total latency down into individual stages, giving you both a **timing report** and the **PCAP evidence** behind it.

## The Problem

When a service or endpoint responds slowly, the first question is:

> **Where is the time being spent?**

A normal HTTP client might only tell you:

```text
Request completed in 842 ms
```

That doesn't tell you whether those 842 ms came from:

- DNS resolution
- TCP connection setup
- TLS negotiation
- Server-side processing
- Response transfer
- Packet loss or retransmissions

This often turns a simple latency problem into a back-and-forth between application, network, infrastructure, and security teams.

## The Solution

Network Request Tracer looks at the same request from two perspectives:

```mermaid
flowchart LR
    C[Client] -->|HTTP / HTTPS| S[Server]

    C -.-> T[Network Request Tracer]
    S -.-> T

    T --> H[HTTP Timing]
    T --> P[Packet Capture]

    H --> A[Latency Analysis]
    P --> A

    A --> R[Report + PCAP + JSON]

    classDef client fill:#E3F2FD,stroke:#1976D2
    classDef server fill:#E8F5E9,stroke:#388E3C
    classDef tracer fill:#F3E5F5,stroke:#7B1FA2
    classDef output fill:#FFF8E1,stroke:#F9A825

    class C client
    class S server
    class T,H,P tracer
    class A,R output
```

**HTTP timing** tells you what the application experienced.

**Packet capture** shows what happened on the network.

The tracer correlates both and produces a latency breakdown that is easier to act on.

## What It Measures

The request is broken down into five stages:

| Step | What it tells you |
|---|---|
| **DNS Lookup** | Time spent resolving the hostname |
| **TCP Handshake** | Time required to establish the TCP connection |
| **TLS Negotiation** | Time spent establishing the HTTPS connection |
| **Server Processing** | Time from connection setup to the first response byte |
| **Response Transfer** | Time spent receiving the response |

The packet analysis also provides:

- TCP SYN → SYN-ACK RTT
- TCP retransmissions
- TLS version
- TLS cipher suite
- TLS session resumption
- Negotiated application protocol
- Resolved server IP

## Evidence

The tracer produces both an application-level timing report and the packet-level evidence behind it.

### Request Timing

![Network Request Tracer CLI output](docs/cli_output.png)

The CLI report breaks the request into DNS, TCP, TLS, server processing, and response transfer.

### Packet-Level Evidence

![Wireshark packet analysis](docs/wireshark_annotated.png)

The corresponding PCAP can be opened directly in Wireshark to inspect the packets behind the timing measurements.

## Quick Start

### Prerequisites

- Python 3.8+
- Wireshark / `tshark`
- Permission to capture network traffic

`tshark` must be available in your system `PATH`.

Check it with:

```bash
tshark --version
```

Packet capture generally requires elevated privileges:

- **Windows:** Administrator privileges
- **Linux:** Appropriate capture permissions or `sudo`
- **macOS:** Appropriate packet capture permissions

### Installation

Clone the repository:

```bash
git clone https://github.com/yourusername/network-request-tracer.git
cd network-request-tracer
```

### Run

Point the tracer at an HTTP or HTTPS endpoint:

```bash
python src/main.py https://example.com
```

The tracer captures the request, analyzes the network traffic, and prints a timing breakdown.

The generated PCAP and JSON report are saved under `evidence/`.

## Understanding the Results

### DNS Lookup

Time spent resolving the hostname.

A high DNS value can point towards a slow resolver, resolver configuration, or connectivity problems between the client and DNS infrastructure.

### TCP Handshake

Time required to establish the TCP connection.

The basic exchange is:

```text
Client                    Server

  SYN  -------------------->
       <-------------------- SYN-ACK
  ACK  -------------------->
```

The PCAP also provides the TCP SYN → SYN-ACK RTT, which gives a useful indication of network round-trip time.

### TLS Negotiation

For HTTPS requests, this is the time spent establishing the TLS session.

The packet analysis also extracts the TLS version and negotiated cipher when available.

### Server Processing

Time between completing connection setup and receiving the first response byte.

A high value generally points towards the server or application rather than the network.

Possible causes include:

- Slow application code
- Database queries
- Downstream API calls
- Connection pool contention
- CPU or memory pressure
- Server-side queuing

### Response Transfer

Time spent receiving the response after the first byte.

A high transfer time can be caused by a large response, limited bandwidth, retransmissions, or other throughput issues.

## Performance Analysis

The tracer uses simple thresholds to make the report easier to interpret.

### Dominant Step

If a single stage accounts for more than **50%** of the total request time, it is flagged as the dominant step.

For example:

```text
Server Processing    720 ms    78%
```

This points the investigation towards the backend rather than the network.

### Combined Dominance

Sometimes the latency is split between two stages.

If two stages together account for more than **65%** of the total time, both are highlighted.

For example:

```text
TLS Negotiation      280 ms
Server Processing    390 ms
----------------------------
Combined             670 ms
```

This helps identify cases where there isn't one single bottleneck.

### Overall Rating

| Total request time | Rating |
|---:|---|
| `< 200 ms` | Excellent |
| `200–500 ms` | Good |
| `500–1000 ms` | Moderate |
| `> 1000 ms` | Slow |

These are general guidelines rather than application-specific SLOs.

## PCAP Metrics

The generated PCAP provides the evidence behind the timing report.

| Metric | What it reveals |
|---|---|
| **TCP RTT** | Network round-trip time |
| **Retransmissions** | Possible packet loss or network instability |
| **TLS Resumption** | Whether an existing TLS session was reused |
| **TLS Version** | TLS version negotiated during the connection |
| **TLS Cipher** | Cipher suite negotiated by the endpoints |
| **Negotiated Protocol** | HTTP/1.1, HTTP/2, etc. |

If the timing report shows that the connection took 12 ms but server processing took 700 ms, the PCAP provides the packet-level evidence behind that conclusion.

## Wireshark

Every run produces a PCAP that can be opened directly in Wireshark.

The capture is focused on the transaction being analyzed, making it easier to inspect the relevant packets without having to sift through unrelated traffic.

The capture can be used to investigate:

- TCP connection setup
- TCP RTT
- Retransmissions
- TLS negotiation
- Application data
- Connection teardown

## Output

Each run produces:

### Terminal Report

A human-readable timing breakdown is printed directly to the terminal.

### PCAP

Stored in:

```text
evidence/wireshark_captures/
```

The capture can be opened directly in Wireshark.

### JSON Report

Stored in:

```text
evidence/
```

The JSON contains the calculated metrics and can be used by other scripts or tooling.

Generated PCAPs and JSON reports are intentionally excluded from version control.

## Finding the Capture Interface

If the tracer is not capturing the expected traffic, list the available interfaces:

```bash
tshark -D
```

Select the interface carrying the traffic you want to analyze and configure it as required by the project.

## Troubleshooting

### PCAP metrics are missing

Check that:

- Wireshark / `tshark` is installed
- `tshark` is available in `PATH`
- The process has permission to capture traffic
- The correct network interface is being used

### PCAP is empty

Check the capture process and interface first.

Common causes include:

- Incorrect interface
- Missing capture permissions
- `tshark` failing to start
- Traffic not passing through the selected interface

### Wrong network interface

List the available interfaces:

```bash
tshark -D
```

Then select the interface carrying the traffic.

## Limitations

A few things are worth keeping in mind when interpreting the results:

- Loopback traffic behaves differently from traffic leaving the machine.
- HTTPS payloads are encrypted, so application data inside TLS cannot normally be inspected from the PCAP.
- HTTP/3 / QUIC uses UDP rather than TCP and requires a different analysis approach.
- Redirects can involve multiple HTTP requests.
- Connection reuse can change the timing breakdown because DNS, TCP, or TLS may already have been completed.
- Proxies and connection pools can make attribution more complicated.
- Results can vary between runs because of caching, scheduling, and network conditions.

For meaningful comparisons, run the same test multiple times and look for consistent patterns rather than relying on a single measurement.

## Why This Project?

**"The API is slow" isn't really a diagnosis.**

The useful question is:

> **Where did the time go?**

Network Request Tracer is built to answer that question by putting application-level timing and packet-level evidence together.

Instead of sending a generic performance issue to the network, backend, or security team, you can provide a concrete breakdown of what happened during the request.

## Contributing

Issues and pull requests are welcome.

When submitting changes, please test different request scenarios where possible, including:

- Fast responses
- Delayed responses
- HTTP
- HTTPS
- Connection failures
- Empty or incomplete captures
- Different network interfaces

If you encounter a packet-capture or timing issue, including the generated report and relevant PCAP information can make the problem easier to reproduce.

## License

This project is currently **unlicensed**. All rights reserved unless otherwise stated.
