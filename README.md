# Sniffy — HTTP Packet Sniffer (Lab)

An educational Python packet sniffer built with
[Scapy](https://scapy.net/). It watches an interface for plain-HTTP
requests and prints the requested URLs. If a request body contains
login-like fields, it flags it — demonstrating in a lab why credentials
must never travel over unencrypted HTTP.

Part of my security-scripting practice while studying bug bounty hunting and
the OWASP Top 10 — see my [study repo](https://github.com/bbabayaga/study).

## Requirements

- Python 3
- Scapy: `pip install scapy`
- Root/sudo (packet capture)

## Usage

The interface is set at the bottom of `sniffy.py` (`eth0` by default).
Change it to your lab interface, then run:

```bash
sudo python3 sniffy.py
```

## What I learned

- Capturing and dissecting packets with Scapy layers
- Why plain HTTP exposes URLs and form data to anyone on the path, and why
  HTTPS/HSTS matters (OWASP Cryptographic Failures)

## Authorized use only

Run this only on your own lab network with your own traffic. Capturing
other people's traffic without permission is illegal in most places.
