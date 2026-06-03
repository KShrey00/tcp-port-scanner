# TCP Port Scanner

A simple multi-threaded TCP Port Scanner written in Python.

This tool performs TCP Connect Scans by attempting to establish TCP connections to target ports and identifying which ports are open.

## Features

* Multi-threaded scanning
* Custom port ranges
* Hostname and IP support
* Service identification for common ports
* Adjustable timeout values
* Simple command-line interface
* Educational and beginner-friendly code

## How It Works

The scanner:

1. Resolves the target hostname to an IP address.
2. Creates a queue of ports to scan.
3. Launches multiple worker threads.
4. Attempts TCP connections to each port.
5. Reports open ports and known services.

The scanner uses Python's built-in `socket` module and performs a standard TCP Connect Scan.

## Requirements

* Python 3.8+
* Linux, macOS, or Windows

## Installation

Clone the repository:

```bash
git clone https://github.com/yourusername/tcp-port-scanner.git
cd tcp-port-scanner
```

Verify Python installation:

```bash
python3 --version
```

## Usage

Basic scan:

```bash
python3 scanner.py 127.0.0.1 1 1024
```

Scan a public IP:

```bash
python3 scanner.py 8.8.8.8 20 443
```

Scan a hostname:

```bash
python3 scanner.py example.com 1 65535
```

Specify thread count:

```bash
python3 scanner.py example.com 1 65535 -t 200
```

Specify timeout:

```bash
python3 scanner.py example.com 1 65535 --timeout 2
```

## Example Output

```text
======================================================================
TCP Port Scanner
Target: scanme.nmap.org
Scanning ports 20-100
Threads: 100
======================================================================

[+] Port 22     OPEN (SSH)
[+] Port 80     OPEN (HTTP)

======================================================================
Scan Complete in 0.85 seconds
======================================================================

Results: 2 open port(s) found

Port       Service              Status
----------------------------------------
22         SSH                  OPEN
80         HTTP                 OPEN
```

## Project Structure

```text
scanner.py
├── PortScanner Class
│   ├── validate_target()
│   ├── scan_port()
│   ├── worker()
│   ├── run()
│   └── print_results()
│
└── main()
```

## Learning Objectives

This project demonstrates:

* Python socket programming
* TCP networking fundamentals
* Multi-threading
* Queue-based task distribution
* Exception handling
* Command-line argument parsing
* Basic cybersecurity reconnaissance concepts

## Disclaimer

This tool is intended for educational purposes and authorized security testing only.

Only scan systems you own or have explicit permission to test.

The author is not responsible for misuse of this software.

## License

MIT License
