#!/usr/bin/env python3

""" Simple TCP port scanner 
Scans target for open ports using multi threading"""

import socket 
import sys
import time
import threading
import argparse
from queue import Queue

# Common port-to-service mappings
SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 587: "SMTP-TLS", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5985: "WinRM", 8080: "HTTP-ALT", 27017: "MongoDB",
    3128: "Squid", 6379: "Redis", 9200: "Elasticsearch", 9300: "Elasticsearch-Cluster"
}

class PortScanner:
    #TCP port scanner using threading

    def __init__(self, target, start_port, end_port, num_threads = 100, timeout = 1):
        #initialize scanner

        self.target  = target                  # str: IP address or hostname to scan
        self.start_port = start_port           #int : starting port number
        self.end_port = end_port               #int : ending port number
        self.num_threads = num_threads         #int : number of worker threads
        self.timeout = timeout                 #int : socket timeout in seconds
        self.open_ports = []
        self.lock = threading.Lock()
        self.port_queue = Queue()

    def scan_port(self, port):

        """
        Scan a single port
        returns:
            str: "OPEN", "CLOSED", or "FILTERED"
        """

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)

        try:
            #attempt TCP 3 way handshake
            #if successful , port is OPEN
            sock.connect((self.target, port))
            sock.close()
            return "OPEN"

        except socket.timeout:
            #no response : likely firewall filtering
            return "FILTERED"

        except socket.error:
            #connection refused : port closed
            return "CLOSED"
        
        finally:
            sock.close()

    def worker(self):
        #worker thread: scan ports form the queue
        while not self.port_queue.empty():
            port = self.port_queue.get()
            result = self.scan_port(port)

            if result == "OPEN":
                # Thread-safe write to list
                with self.lock:
                    self.open_ports.append(port)
                    service = SERVICES.get(port, "Unknown")
                    print(f"[+] Port {port:<6} OPEN ({service})")
            
            self.port_queue.task_done()
    
    def validate_target(self):
        # validate whether target is rachable
        # returns: bool: True if target can be resolved

        try:
            socket.gethostbyname(self.target)
            return True
        except socket.gaierror:
            print(f"Error: Cannot resolve target '{self.target}'")
            return False

    def run(self):
        # execute the port_scan

        #validate target
        if not self.validate_target():
            sys.exit(1)

        #fill queue with ports
        for port in range(self.start_port, self.end_port+1):
            self.port_queue.put(port)

        print(f"\n{'='*70}")
        print(f"TCP Port Scanner")
        print(f"Target: {self.target}")
        print(f"Scanning ports {self.start_port}-{self.end_port}")
        print(f"Threads: {self.num_threads}")
        print(f"{'='*70}\n")
            
        start_time = time.time()

        #create and start worker threads
        threads = []
        for i in range(self.num_threads):
            thread = threading.Thread(target=self.worker)
            thread.daemon = True
            thread.start()
            threads.append(thread)

        #wait for all threads to complete
        for thread in threads:
            thread.join()

        elapsed = time.time() - start_time

        #display results
        self.print_results(elapsed)

    def print_results(self, elapsed):
        """Print scan results."""
        print(f"\n{'='*70}")
        print(f"Scan Complete in {elapsed:.2f} seconds")
        print(f"{'='*70}")
        
        print(f"\nResults: {len(self.open_ports)} open port(s) found\n")
        
        if self.open_ports:
            print(f"{'Port':<10} {'Service':<20} {'Status'}")
            print("-" * 40)
            for port in sorted(self.open_ports):
                service = SERVICES.get(port, "Unknown")
                print(f"{port:<10} {service:<20} OPEN")
        else:
            print("(No open ports found)")
        
        print()

def main():
    #command line interface

    parser = argparse.ArgumentParser(
        description = "Simple TCP Port Scanner",
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = """
        Examples:
          python3 scanner.py 127.0.0.1 1 1024
          python3 scanner.py 8.8.8.8 20 443
          python3 scanner.py example.com 1 65535
          """
    )

    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument("start_port", type=int, help="Starting port (1-65535)")
    parser.add_argument("end_port", type=int, help="Ending port (1-65535)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1,
                        help="Socket timeout in seconds (default: 1)")
    
    args = parser.parse_args()

    #validate ports
    if args.start_port < 1 or args.end_port > 65535:
        print("Error: Ports must be between 1 and 65535")
        sys.exit(1)
    
    if args.start_port > args.end_port:
        print("Error: start_port must be less than end_port")
        sys.exit(1)

    #create and run scanner
    scanner = PortScanner(
        target = args.target,
        start_port = args.start_port,
        end_port = args.end_port,
        num_threads = args.threads,
        timeout = args.timeout
    )

    scanner.run()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)
        
