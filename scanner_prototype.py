import socket
import sys
import time
import threading
from queue import Queue

# Map of common ports to services
COMMON_PORTS = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    5984: "CouchDB",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
    3389: "RDP",
    445: "SMB",
    139: "NetBIOS",
    53: "DNS",
    25: "SMTP",
    587: "SMTP-TLS",
    110: "POP3",
    143: "IMAP",
    3306: "MySQL",
    5985: "WinRM",
}

open_ports = []
lock = threading.Lock()

def get_service_name(port):
    """Get service name for port, or return 'Unknown'."""
    return COMMON_PORTS.get(port, "Unknown")

def scan_port(target, port):
    """Scan a single port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)
    
    try:
        sock.connect((target, port))
        sock.close()
        return "OPEN"
    except socket.timeout:
        return "FILTERED"
    except socket.error:
        return "CLOSED"

def worker(target, port_queue):
    """Worker thread: scan ports from queue."""
    while not port_queue.empty():
        port = port_queue.get()
        result = scan_port(target, port)
        
        if result == "OPEN":
            with lock:
                open_ports.append(port)
                service = get_service_name(port)
                print(f"Port {port:5d}: {result:8s} ({service})")
        
        port_queue.task_done()

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python3 scanner.py <target> <start_port> <end_port>")
        sys.exit(1)
    
    target = sys.argv[1]
    start_port = int(sys.argv[2])
    end_port = int(sys.argv[3])
    
    # Validate port range
    if start_port < 1 or end_port > 65535:
        print("Error: Ports must be between 1-65535")
        sys.exit(1)
    
    print(f"\n{'='*60}")
    print(f"Port Scanner - Target: {target}")
    print(f"Range: {start_port}-{end_port}")
    print(f"{'='*60}\n")
    
    start_time = time.time()
    
    # Create port queue
    port_queue = Queue()
    for port in range(start_port, end_port + 1):
        port_queue.put(port)
    
    # Create worker threads
    num_threads = 100
    threads = []
    for i in range(num_threads):
        thread = threading.Thread(target=worker, args=(target, port_queue))
        thread.daemon = True
        thread.start()
        threads.append(thread)
    
    # Wait for completion
    for thread in threads:
        thread.join()
    
    elapsed = time.time() - start_time
    
    # Print results
    print(f"\n{'='*60}")
    print(f"Scan completed in {elapsed:.2f} seconds")
    print(f"{'='*60}")
    print(f"\nOpen ports: {len(open_ports)}")
    if open_ports:
        print("\nDetailed Results:")
        print(f"{'Port':<10} {'Service':<20} {'Status'}")
        print("-" * 40)
        for port in sorted(open_ports):
            service = get_service_name(port)
            print(f"{port:<10} {service:<20} OPEN")
    else:
        print("\n(No open ports found)")
     

    

