from scapy.all import ARP, Ether, srp, IP, ICMP, sr, arping, sr1
from mac_vendor_lookup import MacLookup

def get_vendor(mac_address: str) -> str:
    MacLookup().update_vendors() # Load the vendor database 
    try:
        vendor = MacLookup().lookup(mac_address)
        return vendor
    except Exception:
        return "Not found"

def get_mac(ip: str) -> str:
    # Create Ether broadcast packet
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")

    # Create ARP packet
    arp = ARP(pdst=ip)

    # Stacking protocol layers
    packet = ether/arp # Ethernet broadcast fram carrying an ARP request

    # Result that gets rid of emission and set the timeout to 3 to make the output look cleaner and avoid the script to get stuck
    answered, unanswered = srp(packet, verbose=0, timeout=3) # Sends and receives packets at layer 2
    # result format = (sent_packet, received_packet)

    # List of clients
    clients = []

    # For loop that iterates over the list of pairs
    for sent, received in answered:
        # For each response, append IP and MAC address to clients list
        clients.append({'IP': received.psrc, 'MAC':received.hwsrc})

    # Print clients
    print("Available devices in the network:")
    print("{:<16} {:<20} {:<30}".format('IP', 'MAC', 'Vendor'))

    for client in clients:
        vendor = get_vendor(client['MAC'])
        print("{:<16} {:<20} {:<30}".format(client['IP'], client['MAC'], vendor))

# get_mac("10.6.11.1/24")

def icmp_ping(ip: str) -> str:

    ip = IP(dst=ip)

    packet = ip / ICMP()

    answered, unanswered = sr(packet, verbose=0, timeout=3)

    clients = []
    for sent, received in answered:
        rtt = (received.time - sent.sent_time) * 1000
        clients.append({'IP': received.src, 'RTT (ms)': round(rtt, 2)})

    print("Reachability of detected hosts:")
    print("{:<16} {:<20}".format('IP', 'RTT (ms)'))

    for client in clients:
        print("{:<16} {:<20}".format(client['IP'], client['RTT (ms)']))

# icmp_ping('10.6.11.1/24')
        