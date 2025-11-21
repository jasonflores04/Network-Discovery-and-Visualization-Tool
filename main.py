from scapy.all import ARP, Ether, srp, IP, ICMP, sr, arping, sr1, TCP, conf, get_if_addr
from mac_vendor_lookup import MacLookup
import ipaddress
import netifaces

def get_vendor(mac_address: str) -> str:
    """
    https://pypi.org/project/mac-vendor-lookup/
    Used the link above to get information(library, syntax) about getting vendor from mac address
    """
    MacLookup().update_vendors() # Load the vendor database 
    try:
        vendor = MacLookup().lookup(mac_address)
        return vendor
    except Exception:
        return "Not found"

def get_mac(ip: str) -> str:
    """
    https://thepythoncode.com/article/building-network-scanner-using-scapy
    Used the link above to guide me through this function and helped me to have
    a solid base for icmp_ping function
    """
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
        vendor = get_vendor(received.hwsrc)
        # For each response, append IP and MAC address to clients list
        clients.append({'IP': received.psrc, 'MAC':received.hwsrc, 'Vendor': vendor})

    """# Print clients
    print("Available devices in the network:")
    print("{:<16} {:<20} {:<30}".format('IP', 'MAC', 'Vendor'))

    for client in clients:
        print("{:<16} {:<20} {:<30}".format(client['IP'], client['MAC'], client['Vendor']))"""

    return clients

#get_mac("10.10.1.1/24")
        
# arping("10.6.11.1/24")

def icmp_ping(ip: str) -> str:
    """
    https://blog.finxter.com/5-best-ways-to-calculate-round-trip-time-rtt-in-python/
    Used it for calculating rtt 
    """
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

#icmp_ping('10.10.1.1/24')
#icmp_ping('10.10.1.3')

# ans, unans = sr(IP(dst=ip) / ICMP(), timeout = 3)
# ans.summary(lambda s, r: r.sprintf("%IP.src% is alive"))


def traceroute(ip: str, max_hops = 30):
    """
    https://www.youtube.com/watch?v=IXt2sfd0Cws
    https://jvns.ca/blog/2013/10/31/day-20-scapy-and-traceroute/
    Used both links as a reference for building the function below,
    they both helped me on having the main structure and most importantly
    the type numbers needed for getting the traceroute done
    """
    print(f"Tracing route to {ip}:\n")

    for ttl in range(1, max_hops + 1):

        packet = IP(dst=ip, ttl=ttl) / ICMP()

        reply = sr1(packet, verbose=0, timeout=2)

        # No response at all
        if reply is None:
            print(f"{ttl}: * * *")

        # If destination is unreachable (Network or host unreachable)
        elif reply.type == 3:
            print(f"{ttl}: {reply.src} (unreachable)")
            break

        # If destination host did respond (Echo reply)
        elif reply.type == 0:
            print(f"{ttl} hops away: {reply.src} (Destination Reached)")
            break

        # Keep traveling 
        else:
            print(f"{ttl} hops away: {reply.src}")

    print("\nTrace Completed")

#traceroute("10.6.11.1/24")
#traceroute("google.com")
#traceroute('10.10.1.1/24')
#traceroute('10.10.1.3')


def port_scanning(target_ip: str) -> str:
    """
    Got the core idea from scapy official documentation and expanded all abbreviated code given there
    for having a better display and make it look clear and understandable: 
    https://scapy.readthedocs.io/en/latest/usage.html#starting-scapy
    """
    ip = IP(dst=target_ip)
    packet = ip / TCP(dport = (1,1024), flags="S")
    answered, unanswered = sr(packet, verbose = 0, timeout = 2)

    print(f"Scanning {target_ip} for open ports...")
    for sent, received in answered:
        dport = sent[TCP].dport

        if received.haslayer(TCP) and received.getlayer(TCP).flags == 18:    # SYN-ACK
            print(f"Port {dport} is open")

#port_scanning("10.10.1.2")
#port_scanning("10.10.1.3")


def get_subnet():
    """
    https://stackoverflow.com/questions/50867435/get-subnet-from-ip-address
    https://scapy.readthedocs.io/en/latest/routing.html
    https://pypi.org/project/netifaces/
    Goal: Get the subnet from a given ip address.
    Used the stackoverflow link to use the network syntax structure
    Interface, and ip_address variables were taken from the scapy documentation,
    it is meant to detect those because otherwise the topology visualization would be wrong
    if I were to guess the netmask for example. 
    For netmask I used netifaces (since I couldn't succeed with scapy) and its documentation from the link above to extract netmask
    For this get_subnet function I had to import ipaddress, netifaces, and import conf, get_if_addr, from scapy
    """
    interface = str(conf.iface)
    ip_address = get_if_addr(interface)
    netmask = netifaces.ifaddresses(interface)[netifaces.AF_INET][0]['netmask']

    network = ipaddress.ip_network(f"{ip_address}/{netmask}", strict = False)

    print(f"Local Interface: {interface}\n"
          f"Local IP: {ip_address}\n"
          f"Netmask: {netmask}\n"
          f"Detected Local Subnet: {network}")
    
    return network

#get_subnet()


def subnet_classification(hosts, local_network):
    """
    Created a dictionary where hosts can be either local or external and returns a dictionary
    with local and/or external hosts based on the local network
    """
    local_or_external = {"Local": [], "External": []}

    for host in hosts:
        ip = ipaddress.ip_address(host["IP"]) # Used chatgpt for this line of code specifically 
        """
        Reasoning:
        I was clear about how the structure for the subnet classification was supposed to look like:
        - I chose dictionary as my storage that contains Local and External devices
        - Traverse through the local network's hosts (for loop)
        - Classify on whether the host is in the network or not and append accordingly (if statements)
        - Return the final dictionary

        But I was having an error popping up whenever I was testing it. I didn't have
        the ip local variable, I had the same for loop statement and below I had "if host in local_network"
        Error message:
        AttributeError: 'dict' object has no attribute '_version'

        Chatgpt helped me understand that this happened because each "host" is supposed to be a dictionary 
        and not an IP address. The fix was to extrcat the IP string from the dictionary (host["IP"]) and 
        convert it to an ipaddress.ipaddress object. Even though I was trying to extract the IP value from host, 
        I never thought I was supposed to convert it to an ipaddress.ipaddress object
        """

        if ip in local_network:
            local_or_external["Local"].append(host)
        else:
            local_or_external["External"].append(host)
    
    return local_or_external


# Subnet classificationt testing
local_network = get_subnet() # Used get_subnet() function to retrieve the local network of my laptop (Using cloudlab)
# Used get_mac function to retrieve hosts from the given subnet and display ip values along with their mac address and vendor information
hosts = get_mac(str(local_network)) + [{"IP": "8.8.8.8"}, {"IP": "1.1.1.1"}, {"IP": "10.6.11.118"}] # Added additional IP addresses for external dictionary testing
# Using the subnet_classification function to then print out the classification
classified = subnet_classification(hosts, local_network)

print("\nSubnet Classification Results")
print("\nLocal Devices:")
for i in classified["Local"]:
    print(i)
print("\nExternal Devices:")
for j in classified["External"]:
    print(j)
