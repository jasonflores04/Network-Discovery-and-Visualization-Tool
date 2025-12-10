from scapy.all import ARP, Ether, srp, IP, ICMP, sr, sr1, TCP, conf, get_if_addr
from mac_vendor_lookup import MacLookup
import ipaddress
import netifaces
from pprint import pprint
import networkx as nx
import matplotlib.pyplot as plt

def get_vendor(mac_address: str) -> str:
    """
    https://pypi.org/project/mac-vendor-lookup/
    Used the link above to get information(library, syntax) about getting vendor from mac address
    """
    #MacLookup().update_vendors() # Load the vendor database 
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

    return clients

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

    return clients

def traceroute(ip: str, max_hops = 30):
    """
    https://www.youtube.com/watch?v=IXt2sfd0Cws
    https://jvns.ca/blog/2013/10/31/day-20-scapy-and-traceroute/
    Used both links as a reference for building the function below,
    they both helped me on having the main structure and most importantly
    the type numbers needed for getting the traceroute done
    """
    hops = []
    for ttl in range(1, max_hops + 1):

        packet = IP(dst=ip, ttl=ttl) / ICMP()

        reply = sr1(packet, verbose=0, timeout=2)

        # No response at all
        if reply is None:
            hops.append({"TTL": f"{ttl} hops away", "IP": None, "Status": "No reply"})

        # If destination is unreachable (Network or host unreachable)
        elif reply.type == 3:
            hops.append({"TTL": f"{ttl} hops away", "IP": reply.src, "Status": "Unreachable"})
            break

        # If destination host did respond (Echo reply)
        elif reply.type == 0:
            hops.append({"TTL": f"{ttl} hops away", "IP": reply.src, "Status": "Destination reached"})
            break

        # Keep traveling 
        else:
            hops.append({"TTL": f"{ttl} hops away", "IP": reply.src, "Status": "Still looking for destination"})

    return hops

def port_scanning(target_ip: str) -> str:
    """
    Got the core idea from scapy official documentation and expanded all abbreviated code given there
    for having a better display and make it look clear and understandable: 
    https://scapy.readthedocs.io/en/latest/usage.html#starting-scapy
    """
    ip = IP(dst=target_ip)
    packet = ip / TCP(dport = (1,1024), flags="S")
    answered, unanswered = sr(packet, verbose = 0, timeout = 2)

    open_ports = []
    for sent, received in answered:
        dport = sent[TCP].dport

        if received.haslayer(TCP) and received.getlayer(TCP).flags == 18:    # SYN-ACK
            open_ports.append(dport)
    
    return open_ports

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

    print(f"\nLocal Interface: {interface}\n"
          f"Local IP: {ip_address}\n"
          f"Netmask: {netmask}\n"
          f"Detected Local Subnet: {network}\n")
    
    return network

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

def network_model():
    """
    This function is a unified dictionary that contains the results of all functions from above
    """
    model = {}

    # Subnet classificationt testing
    local_network = get_subnet() # Used get_subnet() function to retrieve the local network of my laptop (Using cloudlab)
    model["Local Subnet"] = str(local_network)

    # Used get_mac function to retrieve hosts from the given subnet and display ip values along with their mac address and vendor information
    hosts = get_mac(str(local_network))[:5] 
    # Just take the first 5 detected hosts + 3 additional external ones
    hosts = hosts + [{"IP": "8.8.8.8"}, {"IP": "198.178.132.247"}, {"IP": "10.6.11.118"}] # Added additional IP addresses for external dictionary testing

    # Using the subnet_classification function to then print out the classification
    classified = subnet_classification(hosts, local_network)
    model["Host Classification"] = classified

    # Added a new list that consists of all remaining functions (icmp ping, traceroute, and port scanning)
    model["Host Analysis"] = []
    for host in hosts:
        ip = ipaddress.ip_address(host["IP"])

        host_analysis = {
            "IP": ip,
            "Ping": icmp_ping(str(ip)),
            "Traceroute": traceroute(str(ip)),
            "Open Ports": port_scanning(str(ip))
        }

        model["Host Analysis"].append(host_analysis)

    return model

def topology(model):
    """
    https://www.geeksforgeeks.org/python/python-visualize-graphs-generated-in-networkx-using-matplotlib/
    https://christineegan42.medium.com/social-network-analysis-and-visualization-with-python-b7769a417aff
    Topology visualization that shows the network routing information discovered through the traceroute results. 
    The function creates a directed graph and iterates through each host's analysis data from the unified model where IPs are 
    represented as nodes and traceroute as edges
    """
    G = nx.DiGraph()

    host_analysis = model["Host Analysis"]

    for host in host_analysis:
        ip = str(host["IP"])
        hops = host["Traceroute"]

        G.add_node(ip)

        prev_ip = None
        for hop in hops:
            hop_ip = hop["IP"]

            if hop_ip is None:
                continue

            hop_ip = str(hop_ip)

            G.add_node(hop_ip)

            if prev_ip is not None:
                G.add_edge(prev_ip, hop_ip)

            prev_ip = hop_ip

        if prev_ip is not None and prev_ip != ip:
            G.add_edge(prev_ip, ip)

    plt.title("Network Topology Map")
    plt.figure(figsize=(16, 12))
    plt.axis('off')

    """
    Used chatgpt for the 4 following lines of code. I did know spring layout was the one I would be using due
    to its closeness with the topology graph I'm doing, but the output graphs were not good looking and even though
    I tried to mess around with these variable's values as well as other variables, I couldn't succeed on outputting a good looking graph
    """
    pos = nx.spring_layout(G)
    nx.draw_networkx_nodes(G, pos, node_size=800, node_color="lightblue")
    nx.draw_networkx_edges(G, pos, arrows=True, arrowstyle='->', arrowsize=15)
    nx.draw_networkx_labels(G, pos, font_size=9)

    output_file = "topology.png"
    plt.savefig(output_file)
    print(f"\nTopology graph saved as {output_file}\n")

    return G


# https://stackoverflow.com/questions/44689546/how-to-print-out-a-dictionary-nicely-in-python
model = network_model()
pprint(model, sort_dicts=False)

topology_graph = topology(model)
