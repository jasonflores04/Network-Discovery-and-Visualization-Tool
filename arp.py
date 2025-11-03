from scapy.all import ARP, Ether, srp

# IP address destination
target_ip = "10.240.2.1/24"

# Create Ether broadcast packet
ether = Ether(dst="ff:ff:ff:ff:ff:ff")

# Create ARP packet
arp = ARP(pdst=target_ip)

# Stacking protocol layers
packet = ether/arp # Ethernet broadcast fram carrying an ARP request

# Result that gets rid of emission and set the timeout to 3 to make the output look cleaner and avoid the script to get stuck
result = srp(packet, verbose=0, timeout=3)[0] # Sends and receives packets at layer 2

# result format = (sent_packet, received_packet)

# List of clients
clients = []

# For loop that iterates over the list of pairs
for sent, received in result:
    # For each response, append IP and MAC address to clients list
    clients.append({'IP': received.psrc, 'MAC':received.hwsrc})

# Print clients
print("Available devices in the network:")
print("IP" + "          " + "MAC")
for client in clients:
    print("{}       {}".format(client['IP'], client['MAC']))

