// ============================================================
// WiSec — Layer-2 Raw Socket ARP Scanner (src/arp_scanner.cpp)
// ============================================================
// Discovers active devices on a local /24 WiFi/Ethernet subnet
// by broadcasting raw ARP requests and listening for replies.
//
// Compile: g++ -Wall -Wextra -O2 src/arp_scanner.cpp -o bin/arp_scanner
// Run:     sudo ./bin/arp_scanner <interface> <subnet_base>
// Example: sudo ./bin/arp_scanner eth0 192.168.1
// ============================================================

#include <iostream>          // Standard I/O streams (cout, cerr)
#include <cstring>           // C-style memory & string functions (memset, memcpy, strncpy)
#include <cstdio>            // Formatted output (snprintf, perror)
#include <string>            // C++ std::string
#include <unordered_map>     // Hash map to store unique IP -> MAC pairs
#include <chrono>            // High-resolution steady clock for the 3-second listen window
#include <unistd.h>          // POSIX close() for closing the socket
#include <arpa/inet.h>       // IP conversion & byte-order helpers (inet_pton, inet_ntop, htons, ntohs)
#include <sys/ioctl.h>       // Device control calls (ioctl) to query NIC MAC, IP, and index
#include <sys/socket.h>      // Socket creation & options (socket, bind, sendto, recvfrom, setsockopt)
#include <net/if.h>          // Network interface structures (struct ifreq, IFNAMSIZ)
#include <net/ethernet.h>    // Layer-2 Ethernet header (struct ether_header, ETH_P_ARP)
#include <netpacket/packet.h>// Link-layer socket address (struct sockaddr_ll)

using namespace std;

// ------------------------------------------------------------
// Packet Structures (Wire Format)
// ------------------------------------------------------------

// RFC 826 ARP Header (28 bytes total)
// __attribute__((packed)) prevents the compiler from inserting alignment padding
// between fields so the struct matches the exact byte layout expected on the wire.
struct __attribute__((packed)) arp_header {
    uint16_t htype;          // Hardware type: 1 = Ethernet
    uint16_t ptype;          // Protocol type: 0x0800 = IPv4
    uint8_t  hlen;           // Hardware address length: 6 bytes (MAC)
    uint8_t  plen;           // Protocol address length: 4 bytes (IPv4)
    uint16_t opcode;         // Operation code: 1 = ARP Request, 2 = ARP Reply
    uint8_t  sender_mac[6];  // MAC address of the device sending this ARP packet
    uint8_t  sender_ip[4];   // IPv4 address of the device sending this ARP packet
    uint8_t  target_mac[6];  // MAC address of the destination (00:00:00:00:00:00 in requests)
    uint8_t  target_ip[4];   // IPv4 address being queried (in requests) or responded to (in replies)
};

// Complete Layer-2 Ethernet + ARP Frame (14 + 28 = 42 bytes)
struct __attribute__((packed)) arp_frame {
    struct ether_header eth_hdr; // 14-byte Ethernet header (Dest MAC, Src MAC, EtherType 0x0806)
    struct arp_header arp_hdr;   // 28-byte ARP payload
};

// ------------------------------------------------------------
// Helper Functions
// ------------------------------------------------------------

// Converts a human-readable IPv4 string (e.g., "192.168.1.5") into 4 raw bytes.
// Returns true if the IP string is valid, false otherwise.
bool ip_to_bytes(const string& ip, uint8_t out[4]) {
    return inet_pton(AF_INET, ip.c_str(), out) == 1;
}

// Formats 6 raw MAC address bytes into a lowercase hex string ("00:1a:2b:3c:4d:5e").
string mac_to_string(const uint8_t mac[6]) {
    char buf[18]; // 12 hex digits + 5 colons + 1 null terminator = 18 bytes
    snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

// Queries the Linux kernel via ioctl() to fetch our network card's:
// 1. Internal interface index (needed to bind the raw socket)
// 2. Hardware MAC address (used as sender_mac in outgoing ARP requests)
// 3. IPv4 address (used as sender_ip in outgoing ARP requests)
bool get_my_info(int sock, const string& iface, int& if_index, uint8_t mac[6], uint8_t ip[4]) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ - 1);

    // Get internal interface index
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) return false;
    if_index = ifr.ifr_ifindex;

    // Get our 6-byte MAC address
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) return false;
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);

    // Get our 4-byte IPv4 address
    if (ioctl(sock, SIOCGIFADDR, &ifr) < 0) return false;
    memcpy(ip, &((struct sockaddr_in*)&ifr.ifr_addr)->sin_addr.s_addr, 4);

    return true;
}

// ------------------------------------------------------------
// Main Scanner Routine
// ------------------------------------------------------------

int main(int argc, char* argv[]) {
    // 1. Validate command-line arguments
    // Expecting: argv[1] = network interface (e.g., eth0), argv[2] = subnet prefix (e.g., 192.168.1)
    if (argc < 3) {
        cerr << "Usage: sudo " << argv[0] << " <interface> <subnet_base>\n";
        return 1;
    }

    string iface = argv[1];
    string subnet = argv[2];

    // 2. Open a Layer-2 raw socket filtered strictly for ARP frames (ETH_P_ARP = 0x0806)
    // Requires root/sudo privileges.
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (sock < 0) {
        perror("Socket error (make sure to run with sudo)");
        return 1;
    }

    // 3. Fetch our own interface index, MAC address, and IPv4 address
    int if_index;
    uint8_t my_mac[6], my_ip[4];
    if (!get_my_info(sock, iface, if_index, my_mac, my_ip)) {
        perror("Failed to get interface details");
        close(sock);
        return 1;
    }

    // 4. Bind the raw socket to our chosen network interface
    struct sockaddr_ll addr = {};
    addr.sll_family = AF_PACKET;
    addr.sll_ifindex = if_index;
    addr.sll_protocol = htons(ETH_P_ARP);

    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("Bind failed");
        close(sock);
        return 1;
    }

    // 5. Set a 50ms receive timeout so recvfrom() never blocks indefinitely
    struct timeval tv = {0, 50000};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    // 6. Sweep hosts .1 through .254 with broadcast ARP Requests ("Who has IP X?")
    uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}; // Ethernet broadcast address
    uint8_t zero_mac[6]      = {0, 0, 0, 0, 0, 0};                   // Unknown target MAC placeholder

    struct sockaddr_ll send_addr = addr;
    memcpy(send_addr.sll_addr, broadcast_mac, 6);
    send_addr.sll_halen = 6;

    for (int i = 1; i <= 254; i++) {
        string target_str = subnet + "." + to_string(i);
        uint8_t target_ip[4];
        if (!ip_to_bytes(target_str, target_ip)) continue;

        // Zero-initialize the 42-byte Ethernet + ARP frame
        struct arp_frame pkt = {};

        // Populate Ethernet header
        memcpy(pkt.eth_hdr.ether_dhost, broadcast_mac, 6); // Send to everyone on LAN
        memcpy(pkt.eth_hdr.ether_shost, my_mac, 6);        // Sent from our MAC
        pkt.eth_hdr.ether_type = htons(ETH_P_ARP);         // Payload protocol is ARP

        // Populate ARP header
        pkt.arp_hdr.htype = htons(1);          // Ethernet
        pkt.arp_hdr.ptype = htons(0x0800);     // IPv4
        pkt.arp_hdr.hlen = 6;                  // MAC = 6 bytes
        pkt.arp_hdr.plen = 4;                  // IPv4 = 4 bytes
        pkt.arp_hdr.opcode = htons(1);         // 1 = ARP Request
        memcpy(pkt.arp_hdr.sender_mac, my_mac, 6);
        memcpy(pkt.arp_hdr.sender_ip, my_ip, 4);
        memcpy(pkt.arp_hdr.target_mac, zero_mac, 6);
        memcpy(pkt.arp_hdr.target_ip, target_ip, 4);

        // Transmit the frame onto the network
        sendto(sock, &pkt, sizeof(pkt), 0, (struct sockaddr*)&send_addr, sizeof(send_addr));
    }

    // 7. Listen for incoming ARP Replies ("I have IP X, my MAC is Y") for 3 seconds
    // Using unordered_map<IP, MAC> automatically deduplicates multiple replies from the same host.
    unordered_map<string, string> devices;
    uint8_t buffer[2048];
    auto start_time = chrono::steady_clock::now();

    while (true) {
        // Stop listening once 3 seconds have passed
        auto now = chrono::steady_clock::now();
        double elapsed = chrono::duration<double>(now - start_time).count();
        if (elapsed >= 3.0) break;

        ssize_t bytes_read = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);

        // Skip timeouts or frames smaller than a valid 42-byte ARP packet
        if (bytes_read < (ssize_t)sizeof(struct arp_frame)) continue;

        struct arp_frame* reply = (struct arp_frame*)buffer;

        // Check that it is an ARP frame and specifically an ARP Reply (opcode == 2)
        if (ntohs(reply->eth_hdr.ether_type) == ETH_P_ARP &&
            ntohs(reply->arp_hdr.opcode) == 2) {

            // Convert sender's 4 raw IP bytes back to dotted-decimal string
            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, reply->arp_hdr.sender_ip, ip_str, sizeof(ip_str));

            // Save IP -> MAC pair
            devices[ip_str] = mac_to_string(reply->arp_hdr.sender_mac);
        }
    }

    // 8. Print all discovered devices to stdout in CSV format ("IP,MAC") for Python ingestion
    for (const auto& entry : devices) {
        cout << entry.first << "," << entry.second << "\n";
    }

    // 9. Close the raw socket and exit cleanly
    close(sock);
    return 0;
}
