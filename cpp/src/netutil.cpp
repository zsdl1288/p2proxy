#include "netutil.h"

#include <iphlpapi.h>
#include <mstcpip.h>

#include <cstring>

#include "util.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

namespace p2px {

WinsockInit::WinsockInit() {
  WSADATA d;
  WSAStartup(MAKEWORD(2, 2), &d);
}
WinsockInit::~WinsockInit() { WSACleanup(); }

std::optional<PhysIface> physicalInterface() {
  ULONG size = 32 * 1024;
  std::vector<uint8_t> buf;
  ULONG rc;
  for (int i = 0; i < 4; i++) {
    buf.resize(size);
    rc = GetAdaptersAddresses(AF_INET,
                              GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_DNS_SERVER,
                              nullptr, (IP_ADAPTER_ADDRESSES*)buf.data(), &size);
    if (rc != ERROR_BUFFER_OVERFLOW) break;
  }
  if (rc != NO_ERROR) return std::nullopt;

  IP_ADAPTER_ADDRESSES* best = nullptr;
  in_addr bestIp{};
  for (auto* a = (IP_ADAPTER_ADDRESSES*)buf.data(); a; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || !a->FirstGatewayAddress) continue;
    if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211 && a->IfType != IF_TYPE_PPP) continue;
    in_addr ip{};
    for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
      auto* sin = (sockaddr_in*)u->Address.lpSockaddr;
      if (sin->sin_family != AF_INET) continue;
      if ((ntohl(sin->sin_addr.s_addr) >> 16) == 0xA9FE) continue; // 169.254/16
      ip = sin->sin_addr;
      break;
    }
    if (ip.s_addr == 0) continue;
    if (!best || a->Ipv4Metric < best->Ipv4Metric) {
      best = a;
      bestIp = ip;
    }
  }
  if (!best) return std::nullopt;
  return PhysIface{(int)best->IfIndex, toUtf8(best->FriendlyName), bestIp};
}

void bindToInterface(SOCKET s, int ifIndex) {
  if (ifIndex <= 0) return;
  DWORD idx = htonl((u_long)ifIndex); // the IPv4 option takes network byte order
  setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, (const char*)&idx, sizeof idx);
}

std::string addrStr(const sockaddr_in& a) {
  char ip[INET_ADDRSTRLEN] = {};
  inet_ntop(AF_INET, &a.sin_addr, ip, sizeof ip);
  return std::string(ip) + ":" + std::to_string(ntohs(a.sin_port));
}

bool parseAddr(const std::string& s, sockaddr_in& out) {
  auto colon = s.rfind(':');
  if (colon == std::string::npos) return false;
  memset(&out, 0, sizeof out);
  out.sin_family = AF_INET;
  if (inet_pton(AF_INET, s.substr(0, colon).c_str(), &out.sin_addr) != 1) return false;
  int port = atoi(s.c_str() + colon + 1);
  if (port <= 0 || port > 65535) return false;
  out.sin_port = htons((u_short)port);
  return true;
}

bool sameAddr(const sockaddr_in& a, const sockaddr_in& b) {
  return a.sin_addr.s_addr == b.sin_addr.s_addr && a.sin_port == b.sin_port;
}

bool isPrivate(const in_addr& a) {
  uint32_t v = ntohl(a.s_addr);
  return (v >> 24) == 10 || (v >> 20) == 0xAC1 || (v >> 16) == 0xC0A8;
}

sockaddr_in freeLoopbackPort() {
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  int len = sizeof a;
  if (bind(s, (const sockaddr*)&a, sizeof a) == 0) getsockname(s, (sockaddr*)&a, &len);
  closesocket(s);
  return a;
}

bool sendAll(SOCKET s, const void* p, size_t n) {
  auto* b = (const char*)p;
  while (n > 0) {
    int k = send(s, b, (int)std::min<size_t>(n, 1 << 20), 0);
    if (k <= 0) return false;
    b += k;
    n -= k;
  }
  return true;
}

bool recvAll(SOCKET s, void* p, size_t n) {
  auto* b = (char*)p;
  while (n > 0) {
    int k = recv(s, b, (int)n, 0);
    if (k <= 0) return false;
    b += k;
    n -= k;
  }
  return true;
}

} // namespace p2px
