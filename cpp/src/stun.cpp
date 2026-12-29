#include "stun.h"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>

#include "crypto.h"
#include "signal.h"

namespace p2px {

namespace {

constexpr uint32_t kMagic = 0x2112A442;
constexpr char kProbeTag[4] = {'P', '2', 'X', '2'};
enum : uint8_t { kProbe = 1, kAck = 2, kRound = 3, kSeen = 4, kSize = 5, kGo = 6, kGoAck = 7 };

// Line check. UDP payload sizes of the test packets; the last is the size of
// the tunnel's own packets. A bit mask names a set of them.
constexpr int kSizes[] = {100, 300, 600, 900, kTunnelMtu - 28};
constexpr int kSizeCount = sizeof kSizes / sizeof kSizes[0];
constexpr uint8_t kTunnelBit = 1 << (kSizeCount - 1);
constexpr int kCheckMs = 1200;           // one check lasts this long at most,
constexpr int kResendMs = 400;           // and its packets go out up to
constexpr int kSendsPerCheck = 3;        // this many times
constexpr int kQuickChecks = 3;          // back to back, before deciding the line holds large packets back
constexpr uint64_t kKeepAliveMs = 5000;  // keeps the NAT mappings while waiting
constexpr uint64_t kSilenceMs = 35000;   // nothing from the peer for this long: the path is gone
// Seconds between checks while waiting: two a minute, so the tunnel returns
// soon after the line lets go; fewer once that has taken a long time.
constexpr int kGapSecs[] = {10, 15, 20, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 45, 45, 45, 45, 60};
// If the exit node is not heard at all on a path just opened, the line cut it
// off right after the punching packets, and it takes a new path to get through
// later (see cutPauseMs in client.cpp): give up after this long.
constexpr uint64_t kNothingMs = 6000;

// TTL of the exit node's own connection requests (see TcpProber). Its routers
// are one or two hops away; another country's are more than ten.
constexpr DWORD kKnockTtl = 8;

void put16(uint8_t* p, uint16_t v) {
  p[0] = uint8_t(v >> 8);
  p[1] = uint8_t(v);
}
void put32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; i++) p[i] = uint8_t(v >> (24 - 8 * i));
}
uint16_t get16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }
uint32_t get32(const uint8_t* p) { return uint32_t(p[0]) << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

// Parses a STUN Binding success response; returns the mapped address.
bool parseStun(const uint8_t* b, int n, const uint8_t* txid, sockaddr_in& out) {
  if (n < 20 || get16(b) != 0x0101 || get32(b + 4) != kMagic || memcmp(b + 8, txid, 12) != 0) return false;
  int len = get16(b + 2);
  const uint8_t* a = b + 20;
  const uint8_t* end = b + std::min(n, 20 + len);
  while (a + 4 <= end) {
    uint16_t type = get16(a), alen = get16(a + 2);
    const uint8_t* v = a + 4;
    if (v + alen > end) break;
    if ((type == 0x0020 || type == 0x0001) && alen >= 8 && v[1] == 1) { // IPv4 only
      uint16_t port = get16(v + 2);
      uint32_t ip = get32(v + 4);
      if (type == 0x0020) {
        port ^= kMagic >> 16;
        ip ^= kMagic;
      }
      memset(&out, 0, sizeof out);
      out.sin_family = AF_INET;
      out.sin_port = htons(port);
      out.sin_addr.s_addr = htonl(ip);
      if (type == 0x0020) return true;
    }
    a = v + ((alen + 3) & ~3);
  }
  return out.sin_family == AF_INET;
}

// Waits up to ms for a datagram.
int recvTimeout(SOCKET s, uint8_t* buf, int cap, sockaddr_in& from, int ms) {
  fd_set r;
  FD_ZERO(&r);
  FD_SET(s, &r);
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  if (select(0, &r, nullptr, nullptr, &tv) != 1) return 0;
  int fl = sizeof from;
  int n = recvfrom(s, (char*)buf, cap, 0, (sockaddr*)&from, &fl);
  return n > 0 ? n : 0;
}

// tag, type, session id, then extra bytes; padded with random bytes to size.
Bytes linePacket(uint8_t type, const Bytes& sid, std::initializer_list<uint8_t> extra, size_t size = 0) {
  Bytes p(4 + 1 + sid.size());
  memcpy(p.data(), kProbeTag, 4);
  p[4] = type;
  memcpy(p.data() + 5, sid.data(), sid.size());
  p.insert(p.end(), extra);
  if (size > p.size()) {
    Bytes pad = randomBytes(size - p.size());
    p.insert(p.end(), pad.begin(), pad.end());
  }
  return p;
}

// "300 600 arrive, 900 1220 do not"
std::string sizesText(uint8_t mask) {
  std::string yes, no;
  for (int i = 0; i < kSizeCount; i++) (mask >> i & 1 ? yes : no) += (i ? " " : "") + std::to_string(kSizes[i]);
  auto trim = [](std::string& t) {
    if (!t.empty() && t[0] == ' ') t.erase(0, 1);
  };
  trim(yes), trim(no);
  if (no.empty()) return "all of " + yes + " bytes arrive";
  if (yes.empty()) return "none of " + no + " bytes arrive";
  return yes + " bytes arrive, " + no + " do not";
}

} // namespace

bool Prober::open(const std::optional<PhysIface>& iface, std::string& err) {
  close();
  s_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s_ == INVALID_SOCKET) {
    err = "cannot create UDP socket";
    return false;
  }
  // Ignore ICMP port-unreachable, which would otherwise fail later recvfrom calls.
  BOOL off = FALSE;
  DWORD ret = 0;
  WSAIoctl(s_, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ret, nullptr, nullptr);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  ifIndex_ = -1;
  if (iface) {
    a.sin_addr = iface->ip; // bound to the physical address: bypasses a TUN
    bindToInterface(s_, ifIndex_ = iface->index);
  }
  if (bind(s_, (sockaddr*)&a, sizeof a) != 0) {
    err = "cannot bind UDP socket";
    close();
    return false;
  }
  int len = sizeof local_;
  getsockname(s_, (sockaddr*)&local_, &len);
  return true;
}

void Prober::close() {
  if (s_ != INVALID_SOCKET) closesocket(s_);
  s_ = INVALID_SOCKET;
}

std::vector<std::string> Prober::gather(const std::vector<sockaddr_in>& servers, bool& symmetric) {
  symmetric = false;
  std::vector<std::string> out;
  std::set<std::string> seen;
  auto add = [&](const std::string& c) {
    if (seen.insert(c).second) out.push_back(c);
  };

  std::vector<Bytes> txids;
  for (auto& srv : servers) {
    Bytes tx = randomBytes(12);
    txids.push_back(tx);
    uint8_t req[20] = {};
    put16(req, 0x0001);
    put32(req + 4, kMagic);
    memcpy(req + 8, tx.data(), 12);
    for (int i = 0; i < 2; i++) sendto(s_, (const char*)req, 20, 0, (const sockaddr*)&srv, sizeof srv);
  }
  std::vector<std::string> mapped;
  uint64_t deadline = msNow() + 2500;
  uint8_t buf[1500];
  while (msNow() < deadline && mapped.size() < servers.size()) {
    sockaddr_in from{};
    int n = recvTimeout(s_, buf, sizeof buf, from, 100);
    for (size_t i = 0; n > 0 && i < txids.size(); i++) {
      sockaddr_in m{};
      if (parseStun(buf, n, txids[i].data(), m)) {
        mapped.push_back(addrStr(m));
        txids[i].assign(12, 0); // count each server once
        break;
      }
    }
  }
  for (size_t i = 1; i < mapped.size(); i++)
    if (mapped[i] != mapped[0]) symmetric = true;
  for (auto& m : mapped) add(m);
  if (isPrivate(local_.sin_addr)) add(addrStr(local_));
  return out;
}

std::optional<sockaddr_in> Prober::punch(const std::vector<std::string>& peerCands, const Bytes& sid,
                                         int timeoutMs, const std::atomic<bool>& cancel) {
  std::vector<sockaddr_in> targets;
  for (auto& c : peerCands) {
    sockaddr_in a{};
    if (parseAddr(c, a)) targets.push_back(a);
  }
  auto packet = [&](uint8_t type) {
    Bytes p(4 + 1 + sid.size());
    memcpy(p.data(), kProbeTag, 4);
    p[4] = type;
    memcpy(p.data() + 5, sid.data(), sid.size());
    return p;
  };
  Bytes probe = packet(kProbe), ack = packet(kAck);

  std::optional<sockaddr_in> found;
  uint64_t start = msNow(), lastSend = 0, foundAt = 0;
  uint8_t buf[1500];
  while (!cancel && msNow() - start < (uint64_t)timeoutMs) {
    if (found && msNow() - foundAt > 400) break; // the peer has had time to see our acks
    if (msNow() - lastSend >= 100) {
      lastSend = msNow();
      if (found) {
        sendto(s_, (const char*)ack.data(), (int)ack.size(), 0, (const sockaddr*)&*found, sizeof(sockaddr_in));
      } else {
        for (auto& t : targets) sendto(s_, (const char*)probe.data(), (int)probe.size(), 0, (const sockaddr*)&t, sizeof t);
      }
    }
    sockaddr_in from{};
    int n = recvTimeout(s_, buf, sizeof buf, from, 20);
    if (n != (int)probe.size() || memcmp(buf, kProbeTag, 4) != 0 || memcmp(buf + 5, sid.data(), sid.size()) != 0)
      continue;
    if (buf[4] == kProbe) sendto(s_, (const char*)ack.data(), (int)ack.size(), 0, (const sockaddr*)&from, sizeof from);
    if (!found) {
      found = from;
      foundAt = msNow();
    }
  }
  return found;
}

bool Prober::reopen(std::string& err) {
  close();
  // msquic frees the port a moment after its connection or listener closes.
  for (uint64_t start = msNow(); msNow() - start < 6000; Sleep(100)) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) break;
    BOOL off = FALSE;
    DWORD ret = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ret, nullptr, nullptr);
    if (ifIndex_ >= 0) bindToInterface(s, ifIndex_);
    if (bind(s, (sockaddr*)&local_, sizeof local_) == 0) {
      s_ = s;
      return true;
    }
    closesocket(s);
  }
  err = "could not take the port back";
  return false;
}

void Prober::sendTo(const sockaddr_in& to, const Bytes& packet) {
  sendto(s_, (const char*)packet.data(), (int)packet.size(), 0, (const sockaddr*)&to, sizeof to);
}

Prober::Line Prober::awaitLine(const sockaddr_in& peer, const Bytes& sid, uint64_t holdMs, uint64_t deadlineMs,
                               const std::function<bool()>& stop, const Note& note,
                               const std::function<void()>& waiting) {
  const size_t head = 4 + 1 + sid.size();
  uint64_t start = msNow(), lastHeard = start;
  bool heard = false; // anything from the exit node since we began
  bool told = false;  // said that the line holds large packets back
  uint8_t buf[2048];
  // Reads one packet of this session from the peer; returns its type, or 0.
  auto recvLine = [&](int ms, int& n) -> uint8_t {
    sockaddr_in from{};
    n = recvTimeout(s_, buf, sizeof buf, from, ms);
    if (n < (int)head + 1 || !sameAddr(from, peer) || memcmp(buf, kProbeTag, 4) != 0 ||
        memcmp(buf + 5, sid.data(), sid.size()) != 0)
      return 0;
    lastHeard = msNow();
    heard = true;
    return buf[4];
  };
  // Keeps the path open for ms; false if we should stop or the peer went quiet.
  // `seen` is what the last check received, for the exit node's log.
  Line why = Line::Lost;
  auto hold = [&](uint64_t ms, uint8_t round, uint8_t seen) {
    uint64_t from = msNow(), lastPing = 0;
    while (msNow() - from < ms) {
      if (stop()) {
        why = Line::Stopped;
        return false;
      }
      // (With holdMs the exit node is still busy with the try before, and silent.)
      if (msNow() - lastHeard > (heard || holdMs ? kSilenceMs : kNothingMs) || msNow() > deadlineMs) return false;
      if (msNow() - lastPing >= kKeepAliveMs) {
        lastPing = msNow();
        sendTo(peer, linePacket(kRound, sid, {round, seen}));
      }
      int n = 0;
      recvLine(50, n);
    }
    return true;
  };
  // (Check 255 is never run, so the exit node takes these packets for no check's.)
  if (holdMs && !hold(holdMs, 255, 0)) return why;

  uint8_t quickRx = 0, quickTx = 0; // what arrived in any of the quick checks
  for (int round = 0; round < 250; round++) {
    uint8_t rx = 0, tx = 0; // sizes that reached us, and that reached the exit node, in this check
    uint64_t began = msNow(), lastSend = 0;
    int sends = 0;
    while (msNow() - began < kCheckMs && !(rx & tx & kTunnelBit)) {
      if (stop()) return Line::Stopped;
      if (sends < kSendsPerCheck && msNow() - lastSend >= kResendMs) {
        lastSend = msNow();
        sends++;
        sendTo(peer, linePacket(kRound, sid, {(uint8_t)round, rx}));
        for (int i = 0; i < kSizeCount && !(tx & kTunnelBit); i++)
          sendTo(peer, linePacket(kSize, sid, {(uint8_t)round, (uint8_t)i}, kSizes[i]));
      }
      int n = 0;
      uint8_t type = recvLine(20, n);
      if (!type || n < (int)head + 2 || buf[head] != (uint8_t)round) continue;
      if (type == kSeen) tx = buf[head + 1];
      else if (type == kSize && buf[head + 1] < kSizeCount && n == kSizes[buf[head + 1]]) rx |= 1 << buf[head + 1];
    }
    if (rx & tx & kTunnelBit) {
      // Tell the exit node to hand its port to msquic, and wait for it to say
      // it has; if that is lost, connecting will tell.
      uint64_t t0 = msNow(), last = 0;
      while (msNow() - t0 < 2000) {
        if (msNow() - last >= 150) {
          last = msNow();
          sendTo(peer, linePacket(kGo, sid, {0}));
        }
        int n = 0;
        if (recvLine(20, n) == kGoAck) break;
      }
      if (told)
        note("large packets get through again, " + std::to_string((msNow() - start) / 1000) + " s after the first check");
      return Line::Ready;
    }
    quickRx |= rx, quickTx |= tx;
    if (round + 1 < kQuickChecks) continue; // again right away: a lost packet or two is not the line holding back
    if (told) {
      note("line check " + std::to_string(round + 1) + ", " + std::to_string((msNow() - start) / 1000) +
           " s in: to the exit node, " + sizesText(tx) + "; from the exit node, " + sizesText(rx));
    } else if (heard) { // (if the exit node has said nothing at all, the path is the problem, not packet size)
      told = true;
      note("the line holds back large packets (to the exit node, " + sizesText(quickTx) + "; from the exit node, " +
           sizesText(quickRx) + "); keeping the path open until they get through, which needs no signaling");
      if (waiting) waiting();
    }
    int gaps = sizeof kGapSecs / sizeof kGapSecs[0];
    uint64_t gapMs = told ? kGapSecs[std::min(round + 1 - kQuickChecks, gaps - 1)] * 1000ull : 1000;
    if (!hold(gapMs, (uint8_t)round, rx)) {
      if (why == Line::Lost && told && msNow() > deadlineMs) note("large packets still do not get through; starting over");
      return why;
    }
  }
  return Line::Lost;
}

Prober::Line Prober::serveLine(const sockaddr_in& peer, const Bytes& sid, uint64_t deadlineMs,
                               const std::atomic<bool>& stop, const Note& note) {
  const size_t head = 4 + 1 + sid.size();
  uint64_t start = msNow(), lastHeard = start, lastSizes = 0;
  int round = -1, sizeSends = 0, failed = 0;
  uint8_t rx = 0, tx = 0; // sizes that reached us, and that reached the client, in this check
  uint8_t buf[2048];
  // Called when a check is over: logs it if the tunnel's size did not get through.
  auto endRound = [&] {
    if (round < 0 || round == 255 || (rx & tx & kTunnelBit)) return;
    if (++failed < kQuickChecks) return; // see awaitLine
    if (failed == kQuickChecks)
      note("the line holds back large packets; keeping the path open until they get through, which needs no signaling");
    note("line check " + std::to_string(round + 1) + ", " + std::to_string((msNow() - start) / 1000) +
         " s in: from the client, " + sizesText(rx) + "; to the client, " + sizesText(tx));
  };
  while (!stop) {
    if (msNow() - lastHeard > kSilenceMs || msNow() > deadlineMs) {
      endRound();
      return Line::Lost;
    }
    sockaddr_in from{};
    int n = recvTimeout(s_, buf, sizeof buf, from, 50);
    if (n < (int)head + 1 || !sameAddr(from, peer) || memcmp(buf, kProbeTag, 4) != 0 ||
        memcmp(buf + 5, sid.data(), sid.size()) != 0)
      continue;
    lastHeard = msNow();
    uint8_t type = buf[4];
    if (type == kGo) {
      for (int i = 0; i < 3; i++) {
        sendTo(peer, linePacket(kGoAck, sid, {0}));
        Sleep(20);
      }
      if (failed >= kQuickChecks)
        note("large packets get through again, " + std::to_string((msNow() - start) / 1000) + " s after the first check");
      return Line::Ready;
    }
    if ((type != kRound && type != kSize) || n < (int)head + 2) continue;
    if (buf[head] != round) { // the client started a new check
      endRound();
      round = buf[head];
      rx = tx = 0;
      sizeSends = 0;
      lastSizes = 0;
    }
    if (type == kRound) tx = buf[head + 1];
    else if (buf[head + 1] < kSizeCount && n == kSizes[buf[head + 1]]) rx |= 1 << buf[head + 1];
    sendTo(peer, linePacket(kSeen, sid, {(uint8_t)round, rx}));
    if (round == 255) continue; // the client is only keeping the path open
    // Our own test packets for this check, a few times while the client has not seen the largest.
    if (!(tx & kTunnelBit) && sizeSends < kSendsPerCheck && msNow() - lastSizes >= (uint64_t)kResendMs - 100) {
      lastSizes = msNow();
      sizeSends++;
      for (int i = 0; i < kSizeCount; i++) sendTo(peer, linePacket(kSize, sid, {(uint8_t)round, (uint8_t)i}, kSizes[i]));
    }
  }
  return Line::Stopped;
}

namespace {

using ServerList = std::vector<std::pair<const char*, uint16_t>>;

std::vector<sockaddr_in> resolveServers(const ServerList& list) {
  std::vector<sockaddr_in> out;
  for (auto& [host, port] : list) {
    auto ips = resolveIPv4(host);
    if (ips.empty()) continue;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr = ips[0];
    a.sin_port = htons(port);
    out.push_back(a);
  }
  return out;
}

// STUN servers that answer over TCP; all of them can be reached from mainland China.
const ServerList kTcpStun = {{"turn.cloudflare.com", 3478}, {"stun.nextcloud.com", 443}, {"global.turn.twilio.com", 3478}};

// Their addresses, looked up again after an hour. Never freed: a lookup may outlast main().
struct TcpStun {
  std::mutex mu;
  std::condition_variable cv;
  std::vector<sockaddr_in> list;
  uint64_t at = 0;
  bool busy = false;
};
TcpStun& tcpStun() {
  static auto* t = new TcpStun;
  return *t;
}

std::vector<sockaddr_in> tcpStunServers(int waitMs) {
  auto& t = tcpStun();
  std::unique_lock lk(t.mu);
  if (!t.busy && (t.list.empty() || msNow() - t.at > 3600000)) {
    t.busy = true;
    std::thread([&t] {
      std::vector<std::vector<sockaddr_in>> found(kTcpStun.size());
      std::vector<std::thread> asks;
      for (size_t i = 0; i < found.size(); i++) asks.emplace_back([&, i] { found[i] = resolveServers({kTcpStun[i]}); });
      for (auto& a : asks) a.join();
      std::vector<sockaddr_in> list;
      for (auto& f : found) list.insert(list.end(), f.begin(), f.end());
      std::lock_guard lk(t.mu);
      if (!list.empty()) {
        t.list = std::move(list);
        t.at = msNow();
      }
      t.busy = false;
      t.cv.notify_all();
    }).detach();
  }
  if (t.list.empty() && waitMs > 0) t.cv.wait_for(lk, std::chrono::milliseconds(waitMs), [&] { return !t.busy; });
  return t.list;
}

std::vector<sockaddr_in> parseAddrs(const std::vector<std::string>& list) {
  std::vector<sockaddr_in> out;
  sockaddr_in a{};
  for (auto& s : list)
    if (parseAddr(s, a)) out.push_back(a);
  return out;
}

void setBlocking(SOCKET s) {
  u_long off = 0;
  ioctlsocket(s, FIONBIO, &off);
}

} // namespace

std::vector<sockaddr_in> stunServers() {
  return resolveServers({{"stun.cloudflare.com", 3478}, {"stun.l.google.com", 19302}});
}

void prepareTcpStun() { tcpStunServers(0); }

// ---- TcpProber ----

bool TcpProber::open(const std::optional<PhysIface>& iface, std::string& err) {
  close();
  local_ = {};
  local_.sin_family = AF_INET;
  ifIndex_ = -1;
  if (iface) {
    local_.sin_addr = iface->ip; // bound to the physical address: bypasses a TUN
    ifIndex_ = iface->index;
  }
  hold_ = newSocket(); // on a port of Windows' choice, which it keeps for us until gather()
  int len = sizeof local_;
  if (hold_ == INVALID_SOCKET || getsockname(hold_, (sockaddr*)&local_, &len) != 0) {
    err = "cannot open a TCP port";
    close();
    return false;
  }
  return true;
}

void TcpProber::close() {
  if (hold_ != INVALID_SOCKET) closesocket(hold_);
  hold_ = INVALID_SOCKET;
}

SOCKET TcpProber::newSocket() const {
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) return s;
  BOOL on = TRUE;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof on); // several sockets on one port
  bindToInterface(s, ifIndex_);
  u_long nb = 1;
  ioctlsocket(s, FIONBIO, &nb);
  if (bind(s, (const sockaddr*)&local_, sizeof local_) == 0) return s;
  closesocket(s);
  return INVALID_SOCKET;
}

std::vector<std::string> TcpProber::gather(int timeoutMs, const std::atomic<bool>& cancel) {
  struct Ask {
    SOCKET s;
    Bytes tx, rx;
    bool sent = false;
  };
  std::vector<Ask> asks;
  uint64_t deadline = msNow() + timeoutMs;
  for (auto& srv : tcpStunServers(timeoutMs)) {
    SOCKET s = newSocket();
    if (s == INVALID_SOCKET) continue;
    ::connect(s, (const sockaddr*)&srv, sizeof srv); // does not wait
    asks.push_back({s, randomBytes(12)});
  }
  std::vector<std::string> out;
  int answers = 0;
  while (answers < 2 && !asks.empty() && !cancel && msNow() < deadline) {
    fd_set r, w, x;
    FD_ZERO(&r);
    FD_ZERO(&w);
    FD_ZERO(&x);
    for (auto& a : asks) {
      FD_SET(a.s, a.sent ? &r : &w);
      FD_SET(a.s, &x);
    }
    timeval tv{0, 50000};
    if (select(0, &r, &w, &x, &tv) <= 0) continue;
    for (size_t i = 0; i < asks.size();) {
      Ask& a = asks[i];
      bool dead = FD_ISSET(a.s, &x);
      if (!dead && FD_ISSET(a.s, &w)) {
        uint8_t req[20] = {};
        put16(req, 0x0001);
        put32(req + 4, kMagic);
        memcpy(req + 8, a.tx.data(), 12);
        a.sent = true;
        dead = send(a.s, (const char*)req, sizeof req, 0) != sizeof req;
      } else if (!dead && FD_ISSET(a.s, &r)) {
        uint8_t buf[1024];
        int n = recv(a.s, (char*)buf, sizeof buf, 0);
        sockaddr_in m{};
        if (n > 0) a.rx.insert(a.rx.end(), buf, buf + n);
        dead = n <= 0 || a.rx.size() > 4096;
        if (n > 0 && parseStun(a.rx.data(), (int)a.rx.size(), a.tx.data(), m)) {
          // The first one stays open: it keeps the mapping. A second shows
          // whether other destinations see the same; it gets a moment.
          if (std::string at = addrStr(m); std::find(out.begin(), out.end(), at) == out.end()) out.push_back(at);
          dead = answers++ > 0;
          deadline = std::min(deadline, msNow() + 400);
          if (!dead) {
            close();
            hold_ = a.s;
            asks.erase(asks.begin() + i);
            continue;
          }
        }
      }
      if (dead) {
        closesocket(a.s);
        asks.erase(asks.begin() + i);
      } else {
        i++;
      }
    }
  }
  for (auto& a : asks) closesocket(a.s);
  return out;
}

std::vector<std::string> TcpProber::guess(const std::vector<std::string>& udpCands) const {
  std::vector<std::string> out;
  for (auto a : parseAddrs(udpCands)) {
    a.sin_port = local_.sin_port;
    if (std::string s = addrStr(a); !isPrivate(a.sin_addr) && std::find(out.begin(), out.end(), s) == out.end())
      out.push_back(s);
  }
  return out;
}

SOCKET TcpProber::connect(const std::vector<std::string>& peerCands, int timeoutMs, const std::atomic<bool>& cancel,
                          const Greet& greet) {
  auto peers = parseAddrs(peerCands);
  uint64_t deadline = msNow() + timeoutMs;
  while (!cancel && msNow() < deadline) {
    std::vector<SOCKET> tries;
    for (auto& p : peers) {
      SOCKET s = newSocket();
      if (s == INVALID_SOCKET) continue;
      ::connect(s, (const sockaddr*)&p, sizeof p); // does not wait
      tries.push_back(s);
    }
    // Windows repeats the request after a second; after three, start over.
    SOCKET up = INVALID_SOCKET;
    for (uint64_t began = msNow(); up == INVALID_SOCKET && !tries.empty() && !cancel && msNow() - began < 3000;) {
      fd_set w, x;
      FD_ZERO(&w);
      FD_ZERO(&x);
      for (SOCKET s : tries) {
        FD_SET(s, &w);
        FD_SET(s, &x);
      }
      timeval tv{0, 50000};
      if (select(0, nullptr, &w, &x, &tv) <= 0) continue;
      for (size_t i = 0; i < tries.size();) {
        SOCKET s = tries[i];
        bool no = FD_ISSET(s, &x), yes = !no && up == INVALID_SOCKET && FD_ISSET(s, &w);
        if (yes) up = s;
        if (no) {
          closesocket(s);
          refused_++;
        }
        if (yes || no) tries.erase(tries.begin() + i);
        else i++;
      }
    }
    if (up == INVALID_SOCKET) unanswered_ += (int)tries.size();
    for (SOCKET s : tries) closesocket(s);
    if (up != INVALID_SOCKET) {
      setBlocking(up);
      if (greet(up)) return up;
      closesocket(up);
      strange_++;
    }
    for (int i = 0; i < 6 && !cancel; i++) Sleep(50);
  }
  return INVALID_SOCKET;
}

SOCKET TcpProber::accept(const std::vector<std::string>& peerCands, int timeoutMs, const std::atomic<bool>& cancel,
                         const Greet& greet) {
  SOCKET l = newSocket();
  if (l == INVALID_SOCKET || listen(l, 4) != 0) {
    if (l != INVALID_SOCKET) closesocket(l);
    return INVALID_SOCKET;
  }
  auto peers = parseAddrs(peerCands);
  SOCKET found = INVALID_SOCKET;
  uint64_t start = msNow(), knocked = 0;
  while (found == INVALID_SOCKET && !cancel && msNow() - start < (uint64_t)timeoutMs) {
    if (!knocked || msNow() - knocked >= 1000) {
      knocked = msNow();
      std::vector<SOCKET> knocks;
      for (auto& p : peers) {
        SOCKET k = newSocket();
        if (k == INVALID_SOCKET) continue;
        setsockopt(k, IPPROTO_IP, IP_TTL, (const char*)&kKnockTtl, sizeof kKnockTtl);
        ::connect(k, (const sockaddr*)&p, sizeof p); // does not wait
        knocks.push_back(k);
      }
      // The request is out; closing the socket now sends nothing more, and
      // the client's request will find the listener.
      Sleep(20);
      for (SOCKET k : knocks) closesocket(k);
    }
    fd_set r;
    FD_ZERO(&r);
    FD_SET(l, &r);
    timeval tv{0, 50000};
    if (select(0, &r, nullptr, nullptr, &tv) != 1) continue;
    SOCKET s = ::accept(l, nullptr, nullptr);
    if (s == INVALID_SOCKET) continue;
    setBlocking(s); // (it came non-blocking, like the listener)
    if (greet(s)) found = s;
    else closesocket(s);
  }
  closesocket(l);
  return found;
}

std::string TcpProber::tried() const {
  return "connection requests: " + std::to_string(unanswered_) + " unanswered, " + std::to_string(refused_) +
         " refused, " + std::to_string(strange_) + " answered by something else";
}

} // namespace p2px
