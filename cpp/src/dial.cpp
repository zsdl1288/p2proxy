#include "dial.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "https.h"
#include "util.h"

namespace p2px {

namespace {

constexpr uint64_t kPatienceMs = 1500;       // how long an address may stay silent before we try others too
constexpr uint64_t kAnswerMs = 2500;         // the same for the answer to a TLS client's first message
constexpr uint64_t kRememberMs = 30 * 60000; // how long a site's mainland addresses then come first
constexpr uint64_t kAvoidMs = 10 * 60000;    // how long an address that stayed silent comes last
constexpr uint64_t kLogEveryMs = 60 * 60000; // the same line about a site at most this often
constexpr int kLogLines = 30;                // and at most this many lines in that time
constexpr size_t kMaxAddresses = 8;          // of each kind, for one connection
constexpr size_t kMaxRepeats = 3;            // how often a TLS client's first message is repeated

struct Addr {
  sockaddr_storage sa{};
  int len = 0;
  bool mainland = false; // from the mainland lookup
};

struct Try {
  SOCKET s = INVALID_SOCKET;
  Addr a;
  uint64_t since = 0;
};

using Marks = std::map<std::string, uint64_t>; // key -> until when
std::mutex mu;
Marks mainlandFirst; // sites whose mainland addresses come first
Marks avoid;         // addresses that stayed silent while another one answered
Marks logged;        // lines written to the log
uint64_t logHour = 0;
int logLines = 0;

bool isMarked(const Marks& m, const std::string& key) {
  std::lock_guard lk(mu);
  auto it = m.find(key);
  return it != m.end() && it->second > msNow();
}

void mark(Marks& m, const std::string& key, uint64_t forMs) {
  std::lock_guard lk(mu);
  if (m.size() > 1000) m.clear();
  m[key] = msNow() + forMs;
}

// Writes a line about a site, unless it was written within the hour or there
// have been many: an app may keep trying hundreds of dead addresses.
void logOnce(const std::string& line) {
  if (isMarked(logged, line)) return;
  {
    std::lock_guard lk(mu);
    if (uint64_t now = msNow(); now - logHour > kLogEveryMs) {
      logHour = now;
      logLines = 0;
    }
    if (++logLines > kLogLines) return;
  }
  mark(logged, line, kLogEveryMs);
  logf("%s", line.c_str());
}

// The site answered at a, unlike at the addresses tried before.
void remember(const std::string& host, const Addr& a) {
  if (!a.mainland || isMarked(mainlandFirst, host)) return;
  mark(mainlandFirst, host, kRememberMs);
  logOnce(host + " does not answer at the address given abroad; using the one for mainland China");
}

Addr mainlandAddr(const in_addr& ip, uint16_t port) {
  Addr a;
  auto* v4 = (sockaddr_in*)&a.sa;
  v4->sin_family = AF_INET;
  v4->sin_port = htons(port);
  v4->sin_addr = ip;
  a.len = sizeof(sockaddr_in);
  a.mainland = true;
  return a;
}

std::string ipStr(const Addr& a) {
  char b[INET6_ADDRSTRLEN] = "";
  const void* p = a.sa.ss_family == AF_INET6 ? (const void*)&((const sockaddr_in6*)&a.sa)->sin6_addr
                                             : (const void*)&((const sockaddr_in*)&a.sa)->sin_addr;
  inet_ntop(a.sa.ss_family, p, b, sizeof b);
  return b;
}

bool isLiteral(const std::string& host) {
  in_addr ip;
  return inet_pton(AF_INET, host.c_str(), &ip) == 1 || host.find(':') != std::string::npos;
}

// A name of the public Internet. Others are not for a public resolver to see.
bool isPublicName(const std::string& host) {
  if (host.find('.') == std::string::npos || host.size() > 253 || isLiteral(host)) return false;
  for (unsigned char c : host)
    if (!isalnum(c) && c != '.' && c != '-' && c != '_') return false;
  for (const char* end : {".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".arpa"})
    if (host.ends_with(end)) return false;
  return true;
}

// The addresses this computer's own DNS gives. local: the name belongs to the
// home network.
std::deque<Addr> systemAddresses(const std::string& host, uint16_t port, bool& local) {
  std::deque<Addr> out;
  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return out;
  const bool literal = isLiteral(host);
  for (auto* ai = res; ai && out.size() < kMaxAddresses; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET) {
      in_addr ip = ((sockaddr_in*)ai->ai_addr)->sin_addr;
      uint32_t v = ntohl(ip.s_addr);
      if (isPrivate(ip) || v >> 24 == 127) local = true;
      // Some services give visitors from abroad an address that leads nowhere.
      if (!literal && (v >> 16 == 0xA9FE || v >> 24 == 0)) continue; // 169.254/16, 0/8
    }
    Addr a;
    memcpy(&a.sa, ai->ai_addr, ai->ai_addrlen);
    a.len = (int)ai->ai_addrlen;
    out.push_back(a);
  }
  freeaddrinfo(res);
  return out;
}

SOCKET startConnect(const Addr& a, int& code) {
  SOCKET s = socket(a.sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    code = WSAGetLastError();
    return s;
  }
  u_long nb = 1;
  ioctlsocket(s, FIONBIO, &nb);
  if (connect(s, (const sockaddr*)&a.sa, a.len) != 0 && (code = WSAGetLastError()) != WSAEWOULDBLOCK) {
    closesocket(s);
    return INVALID_SOCKET;
  }
  return s;
}

// Connects to the first address of host that answers, leaving out those in
// skip. An address that stays silent keeps its chance while the next is tried.
// askFirst: start with the mainland addresses.
Try dial(const std::string& host, uint16_t port, int timeoutMs, const std::vector<std::string>& skip, bool askFirst,
         std::string& err) {
  const uint64_t end = msNow() + timeoutMs;
  bool local = false;
  std::deque<Addr> todo = systemAddresses(host, port, local);
  auto avoidedLast = [&] {
    std::stable_partition(todo.begin(), todo.end(), [](const Addr& a) { return !isMarked(avoid, ipStr(a)); });
  };
  avoidedLast();
  bool any = !todo.empty(); // is there any address at all
  bool mayAsk = !local && isPublicName(host);
  std::future<std::vector<in_addr>> asked; // the mainland lookup, while it runs
  auto ask = [&] {
    mayAsk = false;
    auto p = std::make_shared<std::promise<std::vector<in_addr>>>();
    asked = p->get_future();
    std::thread([p, host] { p->set_value(resolveMainlandIPv4(host)); }).detach();
  };

  uint64_t next = 0; // when to try one more address if none has answered
  if (mayAsk && (askFirst || isMarked(mainlandFirst, host) || (any && isMarked(avoid, ipStr(todo.front()))))) {
    ask();
    next = msNow() + kPatienceMs;
  }
  std::vector<std::string> tried = skip;
  std::vector<Try> tries; // connections under way
  Try won;
  bool refused = false, noRoute = false;
  auto failed = [&](int code) {
    if (code == WSAECONNREFUSED) refused = true;
    if (code == WSAENETUNREACH || code == WSAEHOSTUNREACH) noRoute = true;
  };
  while (won.s == INVALID_SOCKET && msNow() < end) {
    if (asked.valid() && asked.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
      auto ips = asked.get();
      if (ips.size() > kMaxAddresses) ips.resize(kMaxAddresses);
      for (auto it = ips.rbegin(); it != ips.rend(); ++it) todo.push_front(mainlandAddr(*it, port));
      avoidedLast();
      any = any || !ips.empty();
      next = 0;
    }
    // One more address, when it is time or when nothing else is under way.
    if (msNow() >= next || (tries.empty() && !asked.valid())) {
      if (mayAsk && (tried.size() > skip.size() || todo.empty())) ask();
      while (!todo.empty() && std::find(tried.begin(), tried.end(), ipStr(todo.front())) != tried.end())
        todo.pop_front();
      if (!todo.empty()) {
        Addr a = todo.front();
        todo.pop_front();
        tried.push_back(ipStr(a));
        int code = 0;
        if (SOCKET s = startConnect(a, code); s != INVALID_SOCKET) tries.push_back({s, a, msNow()});
        else failed(code);
        next = msNow() + kPatienceMs;
      } else if (tries.empty() && !asked.valid()) {
        break;
      } else {
        next = end;
      }
    }
    uint64_t now = msNow(), until = std::min(end, next);
    DWORD ms = until > now ? (DWORD)(until - now) : 0;
    if (tries.empty()) {
      if (asked.valid()) asked.wait_for(std::chrono::milliseconds(ms));
      continue;
    }
    if (asked.valid()) ms = std::min<DWORD>(ms, 20);
    fd_set w, e;
    FD_ZERO(&w);
    FD_ZERO(&e);
    for (auto& t : tries) {
      FD_SET(t.s, &w);
      FD_SET(t.s, &e);
    }
    timeval tv{(long)(ms / 1000), (long)(ms % 1000) * 1000};
    if (select(0, nullptr, &w, &e, &tv) <= 0) continue;
    for (auto it = tries.begin(); it != tries.end();) {
      if (!FD_ISSET(it->s, &w) && !FD_ISSET(it->s, &e)) {
        ++it;
        continue;
      }
      int code = 0, len = sizeof code;
      getsockopt(it->s, SOL_SOCKET, SO_ERROR, (char*)&code, &len);
      if (code == 0 && FD_ISSET(it->s, &w) && won.s == INVALID_SOCKET) {
        won = *it;
      } else {
        failed(code);
        closesocket(it->s);
      }
      it = tries.erase(it);
    }
  }
  const bool silent = !tries.empty();
  for (auto& t : tries) {
    closesocket(t.s);
    if (won.s != INVALID_SOCKET && msNow() - t.since >= kPatienceMs) mark(avoid, ipStr(t.a), kAvoidMs);
  }

  if (won.s == INVALID_SOCKET) {
    const bool noV6 = noRoute && host.find(':') != std::string::npos;
    const char* why = !any ? "name not found" : refused ? "refused" : silent ? "timed out" : noRoute ? "no route" : "failed";
    if (!any) err = "cannot resolve " + host;
    else if (noV6) err = "cannot reach " + host + ": the exit node has no IPv6";
    else err = "connection to " + host + ": " + why;
    if (!skip.empty()) return won; // the caller still has a connection
    if (isPublicName(host)) logOnce("could not reach " + host + ":" + std::to_string(port) + ": " + why);
    else if (noV6) logOnce("a client asked for an IPv6 address, but this computer has no IPv6");
    return won;
  }
  u_long nb = 0;
  ioctlsocket(won.s, FIONBIO, &nb);
  BOOL one = TRUE;
  setsockopt(won.s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
  return won;
}

// Is this the first message of a TLS client? 1 if it is and is whole, 0 if
// more must follow, -1 if it is something else or goes on with something else.
int tlsHello(const Bytes& b) {
  for (size_t i = 0; i < b.size();) {
    if (b[i] != 0x16 || (i + 1 < b.size() && b[i + 1] != 3)) return -1; // not a handshake record
    if (b.size() - i < 5) return 0;
    size_t n = 5 + (b[i + 3] << 8 | b[i + 4]);
    if (b.size() - i < n) return 0;
    i += n;
  }
  return b.empty() ? 0 : 1;
}

} // namespace

SOCKET dialTarget(const std::string& host, uint16_t port, int timeoutMs, std::string& err) {
  Try t = dial(host, port, timeoutMs, {}, false, err);
  if (t.s != INVALID_SOCKET) remember(host, t.a);
  return t.s;
}

SOCKET awaitAnswer(SOCKET s, Stream& st, const std::string& host, uint16_t port) {
  if (port != 443 || !isPublicName(host)) return s;
  Addr first;
  first.len = sizeof first.sa;
  if (getpeername(s, (sockaddr*)&first.sa, &first.len) != 0) return s;
  std::vector<Try> live{{s, first, 0}}; // the connections that got the message
  std::vector<std::string> used{ipStr(first)};
  Bytes hello; // what the client has sent
  std::vector<uint8_t> buf(16 << 10);
  size_t keep = 0; // the connection to carry on with
  bool settled = false, answered = false;
  uint64_t sentMs = 0; // when the message last went out
  while (!settled) {
    const bool whole = tlsHello(hello) == 1;
    int n = st.read(buf.data(), buf.size(), whole ? 0 : 200);
    if (n > 0) {
      hello.insert(hello.end(), buf.begin(), buf.begin() + n);
      for (auto& t : live) sendAll(t.s, buf.data(), n);
      sentMs = msNow();
      if (tlsHello(hello) < 0 || hello.size() > (64 << 10)) break; // not ours to repeat
      continue;
    }
    if (n != -2) break; // the client is done or gone
    fd_set r;
    FD_ZERO(&r);
    for (auto& t : live) FD_SET(t.s, &r);
    timeval tv{0, whole ? 20000 : 0};
    if (select(0, &r, nullptr, nullptr, &tv) > 0) {
      for (size_t i = 0; i < live.size() && !settled;) {
        char c;
        if (!FD_ISSET(live[i].s, &r)) {
          i++;
        } else if ((answered = recv(live[i].s, &c, 1, MSG_PEEK) > 0) || live.size() == 1) {
          keep = i;
          settled = true;
        } else { // closed without an answer, and there are others
          closesocket(live[i].s);
          live.erase(live.begin() + i);
        }
      }
      continue;
    }
    if (!whole || msNow() - sentMs < kAnswerMs) continue;
    if (used.size() > kMaxRepeats) break;
    std::string err;
    Try t = dial(host, port, 4000, used, true, err);
    if (t.s == INVALID_SOCKET) break; // no other address
    used.push_back(ipStr(t.a));
    sendAll(t.s, hello.data(), hello.size());
    live.push_back(t);
    sentMs = msNow();
  }
  const Try won = live[keep];
  for (auto& t : live)
    if (t.s != won.s) closesocket(t.s);
  if (answered && won.s != s) {
    for (auto& ip : used)
      if (ip != ipStr(won.a)) mark(avoid, ip, kAvoidMs);
    remember(host, won.a);
  }
  return won.s;
}

bool datagramTarget(const std::string& host, uint16_t port, sockaddr_in& out) {
  // Datagrams give no sign of whether an address works, so this relies on what
  // the TCP connections found out.
  if (isMarked(mainlandFirst, host)) {
    if (auto ips = resolveMainlandIPv4(host); !ips.empty()) {
      Addr a = mainlandAddr(ips[0], port);
      out = *(sockaddr_in*)&a.sa;
      return true;
    }
  }
  addrinfo hints{}, *res = nullptr;
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return false;
  out = *(sockaddr_in*)res->ai_addr;
  freeaddrinfo(res);
  return true;
}

} // namespace p2px
