#include "tcplink.h"

#include <mstcpip.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace p2px {

namespace {

// Every message is framed like a TLS record, since some networks drop TCP
// connections that begin with bytes they cannot place:
//   [17 03 03][length:2][type:1][data]   the length counts the type
constexpr uint8_t kHead[3] = {0x17, 0x03, 0x03};
enum : uint8_t { kHello = 1, kPing = 2, kPong = 3, kRequest = 4, kReply = 5, kPacket = 6 };

constexpr uint64_t kPingMs = 10000; // the client asks this often,
constexpr uint64_t kDeadMs = 35000; // and after this long without a word the connection is dead
// While the oldest packet has waited this long for the connection, new ones
// are dropped. msquic takes that for loss and slows down, as it does for a
// full queue in a router; else a slow line would pile up seconds of delay.
constexpr uint64_t kMaxWaitMs = 300;
constexpr size_t kMaxQueued = 8 << 20;
constexpr size_t kBatch = 16 << 10; // handed to the connection at once

void appendFrame(Bytes& out, uint8_t type, const uint8_t* p, size_t n) {
  size_t len = n + 1;
  const uint8_t head[6] = {kHead[0], kHead[1], kHead[2], uint8_t(len >> 8), uint8_t(len), type};
  out.insert(out.end(), head, head + sizeof head);
  out.insert(out.end(), p, p + n);
}

void setRecvTimeout(SOCKET s, DWORD ms) { setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof ms); }

bool sendHello(SOCKET s, const Bytes& sid) {
  Bytes f;
  appendFrame(f, kHello, sid.data(), sid.size());
  return sendAll(s, f.data(), f.size());
}

bool recvHello(SOCKET s, const Bytes& sid) {
  Bytes want, got;
  appendFrame(want, kHello, sid.data(), sid.size());
  got.resize(want.size());
  setRecvTimeout(s, 4000);
  bool ok = recvAll(s, got.data(), got.size()) && got == want;
  setRecvTimeout(s, 0);
  return ok;
}

} // namespace

bool TcpLink::greetExit(SOCKET s, const Bytes& sid) { return sendHello(s, sid) && recvHello(s, sid); }
bool TcpLink::greetClient(SOCKET s, const Bytes& sid) { return recvHello(s, sid) && sendHello(s, sid); }

std::shared_ptr<TcpLink> TcpLink::start(SOCKET s, OnRequest onRequest) {
  std::shared_ptr<TcpLink> l(new TcpLink());
  l->s_ = s;
  l->onRequest_ = std::move(onRequest);
  BOOL on = TRUE;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&on, sizeof on);
  DWORD stuck = (DWORD)kDeadMs;
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&stuck, sizeof stuck);
  sockaddr_in from{};
  int len = sizeof from;
  if (getpeername(s, (sockaddr*)&from, &len) == 0) l->peer_ = addrStr(from);
  l->heard_ = msNow();

  l->loop_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  len = sizeof l->loopAddr_;
  if (l->loop_ == INVALID_SOCKET || bind(l->loop_, (sockaddr*)&a, sizeof a) != 0 ||
      getsockname(l->loop_, (sockaddr*)&l->loopAddr_, &len) != 0) {
    l->closed_ = true;
    return nullptr; // (the destructor closes the sockets)
  }
  BOOL off = FALSE;
  DWORD ret = 0;
  WSAIoctl(l->loop_, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ret, nullptr, nullptr);
  int size = 4 << 20; // msquic sends in bursts
  setsockopt(l->loop_, SOL_SOCKET, SO_RCVBUF, (const char*)&size, sizeof size);
  setRecvTimeout(l->loop_, 500); // so that readLoopback notices when we close

  TcpLink* p = l.get();
  l->threads_[0] = std::thread([p] { p->readTcp(); });
  l->threads_[1] = std::thread([p] { p->readLoopback(); });
  l->threads_[2] = std::thread([p] { p->writeTcp(); });
  return l;
}

TcpLink::~TcpLink() {
  close();
  for (auto& t : threads_)
    if (t.joinable()) t.join();
  if (s_ != INVALID_SOCKET) closesocket(s_);
  if (loop_ != INVALID_SOCKET) closesocket(loop_);
}

void TcpLink::close(const std::string& why) {
  {
    std::lock_guard lk(mu_);
    if (closed_) return;
    closed_ = true;
    reason_ = why;
  }
  ::shutdown(s_, SD_BOTH);        // wakes the thread that waits in recv,
  CancelIoEx((HANDLE)s_, nullptr); // and one that is stuck in send
  cv_.notify_all();
}

bool TcpLink::waitClosed(int timeoutMs) {
  std::unique_lock lk(mu_);
  return cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return closed_.load(); });
}

std::string TcpLink::reason() {
  std::lock_guard lk(mu_);
  return reason_;
}

void TcpLink::control(uint8_t type, const std::string& data) {
  {
    std::lock_guard lk(mu_);
    appendFrame(control_, type, (const uint8_t*)data.data(), data.size());
  }
  cv_.notify_all();
}

void TcpLink::ping() { control(kPing); }

bool TcpLink::request(const std::string& ask, int timeoutMs, std::string& err) {
  {
    std::lock_guard lk(mu_);
    reply_.reset();
  }
  control(kRequest, ask);
  std::unique_lock lk(mu_);
  cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return reply_ || closed_; });
  if (!reply_) {
    err = closed_ ? "the TCP connection closed: " + reason_ : "no answer over TCP either";
    return false;
  }
  err = *reply_;
  return err.empty();
}

void TcpLink::handle(uint8_t type, const uint8_t* p, size_t n) {
  switch (type) {
  case kPacket: {
    sockaddr_in to = loopAddr_;
    to.sin_port = quicPort_;
    if (to.sin_port) sendto(loop_, (const char*)p, (int)n, 0, (const sockaddr*)&to, sizeof to);
    break;
  }
  case kPing:
    control(kPong);
    break;
  case kRequest:
    control(kReply, onRequest_ ? onRequest_(*this, std::string((const char*)p, n)) : "this is not an exit node");
    break;
  case kReply: {
    {
      std::lock_guard lk(mu_);
      reply_ = std::string((const char*)p, n);
    }
    cv_.notify_all();
    break;
  }
  default: // kPong only shows that the other end is there
    break;
  }
}

void TcpLink::readTcp() {
  std::vector<uint8_t> buf(256 << 10); // more than the longest frame
  size_t have = 0;
  for (;;) {
    int k = recv(s_, (char*)buf.data() + have, (int)(buf.size() - have), 0);
    if (k <= 0) {
      close(k == 0 ? "closed by the other end" : "connection lost (error " + std::to_string(WSAGetLastError()) + ")");
      return;
    }
    heard_ = msNow();
    have += k;
    size_t pos = 0;
    while (have - pos >= 5) {
      const uint8_t* f = buf.data() + pos;
      size_t len = size_t(f[3]) << 8 | f[4];
      if (memcmp(f, kHead, sizeof kHead) != 0 || len == 0) {
        close("received something that is not ours");
        return;
      }
      if (have - pos < 5 + len) break;
      handle(f[5], f + 6, len - 1);
      pos += 5 + len;
    }
    memmove(buf.data(), buf.data() + pos, have - pos);
    have -= pos;
  }
}

// Windows would hold far more for a slow connection than it needs, and what is
// in there can no longer be dropped: allow what is on its way plus a little.
void TcpLink::fitBuffer() {
  if (msNow() - fitted_ < 10) return;
  fitted_ = msNow();
  TCP_INFO_v0 i{};
  DWORD version = 0, n = 0;
  if (WSAIoctl(s_, SIO_TCP_INFO, &version, sizeof version, &i, sizeof i, &n, nullptr, nullptr) != 0) return;
  int want = (int)std::min<uint64_t>(i.BytesInFlight + std::max<uint64_t>(48 << 10, i.BytesInFlight / 4), 64 << 20);
  if (want < buffer_ - buffer_ / 8 || want > buffer_ + buffer_ / 8) {
    setsockopt(s_, SOL_SOCKET, SO_SNDBUF, (const char*)&want, sizeof want);
    buffer_ = want;
  }
}

void TcpLink::readLoopback() {
  std::vector<uint8_t> buf(65536);
  while (!closed_) {
    sockaddr_in from{};
    int len = sizeof from;
    int n = recvfrom(loop_, (char*)buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &len);
    // Only what the current tunnel sends: one that just ended may still have a word to say.
    if (n <= 0 || from.sin_port != quicPort_ || from.sin_addr.s_addr != loopAddr_.sin_addr.s_addr) continue;
    {
      std::lock_guard lk(mu_);
      uint64_t now = msNow();
      if (queued_ + n > kMaxQueued || (!packets_.empty() && now - packets_.front().ms > kMaxWaitMs)) continue;
      packets_.push_back({now, Bytes(buf.data(), buf.data() + n)});
      queued_ += n;
    }
    cv_.notify_all();
  }
}

void TcpLink::writeTcp() {
  uint64_t pinged = msNow();
  Bytes out;
  while (!closed_) {
    out.clear();
    {
      std::unique_lock lk(mu_);
      cv_.wait_for(lk, std::chrono::milliseconds(1000),
                   [&] { return closed_ || !control_.empty() || !packets_.empty(); });
      if (closed_) return;
      out.swap(control_);
      for (; !packets_.empty() && out.size() < kBatch; packets_.pop_front()) {
        const Bytes& p = packets_.front().data;
        queued_ -= p.size();
        appendFrame(out, kPacket, p.data(), p.size());
      }
    }
    uint64_t now = msNow();
    if (!onRequest_ && now - pinged >= kPingMs) {
      pinged = now;
      appendFrame(out, kPing, nullptr, 0);
    }
    if (now - heard_ > kDeadMs) {
      close("nothing heard for " + std::to_string((now - heard_) / 1000) + " s");
      return;
    }
    if (!out.empty()) fitBuffer();
    if (!out.empty() && !sendAll(s_, out.data(), out.size())) {
      close("connection lost (error " + std::to_string(WSAGetLastError()) + ")");
      return;
    }
  }
}

} // namespace p2px
