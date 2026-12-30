#include "client.h"

#include <cmath>
#include <deque>
#include <fstream>

#include "stun.h"

namespace p2px {

namespace {

// Seconds on the open path before the tunnel is tried again, when it could not
// start although the test packets got through. The exit node listens for 15 s
// and then needs a moment to take its port back, so never less than 20. With
// the 10 s a failed try takes, that is two tries a minute at first.
constexpr int kRetrySecs[] = {20, 20, 20, 20, 20, 20, 30, 30, 30, 30, 45};

// Some lines cut the tunnel's UDP off for minutes at a time: a new path still
// opens, and after the first few packets nothing gets through. In 60 such
// spells on one user's line it opened again by itself, however often we had
// tried in the meantime: never within 100 s, in 1 of 8 within 200 s, in half
// within 6 minutes, in nearly all within 10. So after the first try the next
// one waits until kCutMs after the cut, and then they come about once a minute
// (each costs a message of the signaling quota) until the cut has lasted
// unusually long.
constexpr uint64_t kCutMs = 190000, kLongCutMs = 15 * 60000;
constexpr int kCutRetryMs = 50000, kLongCutRetryMs = 240000;

// How long to wait after an attempt that the line cut off; age: of the cut.
int cutPauseMs(uint64_t age) {
  if (age < kCutMs) return std::max(kCutRetryMs, (int)(kCutMs - age));
  return age < kLongCutMs ? kCutRetryMs : kLongCutRetryMs;
}

// With a TCP connection at hand the tunnel moves there instead. A tunnel over
// UDP hears something every 2 s or so. After this long without a word it asks
// over TCP, to tell a line that drops UDP from a network that is down, and if
// that does answer and UDP stays silent, it moves.
constexpr uint64_t kAskMs = 4000, kSilentMs = 8000;
// It moves back after a while, since UDP copes better with lost packets. If the
// line does not let UDP through yet, the next try comes later each time.
constexpr uint64_t kMinUdpRestMs = 10 * 60000, kMaxUdpRestMs = 60 * 60000;
// But every drop breaks all open connections, and some lines never stop. One
// user's line dropped UDP 24 times in 26 hours, after half an hour of use on
// average, while TCP broke once in 20 hours of use and was as fast. So when
// the line drops UDP twice within kOftenMs, the tunnel prefers TCP: it stays
// there as long as that works, and UDP only fills in while there is no TCP
// connection. After a week without such a drop UDP gets another chance.
constexpr uint64_t kOftenMs = 6 * 3600000ull;
constexpr int64_t kPreferTcpSecs = 7 * 24 * 3600;
// To go to TCP while UDP still works, that connection must have lasted this long.
constexpr uint64_t kSettledMs = 60000;
// TCP is no better than UDP if it breaks before this, or if most answers of
// the exit node take longer than kLateMs, on average over kLateSpanMs. Then
// the tunnel goes back to it only when the line drops UDP again.
constexpr uint64_t kGoodTcpMs = 3600000;
constexpr double kLateMs = 3000, kLateSpanMs = 240000;
// Minutes between tries to open the TCP connection when it is missing.
constexpr int kSpareGapMin[] = {5, 15, 30, 60};

// This computer's address on its network, to notice when it moves to another.
uint32_t networkIp() {
  auto i = physicalInterface();
  return i ? i->ip.s_addr : 0;
}

// The same without its last part, which the router may change at any time.
uint32_t networkId() { return networkIp() & htonl(0xffffff00); }

// What we know about the line outlives the program. Otherwise it would cost
// two dropped tunnels after every start to find out again.
std::wstring linePath() { return appDataDir() + L"\\line.json"; }

// Reads a short reply up to the end of the stream. A stream that does not
// end in time is aborted, so it does not stay open.
bool readReply(Stream& st, std::string& body, int timeoutMs) {
  char buf[4096];
  for (;;) {
    int n = st.read((uint8_t*)buf, sizeof buf, timeoutMs);
    if (n == 0) return true;
    if (n < 0) {
      st.abort();
      return false;
    }
    body.append(buf, n);
  }
}

} // namespace

Client::~Client() { stop(); }

bool Client::start(const std::string& key, uint16_t socksPort, Cc cc, std::string& err) {
  cc_ = cc;
  keys_ = Keys::derive(key);
  if (!keys_) {
    err = "this does not look like a p2proxy key";
    return false;
  }
  std::weak_ptr<Client> weak = shared_from_this();
  if (!socks_.start(socksPort, [weak](uint8_t kind, const std::string& target, std::string& e) -> std::shared_ptr<Stream> {
        auto c = weak.lock();
        if (!c) {
          e = "client stopped";
          return nullptr;
        }
        return c->open(kind, target, 15000, e);
      }, err))
    return false;
  loadLine();
  prepareTcpStun();
  sig_ = std::make_unique<Signaler>(*keys_);
  // Always subscribed: answers arrive here, and so does the exit node's
  // "hello" when it (re)starts. A successful (re)subscription also means our
  // network works again, which is worth an immediate retry.
  sig_->start(
      unixNow() - 5,
      [weak](const json& m) {
        if (auto c = weak.lock()) c->onSignal(m);
      },
      [weak] {
        if (auto c = weak.lock()) c->wakeUp();
      });
  maint_ = std::thread([self = shared_from_this()] { self->maintain(); });
  std::thread([self = shared_from_this()] { self->statsLoop(); }).detach();
  logf("client started; SOCKS5 proxy on 127.0.0.1:%u, congestion control %s", socksPort, ccName(cc));
  return true;
}

void Client::setCc(Cc cc) {
  if (cc_.exchange(cc) == cc) return;
  logf("congestion control set to %s; reconnecting", ccName(cc));
  std::shared_ptr<Connection> c;
  {
    std::lock_guard lk(mu_);
    c = conn_;
  }
  redo_ = true; // an attempt in progress starts over: its offer named the old one
  wakeUp(true);
  if (c) c->shutdown(); // maintain() reconnects with the new setting
}

// Every 2 seconds: sample what we send, and swap link stats with the exit
// node. The exchange's round trip is our latency sample for jitter.
//
// It is also a health check. A connection that is up but neither answers nor
// delivers anything is stuck, and only reconnecting gets traffic going again.
// A busy tunnel on a lossy path can also leave these small requests
// unanswered for a while, typically right after a reconnect, when every
// waiting application rushes in at once; but data keeps arriving, and
// reconnecting would only drop every connection and start over. (v2.2.4
// reconnected after 3 misses, about 20 s, and on a lossy line kept doing so.)
void Client::statsLoop() {
  constexpr uint64_t kStallMs = 30000;       // no answer for this long,
  constexpr uint64_t kStallBytes = 64 << 10; // while less stream data than this arrives
  std::shared_ptr<Connection> last;
  // (time, stream bytes received so far) at each unanswered exchange in a row.
  // Stream data only: acknowledgements and other upkeep keep arriving (about
  // 150 KB per 30 s in a test) even when no stream moves.
  std::deque<std::pair<uint64_t, uint64_t>> misses;
  double late = 0; // how much of the time the answers have been late lately, 0 to 1
  uint64_t lateAt = 0;
  std::string told; // what the exit node knows about our TCP connection
  while (!stopping_) {
    for (int i = 0; i < 20 && !stopping_; i++) Sleep(100);
    std::shared_ptr<Connection> c;
    std::string note;
    {
      std::lock_guard lk(mu_);
      c = conn_;
      note = spareNote_;
    }
    if (!c) continue;
    if (c != last) { // a new tunnel: start over
      meter_.clear();
      peerLoss_ = -1;
      last = c;
      misses.clear();
      late = 0;
      lateAt = msNow();
    }
    auto s = c->stats();
    meter_.addCounters(s.SendTotalPackets, lostPackets(s.SendSuspectedLostPackets, s.SendSpuriousLostPackets));
    json mine = {{"loss", nullptr}, {"rtt", nullptr}, {"jitter", nullptr}};
    if (double v = meter_.lossPct(); v >= 0) mine["loss"] = std::round(v * 100) / 100;
    if (double v = meter_.rttMs(); v >= 0) mine["rtt"] = std::round(v);
    if (double v = meter_.jitterMs(); v >= 0) mine["jitter"] = std::round(v * 10) / 10;
    if (note != told) mine["tcp"] = note.substr(0, 160);
    std::string err;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    auto st = open(kStats, mine.dump(), 5000, err);
    QueryPerformanceCounter(&t1);
    double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
    // Any answer, even "unknown request" from an older exit node, took one round trip.
    const bool answered = st || err.rfind("exit node: ", 0) == 0;
    if (answered || !c->closed()) {
      const uint64_t now = msNow();
      late += ((answered && ms < kLateMs ? 0 : 1) - late) * std::min(1.0, (now - lateAt) / kLateSpanMs);
      lateAt = now;
      slow_ = late > 0.5 ? c.get() : nullptr;
    }
    if (answered) {
      meter_.addRtt(ms);
      misses.clear();
    } else if (!c->closed()) {
      uint64_t now = msNow(), recv = c->stats().RecvTotalStreamBytes;
      misses.emplace_back(now, recv);
      // Measure from the newest miss that is at least kStallMs old, so what
      // arrived before the last kStallMs (a burst that has since stopped) does not count.
      while (misses.size() > 1 && now - misses[1].first >= kStallMs) misses.pop_front();
      auto [since, recvThen] = misses.front();
      if (now - since >= kStallMs && recv - recvThen < kStallBytes) {
        logf("tunnel stalled: no answer from the exit node for %llu s and only %llu bytes arrived; reconnecting",
             (unsigned long long)((now - since) / 1000), (unsigned long long)(recv - recvThen));
        misses.clear();
        c->shutdown(); // maintain() reconnects
      }
    }
    if (!st) continue;
    told = note;
    // We send nothing more. Without this the stream would stay open, and
    // after about 4 hours of these the connection could open no new streams.
    st->finish();
    std::string body;
    if (!readReply(*st, body, 5000)) continue;
    try {
      auto r = json::parse(body);
      auto it = r.find("loss");
      peerLoss_ = it != r.end() && it->is_number() ? it->get<double>() : -1.0;
    } catch (...) {
    }
  }
}

void Client::stop() {
  if (stopping_.exchange(true)) return;
  cv_.notify_all();
  socks_.stop();
  if (sig_) sig_->stop();
  std::shared_ptr<Connection> c;
  {
    std::lock_guard lk(mu_);
    c = conn_;
  }
  if (c) c->shutdown();
  if (maint_.joinable()) {
    if (maint_.get_id() == std::this_thread::get_id())
      maint_.detach();
    else
      maint_.join();
  }
  if (speedTh_.joinable()) speedTh_.detach();
}

// now: cut even a wait that spares the signaling quota. For what happens
// rarely and makes waiting pointless: the exit node restarted, a setting changed.
void Client::wakeUp(bool now) {
  {
    std::lock_guard lk(mu_);
    wake_ = true;
    if (now) urgent_ = true;
  }
  cv_.notify_all();
}

void Client::onSignal(const json& m) {
  std::string t = m.value("t", "");
  if (t == "answer") {
    std::lock_guard lk(mu_);
    auto it = answers_.find(m.value("s", ""));
    if (it != answers_.end() && it->second.is_null()) {
      it->second = m;
      cv_.notify_all();
    }
  } else if (t == "hello") {
    logf("exit node announced that it started");
    std::shared_ptr<Connection> stale;
    {
      std::lock_guard lk(mu_);
      helloTs_ = std::max(helloTs_, m.value("ts", (int64_t)0)); // see connectOnce
      // It restarted after our connection was made, so that connection is
      // dead; don't wait for the idle timeout to notice.
      if (conn_ && upSince_ < m.value("ts", (int64_t)0)) stale = conn_;
    }
    if (stale) stale->shutdown();
    // An attempt that holds a path to the process that is gone waits in vain.
    if (int64_t ts = pathTs_; ts && ts < m.value("ts", (int64_t)0)) redo_ = true;
    wakeUp(true);
  }
}

// How long before the next offer may go out. Each one costs a message of the
// signaling server's free quota, about 250 a day for each end's IP address,
// and the exit node spends one to answer every client. A line that kept
// dropping the tunnel once used the quota up overnight, and then nothing
// could connect for 8 hours. So past 40 offers in 24 hours they are 3 minutes
// apart, and past 80 a quarter of an hour: never more than about 100 a day.
int Client::offerWaitMs() {
  uint64_t now = msNow();
  while (!offers_.empty() && now - offers_.front() > 24 * 3600 * 1000ull) offers_.pop_front();
  uint64_t gap = offers_.size() >= 80 ? 900000 : offers_.size() >= 40 ? 180000 : 0;
  if (offers_.empty() || now - offers_.back() >= gap) return 0;
  return (int)(gap - (now - offers_.back()));
}

// Waits for ms; less if woken. A wait that spares the signaling quota, or one
// for the line to open again, is only cut by wakeUp(true); the latter also by
// a change to another network.
void Client::pause(int ms, Wait what) {
  const uint64_t until = msNow() + ms;
  const uint32_t net = what == Wait::Line ? networkIp() : 0;
  std::unique_lock lk(mu_);
  while (!stopping_ && !urgent_ && !(wake_ && what == Wait::Backoff)) {
    int64_t left = (int64_t)(until - msNow());
    if (left <= 0) break;
    cv_.wait_for(lk, std::chrono::milliseconds(std::min<int64_t>(left, 2000)));
    if (!net) continue;
    lk.unlock();
    uint32_t now = networkIp();
    lk.lock();
    if (now && now != net) {
      logf("this computer is on another network now; trying again");
      break;
    }
  }
  wake_ = false;
  retryAt_ = 0;
}

// Whether to do without UDP right now, because the line dropped a tunnel over it.
bool Client::udpRests() {
  if (uint32_t net = networkId(); net && net != lineNet_) { // another network is another line
    lineNet_ = net;
    udpRestUntil_ = udpRestMs_ = droppedMs_ = 0;
    preferTcp(false);
  }
  return msNow() < udpRestUntil_;
}

void Client::restUdp() {
  udpRestMs_ = std::clamp(udpRestMs_ * 2, kMinUdpRestMs, kMaxUdpRestMs);
  udpRestUntil_ = msNow() + udpRestMs_;
}

// The line dropped a tunnel over UDP, or did not let one start.
void Client::udpDropped() {
  const uint64_t now = msNow();
  const bool often = droppedMs_ && now - droppedMs_ < kOftenMs;
  if (often && !prefersTcp())
    logf("the line has dropped UDP twice within %d hours; from now on the tunnel stays on TCP as long as that works",
         (int)(kOftenMs / 3600000));
  if (often || prefersTcp()) preferTcp(true);
  tcpBad_ = false;
  droppedMs_ = now;
  udpRestMs_ = 0;
  restUdp();
}

bool Client::prefersTcp() const { return unixNow() < tcpUntil_; }

void Client::preferTcp(bool on) {
  if (!on && !tcpUntil_) return;
  tcpUntil_ = on ? unixNow() + kPreferTcpSecs : 0;
  std::ofstream f(linePath(), std::ios::trunc);
  f << json({{"net", lineNet_}, {"tcp_until", tcpUntil_.load()}}).dump();
}

void Client::loadLine() {
  std::ifstream f(linePath());
  if (!f) return;
  try {
    json j = json::parse(f);
    lineNet_ = j.value("net", 0u);
    tcpUntil_ = j.value("tcp_until", (int64_t)0);
  } catch (...) {
  }
}

void Client::maintain() {
  // Retries slow down a lot; "hello" or the network returning cuts the wait.
  int backoffMs = 1000;
  while (!stopping_) {
    if (int ms = offerWaitMs(); ms > 0 && !urgent_) {
      logf("%zu connection attempts in the last 24 hours; sparing the signaling quota, next attempt in %d s",
           offers_.size(), (ms + 999) / 1000);
      pause(ms, Wait::Quota);
      if (stopping_) break;
    }
    std::string err;
    if (auto c = connectOnce(udpRests() ? Try::Tcp : Try::Any, err)) {
      backoffMs = 1000;
      serve(std::move(c));
      continue;
    }
    if (stopping_) break;
    if (lineCut_ && !cutMs_) cutMs_ = msNow() - kCutMs; // no telling when it began
    int ms = lineCut_ ? std::max(cutPauseMs(msNow() - cutMs_), offerWaitMs()) : backoffMs;
    const bool again = redo_ || urgent_; // dropped on purpose, or no reason to wait: again right away
    {
      std::lock_guard lk(mu_);
      lastErr_ = err;
      if (lineCut_ && !again) retryAt_ = unixNow() + ms / 1000;
    }
    if (again) continue;
    if (lineCut_) {
      logf("could not connect to exit node: %s; such a cut mostly ends by itself within 10 minutes, next attempt in %d s",
           err.c_str(), ms / 1000);
      pause(ms, Wait::Line);
      continue;
    }
    logf("could not connect to exit node: %s; retrying in %d s", err.c_str(), ms / 1000);
    pause(ms, Wait::Backoff);
    backoffMs = std::min(backoffMs * 2, 300000);
  }
  std::shared_ptr<Spare> spare;
  std::lock_guard lk(mu_);
  spare.swap(spare_); // (goes after the lock)
}

// Runs a new tunnel, moves it to TCP when the line drops UDP, and back later
// unless the line does so often. Returns when it is down and there is nothing
// to move to.
void Client::serve(std::shared_ptr<Connection> c) {
  while (c) {
    bool tcp;
    {
      std::lock_guard lk(mu_);
      conn_ = c;
      upSince_ = unixNow();
      lastErr_.clear();
      wake_ = false;
      tcp = overTcp_;
    }
    cv_.notify_all();
    if (redo_) c->shutdown(); // a setting changed while it was coming up
    logf("tunnel up: connected to exit node at %s%s", remote().c_str(), tcp ? " over TCP" : "");
    std::thread([self = shared_from_this()] { self->fetchNodeInfo(); }).detach();

    std::shared_ptr<Connection> next;
    std::string why;
    uint64_t began = msNow(), heardAt = began, heard = 0, asked = 0;
    std::shared_ptr<TcpLink> known; // the TCP connection the log has mentioned
    while (!next && !stopping_ && !c->waitClosed(500)) {
      std::shared_ptr<Spare> spare;
      {
        std::lock_guard lk(mu_);
        spare = spare_;
      }
      auto link = spare->get();
      const uint64_t now = msNow();
      if (tcp) {
        if (!link) {
          why = "the TCP connection it ran over is gone";
          c->shutdown(true);
        } else if (!udpRests() && (!prefersTcp() || slow_ == c.get()) && offerWaitMs() == 0) {
          const bool prefers = prefersTcp();
          if (prefers) logf("the tunnel over TCP has answered late for minutes; trying UDP");
          std::string err;
          if (next = connectOnce(Try::Udp, err); !next && !stopping_ && !c->closed()) {
            restUdp();
            logf("UDP does not work yet (%s); staying on TCP, next try in %llu min", err.c_str(),
                 (unsigned long long)(udpRestMs_ / 60000));
          }
          if (next && prefers) tcpBad_ = true;
        }
        continue;
      }

      if (uint64_t got = c->stats().RecvTotalBytes; got != heard) {
        heard = got;
        heardAt = now;
        asked = 0;
      } else if (link && !asked && now - heardAt >= kAskMs) {
        asked = now;
        link->ping();
      } else if (link && asked && now - asked >= kSilentMs - kAskMs && link->heardMs() >= asked) {
        // (Counted from the question: a computer that wakes from sleep gives UDP a moment too.)
        why = "nothing has arrived over UDP for " + std::to_string((now - heardAt) / 1000) +
              " s, but TCP answers; moving there";
        c->shutdown(true);
        continue;
      }

      // Look after the TCP connection.
      if (link) {
        if (link != known) logf("a TCP connection to the exit node is open too; the tunnel moves there if the line drops UDP");
        known = link;
        if (prefersTcp() && !tcpBad_ && now - spare->since >= kSettledMs) {
          std::string err;
          if (next = connectTcp(*spare, 0, err, true); !next && !stopping_) {
            logf("could not move the tunnel to TCP: %s", err.c_str());
            tcpBad_ = true;
          }
        }
      } else if (known) {
        logf("the TCP connection to the exit node ended: %s", known->reason().c_str());
        known.reset();
        spareTries_ = 0;
        spareAt_ = now + 5000;
      } else if (now >= spareAt_ && spare->wait(0) && !spare->never) {
        int n = sizeof kSpareGapMin / sizeof kSpareGapMin[0];
        spareAt_ = now + kSpareGapMin[std::min(spareTries_++, n - 1)] * 60000ull;
        spare.reset();
        openSpare();
      }
    }
    if (next) {
      logf(tcp ? "UDP works again: the tunnel is back on it"
               : "the line drops UDP too often: the tunnel moves to TCP while both work");
      retire(std::move(c), tcp);
      c = std::move(next);
      std::lock_guard lk(mu_);
      overTcp_ = !tcp;
      continue;
    }

    if (why.empty()) why = c->reason();
    c.reset();
    const uint64_t ended = msNow();
    cutMs_ = tcp ? 0 : heardAt;
    std::shared_ptr<Spare> spare;
    {
      std::lock_guard lk(mu_);
      conn_.reset();
      lastErr_ = why;
      spare = spare_;
    }
    logf("tunnel down: %s", why.c_str());
    if (tcp) {
      auto link = spare->get();
      // (While a tunnel runs over it, something arrives every 2 s or so.)
      if (link && link->heardMs() + kSilentMs <= ended) link->close("nothing arrives any more");
      if (!spare->get() && ended - spare->since < kGoodTcpMs) tcpBad_ = true;
    }
    // (After a change of setting a tunnel over UDP starts over the usual way.)
    if (stopping_ || (redo_ && !tcp) || !spare->get()) return;
    redo_ = urgent_ = false;
    std::string err;
    if (c = connectTcp(*spare, 0, err); !c) {
      if (!stopping_) logf("could not move the tunnel to TCP: %s", err.c_str());
      return;
    }
    if (!tcp) udpDropped();
    std::lock_guard lk(mu_);
    overTcp_ = true;
  }
}

// Closes a tunnel that a new one the other way has replaced, once nothing has
// moved in it for a minute, or after half an hour: what runs in it may finish.
void Client::retire(std::shared_ptr<Connection> c, bool tcp) {
  if (tcp) retiring_ = c;
  std::thread([self = shared_from_this(), c = std::move(c)] {
    uint64_t began = msNow(), moved = began, seen = 0;
    while (!self->stopping_ && !c->waitClosed(500) && msNow() - moved < 60000 && msNow() - began < 30 * 60000) {
      auto s = c->stats();
      if (uint64_t n = s.SendTotalStreamBytes + s.RecvTotalStreamBytes; n != seen) {
        seen = n;
        moved = msNow();
      }
    }
    c->shutdown();
    c->waitClosed(1000);
  }).detach();
}

Client::Spare::~Spare() {
  cancel = true;
  if (th.joinable()) th.join();
}

void Client::Spare::finish(std::shared_ptr<TcpLink> l) {
  {
    std::lock_guard lk(mu);
    link = std::move(l);
    since = msNow();
    done = true;
  }
  cv.notify_all();
}

bool Client::Spare::wait(int ms) {
  std::unique_lock lk(mu);
  return cv.wait_for(lk, std::chrono::milliseconds(ms), [&] { return done; });
}

std::shared_ptr<TcpLink> Client::Spare::get() {
  std::lock_guard lk(mu);
  return link && !link->closed() ? link : nullptr;
}

// Connects the spare to the exit node, which is expecting it. Runs on its thread.
void Client::openLink(Spare& sp, TcpProber& tp, const std::vector<std::string>& peers, const Bytes& sid) {
  SOCKET s = tp.connect(peers, 16000, sp.cancel, [&](SOCKET c) { return TcpLink::greetExit(c, sid); });
  tp.close();
  auto link = s != INVALID_SOCKET ? TcpLink::start(s, nullptr) : nullptr;
  if (!sp.cancel) {
    std::string note = link ? "" : "no TCP connection to the exit node; " + tp.tried();
    if (!link) logf("%s", note.c_str());
    std::lock_guard lk(mu_);
    spareNote_ = note;
  }
  sp.finish(std::move(link));
}

// Opens a new spare connection next to a tunnel over UDP. The two ends arrange
// it through the tunnel, so it needs no signaling.
void Client::openSpare() {
  auto sp = std::make_shared<Spare>();
  sp->token = hex(randomBytes(16));
  std::shared_ptr<Spare> old = sp;
  {
    std::lock_guard lk(mu_);
    sp->fp = fp_;
    old.swap(spare_);
  }
  sp->th = std::thread([this, sp = sp.get()] {
    TcpProber tp;
    Bytes sid = randomBytes(16);
    std::vector<std::string> mine, peers;
    std::string err, body;
    if (tp.open(physicalInterface(), err)) {
      mine = tp.gather(4000, sp->cancel);
      if (mine.empty()) err = "no STUN server answers over TCP";
    }
    if (!mine.empty()) {
      json ask = {{"s", hex(sid)}, {"tc", mine}, {"tok", sp->token}};
      if (auto st = open(kSpare, ask.dump(), 10000, err)) {
        st->finish();
        if (readReply(*st, body, 10000)) {
          try {
            peers = json::parse(body).value("tc", std::vector<std::string>{});
          } catch (...) {
          }
        }
        if (peers.empty()) err = "no usable answer from the exit node";
      }
    }
    if (!peers.empty()) return openLink(*sp, tp, peers, sid);
    sp->never = err.find("unknown request") != std::string::npos;
    if (!sp->cancel && !sp->never) logf("no TCP connection to the exit node: %s", err.c_str());
    sp->finish(nullptr);
  });
}

// One offer, and what comes of it: a tunnel over UDP if possible, otherwise
// over TCP (see Try). The TCP connection stays on as a spare.
std::shared_ptr<Connection> Client::connectOnce(Try how, std::string& err) {
  redo_ = urgent_ = false;
  lineCut_ = false;
  pathTs_ = 0;
  auto iface = physicalInterface();
  const bool udp = how != Try::Tcp;
  Prober p;
  if (udp && !p.open(iface, err)) return nullptr;
  if (udp && stun_.empty()) stun_ = stunServers();
  std::shared_ptr<Spare> spare; // a TCP connection that still works will do; otherwise the offer asks for one
  if (udp) {
    std::lock_guard lk(mu_);
    if (spare_ && spare_->get()) spare = spare_;
  }
  std::shared_ptr<TcpProber> tp;
  std::vector<std::string> mine, mineTcp;
  std::thread asking;
  if (!spare) {
    tp = std::make_shared<TcpProber>();
    if (std::string e; tp->open(iface, e)) asking = std::thread([&] { mineTcp = tp->gather(2500, stopping_); });
  }
  bool sym = false;
  if (udp) mine = p.gather(stun_, sym);
  if (asking.joinable()) {
    asking.join();
    if (mineTcp.empty()) mineTcp = tp->guess(mine);
  }
  if (mine.empty() && mineTcp.empty()) {
    err = "no usable network address (no internet?)";
    return nullptr;
  }
  if (sym) logf("warning: this network has a symmetric NAT; hole punching may fail");
  if (mineTcp.size() > 1) logf("this network gives every TCP destination another port; a TCP connection may fail");

  Bytes sidBytes = randomBytes(16);
  std::string sid = hex(sidBytes), token = hex(randomBytes(32)), name = computerName();
  {
    std::lock_guard lk(mu_);
    answers_[sid] = nullptr;
  }
  json answer;
  int64_t offerTs = unixNow();
  // "lc": we can do the line check (see Prober). "tc": where to reach us over TCP (see TcpProber).
  json offer = {{"t", "offer"}, {"s", sid},           {"c", mine}, {"tok", token},
                {"name", name}, {"cc", ccName(cc_)}, {"lc", 1}};
  if (!mineTcp.empty()) offer["tc"] = mineTcp;
  if (!sig_->publish(offer, err)) {
    std::lock_guard lk(mu_);
    answers_.erase(sid);
    return nullptr;
  }
  offers_.push_back(msNow()); // (one that was not sent cost nothing)
  {
    // An exit node that was still starting ignores offers. A "hello" sent
    // after our offer means it is ready now, so stop waiting and offer again.
    // (Older hellos, replayed when the subscription starts, do not count: that
    // exit node was already ready and will answer.)
    std::unique_lock lk(mu_);
    cv_.wait_for(lk, std::chrono::seconds(10),
                 [&] { return !answers_[sid].is_null() || helloTs_ > offerTs || stopping_; });
    answer = answers_[sid];
    answers_.erase(sid);
    if (answer.is_null() && helloTs_ > offerTs) {
      err = "exit node just started; trying again";
      return nullptr;
    }
  }
  if (answer.is_null()) {
    err = "exit node did not answer (is it running, with the same key?)";
    return nullptr;
  }
  pathTs_ = answer.value("ts", (int64_t)0);
  const std::string fp = answer.value("fp", "");
  if (!spare) {
    spare = std::make_shared<Spare>();
    spare->fp = fp;
    spare->token = token;
    auto peers = answer.value("tc", std::vector<std::string>{});
    spare->never = peers.empty(); // an older exit node
    if (peers.empty() || mineTcp.empty())
      spare->finish(nullptr);
    else
      spare->th = std::thread([this, sp = spare.get(), tp, peers, sidBytes] { openLink(*sp, *tp, peers, sidBytes); });
    spareTries_ = 0;
    spareAt_ = msNow() + 60000;
  }

  std::shared_ptr<Connection> c;
  bool tcp = false;
  if (udp) {
    c = connectUdp(p, answer, sidBytes, token, *spare, how == Try::Udp ? 20000 : kHoldPathMs, err);
    if (c) udpSid_ = sid;
  }
  if (!c && how != Try::Udp && !stopping_ && !redo_) {
    std::string e;
    c = connectTcp(*spare, 18000, e);
    tcp = c != nullptr;
    if (udp && c) {
      logf("UDP does not work right now (%s); using TCP", err.c_str());
      udpDropped();
    } else if (!udp) {
      err = e;
      if (!c) udpRestUntil_ = 0; // without TCP there is no point in doing without UDP
    }
  }
  if (!c) return nullptr;
  std::lock_guard lk(mu_);
  spare_.swap(spare); // (the old one goes after the lock)
  overTcp_ = tcp;
  fp_ = fp;
  return c;
}

// Opens a path to the exit node over UDP and starts the tunnel on it. While
// the tunnel cannot start there, stays on the path for up to holdMs.
std::shared_ptr<Connection> Client::connectUdp(Prober& p, const json& answer, const Bytes& sid,
                                               const std::string& token, Spare& spare, uint64_t holdMs,
                                               std::string& err) {
  auto cands = answer.value("c", std::vector<std::string>{});
  auto peer = p.punch(cands, sid, 5000, stopping_);
  if (!peer && !spare.get()) peer = p.punch(cands, sid, 7000, stopping_); // (with TCP there is no need to wait)
  if (!peer) {
    err = "could not open a direct path to the exit node (hole punching failed)";
    return nullptr;
  }
  // From here on the two ends hold the path they opened: see Prober. An older
  // exit node cannot; with it there is one try, as before.
  bool held = answer.value("lc", 0) == 1;
  sockaddr_in local = p.local();
  const uint64_t began = msNow(), deadline = began + holdMs;
  const std::string fp = answer.value("fp", "");
  auto better = [&] { return msNow() - began > 8000 && spare.get(); }; // TCP is there: no need to hold on
  auto stop = [&] { return stopping_ || redo_ || better(); };
  auto waiting = [&](const std::string& why) {
    std::lock_guard lk(mu_);
    lastErr_ = why;
  };
  for (int tries = 0;; tries++) {
    if (held) {
      int n = sizeof kRetrySecs / sizeof kRetrySecs[0];
      auto line = p.awaitLine(
          *peer, sid, tries ? kRetrySecs[std::min(tries - 1, n - 1)] * 1000ull : 0, deadline, stop,
          [](const std::string& s) { logf("%s", s.c_str()); },
          [&] { waiting("the line is holding back large packets; waiting for it to let them through"); });
      if (line != Prober::Line::Ready) {
        if (stopping_ || redo_) {
          err = "starting over";
        } else if (line == Prober::Line::Stopped) {
          err = "the line holds back large packets";
        } else if (msNow() > deadline) {
          err = "the tunnel could not start on this path; starting over with a new one";
        } else {
          err = "the line cut off the path to the exit node";
          lineCut_ = true;
        }
        return nullptr;
      }
    }
    p.close(); // msquic takes the same port, which the probes opened in the NAT
    Sleep(held ? 100 : 200); // give the exit node a moment to start listening
    err.clear();
    auto c = Connection::connect(local, *peer, fp, cc_, 10000, err);
    if (c && sayHello(*c, token, err)) return c;
    if (!held) return nullptr;
    err = "the tunnel could not start (" + err + ") although test packets of its size got through both ways";
    if (stop() || msNow() > deadline) return nullptr;
    if (std::string e; !p.reopen(e)) {
      err += "; " + e;
      return nullptr;
    }
    logf("%s; trying again on the same path, which needs no signaling", err.c_str());
    waiting(err);
  }
}

// Starts a tunnel over the spare TCP connection, if that opens within waitMs.
// udpWorks: the one over UDP goes on, so the exit node must not drop it.
std::shared_ptr<Connection> Client::connectTcp(Spare& spare, int waitMs, std::string& err, bool udpWorks) {
  for (uint64_t began = msNow(); !spare.wait(100) && msNow() - began < (uint64_t)waitMs && !stopping_ && !redo_;) {
  }
  auto link = spare.get();
  if (!link) {
    err = "no TCP connection to the exit node";
    return nullptr;
  }
  if (auto c = retiring_.lock()) c->shutdown(true); // the link carries one tunnel at a time
  sockaddr_in local = freeLoopbackPort();           // for msquic
  link->carry(local);
  std::shared_ptr<Connection> c;
  Cc cc = cc_;
  if (udpWorks) udpSid_.clear();
  if (link->request(json({{"cc", ccName(cc)}, {"old", udpSid_}}).dump(), 6000, err))
    c = Connection::connect(local, link->local(), spare.fp, cc, 10000, err);
  if (c && sayHello(*c, spare.token, err)) return c;
  link->close("it could not carry a tunnel");
  return nullptr;
}

// Shows the exit node who we are. Closes the connection if it does not accept us.
bool Client::sayHello(Connection& c, const std::string& token, std::string& err) {
  if (auto st = c.openStream(err); st && writeHeader(*st, kHello, token + "\n" + computerName()) && readStatus(*st, err, 10000)) {
    st->finish();
    return true;
  }
  if (err.empty()) err = "exit node did not accept us";
  c.shutdown();
  return false;
}

std::shared_ptr<Stream> Client::open(uint8_t kind, const std::string& target, int waitMs, std::string& err) {
  const uint64_t deadline = msNow() + waitMs;
  std::shared_ptr<Connection> c;
  for (;;) {
    int left = (int)std::max<int64_t>(0, (int64_t)(deadline - msNow()));
    {
      std::unique_lock lk(mu_);
      auto last = std::move(c);
      cv_.wait_for(lk, std::chrono::milliseconds(left), [&] { return (conn_ && conn_ != last) || stopping_.load(); });
      if (conn_ != last) c = conn_;
    }
    if (!c) {
      err = "tunnel to exit node is down";
      return nullptr;
    }
    auto st = c->openStream(err);
    if (st && !writeHeader(*st, kind, target)) {
      err = "tunnel write failed";
      st->abort();
      st.reset();
    }
    if (st && readStatus(*st, err, std::max(1, (int)std::min<int64_t>(waitMs, (int64_t)(deadline - msNow()))))) return st;
    if (st) st->abort();
    // If the tunnel broke under the request, for instance because it is moving
    // to TCP, ask again over the next one: the application has not heard back,
    // so it has sent nothing yet. (Other kinds may not bear being asked twice.)
    bool answered = err.rfind("exit node: ", 0) == 0;
    if (answered || (kind != kTcp && kind != kUdp) || !c->waitClosed(100)) return nullptr;
  }
}

void Client::fetchNodeInfo() {
  std::string err, body;
  auto st = open(kInfo, "", 10000, err);
  if (!st) return;
  st->finish();
  if (!readReply(*st, body, 10000)) return;
  try {
    std::string v = json::parse(body).value("version", "");
    std::lock_guard lk(mu_);
    nodeVersion_ = v;
  } catch (...) {
  }
}

std::string Client::nodeVersion() {
  std::lock_guard lk(mu_);
  return conn_ ? nodeVersion_ : "";
}

bool Client::connected() {
  std::shared_ptr<Connection> c;
  {
    std::lock_guard lk(mu_);
    c = conn_;
  }
  return c && !c->closed();
}

bool Client::fetch(const std::string& url, std::string& body, std::string& err, int waitMs) {
  // The exit node downloads the whole file before answering.
  auto st = open(kFetch, url, waitMs, err);
  if (!st) return false;
  st->finish();
  body.clear();
  std::vector<uint8_t> buf(256 << 10);
  for (;;) {
    int n = st->read(buf.data(), buf.size(), 60000);
    if (n == 0) return true;
    if (n < 0 || body.size() > (64 << 20)) {
      err = "download through the exit node failed";
      st->abort();
      return false;
    }
    body.append((const char*)buf.data(), n);
  }
}

bool Client::updateNode(std::string& err) {
  auto st = open(kUpdate, "", 300000, err);
  if (!st) return false;
  st->finish();
  return true;
}

json Client::state() {
  std::lock_guard lk(mu_);
  json j = {{"connected", conn_ != nullptr}, {"error", lastErr_}, {"socks_port", socks_.port()}, {"cc", ccName(cc_)}};
  if (conn_) {
    auto s = conn_->stats();
    auto orNull = [](double v) { return v >= 0 ? json(v) : json(nullptr); };
    double probe = meter_.rttMs();
    j["remote"] = remoteLocked();
    j["tcp"] = overTcp_;
    j["prefers_tcp"] = prefersTcp();
    j["spare"] = spare_ && spare_->get() != nullptr; // the TCP connection is there
    j["since"] = upSince_;
    j["rtt_ms"] = probe >= 0 ? probe : s.Rtt / 1000.0;
    j["jitter_ms"] = orNull(meter_.jitterMs());
    j["loss_up_pct"] = orNull(meter_.lossPct()); // what we send
    j["loss_down_pct"] = orNull(peerLoss_);      // what the exit node sends
    j["sent"] = s.SendTotalBytes;
    j["received"] = s.RecvTotalBytes;
  } else if (retryAt_) {
    j["retry_at"] = retryAt_;
  }
  return j;
}

std::string Client::remote() {
  std::lock_guard lk(mu_);
  return remoteLocked();
}

// The exit node's address (a tunnel over TCP itself only sees 127.0.0.1).
std::string Client::remoteLocked() {
  auto link = overTcp_ && spare_ ? spare_->get() : nullptr;
  return link ? link->peer() : conn_ ? conn_->remote() : "";
}

// ---- speed test ----

bool Client::startSpeedTest() {
  std::lock_guard lk(speedMu_);
  if (speed_.value("running", false)) return false;
  speed_ = {{"running", true}, {"phase", ""}, {"live_mbps", 0}};
  if (speedTh_.joinable()) speedTh_.join();
  speedTh_ = std::thread([self = shared_from_this()] { self->runSpeedTest(); });
  return true;
}

json Client::speedState() {
  std::lock_guard lk(speedMu_);
  return speed_;
}

// Runs work on four streams for eight seconds and returns Mbit/s over all but
// the first second, while the connection ramps up.
double Client::measure(const char* phase,
                       const std::function<void(uint64_t deadline, std::atomic<uint64_t>& bytes)>& work,
                       std::string& err) {
  {
    std::lock_guard lk(speedMu_);
    speed_["phase"] = phase;
    speed_["live_mbps"] = 0;
  }
  std::atomic<uint64_t> bytes{0};
  uint64_t start = msNow(), deadline = start + 8000;
  std::vector<std::thread> ws;
  for (int i = 0; i < 4; i++) ws.emplace_back([&] { work(deadline, bytes); });
  uint64_t last = 0, warmBytes = 0, warmAt = 0;
  while (msNow() < deadline + 200) {
    Sleep(500);
    uint64_t now = bytes.load();
    double live = (now - last) * 8 / 0.5 / 1e6;
    last = now;
    {
      std::lock_guard lk(speedMu_);
      speed_["live_mbps"] = live;
    }
    if (!warmAt && msNow() - start >= 1000) {
      warmBytes = now;
      warmAt = msNow();
    }
  }
  for (auto& w : ws) w.join();
  if (bytes.load() == 0) {
    err = "no data was transferred";
    return 0;
  }
  double secs = (msNow() - (warmAt ? warmAt : start)) / 1000.0;
  return (bytes.load() - warmBytes) * 8 / secs / 1e6;
}

void Client::runSpeedTest() {
  std::string err;
  std::shared_ptr<Connection> c;
  {
    std::lock_guard lk(mu_);
    c = conn_;
  }
  auto finish = [&](const std::string& e) {
    std::lock_guard lk(speedMu_);
    speed_["running"] = false;
    speed_["phase"] = "";
    speed_["live_mbps"] = 0;
    speed_["finished"] = unixNow();
    if (!e.empty()) {
      speed_["error"] = e;
      logf("speed test failed: %s", e.c_str());
    }
  };
  if (!c) return finish("tunnel to exit node is down");
  logf("speed test started");
  auto s0 = c->stats();

  double down = measure("tunnel_down", [&](uint64_t deadline, std::atomic<uint64_t>& bytes) {
    std::string e;
    auto st = open(kSpeedDown, "", 10000, e);
    if (!st) return;
    std::vector<uint8_t> buf(256 << 10);
    for (;;) {
      int left = (int)(deadline - msNow());
      if (left <= 0) break;
      int n = st->read(buf.data(), buf.size(), left);
      if (n <= 0) break;
      bytes += n;
    }
    st->abort();
  }, err);
  {
    std::lock_guard lk(speedMu_);
    speed_["tunnel_down_mbps"] = down;
  }
  if (!err.empty()) return finish("tunnel download: " + err);

  // Upload: the live figure counts what we wrote; the result is what the exit
  // node says arrived.
  std::mutex rm;
  uint64_t gotBytes = 0, maxNs = 0;
  measure("tunnel_up", [&](uint64_t deadline, std::atomic<uint64_t>& bytes) {
    std::string e;
    auto st = open(kSpeedUp, "", 10000, e);
    if (!st) return;
    const Bytes& f = filler();
    while (msNow() < deadline && st->write(f.data(), f.size())) bytes += f.size();
    st->finish();
    uint8_t rep[16];
    if (!st->readFull(rep, 16, 20000)) return;
    uint64_t b = 0, ns = 0;
    for (int i = 0; i < 8; i++) {
      b = b << 8 | rep[i];
      ns = ns << 8 | rep[8 + i];
    }
    std::lock_guard lk(rm);
    gotBytes += b;
    maxNs = std::max(maxNs, ns);
  }, err);
  double up = maxNs ? gotBytes * 8 / (maxNs / 1e9) / 1e6 : 0;
  auto s1 = c->stats();
  double rtt = s1.MinRtt / 1000.0;
  uint64_t sent = s1.SendTotalPackets - s0.SendTotalPackets;
  uint64_t lost = lostPackets(s1.SendSuspectedLostPackets - s0.SendSuspectedLostPackets,
                              s1.SendSpuriousLostPackets - s0.SendSpuriousLostPackets);
  double loss = sent ? lost * 100.0 / sent : 0.0;
  {
    std::lock_guard lk(speedMu_);
    speed_["tunnel_up_mbps"] = up;
    speed_["rtt_ms"] = rtt;
    speed_["loss_pct"] = loss;
  }
  if (!err.empty()) return finish("tunnel upload: " + err);

  char line[160];
  snprintf(line, sizeof line, "download %.1f Mbps, upload %.1f Mbps, latency %.0f ms, loss %.2f%%", down, up, rtt,
           loss);
  logf("speed test: %s", line);
  // Tell the exit node too, so the result is in its log as well.
  json report = {{"down", std::round(down * 10) / 10},
                 {"up", std::round(up * 10) / 10},
                 {"rtt", std::round(rtt)},
                 {"loss", std::round(loss * 100) / 100}};
  std::string e;
  if (auto st = open(kSpeedReport, report.dump(), 10000, e)) st->finish();
  finish("");
}

} // namespace p2px
