#include "client.h"

#include <cmath>
#include <deque>

#include "stun.h"

namespace p2px {

namespace {

// Seconds on the open path before the tunnel is tried again, when it could not
// start although the test packets got through. The exit node listens for 15 s
// and then needs a moment to take its port back, so never less than 20. With
// the 10 s a failed try takes, that is two tries a minute at first.
constexpr int kRetrySecs[] = {20, 20, 20, 20, 20, 20, 30, 30, 30, 30, 45};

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
  if (c) c->shutdown(); // maintain() reconnects with the new setting
  redo_ = true;         // and so does an attempt in progress: its offer named the old one
  wakeUp(true);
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
  while (!stopping_) {
    for (int i = 0; i < 20 && !stopping_; i++) Sleep(100);
    std::shared_ptr<Connection> c;
    {
      std::lock_guard lk(mu_);
      c = conn_;
    }
    if (!c) continue;
    if (c != last) { // a new tunnel: start over
      meter_.clear();
      peerLoss_ = -1;
      last = c;
      misses.clear();
    }
    auto s = c->stats();
    meter_.addCounters(s.SendTotalPackets, lostPackets(s.SendSuspectedLostPackets, s.SendSpuriousLostPackets));
    json mine = {{"loss", nullptr}, {"rtt", nullptr}, {"jitter", nullptr}};
    if (double v = meter_.lossPct(); v >= 0) mine["loss"] = std::round(v * 100) / 100;
    if (double v = meter_.rttMs(); v >= 0) mine["rtt"] = std::round(v);
    if (double v = meter_.jitterMs(); v >= 0) mine["jitter"] = std::round(v * 10) / 10;
    std::string err;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    auto st = open(kStats, mine.dump(), 5000, err);
    QueryPerformanceCounter(&t1);
    double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
    // Any answer, even "unknown request" from an older exit node, took one round trip.
    if (st || err.rfind("exit node: ", 0) == 0) {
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

void Client::maintain() {
  // Retries slow down a lot; "hello" or the network returning cuts the wait.
  int backoffMs = 1000;
  // Waits for ms; less if woken (only a wakeUp(true) cuts a wait that spares the quota).
  auto pause = [&](int ms, bool sparing) {
    std::unique_lock lk(mu_);
    cv_.wait_for(lk, std::chrono::milliseconds(ms), [&] { return (wake_ && !sparing) || urgent_ || stopping_.load(); });
    wake_ = false;
  };
  while (!stopping_) {
    if (int ms = offerWaitMs(); ms > 0 && !urgent_) {
      logf("%zu connection attempts in the last 24 hours; sparing the signaling quota, next attempt in %d s",
           offers_.size(), (ms + 999) / 1000);
      pause(ms, true);
      if (stopping_) break;
    }
    std::string err;
    auto c = connectOnce(err);
    if (!c) {
      if (stopping_) break;
      {
        std::lock_guard lk(mu_);
        lastErr_ = err;
      }
      if (redo_ || urgent_) continue; // dropped on purpose, or no reason to wait: again right away
      logf("could not connect to exit node: %s; retrying in %d s", err.c_str(), backoffMs / 1000);
      pause(backoffMs, false);
      backoffMs = std::min(backoffMs * 2, 300000);
      continue;
    }
    backoffMs = 1000;
    {
      std::lock_guard lk(mu_);
      conn_ = c;
      upSince_ = unixNow();
      lastErr_.clear();
      wake_ = false;
    }
    cv_.notify_all();
    logf("tunnel up: connected to exit node at %s", c->remote().c_str());
    std::thread([self = shared_from_this()] { self->fetchNodeInfo(); }).detach();
    while (!stopping_ && !c->waitClosed(1000)) {
    }
    {
      std::lock_guard lk(mu_);
      conn_.reset();
      lastErr_ = c->reason();
    }
    logf("tunnel down: %s", c->reason().c_str());
  }
}

std::shared_ptr<Connection> Client::connectOnce(std::string& err) {
  redo_ = urgent_ = false;
  pathTs_ = 0;
  Prober p;
  if (!p.open(physicalInterface(), err)) return nullptr;
  if (stun_.empty()) stun_ = stunServers();
  bool sym = false;
  auto mine = p.gather(stun_, sym);
  if (mine.empty()) {
    err = "no usable network address (no internet?)";
    return nullptr;
  }
  if (sym) logf("warning: this network has a symmetric NAT; hole punching may fail");

  Bytes sidBytes = randomBytes(16);
  std::string sid = hex(sidBytes), token = hex(randomBytes(32)), name = computerName();
  {
    std::lock_guard lk(mu_);
    answers_[sid] = nullptr;
  }
  json answer;
  int64_t offerTs = unixNow();
  Cc cc = cc_;
  // "lc": we can do the line check (see Prober).
  if (!sig_->publish(
          {{"t", "offer"}, {"s", sid}, {"c", mine}, {"tok", token}, {"name", name}, {"cc", ccName(cc)}, {"lc", 1}},
          err)) {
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
  auto peer = p.punch(answer.value("c", std::vector<std::string>{}), sidBytes, 12000, stopping_);
  if (!peer) {
    err = "could not open a direct path to the exit node (hole punching failed)";
    return nullptr;
  }
  // From here on the two ends hold the path they opened: see Prober. An older
  // exit node cannot; with it there is one try, as before.
  bool held = answer.value("lc", 0) == 1;
  sockaddr_in local = p.local();
  std::string fp = answer.value("fp", "");
  uint64_t deadline = msNow() + kHoldPathMs;
  auto stop = [&] { return stopping_ || redo_; };
  auto waiting = [&](const std::string& why) {
    std::lock_guard lk(mu_);
    lastErr_ = why;
  };
  for (int tries = 0;; tries++) {
    if (held) {
      int n = sizeof kRetrySecs / sizeof kRetrySecs[0];
      auto line = p.awaitLine(
          *peer, sidBytes, tries ? kRetrySecs[std::min(tries - 1, n - 1)] * 1000ull : 0, deadline, stop,
          [](const std::string& s) { logf("%s", s.c_str()); },
          [&] { waiting("the line is holding back large packets; waiting for it to let them through"); });
      if (line != Prober::Line::Ready) {
        if (line == Prober::Line::Stopped) err = "starting over";
        else if (msNow() > deadline) err = "the tunnel could not start on this path; starting over with a new one";
        else err = "the path to the exit node went quiet";
        return nullptr;
      }
    }
    p.close(); // msquic takes the same port, which the probes opened in the NAT
    Sleep(held ? 100 : 200); // give the exit node a moment to start listening
    err.clear();
    auto c = Connection::connect(local, *peer, fp, cc, 10000, err);
    if (c) {
      auto st = c->openStream(err);
      if (st && writeHeader(*st, kHello, token + "\n" + name) && readStatus(*st, err, 10000)) {
        st->finish();
        return c;
      }
      if (err.empty()) err = "exit node did not accept us";
      c->shutdown();
      c.reset();
    }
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

std::shared_ptr<Stream> Client::open(uint8_t kind, const std::string& target, int waitMs, std::string& err) {
  std::shared_ptr<Connection> c;
  {
    std::unique_lock lk(mu_);
    cv_.wait_for(lk, std::chrono::milliseconds(waitMs), [&] { return conn_ || stopping_.load(); });
    c = conn_;
  }
  if (!c) {
    err = "tunnel to exit node is down";
    return nullptr;
  }
  auto st = c->openStream(err);
  if (!st) return nullptr;
  if (!writeHeader(*st, kind, target)) {
    err = "tunnel write failed";
    st->abort();
    return nullptr;
  }
  if (!readStatus(*st, err, waitMs)) {
    st->abort();
    return nullptr;
  }
  return st;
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
    j["remote"] = conn_->remote();
    j["since"] = upSince_;
    j["rtt_ms"] = probe >= 0 ? probe : s.Rtt / 1000.0;
    j["jitter_ms"] = orNull(meter_.jitterMs());
    j["loss_up_pct"] = orNull(meter_.lossPct()); // what we send
    j["loss_down_pct"] = orNull(peerLoss_);      // what the exit node sends
    j["sent"] = s.SendTotalBytes;
    j["received"] = s.RecvTotalBytes;
  }
  return j;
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
