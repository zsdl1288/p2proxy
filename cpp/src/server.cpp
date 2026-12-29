#include "server.h"

#include <deque>
#include <thread>

#include "dial.h"
#include "stun.h"
#include "tcplink.h"
#include "update.h"

namespace p2px {

Server::~Server() {
  stop();
  for (HQUIC cfg : cfgs_)
    if (cfg) MsQuic->ConfigurationClose(cfg);
  freeServerCert(cert_);
}

bool Server::start(const std::string& key, std::string& err) {
  keys_ = Keys::derive(key);
  if (!keys_) {
    err = "invalid key";
    return false;
  }
  if (!createServerCert(cert_, err)) return false;
  for (Cc cc : {Cc::Bbr, Cc::Cubic})
    if (!(cfgs_[(int)cc] = Quic::serverConfig(cert_.ctx, cc, err))) return false;
  id_ = hex(randomBytes(8));
  started_ = unixNow();
  sig_ = std::make_unique<Signaler>(*keys_);
  std::weak_ptr<Server> weak = shared_from_this();
  sig_->start(unixNow() - 5, [weak](const json& m) {
    if (auto s = weak.lock()) s->onSignal(m);
  }, nullptr);
  std::thread([self = shared_from_this()] { self->announce(); }).detach();
  logf("exit node starting");
  return true;
}

void Server::stop() {
  stopping_ = true;
  if (sig_) sig_->stop();
  std::vector<std::shared_ptr<Client>> cs;
  {
    std::lock_guard lk(mu_);
    cs = clients_;
  }
  for (auto& c : cs) c->conn->shutdown();
}

// Asks whether another exit node is already running with this key, then
// tells waiting clients that we are up so they connect at once.
void Server::announce() {
  std::string err;
  if (!sig_->publish({{"t", "probe"}, {"id", id_}}, err)) logf("signaling: %s", err.c_str());
  for (int i = 0; i < 40 && !stopping_ && !conflict_; i++) Sleep(100);
  if (stopping_) return;
  if (conflict_) {
    std::lock_guard lk(mu_);
    status_ = "conflict";
    error_ = "another computer is already the exit node for this key";
    logf("refusing to start: %s", error_.c_str());
    return;
  }
  prepareTcpStun();
  stun_ = stunServers();
  {
    Prober p;
    if (p.open(physicalInterface(), err)) {
      bool sym = false;
      auto c = p.gather(stun_, sym);
      std::lock_guard lk(mu_);
      cands_ = c;
      symmetric_ = sym;
    }
  }
  {
    std::lock_guard lk(mu_);
    status_ = "running";
  }
  ready_ = true;
  logf("exit node running");
  if (!sig_->publish({{"t", "hello"}, {"id", id_}}, err)) logf("signaling: %s", err.c_str());
}

void Server::onSignal(const json& m) {
  std::string t = m.value("t", ""), from = m.value("id", "");
  if (t == "probe" && from != id_) {
    if (conflict_) return;
    // Another exit node is starting with our key: tell it we are here.
    std::thread([self = shared_from_this(), from] {
      std::string err;
      self->sig_->publish({{"t", "present"}, {"id", self->id_}, {"to", from}}, err);
    }).detach();
    logf("another computer tried to start as exit node with this key; it was refused");
  } else if (t == "present" && m.value("to", "") == id_ && from != id_) {
    conflict_ = true;
  } else if (t == "offer" && ready_ && !conflict_) {
    std::string sid = m.value("s", "");
    {
      std::lock_guard lk(mu_);
      int64_t now = unixNow();
      for (auto it = seen_.begin(); it != seen_.end();) it = now - it->second > 2 * kSignalMaxAge ? seen_.erase(it) : ++it;
      if (!seen_.emplace(sid, now).second) return;
    }
    std::thread([self = shared_from_this(), m] { self->handleOffer(m); }).detach();
  }
}

void Server::handleOffer(json m) {
  std::string sid = m.value("s", ""), name = m.value("name", "client");
  Bytes sidBytes;
  if (!unhex(sid, sidBytes) || sidBytes.size() != 16) return;
  auto peerCands = m.value("c", std::vector<std::string>{}), peerTcp = m.value("tc", std::vector<std::string>{});
  const bool udp = !peerCands.empty(); // else it wants TCP only: the line drops its UDP right now
  logf("%s is connecting from %zu address(es)%s", name.c_str(), udp ? peerCands.size() : peerTcp.size(),
       udp ? "" : ", over TCP only");

  std::string err;
  auto iface = physicalInterface();
  Prober p;
  if (udp && !p.open(iface, err)) {
    logf("%s: %s", name.c_str(), err.c_str());
    return;
  }
  auto tp = std::make_shared<TcpProber>();
  std::vector<std::string> mine, mineTcp;
  std::thread asking;
  const bool tcp = !peerTcp.empty() && tp->open(iface, err);
  if (tcp) asking = std::thread([&] { mineTcp = tp->gather(1500, stopping_); });
  if (stun_.empty()) stun_ = stunServers();
  bool sym = false;
  if (udp) mine = p.gather(stun_, sym);
  if (asking.joinable()) asking.join();
  if (tcp && mineTcp.empty()) {
    std::lock_guard lk(mu_);
    mineTcp = tp->guess(udp ? mine : cands_);
  }
  // "lc": we can do the line check (see Prober); it runs if the client's offer
  // says the same. "tc": where to reach us over TCP, if the offer asks.
  json answer = {{"t", "answer"}, {"s", sid}, {"c", mine}, {"fp", cert_.fingerprint}, {"lc", 1}};
  if (!mineTcp.empty()) answer["tc"] = mineTcp;
  if (!sig_->publish(answer, err)) {
    logf("%s: could not answer: %s", name.c_str(), err.c_str());
    return;
  }
  if (!mineTcp.empty())
    std::thread([self = shared_from_this(), tp, name, token = m.value("tok", ""), sidBytes, peerTcp] {
      self->serveTcp(tp, name, token, sidBytes, peerTcp);
    }).detach();
  if (!udp) return;
  auto peer = p.punch(peerCands, sidBytes, 12000, stopping_);
  if (!peer) {
    logf("%s: no direct path (hole punching failed)", name.c_str());
    return;
  }
  // From here on the two ends hold the path they opened: see Prober. An older
  // client cannot; with it there is one try, as before.
  bool held = m.value("lc", 0) == 1;
  sockaddr_in local = p.local();
  uint64_t deadline = msNow() + kHoldPathMs + 5 * 60000; // the client gives up first
  std::weak_ptr<Server> weak = shared_from_this();
  for (;;) {
    if (held) {
      auto line = p.serveLine(*peer, sidBytes, deadline, stopping_,
                              [&](const std::string& s) { logf("%s: %s", name.c_str(), s.c_str()); });
      if (line != Prober::Line::Ready) {
        if (line == Prober::Line::Lost) logf("%s: the open path went quiet", name.c_str());
        return;
      }
    }
    p.close(); // msquic takes the same port, which the probes opened in the NAT

    auto sess = std::make_shared<Session>(); // one for each try: it takes one connection
    sess->token = m.value("tok", "");
    sess->cc = parseCc(m.value("cc", "bbr")); // older clients send none: BBR
    sess->name = name;
    sess->sid = sid;
    auto listener = Listener::start(
        local,
        [weak, sess](HQUIC h, const sockaddr_in& remote) {
          auto s = weak.lock();
          return s && s->accept(h, remote, sess);
        },
        err);
    if (!listener) {
      logf("%s: %s", name.c_str(), err.c_str());
      return;
    }
    std::shared_ptr<Connection> half; // a connection that began and did not finish
    {
      std::unique_lock lk(sess->mu);
      sess->cv.wait_for(lk, std::chrono::seconds(15), [&] { return sess->authed || stopping_; });
      if (sess->authed || stopping_) return; // (the connection keeps the port)
      sess->failed = true;
      half = sess->conn.lock();
    }
    sess->cv.notify_all();
    if (!held) {
      logf("%s: did not finish connecting", name.c_str());
      return;
    }
    logf("%s: did not finish connecting, although test packets of the tunnel's size got through both ways; "
         "staying on the same path, which needs no signaling",
         name.c_str());
    // Take the port back.
    listener.reset();
    if (half) {
      half->shutdown();
      half->waitClosed(3000);
      half.reset();
    }
    if (!p.reopen(err)) {
      logf("%s: %s", name.c_str(), err.c_str());
      return;
    }
  }
}

// Opens a TCP connection to the client next to the tunnel's UDP path, and
// carries its tunnels whenever it asks for one (see TcpLink). Runs until that
// connection ends.
void Server::serveTcp(std::shared_ptr<TcpProber> tp, std::string name, std::string token, Bytes sid,
                      std::vector<std::string> peers) {
  auto greet = [&](SOCKET s) { return TcpLink::greetClient(s, sid); };
  SOCKET s = tp->accept(peers, 8000, stopping_, greet);
  const bool came = s != INVALID_SOCKET;
  if (!came) s = tp->connect(peers, 8000, stopping_, greet);
  tp->close();
  if (s == INVALID_SOCKET) {
    if (!stopping_) logf("%s: no TCP connection; its request did not reach us, and our %s", name.c_str(), tp->tried().c_str());
    return;
  }
  // The tunnel it asked for last. (These outlive the link, whose threads use them.)
  std::unique_ptr<Listener> listener;
  std::shared_ptr<Session> sess;
  auto link = TcpLink::start(s, [&](TcpLink& l, const std::string& ask) {
    return startOverTcp(l, ask, name, token, listener, sess);
  });
  if (!link) return;
  uint64_t began = msNow();
  logf("%s: a TCP connection is open too, from %s%s", name.c_str(), link->peer().c_str(), came ? "" : " (we connected)");
  while (!stopping_ && !link->waitClosed(500)) {
  }
  link->close("the exit node stops");
  if (!stopping_)
    logf("%s: the TCP connection ended after %llu min: %s", name.c_str(), (unsigned long long)((msNow() - began) / 60000),
         link->reason().c_str());
  link.reset(); // its threads are gone
  if (sess)
    if (auto c = sess->conn.lock()) c->shutdown(true); // nothing carries it any more
}

// The client wants a tunnel over its TCP connection: gets ready for it.
std::string Server::startOverTcp(TcpLink& link, const std::string& ask, const std::string& name,
                                 const std::string& token, std::unique_ptr<Listener>& listener,
                                 std::shared_ptr<Session>& sess) {
  std::string cc, old, err;
  try {
    json r = json::parse(ask);
    cc = r.value("cc", "bbr");
    old = r.value("old", "");
  } catch (...) {
    return "bad request";
  }
  if (stopping_) return "the exit node is stopping";
  // Drop the tunnel that this one replaces, without a word to the client,
  // which no longer listens there.
  std::vector<std::shared_ptr<Connection>> drop;
  if (sess)
    if (auto c = sess->conn.lock()) drop.push_back(c);
  {
    std::lock_guard lk(mu_);
    for (auto& c : clients_) {
      if (old.empty() || c->sid != old || c->tcp) continue;
      c->moved = true;
      drop.push_back(c->conn);
    }
  }
  for (auto& c : drop) c->shutdown(true);

  sess = std::make_shared<Session>();
  sess->token = token;
  sess->name = name;
  sess->cc = parseCc(cc);
  sess->tcpPeer = link.peer();
  sockaddr_in local = freeLoopbackPort();
  std::weak_ptr<Server> weak = shared_from_this();
  listener.reset();
  listener = Listener::start(
      local,
      [weak, sess = sess](HQUIC h, const sockaddr_in& remote) {
        auto s = weak.lock();
        return s && s->accept(h, remote, sess);
      },
      err);
  if (!listener) return err;
  link.carry(local);
  return "";
}

// A client whose tunnel runs over UDP wants a TCP connection next to it: the
// one it had is gone, or never opened.
void Server::serveSpare(const std::string& ask, const std::string& name, std::shared_ptr<Stream> st) {
  std::string token, err;
  std::vector<std::string> peers, mine;
  Bytes sid;
  try {
    json r = json::parse(ask);
    token = r.value("tok", "");
    peers = r.value("tc", std::vector<std::string>{});
    if (!unhex(r.value("s", std::string()), sid) || sid.size() != 16 || token.empty() || peers.empty()) err = "bad request";
  } catch (...) {
    err = "bad request";
  }
  auto tp = std::make_shared<TcpProber>();
  if (err.empty() && tp->open(physicalInterface(), err)) {
    mine = tp->gather(3000, stopping_);
    std::lock_guard lk(mu_);
    if (mine.empty()) mine = tp->guess(cands_);
  }
  if (err.empty() && mine.empty()) err = "no usable network address";
  writeStatus(*st, err);
  if (err.empty()) {
    std::string s = json({{"tc", mine}}).dump();
    st->write(s.data(), s.size());
  }
  st->finish();
  if (err.empty())
    std::thread([self = shared_from_this(), tp, name, token, sid, peers] {
      self->serveTcp(tp, name, token, sid, peers);
    }).detach();
}

bool Server::accept(HQUIC h, const sockaddr_in& remote, std::shared_ptr<Session> sess) {
  {
    std::lock_guard lk(sess->mu);
    if (sess->taken) return false; // one connection per offer
    sess->taken = true;
  }
  auto client = std::make_shared<Client>();
  client->name = sess->name;
  client->sid = sess->sid;
  client->tcp = !sess->tcpPeer.empty();
  client->addr = client->tcp ? sess->tcpPeer : addrStr(remote);
  std::weak_ptr<Server> weak = shared_from_this();
  std::weak_ptr<Client> wc = client;
  client->cc = sess->cc;
  client->conn = Connection::adopt(h, cfgs_[(int)sess->cc], remote, [weak, sess, wc](std::shared_ptr<Stream> st) {
    auto s = weak.lock();
    if (!s) {
      st->abort();
      return;
    }
    std::thread([s, sess, wc, st] { s->serveStream(sess, wc, st); }).detach();
  });
  if (!client->conn) return false;
  {
    std::lock_guard lk(sess->mu);
    sess->conn = client->conn;
  }
  // Kept alive by the session until authenticated; afterwards by watch().
  std::thread([self = shared_from_this(), client, sess] {
    {
      std::unique_lock lk(sess->mu);
      sess->cv.wait_for(lk, std::chrono::seconds(20), [&] { return sess->authed || sess->failed; });
      if (!sess->authed) {
        lk.unlock();
        client->conn->shutdown();
        return;
      }
    }
    self->watch(client);
  }).detach();
  return true;
}

void Server::watch(std::shared_ptr<Client> c) {
  c->since = unixNow();
  {
    std::lock_guard lk(mu_);
    clients_.push_back(c);
  }
  logf("%s connected from %s (%s%s)", c->name.c_str(), c->addr.c_str(), ccName(c->cc), c->tcp ? ", over TCP" : "");
  // Sample what we send to this client, for its loss rate. Also keep two
  // minutes of byte counts: how busy the tunnel was just before it dropped
  // tells a line that cuts heavy traffic from one that simply fails.
  struct Sample {
    uint64_t ms, sent, recv;
  };
  std::deque<Sample> hist;
  uint64_t began = msNow(), heardMs = began; // heardMs: when anything last arrived from the client
  while (!c->conn->waitClosed(2000)) {
    auto s = c->conn->stats();
    c->meter.addCounters(s.SendTotalPackets, lostPackets(s.SendSuspectedLostPackets, s.SendSpuriousLostPackets));
    uint64_t now = msNow();
    if (hist.empty() || s.RecvTotalBytes != hist.back().recv) heardMs = now;
    hist.push_back({now, s.SendTotalBytes, s.RecvTotalBytes});
    while (hist.size() > 1 && now - hist[1].ms >= 120000) hist.pop_front();
  }
  std::string busy;
  if (!hist.empty()) {
    // The minute (or less) up to when the client was last heard.
    Sample to = hist.front(), from = hist.front();
    for (auto& h : hist) {
      if (h.ms <= heardMs) to = h;
      if (h.ms + 60000 <= heardMs) from = h;
    }
    char b[300];
    int n = snprintf(b, sizeof b, "; up %llu min, %.1f MB to it and %.1f MB from it; last heard %llu s before",
                     (unsigned long long)((msNow() - began) / 60000), hist.back().sent / 1e6, hist.back().recv / 1e6,
                     (unsigned long long)((msNow() - heardMs) / 1000));
    if (to.ms > from.ms)
      snprintf(b + n, sizeof b - n, ", and in the %llu s up to then %.2f MB to it and %.2f MB from it",
               (unsigned long long)((to.ms - from.ms) / 1000), (to.sent - from.sent) / 1e6, (to.recv - from.recv) / 1e6);
    busy = b;
  }
  logf("%s%s: %s%s", c->name.c_str(), c->tcp ? " (over TCP) disconnected" : c->moved ? "" : " disconnected",
       c->moved ? "nothing got through over UDP any more, so its tunnel moves to TCP" : c->conn->reason().c_str(),
       busy.c_str());
  std::lock_guard lk(mu_);
  std::erase(clients_, c);
}

void Server::serveStream(std::shared_ptr<Session> sess, std::weak_ptr<Client> wc, std::shared_ptr<Stream> st) {
  uint8_t kind = 0;
  std::string target;
  if (!readHeader(*st, kind, target, 10000)) {
    st->abort();
    return;
  }
  // Only these requests carry data after the header. For the others, stop
  // receiving now, so the stream is freed once we answer even if the client
  // never ends its side. Clients v2.2.0 to v2.2.3 never did for the link
  // stats they ask for every 2 s; each such stream stayed open, and after
  // about 4 hours the connection had no streams left and carried nothing.
  if (kind != kTcp && kind != kUdp && kind != kSpeedUp) st->stopReceiving();
  if (kind == kHello) {
    std::string token = target.substr(0, target.find('\n'));
    if (token.empty() || token != sess->token) {
      writeStatus(*st, "bad session token");
      st->finish();
      if (auto c = wc.lock()) c->conn->shutdown();
      return;
    }
    writeStatus(*st, "");
    st->finish();
    {
      std::lock_guard lk(sess->mu);
      sess->authed = true;
    }
    sess->cv.notify_all();
    return;
  }
  {
    std::lock_guard lk(sess->mu);
    if (!sess->authed) {
      writeStatus(*st, "not authenticated");
      st->abort();
      return;
    }
  }
  switch (kind) {
  case kTcp: {
    std::string host, err;
    uint16_t port = 0;
    if (!splitHostPort(target, host, port)) {
      writeStatus(*st, "bad target");
      st->finish();
      return;
    }
    SOCKET s = dialTarget(host, port, 10000, err);
    if (s == INVALID_SOCKET) {
      writeStatus(*st, err);
      st->finish();
      return;
    }
    if (!writeStatus(*st, "")) {
      closesocket(s);
      st->abort();
      return;
    }
    relay(awaitAnswer(s, *st, host, port), st);
    return;
  }
  case kUdp:
    serveUdp(st);
    return;
  case kInfo: {
    size_t n;
    {
      std::lock_guard lk(mu_);
      n = clients_.size();
    }
    json info = {{"version", P2PX_VERSION}, {"started", started_}, {"clients", n}};
    std::string s = info.dump();
    writeStatus(*st, "");
    st->write(s.data(), s.size());
    st->finish();
    return;
  }
  case kSpeedDown: {
    // A test opens several streams at once; log the start once.
    auto c = wc.lock();
    if (c && c->speedStreams++ == 0 && unixNow() - c->speedLogged > 20) {
      c->speedLogged = unixNow();
      logf("%s started a speed test", c->name.c_str());
    }
    writeStatus(*st, "");
    uint64_t end = msNow() + kSpeedTestLimitMs;
    const Bytes& f = filler();
    while (msNow() < end && st->write(f.data(), f.size())) {
    }
    st->finish();
    if (c) c->speedStreams--;
    return;
  }
  case kFetch: {
    // Clients update through us while they have a tunnel: GitHub is slow and
    // unreliable from China. They verify signatures themselves; we only carry
    // the bytes.
    std::string body, err;
    if (!allowedFetchUrl(target)) {
      writeStatus(*st, "only GitHub downloads are allowed");
    } else if (!directFetcher()({target, target}, body, err)) {
      writeStatus(*st, err);
    } else if (writeStatus(*st, "")) {
      st->write(body.data(), body.size());
    }
    st->finish();
    return;
  }
  case kUpdate: {
    std::string name = "a client";
    if (auto c = wc.lock()) name = c->name;
    logf("%s asked this exit node to update", name.c_str());
    std::string err = onUpdateRequest ? onUpdateRequest() : "updates are not available here";
    writeStatus(*st, err);
    st->finish();
    return;
  }
  case kStats: {
    // The client tells us its side of the link and gets ours back.
    auto c = wc.lock();
    json reply = {{"loss", nullptr}};
    if (c) {
      try {
        json r = json::parse(target);
        auto num = [&](const char* k) {
          auto it = r.find(k);
          return it != r.end() && it->is_number() ? it->get<double>() : -1.0;
        };
        c->peerLoss = num("loss");
        c->peerRtt = num("rtt");
        c->peerJitter = num("jitter");
        if (std::string spare = r.value("tcp", ""); !spare.empty()) {
          std::lock_guard lk(mu_);
          if (spare != c->spare) logf("%s says: %s", c->name.c_str(), spare.c_str());
          c->spare = spare;
        }
      } catch (...) {
      }
      if (double l = c->meter.lossPct(); l >= 0) reply["loss"] = l;
    }
    writeStatus(*st, "");
    std::string s = reply.dump();
    st->write(s.data(), s.size());
    st->finish();
    return;
  }
  case kSpeedReport: {
    std::string name = "client";
    if (auto c = wc.lock()) name = c->name;
    try {
      json r = json::parse(target);
      logf("%s speed test: download %.1f Mbps, upload %.1f Mbps, latency %.0f ms, loss %.2f%%", name.c_str(),
           r.value("down", 0.0), r.value("up", 0.0), r.value("rtt", 0.0), r.value("loss", 0.0));
    } catch (...) {
    }
    writeStatus(*st, "");
    st->finish();
    return;
  }
  case kSpeedUp:
    serveSpeedUp(st);
    return;
  case kSpare: {
    std::string name = "client";
    if (auto c = wc.lock()) name = c->name;
    serveSpare(target, name, st);
    return;
  }
  default:
    writeStatus(*st, "unknown request; is the exit node older than the client?");
    st->finish();
  }
}

void Server::serveSpeedUp(std::shared_ptr<Stream> st) {
  writeStatus(*st, "");
  std::vector<uint8_t> buf(256 << 10);
  uint64_t total = 0, first = 0, last = 0, end = msNow() + kSpeedTestLimitMs;
  LARGE_INTEGER freq, t;
  QueryPerformanceFrequency(&freq);
  for (;;) {
    int left = (int)(end - msNow());
    if (left <= 0) break;
    int n = st->read(buf.data(), buf.size(), left);
    if (n <= 0) break;
    QueryPerformanceCounter(&t);
    if (!first) first = t.QuadPart;
    last = t.QuadPart;
    total += n;
  }
  uint64_t ns = first ? (uint64_t)((last - first) * 1e9 / freq.QuadPart) : 0;
  uint8_t rep[16];
  for (int i = 0; i < 8; i++) {
    rep[i] = uint8_t(total >> (56 - 8 * i));
    rep[8 + i] = uint8_t(ns >> (56 - 8 * i));
  }
  st->write(rep, sizeof rep);
  st->finish();
}

void Server::serveUdp(std::shared_ptr<Stream> st) {
  SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  sockaddr_in any{};
  any.sin_family = AF_INET;
  if (u == INVALID_SOCKET || bind(u, (sockaddr*)&any, sizeof any) != 0) {
    writeStatus(*st, "cannot open UDP socket");
    st->finish();
    if (u != INVALID_SOCKET) closesocket(u);
    return;
  }
  BOOL off = FALSE;
  DWORD ret = 0;
  WSAIoctl(u, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ret, nullptr, nullptr);
  writeStatus(*st, "");
  std::thread back([u, st] {
    std::vector<uint8_t> buf(65536);
    for (;;) {
      sockaddr_in from{};
      int fl = sizeof from;
      int n = recvfrom(u, (char*)buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fl);
      if (n < 0 || !writeDatagram(*st, addrStr(from), buf.data(), n)) break;
    }
    st->abort();
  });
  std::map<std::string, sockaddr_in> resolved;
  std::string addr;
  Bytes data;
  while (readDatagram(*st, addr, data)) {
    auto it = resolved.find(addr);
    if (it == resolved.end()) {
      std::string host;
      uint16_t port = 0;
      if (!splitHostPort(addr, host, port)) continue;
      sockaddr_in a{};
      if (!datagramTarget(host, port, a)) continue;
      if (resolved.size() > 1024) resolved.clear();
      it = resolved.emplace(addr, a).first;
    }
    sendto(u, (const char*)data.data(), (int)data.size(), 0, (const sockaddr*)&it->second, sizeof(sockaddr_in));
  }
  closesocket(u);
  back.join();
}

json Server::state() {
  std::lock_guard lk(mu_);
  json cs = json::array();
  auto orNull = [](double v) { return v >= 0 ? json(v) : json(nullptr); };
  for (auto& c : clients_) {
    auto s = c->conn->stats();
    cs.push_back({{"name", c->name},
                  {"addr", c->addr},
                  {"tcp", c->tcp},
                  {"since", c->since},
                  {"rtt_ms", c->peerRtt >= 0 ? c->peerRtt.load() : s.Rtt / 1000.0},
                  {"jitter_ms", orNull(c->peerJitter)},
                  {"loss_to_client_pct", orNull(c->meter.lossPct())},
                  {"loss_from_client_pct", orNull(c->peerLoss)},
                  {"cc", ccName(c->cc)},
                  {"sent", s.SendTotalBytes},
                  {"received", s.RecvTotalBytes}});
  }
  return {{"status", status_}, {"error", error_},     {"started", started_},
          {"candidates", cands_}, {"symmetric_nat", symmetric_}, {"clients", cs}};
}

} // namespace p2px
