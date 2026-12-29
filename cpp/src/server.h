#pragma once
#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>

#include "cert.h"
#include "linkmeter.h"
#include "signal.h"
#include "tunnel.h"

namespace p2px {

class TcpProber;

// The exit node (B). One per key: at startup it asks whether another exit
// node already answers on the topic and refuses to run if one does. Any
// number of clients may connect.
class Server : public std::enable_shared_from_this<Server> {
public:
  ~Server();
  // Runs when a client asks this node to update itself; returns an error or "".
  std::function<std::string()> onUpdateRequest;
  bool start(const std::string& key, std::string& err);
  void stop();
  json state();

private:
  struct Client {
    std::string name, addr;
    int64_t since = 0;
    std::shared_ptr<Connection> conn;
    std::string sid;                     // of the offer it came from
    bool tcp = false;                    // runs over a TCP connection (see TcpLink)
    std::atomic<bool> moved{false};      // the client has gone on over TCP
    std::string spare;                   // what it last said about its TCP connection (with mu_)
    std::atomic<int> speedStreams{0};    // speed-test download streams running
    std::atomic<int64_t> speedLogged{0}; // when a speed-test start was last logged
    Cc cc = Cc::Bbr;
    LinkMeter meter; // loss of what we send to this client
    // What the client reports (kStats): loss of what it sends us, and the
    // round trip and jitter it measures. -1 means unknown.
    std::atomic<double> peerLoss{-1}, peerRtt{-1}, peerJitter{-1};
  };
  // One tunnel a client is about to open: after an offer, or over a TCP connection.
  struct Session {
    std::string token, name, sid;
    std::string tcpPeer; // the client's address, if over TCP
    Cc cc = Cc::Bbr;
    std::mutex mu;
    std::condition_variable cv;
    bool authed = false, taken = false;
    bool failed = false;            // the exit node gave up waiting for this connection
    std::weak_ptr<Connection> conn; // the connection taken, if any
  };

  void onSignal(const json& m);
  void announce();
  void handleOffer(json m);
  void serveTcp(std::shared_ptr<TcpProber> tp, std::string name, std::string token, Bytes sid,
                std::vector<std::string> peers);
  std::string startOverTcp(class TcpLink& link, const std::string& ask, const std::string& name,
                           const std::string& token, std::unique_ptr<Listener>& listener,
                           std::shared_ptr<Session>& sess);
  void serveSpare(const std::string& ask, const std::string& name, std::shared_ptr<Stream> st);
  bool accept(HQUIC h, const sockaddr_in& remote, std::shared_ptr<Session> sess);
  void serveStream(std::shared_ptr<Session> sess, std::weak_ptr<Client> client, std::shared_ptr<Stream> st);
  void serveUdp(std::shared_ptr<Stream> st);
  void serveSpeedUp(std::shared_ptr<Stream> st);
  void watch(std::shared_ptr<Client> c);

  std::optional<Keys> keys_;
  std::unique_ptr<Signaler> sig_;
  ServerCert cert_;
  HQUIC cfgs_[2] = {nullptr, nullptr}; // one per congestion control, indexed by Cc
  std::string id_;
  int64_t started_ = 0;
  std::atomic<bool> stopping_{false}, ready_{false}, conflict_{false};

  std::mutex mu_;
  std::string status_ = "starting", error_;
  std::map<std::string, int64_t> seen_;
  std::vector<std::shared_ptr<Client>> clients_;
  std::vector<std::string> cands_;
  std::vector<sockaddr_in> stun_;
  bool symmetric_ = false;
};

} // namespace p2px
