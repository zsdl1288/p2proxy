#pragma once
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#include "linkmeter.h"
#include "signal.h"
#include "socks.h"
#include "tcplink.h"
#include "tunnel.h"

namespace p2px {

class Prober;
class TcpProber;

// A client (A). Keeps one tunnel to the exit node alive and serves a local
// SOCKS5 port for Clash. While the tunnel is down, requests fail instead of
// going out directly.
class Client : public std::enable_shared_from_this<Client> {
public:
  ~Client();
  bool start(const std::string& key, uint16_t socksPort, Cc cc, std::string& err);
  // Switches congestion control (both directions) by reconnecting.
  void setCc(Cc cc);
  void stop();
  json state();
  bool connected();
  std::shared_ptr<Stream> open(uint8_t kind, const std::string& target, int waitMs, std::string& err);

  bool startSpeedTest();
  json speedState();

  // Downloads a GitHub URL through the exit node (see update.h). Waits up to
  // waitMs for the tunnel, and as long again for the answer.
  bool fetch(const std::string& url, std::string& body, std::string& err, int waitMs);
  // Asks the exit node to install the latest release and restart.
  bool updateNode(std::string& err);
  std::string nodeVersion();

private:
  // A TCP connection to the exit node, kept next to a tunnel over UDP, which
  // moves there when the line drops its packets.
  struct Spare {
    std::string fp, token; // the exit node's certificate, and what it expects from a tunnel through this
    std::atomic<bool> cancel{false}, never{false}; // never: the exit node is too old for it
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;             // open, or given up
    std::atomic<uint64_t> since{0}; // when that was
    std::shared_ptr<TcpLink> link; // once open
    std::thread th;                // opens it
    ~Spare();
    void finish(std::shared_ptr<TcpLink> l);
    bool wait(int ms);              // true once done
    std::shared_ptr<TcpLink> get(); // null if it is not open, or broken
  };
  enum class Try { Any, Udp, Tcp };        // which way a new tunnel may take
  enum class Wait { Backoff, Quota, Line }; // what a pause is for

  void maintain();
  void pause(int ms, Wait what);
  void serve(std::shared_ptr<Connection> c);
  std::shared_ptr<Connection> connectOnce(Try how, std::string& err);
  std::shared_ptr<Connection> connectUdp(Prober& p, const json& answer, const Bytes& sid, const std::string& token,
                                         Spare& spare, uint64_t holdMs, std::string& err);
  std::shared_ptr<Connection> connectTcp(Spare& spare, int waitMs, std::string& err, bool udpWorks = false);
  bool sayHello(Connection& c, const std::string& token, std::string& err);
  void retire(std::shared_ptr<Connection> c, bool tcp);
  void openSpare();
  void openLink(Spare& sp, TcpProber& tp, const std::vector<std::string>& peers, const Bytes& sid);
  bool udpRests();
  void restUdp();
  void udpDropped();
  bool prefersTcp() const;
  void preferTcp(bool on);
  void loadLine();
  void fetchNodeInfo();
  void statsLoop();
  void onSignal(const json& m);
  void wakeUp(bool now = false);
  std::string remote();
  std::string remoteLocked(); // with mu_ held
  int offerWaitMs();
  void runSpeedTest();
  double measure(const char* phase, const std::function<void(uint64_t deadline, std::atomic<uint64_t>& bytes)>& work,
                 std::string& err);

  std::optional<Keys> keys_;
  std::unique_ptr<Signaler> sig_;
  SocksServer socks_;
  std::thread maint_;
  std::atomic<bool> stopping_{false};
  std::atomic<bool> redo_{false};   // drop the attempt in progress
  std::atomic<bool> urgent_{false}; // connect without waiting (see wakeUp)
  std::atomic<int64_t> pathTs_{0};  // when the exit node sent the answer the attempt in progress rests on
  // These belong to maintain's thread.
  std::deque<uint64_t> offers_;         // when we sent each offer of the last 24 hours
  bool lineCut_ = false;                // the last attempt opened a path, and the line cut it off at once
  uint64_t cutMs_ = 0;                  // when the line cut the last tunnel over UDP; 0: unknown
  uint64_t udpRestMs_ = 0;              // how long we do without UDP after the line dropped the tunnel,
  uint64_t udpRestUntil_ = 0;           // and until when (msNow() time)
  uint64_t droppedMs_ = 0;              // when the line last dropped UDP; 0: not that we know
  uint32_t lineNet_ = 0;                // the network all this is about
  bool tcpBad_ = false;                 // TCP failed since then: back to it only when the line drops UDP again
  std::string udpSid_;                  // of the last tunnel over UDP
  std::weak_ptr<Connection> retiring_;  // see retire
  uint64_t spareAt_ = 0;                // when to open a new spare connection if there is none,
  int spareTries_ = 0;                  // and how often we have tried
  std::atomic<int64_t> tcpUntil_{0}; // the line keeps dropping UDP: prefer TCP until then (Unix time)
  std::atomic<Connection*> slow_{nullptr}; // the tunnel whose answers have mostly been late for minutes (see statsLoop)
  std::atomic<Cc> cc_{Cc::Bbr};
  LinkMeter meter_;                 // loss of what we send, and probe round trips
  std::atomic<double> peerLoss_{-1}; // loss of what the exit node sends us, as it reports

  std::mutex mu_;
  std::condition_variable cv_;
  std::shared_ptr<Connection> conn_;
  std::shared_ptr<Spare> spare_; // (destroy one only without holding mu_: that waits for its thread)
  std::string spareNote_;        // why there is none, for the exit node's log
  std::string fp_;               // the exit node's certificate
  bool overTcp_ = false;         // the current tunnel runs over the spare
  int64_t upSince_ = 0;
  int64_t retryAt_ = 0; // when the next attempt is due, while we wait for the line to open again
  std::string lastErr_, nodeVersion_;
  bool wake_ = false;
  int64_t helloTs_ = 0; // when the exit node last announced a (re)start
  std::map<std::string, json> answers_; // offer session id -> answer (null while waiting)
  std::vector<sockaddr_in> stun_;

  std::mutex speedMu_;
  json speed_ = {{"running", false}};
  std::thread speedTh_;
};

} // namespace p2px
