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
#include "tunnel.h"

namespace p2px {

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
  void maintain();
  std::shared_ptr<Connection> connectOnce(std::string& err);
  void fetchNodeInfo();
  void statsLoop();
  void onSignal(const json& m);
  void wakeUp(bool now = false);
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
  std::deque<uint64_t> offers_;   // when we sent each offer of the last 24 hours (maintain's thread only)
  std::atomic<Cc> cc_{Cc::Bbr};
  LinkMeter meter_;                 // loss of what we send, and probe round trips
  std::atomic<double> peerLoss_{-1}; // loss of what the exit node sends us, as it reports

  std::mutex mu_;
  std::condition_variable cv_;
  std::shared_ptr<Connection> conn_;
  int64_t upSince_ = 0;
  std::string lastErr_, remote_, nodeVersion_;
  bool wake_ = false;
  int64_t helloTs_ = 0; // when the exit node last announced a (re)start
  std::map<std::string, json> answers_; // offer session id -> answer (null while waiting)
  std::vector<sockaddr_in> stun_;

  std::mutex speedMu_;
  json speed_ = {{"running", false}};
  std::thread speedTh_;
};

} // namespace p2px
