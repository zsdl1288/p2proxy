#pragma once
#include "netutil.h"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "util.h"

namespace p2px {

// Carries the tunnel over one TCP connection (see TcpProber) while the line
// drops its UDP packets. msquic only speaks UDP, so at each end it talks to a
// socket of ours on 127.0.0.1, and we pass its packets on to the other end.
// The tunnel is encrypted and authenticated as ever; this only moves packets.
//
// QUIC inside TCP is slower than QUIC on its own when packets get lost, since
// a lost piece holds up all that follow. So the tunnel starts over UDP, and
// only a line that keeps dropping that makes this the main road (see kOftenMs
// in client.cpp). Until it is needed the connection is idle, apart from a tiny
// message every 10 seconds that shows it still works.
class TcpLink {
public:
  // Right after the TCP connection is made, each end shows that it knows the
  // session id. False if the other end does not do so within a few seconds.
  static bool greetExit(SOCKET s, const Bytes& sid);   // we are the client
  static bool greetClient(SOCKET s, const Bytes& sid); // we are the exit node

  // Exit node: runs when the client wants a tunnel through this link; ask is
  // what it said to request(). Returns an error or "". Runs on a thread of the link.
  using OnRequest = std::function<std::string(TcpLink& link, const std::string& ask)>;
  // Takes over the connection. onRequest is empty at the client.
  static std::shared_ptr<TcpLink> start(SOCKET s, OnRequest onRequest);
  ~TcpLink();

  // Where msquic reaches the other end through this link.
  sockaddr_in local() const { return loopAddr_; }
  // Carries packets from and to msquic's socket at this address (127.0.0.1) from now on.
  void carry(const sockaddr_in& quic) { quicPort_ = quic.sin_port; }
  // Client: asks the exit node to get ready for a new tunnel through this link.
  bool request(const std::string& ask, int timeoutMs, std::string& err);

  void ping(); // the answer moves heardMs()
  uint64_t heardMs() const { return heard_; } // when anything last arrived (msNow() time)
  std::string peer() const { return peer_; }
  bool closed() const { return closed_; }
  bool waitClosed(int timeoutMs);
  std::string reason();
  void close(const std::string& why = "closed");

private:
  TcpLink() = default;
  void readTcp();
  void readLoopback();
  void writeTcp();
  void fitBuffer();
  void control(uint8_t type, const std::string& data = "");
  void handle(uint8_t type, const uint8_t* p, size_t n);

  struct Packet {
    uint64_t ms; // when msquic sent it
    Bytes data;
  };

  SOCKET s_ = INVALID_SOCKET, loop_ = INVALID_SOCKET;
  sockaddr_in loopAddr_{};
  std::string peer_;
  OnRequest onRequest_;
  std::atomic<uint16_t> quicPort_{0}; // network byte order; 0: nothing to carry yet
  std::atomic<uint64_t> heard_{0};
  std::atomic<bool> closed_{false};
  uint64_t fitted_ = 0; // when fitBuffer last looked, and the size
  int buffer_ = 0;      // it chose (writeTcp's thread only)

  std::mutex mu_;
  std::condition_variable cv_;
  Bytes control_; // framed messages of our own, sent before any packets
  std::deque<Packet> packets_;
  size_t queued_ = 0;
  std::optional<std::string> reply_; // of the exit node to request()
  std::string reason_;
  std::thread threads_[3];
};

} // namespace p2px
