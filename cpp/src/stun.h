#pragma once
#include <atomic>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "netutil.h"
#include "util.h"

namespace p2px {

// How long the two ends stay on a path they opened while the tunnel cannot
// start (see Prober's line check), before starting over with new ports.
constexpr uint64_t kHoldPathMs = 25 * 60000;

// NAT traversal on a plain UDP socket: STUN to learn our public address, then
// probes in both directions until a path opens ("hole punching"). Once a path
// works the socket is closed and msquic binds the same local port, so the NAT
// mappings the probes opened carry the QUIC connection.
class Prober {
public:
  ~Prober() { close(); }
  bool open(const std::optional<PhysIface>& iface, std::string& err);
  void close();
  uint16_t port() const { return ntohs(local_.sin_port); }
  sockaddr_in local() const { return local_; }

  // Addresses the peer can try: public mappings from STUN, then LAN.
  // symmetric is set when two STUN servers saw different ports, which makes
  // hole punching unlikely to work.
  std::vector<std::string> gather(const std::vector<sockaddr_in>& stunServers, bool& symmetric);

  // Probes every peer candidate until one answers; returns the peer address
  // that works (which may differ from the candidates behind some NATs).
  std::optional<sockaddr_in> punch(const std::vector<std::string>& peerCands, const Bytes& sid, int timeoutMs,
                                   const std::atomic<bool>& cancel);

  // Line check, after punch() found the peer and while this socket still
  // holds the path. A line can let the small punching packets through and
  // still drop the tunnel's: a handshake then fails, and every new attempt
  // costs signaling messages, of which there are few a day. So the two ends
  // stay on the path they opened. They send each other test packets of
  // several sizes, up to the tunnel's own, and say which arrived. Only when
  // the tunnel's size gets through both ways do they hand the port to msquic;
  // until then the client keeps the path open with a small packet now and
  // then and checks again. If the handshake fails all the same, both take the
  // port back (reopen) and repeat. None of this needs signaling, and the
  // tunnel comes up soon after the line lets go.
  enum class Line { Ready, Lost, Stopped };
  using Note = std::function<void(const std::string&)>; // a line for the log
  // Client. Keeps the path open for holdMs, then checks until the tunnel's
  // size gets through. Ready: the exit node was told to start listening.
  // Lost: the peer went quiet, or deadlineMs (msNow() time) passed.
  // waiting() is called once if the first checks fail.
  Line awaitLine(const sockaddr_in& peer, const Bytes& sid, uint64_t holdMs, uint64_t deadlineMs,
                 const std::function<bool()>& stop, const Note& note, const std::function<void()>& waiting);
  // Exit node: answers the client's checks until it says go.
  Line serveLine(const sockaddr_in& peer, const Bytes& sid, uint64_t deadlineMs, const std::atomic<bool>& stop,
                 const Note& note);
  // Takes back the port local() names once msquic has let go of it.
  bool reopen(std::string& err);

private:
  void sendTo(const sockaddr_in& to, const Bytes& packet);

  SOCKET s_ = INVALID_SOCKET;
  sockaddr_in local_{};
  int ifIndex_ = -1; // of the interface open() pinned the socket to
};

// STUN servers, resolved without the system resolver (see resolveIPv4).
std::vector<sockaddr_in> stunServers();

} // namespace p2px
