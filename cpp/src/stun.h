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

// Looks up the STUN servers that TcpProber asks, in the background, so that it
// need not wait for that: a lookup can take seconds where 1.1.1.1 is blocked.
void prepareTcpStun();

// The same over TCP, for when a line drops the tunnel's UDP while TCP still
// gets through (see TcpLink). No router needs to be set up for it: the exit
// node first sends a connection request of its own to the client's public
// address, and from then on its routers let the client's in, and nobody
// else's. That request goes out with a small TTL, enough to pass the routers
// at home but not to reach the client's, which could answer with a reset.
// Then the client connects the ordinary way, and that is all the line in
// between ever sees. Should the exit node's routers not play along, it goes
// on to connect as well: when the two requests cross, both are answered.
class TcpProber {
public:
  ~TcpProber() { close(); }
  bool open(const std::optional<PhysIface>& iface, std::string& err); // picks the local port
  void close();

  // The addresses the peer can reach our port at, from STUN servers: one, or
  // several behind a NAT that gives each destination another port.
  std::vector<std::string> gather(int timeoutMs, const std::atomic<bool>& cancel);
  // If none answered: the public addresses UDP showed, with our own port
  // number, which most home routers keep.
  std::vector<std::string> guess(const std::vector<std::string>& udpCands) const;

  // Confirms that the right peer is at the other end of a new connection.
  using Greet = std::function<bool(SOCKET)>;
  // Connects to the peer. Returns INVALID_SOCKET if it did not work out in time.
  SOCKET connect(const std::vector<std::string>& peerCands, int timeoutMs, const std::atomic<bool>& cancel,
                 const Greet& greet);
  // Exit node: opens its routers to the client and waits for it to connect.
  SOCKET accept(const std::vector<std::string>& peerCands, int timeoutMs, const std::atomic<bool>& cancel,
                const Greet& greet);
  std::string tried() const; // what came of our connection requests, for the log

private:
  SOCKET newSocket() const; // non-blocking, on our local port, which they all share

  SOCKET hold_ = INVALID_SOCKET; // to the STUN server; while it is open the routers keep our public port
  sockaddr_in local_{};
  int ifIndex_ = -1;
  int unanswered_ = 0, refused_ = 0, strange_ = 0; // requests of connect(), by what came of them
};

} // namespace p2px
