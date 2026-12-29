#pragma once
#include "quic.h"

namespace p2px {

// How the exit node reaches the sites its clients ask for.
//
// Many services in mainland China send visitors from abroad to separate
// servers. Some of those cannot be reached, others accept a connection but then
// never say anything: an app lacks its pictures or one of its functions while
// everything else works. So when a site's address stays silent, the exit node
// also looks the name up the way a computer in mainland China would, and tries
// what that gives.

// Opens a TCP connection; host may be a name or an address. INVALID_SOCKET and
// a reason in err on failure.
SOCKET dialTarget(const std::string& host, uint16_t port, int timeoutMs, std::string& err);

// Passes the start of a TLS connection on to s and waits for the first answer.
// If none comes, the client's first message goes to other addresses of host as
// well: a server does nothing on it but answer, so repeating it is safe.
// Returns the socket to carry on with, s or its replacement. Other connections
// are left alone.
SOCKET awaitAnswer(SOCKET s, Stream& st, const std::string& host, uint16_t port);

// Where to send datagrams for host. False if the name does not resolve.
bool datagramTarget(const std::string& host, uint16_t port, sockaddr_in& out);

} // namespace p2px
