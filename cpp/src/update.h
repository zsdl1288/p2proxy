#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace p2px {

// The two addresses of one download: the public one, which is all an exit node
// is asked for, and the same file at GitHub's API.
struct Source {
  std::string url, apiUrl;
};

struct Release {
  std::string tag, url;
  std::map<std::string, Source> assets; // by file name
};

using Fetcher = std::function<bool(const Source& from, std::string& body, std::string& err)>;
// How an exit node downloads.
Fetcher directFetcher();

// How a client downloads without a tunnel: pinned to the physical adapter like
// the signaling, as a TUN proxy would send it into the tunnel that is down. It
// takes the API's address of a file, because github.com itself often does not
// answer in China while the API and the file servers do. A download that is
// cut off goes on where it stopped. got counts the bytes as they arrive.
bool pinnedDownload(std::string apiUrl, std::string& body, std::string& err, const std::atomic<bool>& cancel,
                    std::atomic<uint64_t>& got);

// Updates need the repository and signing key compiled in (release builds).
bool updatesEnabled();
// What an exit node agrees to download on a client's behalf.
bool allowedFetchUrl(const std::string& url);

// Finds the newest v2.x release that is neither a draft nor a prerelease.
bool latestRelease(const Fetcher& fetch, Release& out, std::string& err);
// Whether version a is newer than b; a development build is older than any release.
bool newerVersion(const std::string& a, const std::string& b);

// Downloads the release's files, checks them against the signed checksums and
// swaps them in for the running ones. The new version runs after a restart.
bool installRelease(const Fetcher& fetch, const Release& rel, std::string& err);
// Deletes the files a previous update set aside.
void cleanupOldFiles();

} // namespace p2px
