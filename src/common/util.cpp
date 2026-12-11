#include "common/util.hpp"

#ifndef OPIR_ENCLAVE
#include <cstdio>
#include <fstream>
#include <sstream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#endif

#include "common/types.hpp"

namespace opir {

#ifndef OPIR_ENCLAVE
Bytes ReadFileBytes(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("cannot open " + path);
  in.seekg(0, std::ios::end);
  const std::streamoff size = in.tellg();
  in.seekg(0, std::ios::beg);
  Bytes data(static_cast<size_t>(size));
  if (size > 0 && !in.read(reinterpret_cast<char*>(data.data()), size)) {
    throw std::runtime_error("cannot read " + path);
  }
  return data;
}

void WriteFileBytes(const std::string& path, const Bytes& data, bool secret) {
  // Write to a temporary file, flush it to disk, then atomically replace the
  // target, so a crash leaves either the old or the new file, never neither
  // (the owner state holds k and the in-flight epoch marker).
  const std::string tmp = path + ".tmp";
#ifdef _WIN32
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + tmp);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    out.flush();
    if (!out) throw std::runtime_error("short write to " + tmp);
  }
  (void)secret;  // NTFS ACLs: the file inherits the user's profile directory ACL
  if (!MoveFileExA(tmp.c_str(), path.c_str(),
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    throw std::runtime_error("cannot replace " + path);
  }
#else
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                        secret ? 0600 : 0644);
  if (fd < 0) throw std::runtime_error("cannot write " + tmp);
  if (secret) ::fchmod(fd, 0600);  // also when tmp already existed
  size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      throw std::runtime_error("short write to " + tmp);
    }
    off += static_cast<size_t>(n);
  }
  if (::fsync(fd) != 0 || ::close(fd) != 0) {
    throw std::runtime_error("cannot flush " + tmp);
  }
  if (std::rename(tmp.c_str(), path.c_str()) != 0) {  // atomic on POSIX
    throw std::runtime_error("cannot rename " + tmp + " to " + path);
  }
#endif
}
#endif  // OPIR_ENCLAVE

std::string ToHex(const uint8_t* data, size_t len) {
  static const char* kDigits = "0123456789abcdef";
  std::string s(len * 2, '0');
  for (size_t i = 0; i < len; ++i) {
    s[2 * i] = kDigits[data[i] >> 4];
    s[2 * i + 1] = kDigits[data[i] & 0xF];
  }
  return s;
}

#ifndef OPIR_ENCLAVE
Args::Args(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a.rfind("--", 0) == 0) {
      std::string key = a.substr(2);
      const auto eq = key.find('=');
      if (eq != std::string::npos) {
        kv_[key.substr(0, eq)] = key.substr(eq + 1);
      } else if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
        kv_[key] = argv[++i];
      } else {
        kv_[key] = "";
      }
    } else {
      positional_.push_back(a);
    }
  }
}

Args::~Args() { WarnUnused(); }

void Args::WarnUnused() const {
  if (warned_) return;
  warned_ = true;
  for (const auto& [key, value] : kv_) {
    if (read_.count(key) == 0) {
      std::fprintf(stderr, "warning: unknown or unused option --%s was ignored\n",
                   key.c_str());
    }
  }
}

bool Args::Has(const std::string& name) const {
  read_.insert(name);
  return kv_.count(name) != 0;
}

std::string Args::Get(const std::string& name, const std::string& def) const {
  read_.insert(name);
  auto it = kv_.find(name);
  return it == kv_.end() ? def : it->second;
}

uint64_t Args::GetU64(const std::string& name, uint64_t def) const {
  read_.insert(name);
  auto it = kv_.find(name);
  if (it == kv_.end()) return def;
  return ParseU64(it->second, "--" + name);
}

uint64_t Args::GetU64Max(const std::string& name, uint64_t def,
                         uint64_t max) const {
  const uint64_t v = GetU64(name, def);
  if (v > max) {
    throw std::invalid_argument("--" + name + " " + std::to_string(v) +
                                " is out of range (at most " +
                                std::to_string(max) + ")");
  }
  return v;
}

uint32_t Args::GetU32(const std::string& name, uint32_t def) const {
  return static_cast<uint32_t>(GetU64Max(name, def, UINT32_MAX));
}

uint16_t Args::GetU16(const std::string& name, uint16_t def) const {
  return static_cast<uint16_t>(GetU64Max(name, def, UINT16_MAX));
}

double Args::GetF64(const std::string& name, double def) const {
  read_.insert(name);
  auto it = kv_.find(name);
  if (it == kv_.end()) return def;
  try {
    return std::stod(it->second);
  } catch (...) {
    throw std::invalid_argument("--" + name + " expects a number");
  }
}

std::string Args::Require(const std::string& name) const {
  read_.insert(name);
  auto it = kv_.find(name);
  if (it == kv_.end() || it->second.empty()) {
    throw std::invalid_argument("missing required option --" + name);
  }
  return it->second;
}

uint64_t ParseU64(const std::string& text, const std::string& what) {
  auto blank = [](char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  };
  size_t b = 0, e = text.size();
  while (b < e && blank(text[b])) ++b;
  while (e > b && blank(text[e - 1])) --e;
  auto fail = [&](const char* why) -> uint64_t {
    throw std::invalid_argument(what + ": '" + text + "' " + why +
                                " (expected a decimal or 0x-hex integer "
                                "in 0..2^64-1)");
  };
  if (b == e) return fail("is empty");
  unsigned base = 10;
  if (e - b > 2 && text[b] == '0' && (text[b + 1] == 'x' || text[b + 1] == 'X')) {
    base = 16;
    b += 2;
  }
  uint64_t v = 0;
  for (size_t i = b; i < e; ++i) {
    const char c = text[i];
    unsigned d;
    if (c >= '0' && c <= '9') {
      d = unsigned(c - '0');
    } else if (base == 16 && c >= 'a' && c <= 'f') {
      d = unsigned(c - 'a' + 10);
    } else if (base == 16 && c >= 'A' && c <= 'F') {
      d = unsigned(c - 'A' + 10);
    } else {
      return fail("is not a number");
    }
    if (v > (~0ULL - d) / base) return fail("is out of range");
    v = v * base + d;
  }
  return v;
}

std::vector<uint64_t> ParseU64List(const std::string& csv) {
  std::vector<uint64_t> out;
  std::stringstream ss(csv);
  std::string tok;
  while (std::getline(ss, tok, ',')) {
    if (tok.find_first_not_of(" \t\r\n") == std::string::npos) continue;
    out.push_back(ParseU64(tok, "list entry"));
  }
  return out;
}
#endif  // OPIR_ENCLAVE

std::string MapKindName(MapKind kind) {
  return kind == MapKind::kOMap ? "omap" : "unknown";
}

MapKind ParseMapKind(const std::string& name) {
  if (name == "omap") return MapKind::kOMap;
  throw std::invalid_argument("unknown map kind '" + name + "' (use omap)");
}
}  // namespace opir
