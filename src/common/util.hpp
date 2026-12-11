#pragma once
// Small helpers: timing, files, little-endian byte encoding, argument parsing.

#include <array>
#include <bit>
#ifndef OPIR_ENCLAVE
#include <chrono>
#endif
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace opir {

using Bytes = std::vector<uint8_t>;

#ifdef OPIR_ENCLAVE
// Inside the SGX enclave there is no trusted clock; the host's clock is read
// through an OCALL. Timings are public in this protocol (they are reported to
// the owner and client), so nothing is lost. Each reading is one OCALL, so
// the hot path (Enclave::Query) takes as few readings as it can; Table 4's
// T_server is measured by the host around the ECALL instead (host.cpp).
extern "C" uint64_t opir_enclave_now_ns();
inline uint64_t NowNs() { return opir_enclave_now_ns(); }
class Stopwatch {
 public:
  Stopwatch() : start_(opir_enclave_now_ns()) {}
  void Reset() { start_ = opir_enclave_now_ns(); }
  double Seconds() const { return (opir_enclave_now_ns() - start_) * 1e-9; }

 private:
  uint64_t start_;
};
#else
inline uint64_t NowNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}
class Stopwatch {
 public:
  Stopwatch() : start_(Clock::now()) {}
  void Reset() { start_ = Clock::now(); }
  double Seconds() const {
    return std::chrono::duration<double>(Clock::now() - start_).count();
  }

 private:
  using Clock = std::chrono::steady_clock;
  Clock::time_point start_;
};
#endif

#ifndef OPIR_ENCLAVE
Bytes ReadFileBytes(const std::string& path);
// Atomic replace (temp file + fsync + rename). secret: mode 0600 on POSIX.
void WriteFileBytes(const std::string& path, const Bytes& data,
                    bool secret = false);
#endif
std::string ToHex(const uint8_t* data, size_t len);
template <size_t N>
std::string ToHex(const std::array<uint8_t, N>& a) {
  return ToHex(a.data(), N);
}

// Thrown when a message or file does not parse.
struct DecodeError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// Little-endian writer.
class ByteWriter {
 public:
  void U8(uint8_t v) { buf_.push_back(v); }
  void U32(uint32_t v) { Raw(&v, 4); }
  void U64(uint64_t v) { Raw(&v, 8); }
  void F64(double v) { Raw(&v, 8); }
  void Raw(const void* p, size_t n) {
    const auto* b = static_cast<const uint8_t*>(p);
    buf_.insert(buf_.end(), b, b + n);
  }
  template <size_t N>
  void Arr(const std::array<uint8_t, N>& a) { Raw(a.data(), N); }
  void Blob(const Bytes& b) {  // u32 length prefix
    U32(static_cast<uint32_t>(b.size()));
    Raw(b.data(), b.size());
  }
  void Str(const std::string& s) {
    U32(static_cast<uint32_t>(s.size()));
    Raw(s.data(), s.size());
  }
  void Reserve(size_t n) { buf_.reserve(n); }
  Bytes& Buffer() { return buf_; }
  Bytes Take() { return std::move(buf_); }

 private:
  Bytes buf_;
};
static_assert(std::endian::native == std::endian::little,
              "the wire format assumes a little-endian host");

// Little-endian reader with bounds checks.
class ByteReader {
 public:
  ByteReader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
  explicit ByteReader(const Bytes& b) : ByteReader(b.data(), b.size()) {}
  uint8_t U8() { uint8_t v; Raw(&v, 1); return v; }
  uint32_t U32() { uint32_t v; Raw(&v, 4); return v; }
  uint64_t U64() { uint64_t v; Raw(&v, 8); return v; }
  double F64() { double v; Raw(&v, 8); return v; }
  void Raw(void* out, size_t n) {
    Need(n);
    std::memcpy(out, p_ + pos_, n);
    pos_ += n;
  }
  const uint8_t* View(size_t n) {
    Need(n);
    const uint8_t* r = p_ + pos_;
    pos_ += n;
    return r;
  }
  template <size_t N>
  void Arr(std::array<uint8_t, N>& a) { Raw(a.data(), N); }
  Bytes Blob(size_t max_len = (1u << 20)) {
    const uint32_t n = U32();
    if (n > max_len) throw DecodeError("blob too large");
    Bytes b(n);
    Raw(b.data(), n);
    return b;
  }
  std::string Str(size_t max_len = 4096) {
    const uint32_t n = U32();
    if (n > max_len) throw DecodeError("string too large");
    std::string s(n, '\0');
    Raw(s.data(), n);
    return s;
  }
  size_t Remaining() const { return n_ - pos_; }
  void ExpectEnd() const {
    if (pos_ != n_) throw DecodeError("trailing bytes");
  }

 private:
  void Need(size_t n) const {
    if (n > n_ - pos_) throw DecodeError("truncated input");
  }
  const uint8_t* p_;
  size_t n_;
  size_t pos_ = 0;
};

#ifndef OPIR_ENCLAVE
// Minimal "--flag value" / "--switch" command-line parser.
class Args {
 public:
  Args(int argc, char** argv);
  // Warns on stderr about every --option that was given but never read, so
  // a mistyped flag does not silently fall back to its default.
  // The destructor calls WarnUnused(); long-running programs call it once
  // all options are read.
  ~Args();
  void WarnUnused() const;
  Args(const Args&) = delete;
  Args& operator=(const Args&) = delete;
  bool Has(const std::string& name) const;
  std::string Get(const std::string& name, const std::string& def = "") const;
  uint64_t GetU64(const std::string& name, uint64_t def) const;
  // Like GetU64, but a value above `max` throws std::invalid_argument
  // instead of being truncated (e.g. --min-isv-svn 65536 must not become 0).
  uint64_t GetU64Max(const std::string& name, uint64_t def, uint64_t max) const;
  uint32_t GetU32(const std::string& name, uint32_t def) const;
  uint16_t GetU16(const std::string& name, uint16_t def) const;
  double GetF64(const std::string& name, double def) const;
  std::string Require(const std::string& name) const;
  const std::vector<std::string>& Positional() const { return positional_; }

 private:
  std::map<std::string, std::string> kv_;
  std::vector<std::string> positional_;
  mutable std::set<std::string> read_;
  mutable bool warned_ = false;
};

// Strict unsigned 64-bit parser for command-line values and data files:
// decimal ("42", "007" = 7) or hexadecimal with a 0x/0X prefix ("0x2a").
// Surrounding blanks are ignored. A sign, an empty field, any other trailing
// character or a value above 2^64-1 throws std::invalid_argument naming
// `what`. (std::stoull with base 0 read "010" as octal 8, wrapped "-1" to
// 2^64-1 and accepted "12abc" as 12.)
uint64_t ParseU64(const std::string& text, const std::string& what);

std::vector<uint64_t> ParseU64List(const std::string& csv);
#endif

}  // namespace opir
