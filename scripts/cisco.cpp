// C++ half of the test pipe. Inputs are generated locally by examples/interop.rs.
#include <sframe/sframe.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <vector>

int main() {
  using namespace sframe;
  const std::array<uint8_t, 5> meta = {'m', 'e', 'd', 'i', 'a'};
  for (int suite : {4, 5}) {
    for (auto kid : std::array<KeyID, 4>{7, 8, 256, UINT64_MAX}) {
      Context send{CipherSuite(suite)}, receive{CipherSuite(suite)};
      const std::vector<uint8_t> key(32, suite);
      send.add_key(kid, KeyUsage::protect, key).unwrap();
      receive.add_key(kid, KeyUsage::unprotect, key).unwrap();
      for (int i = 0; i < 258; ++i) {
        size_t n = std::array<size_t, 4>{1, 80, 1200, 16384}[i % 4];
        std::vector<uint8_t> expected(n, uint8_t(i)), plain(n);
        std::vector<uint8_t> output(n + Context::max_overhead);
        int hi = std::cin.get(), lo = std::cin.get();
        if (hi < 0 || lo < 0) return 1;
        std::vector<uint8_t> input(hi * 256 + lo);
        if (!std::cin.read(reinterpret_cast<char*>(input.data()), input.size())) return 2;
        auto opened = receive.unprotect(plain, input, meta).unwrap();
        if (opened.size() != n || plain != expected) return 3;
        auto frame = send.protect(kid, output, expected, meta).unwrap();
        if (input.size() != frame.size() || !std::equal(input.begin(),input.end(),frame.begin())) return 4;
        std::cout.put(char(frame.size() >> 8)).put(char(frame.size()));
        std::cout.write(reinterpret_cast<const char*>(frame.data()), frame.size());
      }
    }
  }
  return std::cin.get() == EOF && std::cout.good() ? 0 : 5;
}
