// Match benches/frames.rs. Use separate storage with Cisco's public Context API.
#include <sframe/sframe.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <vector>

int main() {
  using namespace sframe;
  using Clock = std::chrono::steady_clock;
  using Ns = std::chrono::nanoseconds;
  for (int suite : {4, 5}) {
    int index = 0;
    for (size_t len : {80, 1200, 16384, 131072}) {
      std::vector<uint8_t> input(len, 0xab), encrypted(len + Context::max_overhead), output(len);
      const std::vector<uint8_t> key(32, 1 + index++ + suite * 10), meta(16, 0x45);
      Context send{CipherSuite(suite)}, receive{CipherSuite(suite)};
      send.add_key(291, KeyUsage::protect, key).unwrap();
      receive.add_key(291, KeyUsage::unprotect, key).unwrap();
      std::array<int64_t, 5000> seal{}, open{};
      for (int i = -500; i < 5000; ++i) {
        auto a = Clock::now();
        auto wire = send.protect(291, encrypted, input, meta).unwrap();
        auto b = Clock::now();
        auto plain = receive.unprotect(output, wire, meta).unwrap();
        auto c = Clock::now();
        if (plain.size() != len) return 1;
        if (i >= 0) {
          seal[i] = std::chrono::duration_cast<Ns>(b-a).count();
          open[i] = std::chrono::duration_cast<Ns>(c-b).count();
        }
      }
      if (output != input) return 2;
      std::cout << "cisco," << suite << "," << len;
      for (auto* times : {&seal, &open}) {
        std::sort(times->begin(), times->end());
        for (auto pos : {2499, 4749, 4949}) std::cout << "," << (*times)[pos];
      }
      std::cout << "\n";
    }
  }
}
