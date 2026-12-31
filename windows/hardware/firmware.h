#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace hardware {
using Fields = std::map<std::wstring, std::wstring>;
struct Firmware {
  unsigned chassis = 0;
  std::vector<Fields> supplies, slots, empty_memory;
  std::map<unsigned, std::wstring> pci_slots;
};

// RawSMBIOSData contains sensitive fields such as the system UUID. Only
// explicitly selected offsets leave this parser. Never dump a complete table.
inline Firmware ParseFirmware(const uint8_t* bytes, size_t size) {
  Firmware data;
  if (!bytes || size < 8) return data;
  auto word = [&](size_t i) -> unsigned {
    return bytes[i] + (static_cast<unsigned>(bytes[i+1]) << 8);
  };
  const size_t length = word(4) | (word(6) << 16);
  if (length > size - 8) return data;
  const size_t end = 8 + length;
  for (size_t pos = 8; pos + 4 <= end; ) {
    const unsigned type = bytes[pos], n = bytes[pos+1];
    if (type == 127 || n < 4 || pos + n > end) break;
    size_t tail = pos+n;
    while (tail+1 < end && (bytes[tail] || bytes[tail+1])) ++tail;
    if (tail+1 >= end) break;
    auto str = [&](unsigned offset) {
      std::wstring result;
      unsigned index = bytes[pos+offset];
      for (size_t i = pos+n; i < tail && index; ++i) {
        if (bytes[i] == 0) {
          if (--index == 0) break;
        } else if (index == 1 && result.size() < 128) {
          result.push_back(static_cast<wchar_t>(bytes[i]));
        }
      }
      return result;
    };
    if (type == 39 && n >= 16) {
      const auto flags = word(pos+14);
      const auto watts = word(pos+12);
      if (flags & 2) { // Present, not just an empty power bay.
        Fields f{{L"Manufacturer",str(7)}, {L"Model",str(10)}, {L"Revision",str(11)}};
        if (watts > 0 && watts < 0x8000) f[L"Watts"] = std::to_wstring(watts);
        const auto kind = (flags >> 10) & 15, status = (flags >> 7) & 7;
        if (kind >= 3 && kind <= 8) f[L"PowerType"] = std::to_wstring(kind);
        if (status >= 3 && status <= 5) f[L"PowerStatus"] = std::to_wstring(status);
        data.supplies.push_back(f);
      }
    } else if (type == 3 && n >= 6) {
      data.chassis = bytes[pos+5] & 127;
    } else if (type == 9 && n >= 8) {
      const auto name = str(4);
      if (!name.empty()) {
        const auto usage = bytes[pos+7];
        data.slots.push_back({{L"Slot",name},{L"Usage",std::to_wstring(usage)}});
        // Only a used slot on segment zero with a fully specified bus/device/function.
        if (n >= 17 && usage == 4 && word(pos+13) == 0 &&
            bytes[pos+15] != 255 && bytes[pos+16] != 255) {
          unsigned key = (bytes[pos+15]<<8) | bytes[pos+16];
          if (!data.pci_slots.emplace(key,name).second) data.pci_slots[key].clear();
        }
      }
    } else if (type == 17 && n >= 17 && word(pos+12) == 0) {
      const auto name = str(16);
      if (!name.empty()) data.empty_memory.push_back({{L"Slot",name}});
    }
    pos = tail+2;
  }
  return data;
}
}  // namespace hardware
