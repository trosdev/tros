#include "firmware.h"
#include <cstdlib>

int main() {
  using hardware::ParseFirmware;
  std::vector<uint8_t> table(8);
  auto append = [&](std::initializer_list<uint8_t> row) {
    table.insert(table.end(),row);
    table[4]=static_cast<uint8_t>(table.size()-8);
  };
  append({39,16,0,0,0,0,0,1,3,3,2,0,0xee,2,0x82,0x11,
    'P','S','U',0,'7','5','0',0,'S','e','c','r','e','t',0,0});
  append({9,17,0,0,1,0,0,4,0,0,0,0,0,0,0,5,8,'M','.','2',0,0});
  append({17,17,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,'A','1',0,0});
  auto parse=[&](){return ParseFirmware(table.data(),table.size());};
  auto f=parse();
  if (f.supplies.size()!=1 || f.supplies[0][L"Watts"]!=L"750" ||
      f.supplies[0][L"Manufacturer"]!=L"PSU" || f.supplies[0][L"Model"]!=L"750" ||
      f.pci_slots[0x508]!=L"M.2" || f.empty_memory.size()!=1 ||
      f.empty_memory[0][L"Slot"]!=L"A1") return EXIT_FAILURE;
  for (const auto& pair:f.supplies[0]) if (pair.second==L"Secret") return EXIT_FAILURE;
  for (size_t size=0; size<table.size();++size) {
    if (!ParseFirmware(table.data(),size).supplies.empty()) return EXIT_FAILURE;
    table[4]=static_cast<uint8_t>(size>=8 ? size-8 : 0);
    ParseFirmware(table.data(),size);
    table[4]=static_cast<uint8_t>(table.size()-8);
  }
  table[20]=0; table[21]=128;
  if (parse().supplies[0].count(L"Watts")) return EXIT_FAILURE;
  table[22]=0;
  if (!parse().supplies.empty()) return EXIT_FAILURE;
  table[9]=0;
  if (!parse().slots.empty()) return EXIT_FAILURE;
  return EXIT_SUCCESS;
}
