// Invoked with one fixed source name. Runs in the desktop user's context,
// never as the service. stdout is a private pipe, not an inventory file.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cfgmgr32.h>
#include <dxgi.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <mmdeviceapi.h>
#include <functiondiscoverykeys_devpkey.h>
#include <wbemidl.h>
#include <winioctl.h>
#include <wrl/client.h>
#include <algorithm>
#include <cwctype>
#include <set>
#include "firmware.h"

using Microsoft::WRL::ComPtr;
using hardware::Fields;
using hardware::Firmware;
using std::wstring;
using std::to_wstring;
using Rows = std::vector<Fields>;

namespace {
void Emit(const wchar_t* type, const Fields& fields) {
  wstring line(type);
  for (const auto& [key, value] : fields) {
    // Underscore columns are internal join keys, never part of the protocol.
    if (key.empty() || key[0] == L'_' || value.empty() || value.size() > 256) continue;
    line += L"\t" + key + L"=";
    for (auto c : value) line += c < 32 ? L' ' : c;
  }
  if (line.find(L'\t') == wstring::npos) return;
  line += L"\n";
  const auto count = static_cast<int>(line.size());
  int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, line.data(), count, nullptr, 0, nullptr, nullptr);
  if (size <= 0) return;
  std::string bytes(size, 0);
  WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, line.data(), count, bytes.data(), size, nullptr, nullptr);
  DWORD written = 0;
  WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), static_cast<DWORD>(size), &written, nullptr);
}

Firmware ReadFirmware() {
  constexpr DWORD provider = 0x52534D42; // RSMB
  DWORD size = GetSystemFirmwareTable(provider, 0, nullptr, 0);
  if (!size || size > (16u<<20)) return {};
  std::vector<uint8_t> bytes(size);
  if (GetSystemFirmwareTable(provider, 0, bytes.data(), size) != size) return {};
  return hardware::ParseFirmware(bytes.data(), bytes.size());
}

struct Bstr {
  BSTR value;
  explicit Bstr(const wchar_t* s) : value(SysAllocString(s)) {}
  ~Bstr() { SysFreeString(value); }
  Bstr(const Bstr&) = delete;
  Bstr& operator=(const Bstr&) = delete;
};

class Wmi {
  ComPtr<IWbemServices> svc;
 public:
  explicit Wmi(const wchar_t* scope = L"ROOT\\CIMV2") {
    ComPtr<IWbemLocator> locator;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&locator)))) return;
    if (FAILED(locator->ConnectServer(Bstr(scope).value, nullptr, nullptr, nullptr,
        WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &svc))) return;
    if (FAILED(CoSetProxyBlanket(svc.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
        nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE))) svc.Reset();
  }

  Rows Query(const wchar_t* table, std::initializer_list<wstring> columns) {
    Rows rows;
    if (!svc) return rows;
    wstring sql = L"SELECT ";
    for (const auto& col : columns) {
      sql += col.substr(col[0] == L'_' ? 1 : 0) + L",";
    }
    sql.pop_back();
    sql += wstring(L" FROM ") + table;
    ComPtr<IEnumWbemClassObject> items;
    if (FAILED(svc->ExecQuery(Bstr(L"WQL").value, Bstr(sql.c_str()).value,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &items))) return rows;
    for (int i = 0; i < 128; ++i) {
      ComPtr<IWbemClassObject> item;
      ULONG count = 0;
      if (FAILED(items->Next(1250, 1, &item, &count)) || count != 1 || !item) break;
      Fields f;
      for (const auto& col : columns) {
        VARIANT v{};
        if (SUCCEEDED(item->Get(col.c_str()+(col[0] == L'_'), 0, &v, nullptr, nullptr))) {
          if (v.vt == VT_BOOL) {
            f[col] = v.boolVal != VARIANT_FALSE ? L"1" : L"0";
          } else if (v.vt != VT_NULL && v.vt != VT_EMPTY && !(v.vt & VT_ARRAY) &&
                     SUCCEEDED(VariantChangeType(&v, &v, 0, VT_BSTR)) && v.bstrVal) {
            f[col] = v.bstrVal;
          }
        }
        VariantClear(&v);
      }
      if (!f.empty()) rows.push_back(std::move(f));
    }
    return rows;
  }
  void EmitRows(const wchar_t* type, const wchar_t* table, std::initializer_list<wstring> columns) {
    for (const auto& row : Query(table, columns)) Emit(type, row);
  }
};

bool Property(DEVINST id, ULONG key, DWORD* value) {
  ULONG size = sizeof(DWORD), type = 0;
  return CM_Get_DevNode_Registry_PropertyW(id, key, &type, value, &size, 0) == CR_SUCCESS &&
         size == sizeof(DWORD) && type == REG_DWORD;
}

// Resolve a PCI endpoint or its nearest PCI ancestor in the PnP tree. Do not
// label a SATA/USB controller's PCI slot as a drive connector.
void Locate(Fields& row, const Firmware& fw, bool ancestors = false) {
  auto pnp = row[L"_PNPDeviceID"];
  DEVINST node;
  if (pnp.empty() || CM_Locate_DevNodeW(&node, pnp.data(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS) return;
  bool pci = false;
  for (int i = 0; i < (ancestors ? 8 : 1); ++i) {
    wchar_t id[MAX_DEVICE_ID_LEN]{};
    if (CM_Get_Device_IDW(node, id, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS) return;
    if (_wcsnicmp(id,L"USB\\",4) == 0) return;
    if (_wcsnicmp(id,L"PCI\\",4) == 0) {
      DWORD bus = 0, address = 0;
      if (!Property(node, CM_DRP_BUSNUMBER, &bus) || !Property(node, CM_DRP_ADDRESS, &address) ||
          bus > 255 || (address >> 16) > 31 || LOWORD(address) > 7) return;
      unsigned key = (bus<<8) | ((address>>16)<<3) | LOWORD(address);
      if (!pci) {
        wchar_t label[32]{};
        swprintf_s(label,L"%02X:%02X.%X",static_cast<unsigned>(bus),key>>3 & 31,key & 7);
        row[L"PCI"] = label;
        pci = true;
      }
      const auto slot = fw.pci_slots.find(key);
      if (slot != fw.pci_slots.end() && !slot->second.empty()) {
        row[L"Slot"] = slot->second;
        return;
      }
    }
    DEVINST parent;
    if (CM_Get_Parent(&parent, node, 0) != CR_SUCCESS) return;
    node = parent;
  }
}

void Topology() {
  DWORD size = 0;
  GetLogicalProcessorInformationEx(RelationAll, nullptr, &size);
  if (!size || size > (8u<<20)) return;
  std::vector<BYTE> data(size);
  if (!GetLogicalProcessorInformationEx(RelationAll,
      reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(data.data()), &size)) return;
  std::map<BYTE,unsigned> classes;
  uint64_t caches[4]{};
  for (DWORD i=0; i<size;) {
    auto item = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(data.data()+i);
    if (item->Size == 0 || item->Size > size-i) return;
    if (item->Relationship == RelationProcessorCore) ++classes[item->Processor.EfficiencyClass];
    if (item->Relationship == RelationCache && item->Cache.Level < 4)
      caches[item->Cache.Level] += item->Cache.CacheSize;
    i += item->Size;
  }
  Fields f;
  if (classes.size() == 2) {
    f[L"Fast"] = to_wstring(classes.rbegin()->second);
    f[L"Efficient"] = to_wstring(classes.begin()->second);
  }
  for (unsigned i=1;i<=3;++i) if (caches[i]) f[L"L"+to_wstring(i)] = to_wstring(caches[i]);
  Emit(L"topology", f);
}

void Graphics() {
  ComPtr<IDXGIFactory1> factory;
  if (SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
    for (UINT i=0; i<64; ++i) {
      ComPtr<IDXGIAdapter1> adapter;
      if (FAILED(factory->EnumAdapters1(i,&adapter))) break;
      DXGI_ADAPTER_DESC1 d{};
      if (FAILED(adapter->GetDesc1(&d))) continue;
      wchar_t id[64]{};
      swprintf_s(id,L"PCI\\VEN_%04X&DEV_%04X&SUBSYS_%08X",d.VendorId,d.DeviceId,d.SubSysId);
      Fields row{{L"Name",d.Description}, {L"Video",to_wstring(d.DedicatedVideoMemory)},
                 {L"Shared",to_wstring(d.SharedSystemMemory)}, {L"Product",id+4},
                 {L"Software",(d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) ? L"1": L"0"}};
      Emit(L"dxgi",row);
    }
  }
}

void Displays() {
  UINT32 np=0,nm=0;
  if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS,&np,&nm) != ERROR_SUCCESS ||
      !np || np>128 || nm>512) return;
  std::vector<DISPLAYCONFIG_PATH_INFO> paths(np);
  std::vector<DISPLAYCONFIG_MODE_INFO> modes(nm);
  if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS,&np,paths.data(),&nm,modes.data(),nullptr)!=ERROR_SUCCESS) return;
  for (UINT32 i=0;i<np;++i) {
    const auto& t=paths[i].targetInfo;
    DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
    target.header.type=DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
    target.header.size=sizeof(target);
    target.header.adapterId=t.adapterId;
    target.header.id=t.id;
    Fields row;
    if (DisplayConfigGetDeviceInfo(&target.header)==ERROR_SUCCESS) row[L"Name"]=target.monitorFriendlyDeviceName;
    auto mode=paths[i].sourceInfo.modeInfoIdx;
    if (mode<nm && modes[mode].infoType==DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE) {
      const auto& m=modes[mode].sourceMode;
      row[L"Width"]=to_wstring(m.width);
      row[L"Height"]=to_wstring(m.height);
    }
    if (t.refreshRate.Denominator)
      row[L"Hz"]=to_wstring((t.refreshRate.Numerator + t.refreshRate.Denominator/2)/t.refreshRate.Denominator);
    Emit(L"display",row);
  }
}

void Audio() {
  ComPtr<IMMDeviceEnumerator> devices;
  if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_INPROC_SERVER,
      IID_PPV_ARGS(&devices)))) return;
  for (auto flow : {eRender,eCapture}) {
    ComPtr<IMMDevice> device;
    ComPtr<IPropertyStore> props;
    if (FAILED(devices->GetDefaultAudioEndpoint(flow,eMultimedia,&device)) ||
        FAILED(device->OpenPropertyStore(STGM_READ,&props))) continue;
    PROPVARIANT value{};
    if (SUCCEEDED(props->GetValue(PKEY_Device_FriendlyName,&value)) &&
        value.vt==VT_LPWSTR && value.pwszVal)
      Emit(L"audio",{{flow==eRender?L"Playback":L"Recording",value.pwszVal}});
    PropVariantClear(&value);
  }
}

void Volumes() {
  const auto drives = GetLogicalDrives();
  for (int i=0;i<26;++i) {
    if (!(drives & (1u<<i))) continue;
    wchar_t root[]=L"A:\\", volume[]=L"\\\\.\\A:";
    root[0]=volume[4]=static_cast<wchar_t>(L'A'+i);
    auto type=GetDriveTypeW(root);
    if (type!=DRIVE_FIXED && type!=DRIVE_REMOVABLE) continue;
    HANDLE h=CreateFileW(volume,0,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,0,nullptr);
    if (h==INVALID_HANDLE_VALUE) continue;
    VOLUME_DISK_EXTENTS ext{};
    DWORD returned=0;
    BOOL ok=DeviceIoControl(h,IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,nullptr,0,&ext,sizeof(ext),&returned,nullptr);
    CloseHandle(h);
    if (!ok || ext.NumberOfDiskExtents!=1) continue;
    ULARGE_INTEGER total{},free{};
    if (GetDiskFreeSpaceExW(root,nullptr,&total,&free))
      Emit(L"volume",{{L"Number",to_wstring(ext.Extents[0].DiskNumber)},
           {L"Drive",wstring(root,2)},{L"Size",to_wstring(total.QuadPart)},{L"Free",to_wstring(free.QuadPart)}});
  }
}

void Storage() {
  Wmi w(L"ROOT\\Microsoft\\Windows\\Storage");
  auto disks = w.Query(L"MSFT_PhysicalDisk", {L"DeviceId",L"_UniqueId",L"Model",L"FriendlyName",
      L"Manufacturer",L"FirmwareVersion",L"BusType",L"Size",L"MediaType",L"HealthStatus",L"PhysicalLocation"});
  // DeviceId is NOT the Windows disk number on every storage provider.
  auto logical = w.Query(L"MSFT_Disk", {L"Number",L"_UniqueId"});
  std::map<wstring,unsigned> seen;
  for (auto& d:disks) ++seen[d[L"_UniqueId"]];
  for (auto& d:logical) ++seen[d[L"_UniqueId"]];
  for (auto& d:disks) {
    const auto& id=d[L"_UniqueId"];
    if (!id.empty() && seen[id]==2) {
      for (auto& drive:logical) if (drive[L"_UniqueId"]==id) d[L"Number"]=drive[L"Number"];
    }
    // PhysicalLocation may include a host name. Keep only a plain port designation.
    auto location=d[L"PhysicalLocation"];
    d.erase(L"PhysicalLocation");
    if (location.size() <= 16 && (location.rfind(L"SATA",0)==0 || location.rfind(L"M.2",0)==0) &&
        location.find_first_not_of(L"SATM. 0123456789_-")==wstring::npos) d[L"Slot"]=location;
    Emit(L"disk",d);
  }
}

void Network() {
  PMIB_IF_TABLE2 table=nullptr;
  if (GetIfTable2(&table)==NO_ERROR) {
    for (ULONG i=0;i<table->NumEntries;++i) {
      const auto& r=table->Table[i];
      if (!r.InterfaceAndOperStatusFlags.HardwareInterface || r.Type==IF_TYPE_SOFTWARE_LOOPBACK) continue;
      Fields f{{L"Name",r.Description},{L"Index",to_wstring(r.InterfaceIndex)},
        {L"Kind",to_wstring(r.Type)},{L"MTU",to_wstring(r.Mtu)}};
      if (r.OperStatus==IfOperStatusUp) {
        if (r.ReceiveLinkSpeed!=~0ULL) f[L"Rx"]=to_wstring(r.ReceiveLinkSpeed);
        if (r.TransmitLinkSpeed!=~0ULL) f[L"Tx"]=to_wstring(r.TransmitLinkSpeed);
      }
      Emit(L"adapter",f);
    }
    FreeMibTable(table);
  }
  auto fw=ReadFirmware();
  Wmi w;
  auto adapters=w.Query(L"Win32_NetworkAdapter",{L"InterfaceIndex",L"_PNPDeviceID"});
  auto drivers=w.Query(L"Win32_PnPSignedDriver WHERE DeviceClass='NET'",{L"_DeviceID",L"DriverVersion"});
  for (auto& a:adapters) {
    if(a[L"_PNPDeviceID"].empty()) continue;
    for (auto& d:drivers) if (_wcsicmp(a[L"_PNPDeviceID"].c_str(),d[L"_DeviceID"].c_str())==0)
      a[L"DriverVersion"]=d[L"DriverVersion"];
    Locate(a,fw);
    Emit(L"nic",a);
  }
}

void Collect(const wstring& source) {
  if (source==L"base") {
    Topology();
    SYSTEM_POWER_STATUS p{};
    if (GetSystemPowerStatus(&p) && p.BatteryFlag!=255 && !(p.BatteryFlag & 128)) {
      Fields f;
      if (p.BatteryLifePercent<=100) f[L"Charge"]=to_wstring(p.BatteryLifePercent);
      if (p.ACLineStatus<=1) f[L"AC"]=to_wstring(p.ACLineStatus);
      Emit(L"battery",f);
    }
    auto fw=ReadFirmware();
    if (fw.chassis) Emit(L"chassis",{{L"Type",to_wstring(fw.chassis)}});
    for(const auto& f:fw.supplies) Emit(L"psu",f);
    for(const auto& f:fw.slots) Emit(L"slot",f);
    for(const auto& f:fw.empty_memory) Emit(L"empty",f);
    Displays();
  } else if (source==L"graphics") {
    Graphics();
    auto fw=ReadFirmware();
    for (auto& d:Wmi().Query(L"Win32_VideoController",{L"Name",L"AdapterCompatibility",
         L"DriverVersion",L"DriverDate",L"_PNPDeviceID"})) {
      Locate(d,fw,true);
      auto id=d[L"_PNPDeviceID"];
      if (id.rfind(L"PCI\\VEN_",0)==0 && id.size()>=37) d[L"Product"]=id.substr(4,33);
      Emit(L"video",d);
    }
  } else if (source==L"cpu") {
    Wmi().EmitRows(L"cpu",L"Win32_Processor",{L"Name",L"Manufacturer",L"Architecture",L"NumberOfCores",
        L"NumberOfLogicalProcessors",L"MaxClockSpeed",L"SocketDesignation",L"VirtualizationFirmwareEnabled",L"VMMonitorModeExtensions"});
  } else if (source==L"memory") {
    Wmi w;
    w.EmitRows(L"ram",L"Win32_PhysicalMemory",{L"DeviceLocator",L"BankLabel",L"Manufacturer",L"PartNumber",
      L"Capacity",L"SMBIOSMemoryType",L"Speed",L"ConfiguredClockSpeed",L"FormFactor",L"ConfiguredVoltage",L"DataWidth",L"TotalWidth"});
    w.EmitRows(L"array",L"Win32_PhysicalMemoryArray WHERE Use=3",{L"MemoryDevices",L"MemoryErrorCorrection"});
  } else if (source==L"system") {
    Wmi w;
    w.EmitRows(L"os",L"Win32_OperatingSystem",{L"Caption",L"Version",L"BuildNumber",L"OSArchitecture"});
    w.EmitRows(L"board",L"Win32_BaseBoard",{L"Manufacturer",L"Product",L"Version"});
    w.EmitRows(L"bios",L"Win32_BIOS",{L"Manufacturer",L"SMBIOSBIOSVersion",L"ReleaseDate"});
    w.EmitRows(L"computer",L"Win32_ComputerSystem",{L"Manufacturer",L"Model",L"PCSystemType",L"HypervisorPresent"});
    w.EmitRows(L"case",L"Win32_SystemEnclosure",{L"Manufacturer",L"Model",L"Version"});
    w.EmitRows(L"systemSlot",L"Win32_SystemSlot",{L"SlotDesignation",L"CurrentUsage"});
  } else if (source==L"battery") {
    Wmi w(L"ROOT\\WMI");
    w.EmitRows(L"rated",L"BatteryStaticData",{L"DesignedCapacity"});
    w.EmitRows(L"full",L"BatteryFullChargedCapacity",{L"FullChargedCapacity"});
  } else if (source==L"volumes") {
    Volumes();
    auto fw=ReadFirmware();
    for(auto& d:Wmi().Query(L"Win32_DiskDrive",{L"Index",L"Model",L"Size",L"InterfaceType",L"FirmwareRevision",L"_PNPDeviceID"})) {
      Locate(d,fw,true);
      Emit(L"drive",d);
    }
  } else if (source==L"storage") {
    Storage();
  } else if (source==L"smart") {
    Wmi(L"ROOT\\Microsoft\\Windows\\Storage").EmitRows(L"health",L"MSFT_StorageReliabilityCounter",
      {L"DeviceId",L"Temperature",L"Wear",L"PowerOnHours"});
  } else if (source==L"audio") {
    Audio();
  } else if (source==L"network") {
    Network();
  }
}
} // namespace

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR command,int) {
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  if (GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) != FILE_TYPE_PIPE) return 1;
  if (FAILED(CoInitializeEx(nullptr,COINIT_MULTITHREADED))) return 2;
  Collect(command);
  CoUninitialize();
  return 0;
}
