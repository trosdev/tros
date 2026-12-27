//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Pure-Go Win32 Windows Filtering Platform (WFP) bindings against fwpuclnt.dll
// and iphlpapi.dll (CGO_ENABLED=0, windows/amd64). All struct layouts, padding,
// GUIDs, and enum constants match Microsoft Windows SDK fwptypes.h / fwpmtypes.h /
// fwpmu.h / netioapi.h.

var (
	fwpuclntDLL = windows.NewLazySystemDLL("fwpuclnt.dll")
	iphlpapiDLL = windows.NewLazySystemDLL("iphlpapi.dll")

	procFwpmEngineOpen0              = fwpuclntDLL.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0             = fwpuclntDLL.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0        = fwpuclntDLL.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0       = fwpuclntDLL.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0        = fwpuclntDLL.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0             = fwpuclntDLL.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0     = fwpuclntDLL.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0             = fwpuclntDLL.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0     = fwpuclntDLL.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0               = fwpuclntDLL.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0        = fwpuclntDLL.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnumHandle0  = fwpuclntDLL.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = fwpuclntDLL.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = fwpuclntDLL.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0    = fwpuclntDLL.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0              = fwpuclntDLL.NewProc("FwpmFreeMemory0")

	procConvertInterfaceAliasToLuid = iphlpapiDLL.NewProc("ConvertInterfaceAliasToLuid")
)

const (
	rpcCAuthnWinNT   uint32 = 10
	rpcCAuthnDefault uint32 = 0xFFFFFFFF

	// FWPM_SESSION_FLAG_*
	fwpmSessionFlagDynamic uint32 = 0x00000001

	// FWPM_FILTER_FLAG_*
	fwpmFilterFlagNone             uint32 = 0x00000000
	fwpmFilterFlagPersistent       uint32 = 0x00000001
	fwpmFilterFlagBoottime         uint32 = 0x00000002
	fwpmFilterFlagClearActionRight uint32 = 0x00000008

	// FWP_ACTION_TYPE
	fwpActionBlock  uint32 = 0x00001001
	fwpActionPermit uint32 = 0x00001002

	// FWP_DATA_TYPE (fwptypes.h)
	fwpEmpty        uint32 = 0
	fwpUint8        uint32 = 1
	fwpUint16       uint32 = 2
	fwpUint32       uint32 = 3
	fwpUint64       uint32 = 4
	fwpByteBlobType uint32 = 12
	fwpV4AddrMask   uint32 = 0x100
	fwpV6AddrMask   uint32 = 0x101

	// FWP_MATCH_TYPE (fwptypes.h)
	fwpMatchEqual       uint32 = 0
	fwpMatchFlagsAllSet uint32 = 6

	// FWP_CONDITION_FLAG_*
	fwpConditionFlagIsLoopback uint32 = 0x00000001

	// FWP_FILTER_ENUM_TYPE & flags (fwpmtypes.h)
	fwpFilterEnumFullyContained      uint32 = 0
	fwpFilterEnumFlagIncludeBoottime uint32 = 0x00000008
	fwpFilterEnumFlagIncludeDisabled uint32 = 0x00000010
	fwpActionMaskAll                 uint32 = 0xFFFFFFFF

	// IP protocols
	ipProtoTCP uint8 = 6
	ipProtoUDP uint8 = 17

	// Standard WFP HRESULT/DWORD error codes (winerror.h)
	fwpEFilterNotFound   uint32 = 0x80320003
	fwpEProviderNotFound uint32 = 0x80320005
	fwpESubLayerNotFound uint32 = 0x80320007
	fwpEAlreadyExists    uint32 = 0x80320009
	fwpEInUse            uint32 = 0x8032000A

	// Dedicated tros sublayer weight: maximum uint16 so our Kill Switch
	// sublayer is arbitrated before Windows Defender Firewall sublayers.
	trosWfpSubLayerWeight uint16 = 0xFFFF
)

// Fixed WFP GUIDs (Windows SDK fwpmu.h + tros dedicated provider/sublayer GUIDs).
var (
	// Dedicated tros WFP Provider & SubLayer GUIDs (fixed across restarts for reliable orphan cleanup).
	trosWfpProviderKey = windows.GUID{
		Data1: 0x9d4a7e2b,
		Data2: 0x6c15,
		Data3: 0x4f81,
		Data4: [8]byte{0xa3, 0xe0, 0x5b, 0x2c, 0x8d, 0x19, 0xf4, 0x01},
	}
	trosWfpSubLayerKey = windows.GUID{
		Data1: 0x9d4a7e2b,
		Data2: 0x6c15,
		Data3: 0x4f81,
		Data4: [8]byte{0xa3, 0xe0, 0x5b, 0x2c, 0x8d, 0x19, 0xf4, 0x02},
	}

	// Filtering Layers (fwpmu.h)
	fwpmLayerAleAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	fwpmLayerAleAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	fwpmLayerAleAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7,
		Data2: 0xf4b5,
		Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	fwpmLayerAleAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97,
		Data2: 0x9f04,
		Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}

	// Filtering Conditions (fwpmu.h)
	fwpmConditionIpRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	fwpmConditionIpLocalAddress = windows.GUID{
		Data1: 0xd9ee00de,
		Data2: 0xc1ef,
		Data3: 0x4617,
		Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57},
	}
	fwpmConditionIpRemotePort = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	fwpmConditionIpLocalPort = windows.GUID{
		Data1: 0x0c1ba1af,
		Data2: 0x5765,
		Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	fwpmConditionIpProtocol = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	fwpmConditionIpLocalInterface = windows.GUID{
		Data1: 0x4cd62a49,
		Data2: 0x59c3,
		Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	fwpmConditionAleAppId = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	fwpmConditionFlags = windows.GUID{
		Data1: 0x632ce23b,
		Data2: 0x5167,
		Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}

	// All ALE layers scanned during orphan/boot-time filter recovery sweeps.
	trosWfpRecoveryLayers = []windows.GUID{
		fwpmLayerAleAuthConnectV4,
		fwpmLayerAleAuthConnectV6,
		fwpmLayerAleAuthRecvAcceptV4,
		fwpmLayerAleAuthRecvAcceptV6,
	}
)

// ---- Exact Win32 amd64 WFP C structure definitions ----

type fwpByteBlob struct {
	Size uint32
	_    [4]byte
	Data *byte
}

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpValue0 struct {
	Type  uint32
	_     [4]byte
	Value uintptr
}

type fwpConditionValue0 struct {
	Type  uint32
	_     [4]byte
	Value uintptr
}

type fwpV4AddrAndMask struct {
	Addr uint32 // Host byte order (big-endian numeric value of IPv4)
	Mask uint32 // Host byte order
}

type fwpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	_              [4]byte
	ConditionValue fwpConditionValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	_                    [4]byte
	Sid                  uintptr
	Username             *uint16
	KernelMode           uint32
	_                    [4]byte
}

type fwpmProvider0 struct {
	ProviderKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	_            [4]byte
	ProviderData fwpByteBlob
	ServiceName  *uint16
}

type fwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	_            [4]byte
	ProviderKey  *windows.GUID
	ProviderData fwpByteBlob
	Weight       uint16
	_            [6]byte
}

// FWPM_FILTER0 (200 bytes on windows/amd64).
// Note: action ends at offset 148 (20 bytes, align 4); the following C union
// { UINT64 rawContext; GUID providerContextKey; } has alignment 8, requiring
// 4 bytes of explicit padding before ProviderContextKey.
type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	_                   [4]byte
	ProviderKey         *windows.GUID
	ProviderData        fwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	_                   [4]byte
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	_                   [4]byte
	ProviderContextKey  windows.GUID
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     fwpValue0
}

type fwpmFilterEnumTemplate0 struct {
	ProviderKey             *windows.GUID
	LayerKey                windows.GUID
	EnumType                uint32
	Flags                   uint32
	ProviderContextTemplate uintptr
	NumFilterConditions     uint32
	_                       [4]byte
	FilterCondition         *fwpmFilterCondition0
	ActionMask              uint32
	_                       [4]byte
	CalloutKey              *windows.GUID
}

// ---- High-level testable WFP filter specifications & backend abstraction ----

type wfpHandle uintptr

type wfpConditionKind int

const (
	wfpCondFlagsAllSet wfpConditionKind = iota
	wfpCondRemoteV4
	wfpCondRemoteV6
	wfpCondLocalInterfaceLuid
	wfpCondAppPath
	wfpCondProtocol
	wfpCondLocalPort
	wfpCondRemotePort
)

type wfpConditionSpec struct {
	Kind      wfpConditionKind
	FlagsMask uint32
	V4        fwpV4AddrAndMask
	V6        fwpV6AddrAndMask
	Luid      uint64
	AppPath   string
	Proto     uint8
	Port      uint16
}

type wfpFilterSpec struct {
	Name        string
	Description string
	Layer       windows.GUID
	SubLayer    windows.GUID
	Provider    windows.GUID
	Weight      uint8 // FWP_UINT8 range 0..15 (higher evaluated first within sublayer)
	Action      uint32
	Flags       uint32
	Conditions  []wfpConditionSpec
}

type wfpBackend interface {
	IsRealWin32() bool
	OpenSession(dynamic bool) (wfpHandle, error)
	CloseSession(h wfpHandle) error
	BeginTx(h wfpHandle) error
	CommitTx(h wfpHandle) error
	AbortTx(h wfpHandle) error
	AddProvider(h wfpHandle, key windows.GUID, name, desc string) error
	DeleteProvider(h wfpHandle, key windows.GUID) error
	AddSubLayer(h wfpHandle, key, providerKey windows.GUID, name, desc string, weight uint16) error
	DeleteSubLayer(h wfpHandle, key windows.GUID) error
	AddFilter(h wfpHandle, spec wfpFilterSpec) (uint64, error)
	DeleteFilterByID(h wfpHandle, id uint64) error
	ListProviderFilterIDs(h wfpHandle, providerKey windows.GUID, layers []windows.GUID, includeInactive bool) ([]uint64, error)
	ResolveInterfaceLuid(alias string) (uint64, error)
}

// ---- Win32 fwpuclnt.dll / iphlpapi.dll implementation ----

type win32WfpBackend struct{}

func (win32WfpBackend) IsRealWin32() bool { return true }

type wfpError struct {
	Op   string
	Code uint32
}

func (e *wfpError) Error() string {
	switch e.Code {
	case uint32(windows.ERROR_ACCESS_DENIED):
		return fmt.Sprintf("%s: access denied (requires elevated TrosVpnService / SYSTEM)", e.Op)
	case fwpEFilterNotFound:
		return fmt.Sprintf("%s: FWP_E_FILTER_NOT_FOUND (0x%08x)", e.Op, e.Code)
	case fwpEProviderNotFound:
		return fmt.Sprintf("%s: FWP_E_PROVIDER_NOT_FOUND (0x%08x)", e.Op, e.Code)
	case fwpESubLayerNotFound:
		return fmt.Sprintf("%s: FWP_E_SUBLAYER_NOT_FOUND (0x%08x)", e.Op, e.Code)
	case fwpEAlreadyExists:
		return fmt.Sprintf("%s: FWP_E_ALREADY_EXISTS (0x%08x)", e.Op, e.Code)
	case fwpEInUse:
		return fmt.Sprintf("%s: FWP_E_IN_USE (0x%08x)", e.Op, e.Code)
	default:
		return fmt.Sprintf("%s: WFP error 0x%08x (%v)", e.Op, e.Code, windows.Errno(e.Code))
	}
}

func wfpFreeMemory(ptrAddr unsafe.Pointer) {
	if ptrAddr == nil {
		return
	}
	_, _, _ = procFwpmFreeMemory0.Call(uintptr(ptrAddr))
}

func getAppIDFromFileName(path string) (*fwpByteBlob, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(p16)),
		uintptr(unsafe.Pointer(&blob)),
	)
	if r1 != 0 {
		return nil, &wfpError{Op: "FwpmGetAppIdFromFileName0(" + path + ")", Code: uint32(r1)}
	}
	if blob == nil || blob.Size == 0 || blob.Data == nil {
		if blob != nil {
			wfpFreeMemory(unsafe.Pointer(&blob))
		}
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%s): empty AppID blob", path)
	}
	return blob, nil
}

func (win32WfpBackend) OpenSession(dynamic bool) (wfpHandle, error) {
	name, err := windows.UTF16PtrFromString("tros Kill Switch Session")
	if err != nil {
		return 0, err
	}
	desc, err := windows.UTF16PtrFromString("Dynamic Windows Filtering Platform Kill Switch managed by TrosVpnService")
	if err != nil {
		return 0, err
	}
	sess := fwpmSession0{
		DisplayData: fwpmDisplayData0{
			Name:        name,
			Description: desc,
		},
		TxnWaitTimeoutInMSec: 15000,
	}
	if dynamic {
		sess.Flags = fwpmSessionFlagDynamic
	}
	var h windows.Handle
	r1, _, _ := procFwpmEngineOpen0.Call(
		0, // local machine
		uintptr(rpcCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&h)),
	)
	runtime.KeepAlive(name)
	runtime.KeepAlive(desc)
	runtime.KeepAlive(&sess)
	if r1 != 0 {
		return 0, &wfpError{Op: "FwpmEngineOpen0", Code: uint32(r1)}
	}
	return wfpHandle(h), nil
}

func (win32WfpBackend) CloseSession(h wfpHandle) error {
	if h == 0 {
		return nil
	}
	r1, _, _ := procFwpmEngineClose0.Call(uintptr(h))
	if r1 != 0 {
		return &wfpError{Op: "FwpmEngineClose0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) BeginTx(h wfpHandle) error {
	r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(h), 0)
	if r1 != 0 {
		return &wfpError{Op: "FwpmTransactionBegin0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) CommitTx(h wfpHandle) error {
	r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(h))
	if r1 != 0 {
		return &wfpError{Op: "FwpmTransactionCommit0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) AbortTx(h wfpHandle) error {
	r1, _, _ := procFwpmTransactionAbort0.Call(uintptr(h))
	if r1 != 0 {
		return &wfpError{Op: "FwpmTransactionAbort0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) AddProvider(h wfpHandle, key windows.GUID, name, desc string) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	descPtr, err := windows.UTF16PtrFromString(desc)
	if err != nil {
		return err
	}
	svcPtr, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return err
	}
	prov := fwpmProvider0{
		ProviderKey: key,
		DisplayData: fwpmDisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags:       0, // non-persistent (auto-removed when dynamic session closes)
		ServiceName: svcPtr,
	}
	r1, _, _ := procFwpmProviderAdd0.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&prov)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(svcPtr)
	runtime.KeepAlive(&prov)
	if r1 != 0 && uint32(r1) != fwpEAlreadyExists {
		return &wfpError{Op: "FwpmProviderAdd0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) DeleteProvider(h wfpHandle, key windows.GUID) error {
	r1, _, _ := procFwpmProviderDeleteByKey0.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&key)),
	)
	runtime.KeepAlive(&key)
	if r1 != 0 && uint32(r1) != fwpEProviderNotFound {
		return &wfpError{Op: "FwpmProviderDeleteByKey0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) AddSubLayer(h wfpHandle, key, providerKey windows.GUID, name, desc string, weight uint16) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	descPtr, err := windows.UTF16PtrFromString(desc)
	if err != nil {
		return err
	}
	sl := fwpmSubLayer0{
		SubLayerKey: key,
		DisplayData: fwpmDisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags:       0, // non-persistent (auto-removed when dynamic session closes)
		ProviderKey: &providerKey,
		Weight:      weight,
	}
	r1, _, _ := procFwpmSubLayerAdd0.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&sl)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&providerKey)
	runtime.KeepAlive(&sl)
	if r1 != 0 && uint32(r1) != fwpEAlreadyExists {
		return &wfpError{Op: "FwpmSubLayerAdd0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) DeleteSubLayer(h wfpHandle, key windows.GUID) error {
	r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&key)),
	)
	runtime.KeepAlive(&key)
	if r1 != 0 && uint32(r1) != fwpESubLayerNotFound {
		return &wfpError{Op: "FwpmSubLayerDeleteByKey0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) AddFilter(h wfpHandle, spec wfpFilterSpec) (uint64, error) {
	namePtr, err := windows.UTF16PtrFromString(spec.Name)
	if err != nil {
		return 0, err
	}
	descPtr, err := windows.UTF16PtrFromString(spec.Description)
	if err != nil {
		return 0, err
	}

	// Pin all Go backing values referenced via uintptr inside FWP_CONDITION_VALUE0
	// until after FwpmFilterAdd0 completes, and free any Windows-allocated AppID blobs.
	var keepAlive []any
	var appBlobs []*fwpByteBlob
	defer func() {
		for i := range appBlobs {
			if appBlobs[i] != nil {
				wfpFreeMemory(unsafe.Pointer(&appBlobs[i]))
			}
		}
	}()

	keepAlive = append(keepAlive, namePtr, descPtr)
	conds := make([]fwpmFilterCondition0, 0, len(spec.Conditions))

	for _, c := range spec.Conditions {
		switch c.Kind {
		case wfpCondFlagsAllSet:
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionFlags,
				MatchType: fwpMatchFlagsAllSet,
				ConditionValue: fwpConditionValue0{
					Type:  fwpUint32,
					Value: uintptr(c.FlagsMask),
				},
			})

		case wfpCondRemoteV4:
			v4 := new(fwpV4AddrAndMask)
			*v4 = c.V4
			keepAlive = append(keepAlive, v4)
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpRemoteAddress,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpV4AddrMask,
					Value: uintptr(unsafe.Pointer(v4)),
				},
			})

		case wfpCondRemoteV6:
			v6 := new(fwpV6AddrAndMask)
			*v6 = c.V6
			keepAlive = append(keepAlive, v6)
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpRemoteAddress,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpV6AddrMask,
					Value: uintptr(unsafe.Pointer(v6)),
				},
			})

		case wfpCondLocalInterfaceLuid:
			// FWP_UINT64 in FWP_CONDITION_VALUE0 is a POINTER to uint64!
			luidVal := new(uint64)
			*luidVal = c.Luid
			keepAlive = append(keepAlive, luidVal)
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpLocalInterface,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpUint64,
					Value: uintptr(unsafe.Pointer(luidVal)),
				},
			})

		case wfpCondAppPath:
			blob, err := getAppIDFromFileName(c.AppPath)
			if err != nil {
				return 0, err
			}
			appBlobs = append(appBlobs, blob)
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionAleAppId,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpByteBlobType,
					Value: uintptr(unsafe.Pointer(blob)),
				},
			})

		case wfpCondProtocol:
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpProtocol,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpUint8,
					Value: uintptr(c.Proto),
				},
			})

		case wfpCondLocalPort:
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpLocalPort,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpUint16,
					Value: uintptr(c.Port),
				},
			})

		case wfpCondRemotePort:
			conds = append(conds, fwpmFilterCondition0{
				FieldKey:  fwpmConditionIpRemotePort,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpConditionValue0{
					Type:  fwpUint16,
					Value: uintptr(c.Port),
				},
			})
		}
	}

	provKey := spec.Provider
	filter := fwpmFilter0{
		DisplayData: fwpmDisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags:       spec.Flags,
		ProviderKey: &provKey,
		LayerKey:    spec.Layer,
		SubLayerKey: spec.SubLayer,
		Weight: fwpValue0{
			Type:  fwpUint8,
			Value: uintptr(spec.Weight),
		},
		Action: fwpmAction0{
			Type: spec.Action,
		},
	}
	if len(conds) > 0 {
		filter.NumFilterConditions = uint32(len(conds))
		filter.FilterCondition = &conds[0]
		keepAlive = append(keepAlive, conds)
	}
	keepAlive = append(keepAlive, &provKey, &filter)

	var filterID uint64
	r1, _, _ := procFwpmFilterAdd0.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(keepAlive)
	if r1 != 0 {
		return 0, &wfpError{Op: "FwpmFilterAdd0(" + spec.Name + ")", Code: uint32(r1)}
	}
	return filterID, nil
}

func (win32WfpBackend) DeleteFilterByID(h wfpHandle, id uint64) error {
	r1, _, _ := procFwpmFilterDeleteById0.Call(uintptr(h), uintptr(id))
	if r1 != 0 && uint32(r1) != fwpEFilterNotFound {
		return &wfpError{Op: "FwpmFilterDeleteById0", Code: uint32(r1)}
	}
	return nil
}

func (win32WfpBackend) ListProviderFilterIDs(h wfpHandle, providerKey windows.GUID, layers []windows.GUID, includeInactive bool) ([]uint64, error) {
	// Recovery must also find stale disabled filters. Health checks must
	// only count filters currently enforced by the filtering engine.
	var flags uint32
	if includeInactive {
		flags = fwpFilterEnumFlagIncludeBoottime | fwpFilterEnumFlagIncludeDisabled
	}
	var allIDs []uint64
	seen := make(map[uint64]bool)

	for _, layer := range layers {
		prov := providerKey
		tmpl := fwpmFilterEnumTemplate0{
			ProviderKey: &prov,
			LayerKey:    layer,
			EnumType:    fwpFilterEnumFullyContained,
			Flags:       flags,
			ActionMask:  fwpActionMaskAll,
		}
		var enumHandle windows.Handle
		r1, _, _ := procFwpmFilterCreateEnumHandle0.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&tmpl)),
			uintptr(unsafe.Pointer(&enumHandle)),
		)
		runtime.KeepAlive(&prov)
		runtime.KeepAlive(&tmpl)
		if r1 != 0 {
			return allIDs, &wfpError{Op: "FwpmFilterCreateEnumHandle0", Code: uint32(r1)}
		}

		const batchSize uint32 = 128
		for {
			var entries **fwpmFilter0
			var returned uint32
			r2, _, _ := procFwpmFilterEnum0.Call(
				uintptr(h),
				uintptr(enumHandle),
				uintptr(batchSize),
				uintptr(unsafe.Pointer(&entries)),
				uintptr(unsafe.Pointer(&returned)),
			)
			if r2 != 0 {
				_, _, _ = procFwpmFilterDestroyEnumHandle0.Call(uintptr(h), uintptr(enumHandle))
				return allIDs, &wfpError{Op: "FwpmFilterEnum0", Code: uint32(r2)}
			}
			if entries != nil && returned > 0 {
				ptrs := unsafe.Slice(entries, returned)
				for _, f := range ptrs {
					if f != nil && f.FilterId != 0 && !seen[f.FilterId] {
						seen[f.FilterId] = true
						allIDs = append(allIDs, f.FilterId)
					}
				}
			}
			if entries != nil {
				wfpFreeMemory(unsafe.Pointer(&entries))
			}
			if returned < batchSize {
				break
			}
		}
		_, _, _ = procFwpmFilterDestroyEnumHandle0.Call(uintptr(h), uintptr(enumHandle))
	}
	return allIDs, nil
}

func (win32WfpBackend) ResolveInterfaceLuid(alias string) (uint64, error) {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return 0, errors.New("empty interface alias")
	}
	p16, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return 0, err
	}
	var luid uint64
	r1, _, _ := procConvertInterfaceAliasToLuid.Call(
		uintptr(unsafe.Pointer(p16)),
		uintptr(unsafe.Pointer(&luid)),
	)
	runtime.KeepAlive(p16)
	if r1 != 0 {
		return 0, windows.Errno(r1)
	}
	if luid == 0 {
		return 0, fmt.Errorf("interface %q returned zero LUID", alias)
	}
	return luid, nil
}

// ---- CIDR to WFP address-and-mask conversion helpers ----

func cidrToV4AddrMask(cidr string) (fwpV4AddrAndMask, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fwpV4AddrAndMask{}, err
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return fwpV4AddrAndMask{}, fmt.Errorf("not an IPv4 CIDR: %s", cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return fwpV4AddrAndMask{}, fmt.Errorf("invalid IPv4 mask bits %d: %s", bits, cidr)
	}
	var mask uint32
	if ones > 0 {
		mask = ^uint32(0) << uint(32-ones)
	}
	addr := binary.BigEndian.Uint32(ip4) & mask
	return fwpV4AddrAndMask{Addr: addr, Mask: mask}, nil
}

func ipToV4HostMask(ip net.IP) (fwpV4AddrAndMask, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return fwpV4AddrAndMask{}, fmt.Errorf("not an IPv4 address: %v", ip)
	}
	return fwpV4AddrAndMask{
		Addr: binary.BigEndian.Uint32(ip4),
		Mask: 0xFFFFFFFF,
	}, nil
}

func cidrToV6AddrMask(cidr string) (fwpV6AddrAndMask, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fwpV6AddrAndMask{}, err
	}
	if ipNet.IP.To4() != nil {
		return fwpV6AddrAndMask{}, fmt.Errorf("not an IPv6 CIDR: %s", cidr)
	}
	ip16 := ipNet.IP.Mask(ipNet.Mask).To16()
	if ip16 == nil {
		return fwpV6AddrAndMask{}, fmt.Errorf("invalid IPv6 CIDR: %s", cidr)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 128 {
		return fwpV6AddrAndMask{}, fmt.Errorf("invalid IPv6 mask bits %d: %s", bits, cidr)
	}
	var out fwpV6AddrAndMask
	copy(out.Addr[:], ip16)
	out.PrefixLength = uint8(ones)
	return out, nil
}

func ipToV6HostMask(ip net.IP) (fwpV6AddrAndMask, error) {
	if ip == nil || ip.To4() != nil {
		return fwpV6AddrAndMask{}, fmt.Errorf("not an IPv6 address: %v", ip)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return fwpV6AddrAndMask{}, fmt.Errorf("invalid IPv6 address: %v", ip)
	}
	var out fwpV6AddrAndMask
	copy(out.Addr[:], ip16)
	out.PrefixLength = 128
	return out, nil
}
