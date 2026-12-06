//go:build windows

package tunnel

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/d0rvin/hushgate/internal/model"
)

const (
	winAFInet                   = 2
	winAFInet6                  = 23
	tcpTableOwnerPIDConnections = 4
	udpTableOwnerPID            = 1
	errInsufficientBuffer       = 122
	processQueryLimitedInfo     = 0x1000
	procLookupAsync             = false // Win32 table lookup takes ~0.15ms; sync catches short-lived curls
)

var (
	iphlpapiDLL               = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable   = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable   = iphlpapiDLL.NewProc("GetExtendedUdpTable")
	kernel32DLL               = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess           = kernel32DLL.NewProc("OpenProcess")
	procQueryFullProcessImage = kernel32DLL.NewProc("QueryFullProcessImageNameW")
	procCloseHandle           = kernel32DLL.NewProc("CloseHandle")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr [4]byte
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

type cachedProcName struct {
	name      string
	expiresAt time.Time
}

var (
	procNameMu    sync.Mutex
	procNameCache = map[uint32]cachedProcName{}
	selfPID       = uint32(os.Getpid())
)

// lookupLocalProcess resolves the executable basename (e.g. "powershell.exe", "curl.exe")
// owning a local IPv4/IPv6 TCP or UDP client socket on Windows using pure-Go Win32 APIs.
func lookupLocalProcess(proto model.Protocol, src netip.AddrPort, localListenPort uint16) string {
	ip := src.Addr().Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return ""
	}
	var pid uint32
	switch proto {
	case model.ProtoTCP:
		if ip.Is4() {
			pid = findTCP4OwnerPID(ip.As4(), src.Port(), localListenPort)
		} else {
			pid = findTCP6OwnerPID(ip.As16(), src.Port(), localListenPort)
		}
	case model.ProtoUDP:
		if ip.Is4() {
			pid = findUDP4OwnerPID(ip.As4(), src.Port())
		} else {
			pid = findUDP6OwnerPID(ip.As16(), src.Port())
		}
	}
	if pid == 0 {
		return ""
	}
	return queryProcessName(pid)
}

func ntohsDWORD(v uint32) uint16 {
	var b [2]byte
	b[0] = byte(v & 0xff)
	b[1] = byte((v >> 8) & 0xff)
	return binary.BigEndian.Uint16(b[:])
}

func fetchExtendedTable(proc *syscall.LazyProc, af uint32, tableClass uint32) []byte {
	var size uint32 = 16 * 1024
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if r1 == 0 {
			return buf[:size]
		}
		if r1 != errInsufficientBuffer || size == 0 || size > 16*1024*1024 {
			return nil
		}
		size += 4096 // headroom for sockets opened between retries
	}
	return nil
}

func findTCP4OwnerPID(srcIP [4]byte, srcPort, listenPort uint16) uint32 {
	buf := fetchExtendedTable(procGetExtendedTcpTable, winAFInet, tcpTableOwnerPIDConnections)
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	maxRows := (len(buf) - 4) / rowSize
	if count < 0 || count > maxRows {
		count = maxRows
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
		if ntohsDWORD(row.LocalPort) != srcPort || ntohsDWORD(row.RemotePort) != listenPort {
			continue
		}
		if row.LocalAddr != srcIP {
			continue
		}
		if row.OwningPID != selfPID {
			return row.OwningPID
		}
		fallbackPID = row.OwningPID
	}
	return fallbackPID
}

func findTCP6OwnerPID(srcIP [16]byte, srcPort, listenPort uint16) uint32 {
	buf := fetchExtendedTable(procGetExtendedTcpTable, winAFInet6, tcpTableOwnerPIDConnections)
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	maxRows := (len(buf) - 4) / rowSize
	if count < 0 || count > maxRows {
		count = maxRows
	}
	var fallbackPID uint32
	for i := 0; i < count; i++ {
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
		if ntohsDWORD(row.LocalPort) != srcPort || ntohsDWORD(row.RemotePort) != listenPort {
			continue
		}
		if row.LocalAddr != srcIP {
			continue
		}
		if row.OwningPID != selfPID {
			return row.OwningPID
		}
		fallbackPID = row.OwningPID
	}
	return fallbackPID
}

func findUDP4OwnerPID(srcIP [4]byte, srcPort uint16) uint32 {
	buf := fetchExtendedTable(procGetExtendedUdpTable, winAFInet, udpTableOwnerPID)
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
	maxRows := (len(buf) - 4) / rowSize
	if count < 0 || count > maxRows {
		count = maxRows
	}
	var wildcardPID, selfFallback uint32
	var zero4 [4]byte
	for i := 0; i < count; i++ {
		row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
		if ntohsDWORD(row.LocalPort) != srcPort {
			continue
		}
		if row.LocalAddr == srcIP {
			if row.OwningPID != selfPID {
				return row.OwningPID
			}
			selfFallback = row.OwningPID
		} else if row.LocalAddr == zero4 {
			if row.OwningPID != selfPID {
				wildcardPID = row.OwningPID
			} else if selfFallback == 0 {
				selfFallback = row.OwningPID
			}
		}
	}
	if wildcardPID != 0 {
		return wildcardPID
	}
	return selfFallback
}

func findUDP6OwnerPID(srcIP [16]byte, srcPort uint16) uint32 {
	buf := fetchExtendedTable(procGetExtendedUdpTable, winAFInet6, udpTableOwnerPID)
	if len(buf) < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibUDP6RowOwnerPID{}))
	maxRows := (len(buf) - 4) / rowSize
	if count < 0 || count > maxRows {
		count = maxRows
	}
	var wildcardPID, selfFallback uint32
	var zero16 [16]byte
	for i := 0; i < count; i++ {
		row := (*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
		if ntohsDWORD(row.LocalPort) != srcPort {
			continue
		}
		if row.LocalAddr == srcIP {
			if row.OwningPID != selfPID {
				return row.OwningPID
			}
			selfFallback = row.OwningPID
		} else if row.LocalAddr == zero16 {
			if row.OwningPID != selfPID {
				wildcardPID = row.OwningPID
			} else if selfFallback == 0 {
				selfFallback = row.OwningPID
			}
		}
	}
	if wildcardPID != 0 {
		return wildcardPID
	}
	return selfFallback
}

func queryProcessName(pid uint32) string {
	now := time.Now()
	procNameMu.Lock()
	if c, ok := procNameCache[pid]; ok && now.Before(c.expiresAt) {
		procNameMu.Unlock()
		return c.name
	}
	procNameMu.Unlock()

	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 512)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImage.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return ""
	}
	name := filepath.Base(syscall.UTF16ToString(buf[:size]))

	procNameMu.Lock()
	if len(procNameCache) > 256 {
		for k, v := range procNameCache {
			if now.After(v.expiresAt) {
				delete(procNameCache, k)
			}
		}
	}
	procNameCache[pid] = cachedProcName{name: name, expiresAt: now.Add(5 * time.Second)}
	procNameMu.Unlock()
	return name
}
