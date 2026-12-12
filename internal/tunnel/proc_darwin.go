//go:build darwin

package tunnel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/ebitengine/purego"
)

// sysctl net.inet.{tcp,udp}.pcblist_n takes ~0.2ms on macOS; sync lookup catches short-lived curls.
const procLookupAsync = false

// XNU pcblist_n record kinds & flags (stable ABI across macOS arm64/amd64).
const (
	xsoSocket = 0x01
	xsoInpcb  = 0x10

	inpIPv4 = 0x1
	inpIPv6 = 0x2

	// Offsets within xinpcb_n (104 bytes) and xsocket_n (104 bytes).
	xinpcbMinLen  = 80
	xinpcbFPort   = 16
	xinpcbLPort   = 18
	xinpcbVFlag   = 44
	xinpcbLAddr4  = 76 // inp_dependladdr.inp46_local.ia46_addr4
	xinpcbLAddr6  = 64 // inp_dependladdr.inp6_local
	xsocketMinLen = 72
	xsocketPID    = 68 // so_last_pid

	procPIDPathInfoMaxSize = 4096
)

var (
	darwinProcOnce    sync.Once
	darwinSysctlByNm  func(name *byte, oldp unsafe.Pointer, oldlenp *uintptr, newp unsafe.Pointer, newlen uintptr) int32
	darwinProcPIDPath func(pid int32, buffer unsafe.Pointer, buffersize uint32) int32
	darwinProcName    func(pid int32, buffer unsafe.Pointer, buffersize uint32) int32
	darwinProcReady   bool

	darwinTCPListName = []byte("net.inet.tcp.pcblist_n\x00")
	darwinUDPListName = []byte("net.inet.udp.pcblist_n\x00")

	procNameMu    sync.Mutex
	procNameCache = map[int32]cachedProcName{}
	selfPID       = int32(os.Getpid())
)

type cachedProcName struct {
	name      string
	expiresAt time.Time
}

func initDarwinProcAPI() {
	darwinProcOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&darwinSysctlByNm, lib, "sysctlbyname")
		purego.RegisterLibFunc(&darwinProcPIDPath, lib, "proc_pidpath")
		purego.RegisterLibFunc(&darwinProcName, lib, "proc_name")
		darwinProcReady = true
	})
}

// lookupLocalProcess resolves the executable basename (e.g. "curl", "decoy-scheduler")
// owning a local IPv4/IPv6 TCP or UDP client socket on macOS via XNU pcblist_n + libproc.
func lookupLocalProcess(proto model.Protocol, src netip.AddrPort, localListenPort uint16) string {
	ip := src.Addr().Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return ""
	}
	initDarwinProcAPI()
	if !darwinProcReady {
		return ""
	}

	var pid int32
	switch proto {
	case model.ProtoTCP:
		pid = findDarwinOwnerPID(darwinTCPListName, true, ip, src.Port(), localListenPort)
	case model.ProtoUDP:
		pid = findDarwinOwnerPID(darwinUDPListName, false, ip, src.Port(), 0)
	default:
		return ""
	}
	if pid <= 0 {
		return ""
	}
	return queryDarwinProcessName(pid)
}

func fetchDarwinSysctl(name []byte) []byte {
	for attempt := 0; attempt < 3; attempt++ {
		var size uintptr
		if darwinSysctlByNm(&name[0], nil, &size, nil, 0) != 0 || size == 0 || size > 32*1024*1024 {
			return nil
		}
		alloc := size + 16*1024
		buf := make([]byte, alloc)
		outLen := alloc
		if darwinSysctlByNm(&name[0], unsafe.Pointer(&buf[0]), &outLen, nil, 0) == 0 {
			return buf[:outLen]
		}
	}
	return nil
}

func findDarwinOwnerPID(sysctlName []byte, isTCP bool, srcIP netip.Addr, srcPort, listenPort uint16) int32 {
	buf := fetchDarwinSysctl(sysctlName)
	if len(buf) < 24 {
		return 0
	}
	xigLen := int(binary.LittleEndian.Uint32(buf[0:4]))
	if xigLen < 8 || xigLen >= len(buf) {
		return 0
	}

	var curInpcb []byte
	var wildcardPID, selfFallback int32

	off := xigLen
	for off+8 <= len(buf) {
		recLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		recKind := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		if recLen <= 0 || off+recLen > len(buf) {
			break
		}
		rec := buf[off : off+recLen]
		off += (recLen + 7) &^ 7 // XNU ROUNDUP64

		switch recKind {
		case xsoInpcb:
			curInpcb = rec
		case xsoSocket:
			if len(curInpcb) >= xinpcbMinLen && len(rec) >= xsocketMinLen {
				pid := int32(binary.LittleEndian.Uint32(rec[xsocketPID : xsocketPID+4]))
				if pid > 0 {
					exact, wildcard := matchDarwinInpcb(curInpcb, isTCP, srcIP, srcPort, listenPort)
					if exact {
						if pid != selfPID {
							return pid
						}
						selfFallback = pid
					} else if wildcard {
						if pid != selfPID {
							wildcardPID = pid
						} else if selfFallback == 0 {
							selfFallback = pid
						}
					}
				}
			}
			curInpcb = nil
		}
	}

	if wildcardPID != 0 {
		return wildcardPID
	}
	return selfFallback
}

func matchDarwinInpcb(inpcb []byte, isTCP bool, wantIP netip.Addr, wantSrcPort, wantDstPort uint16) (exact bool, wildcard bool) {
	lport := binary.BigEndian.Uint16(inpcb[xinpcbLPort : xinpcbLPort+2])
	if lport != wantSrcPort {
		return false, false
	}
	if isTCP {
		fport := binary.BigEndian.Uint16(inpcb[xinpcbFPort : xinpcbFPort+2])
		if fport != wantDstPort {
			return false, false
		}
	}

	vflag := inpcb[xinpcbVFlag]
	var laddr netip.Addr
	switch {
	case vflag&inpIPv4 != 0:
		laddr = netip.AddrFrom4([4]byte(inpcb[xinpcbLAddr4 : xinpcbLAddr4+4]))
	case vflag&inpIPv6 != 0:
		laddr = netip.AddrFrom16([16]byte(inpcb[xinpcbLAddr6 : xinpcbLAddr6+16])).Unmap()
	default:
		return false, false
	}

	if laddr == wantIP {
		return true, false
	}
	if !isTCP && laddr.IsUnspecified() {
		return false, true
	}
	return false, false
}

func queryDarwinProcessName(pid int32) string {
	now := time.Now()
	procNameMu.Lock()
	if c, ok := procNameCache[pid]; ok && now.Before(c.expiresAt) {
		procNameMu.Unlock()
		return c.name
	}
	procNameMu.Unlock()

	var name string
	pathBuf := make([]byte, procPIDPathInfoMaxSize)
	if n := darwinProcPIDPath(pid, unsafe.Pointer(&pathBuf[0]), uint32(len(pathBuf))); n > 0 {
		if int(n) > len(pathBuf) {
			n = int32(len(pathBuf))
		}
		raw := pathBuf[:n]
		if idx := bytes.IndexByte(raw, 0); idx >= 0 {
			raw = raw[:idx]
		}
		if len(raw) > 0 {
			name = filepath.Base(string(raw))
		}
	}
	if name == "" {
		nameBuf := make([]byte, 256)
		if n := darwinProcName(pid, unsafe.Pointer(&nameBuf[0]), uint32(len(nameBuf))); n > 0 {
			if int(n) > len(nameBuf) {
				n = int32(len(nameBuf))
			}
			raw := nameBuf[:n]
			if idx := bytes.IndexByte(raw, 0); idx >= 0 {
				raw = raw[:idx]
			}
			name = string(raw)
		}
	}
	if name == "" {
		return ""
	}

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
