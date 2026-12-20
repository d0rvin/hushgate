//go:build linux

package tunnel

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
)

// Scanning /proc/<pid>/fd can take tens of milliseconds on busy desktops, so run asynchronously.
const procLookupAsync = true

type cachedProcName struct {
	name      string
	expiresAt time.Time
}

var (
	// Cap concurrent /proc/*/fd scans so connection bursts cannot spike CPU or FD usage.
	linuxProcScanSem = make(chan struct{}, 2)

	procNameMu    sync.Mutex
	procNameCache = map[string]cachedProcName{}
)

// lookupLocalProcess resolves the executable name owning a local IPv4/IPv6 TCP or UDP
// client socket on Linux by scanning /proc/net/* and matching socket inodes in /proc/<pid>/fd.
func lookupLocalProcess(proto model.Protocol, src netip.AddrPort, localListenPort uint16) string {
	ip := src.Addr().Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return ""
	}
	var procFiles []string
	switch proto {
	case model.ProtoTCP:
		if ip.Is4() {
			// Dual-stack AF_INET6 clients connecting to 127.0.0.1 appear only in /proc/net/tcp6.
			procFiles = []string{"/proc/net/tcp", "/proc/net/tcp6"}
		} else {
			procFiles = []string{"/proc/net/tcp6"}
		}
	case model.ProtoUDP:
		if ip.Is4() {
			// Dual-stack AF_INET6 UDP sockets sending to 127.0.0.1 appear only in /proc/net/udp6.
			procFiles = []string{"/proc/net/udp", "/proc/net/udp6"}
		} else {
			procFiles = []string{"/proc/net/udp6"}
		}
	default:
		return ""
	}

	isTCP := proto == model.ProtoTCP
	var inode, wildcardInode string
	for _, procFile := range procFiles {
		exact, wild := findLinuxSocketInode(procFile, isTCP, ip, src.Port(), localListenPort)
		if exact != "" {
			inode = exact
			break
		}
		if wild != "" && wildcardInode == "" {
			wildcardInode = wild
		}
	}
	if inode == "" {
		inode = wildcardInode
	}
	if inode == "" {
		return ""
	}
	return findLinuxProcessBySocketInode(inode)
}

func findLinuxSocketInode(path string, checkRemote bool, srcIP netip.Addr, srcPort, listenPort uint16) (exactInode, wildcardInode string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer func() { _ = f.Close() }()

	wantSrcPort := fmt.Sprintf("%04X", srcPort)
	wantDstPort := fmt.Sprintf("%04X", listenPort)

	sc := bufio.NewScanner(f)
	if !sc.Scan() { // skip header
		return "", ""
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		inode := fields[9]
		if inode == "" || inode == "0" {
			continue
		}
		lParts := strings.Split(fields[1], ":")
		if len(lParts) != 2 || !strings.EqualFold(lParts[1], wantSrcPort) {
			continue
		}
		if checkRemote {
			rParts := strings.Split(fields[2], ":")
			if len(rParts) != 2 || !strings.EqualFold(rParts[1], wantDstPort) {
				continue
			}
		}
		if parsed, ok := parseProcNetHexIP(lParts[0]); ok {
			if parsed == srcIP {
				return inode, ""
			}
			if !checkRemote && parsed.IsUnspecified() && wildcardInode == "" {
				wildcardInode = inode
			}
		}
	}
	return "", wildcardInode
}

func parseProcNetHexIP(hexStr string) (netip.Addr, bool) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return netip.Addr{}, false
	}
	if len(raw) == 4 {
		// Linux /proc/net/{tcp,udp} prints each 32-bit network-order word via host-order %08X.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		return netip.AddrFrom4(b), true
	}
	if len(raw) == 16 {
		var b [16]byte
		for w := 0; w < 4; w++ {
			binary.NativeEndian.PutUint32(b[w*4:w*4+4], binary.BigEndian.Uint32(raw[w*4:w*4+4]))
		}
		return netip.AddrFrom16(b).Unmap(), true
	}
	return netip.Addr{}, false
}

func findLinuxProcessBySocketInode(inode string) string {
	if inode == "" || inode == "0" {
		return ""
	}
	select {
	case linuxProcScanSem <- struct{}{}:
		defer func() { <-linuxProcScanSem }()
	default:
		return ""
	}

	target := "socket:[" + inode + "]"
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	self := strconv.Itoa(os.Getpid())
	for _, ent := range entries {
		if !ent.IsDir() || ent.Name() == self {
			continue
		}
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		if procHasSocketInode(ent.Name(), target) {
			return queryLinuxProcessName(ent.Name())
		}
	}
	if procHasSocketInode(self, target) {
		return queryLinuxProcessName(self)
	}
	return ""
}

func procHasSocketInode(pid, target string) bool {
	fdDir := filepath.Join("/proc", pid, "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && link == target {
			return true
		}
	}
	return false
}

func queryLinuxProcessName(pid string) string {
	now := time.Now()
	procNameMu.Lock()
	if c, ok := procNameCache[pid]; ok && now.Before(c.expiresAt) {
		procNameMu.Unlock()
		return c.name
	}
	procNameMu.Unlock()

	comm, err := os.ReadFile(filepath.Join("/proc", pid, "comm"))
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(comm))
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
