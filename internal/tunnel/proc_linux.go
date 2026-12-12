//go:build linux

package tunnel

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/d0rvin/hushgate/internal/model"
)

// Scanning /proc/<pid>/fd can take tens of milliseconds on busy desktops, so run asynchronously.
const procLookupAsync = true

// lookupLocalProcess resolves the executable name owning a local IPv4/IPv6 TCP or UDP
// client socket on Linux by scanning /proc/net/* and matching socket inodes in /proc/<pid>/fd.
func lookupLocalProcess(proto model.Protocol, src netip.AddrPort, localListenPort uint16) string {
	ip := src.Addr().Unmap()
	if !ip.IsValid() || !ip.IsLoopback() {
		return ""
	}
	var procFile string
	switch proto {
	case model.ProtoTCP:
		if ip.Is4() {
			procFile = "/proc/net/tcp"
		} else {
			procFile = "/proc/net/tcp6"
		}
	case model.ProtoUDP:
		if ip.Is4() {
			procFile = "/proc/net/udp"
		} else {
			procFile = "/proc/net/udp6"
		}
	default:
		return ""
	}

	inode := findLinuxSocketInode(procFile, proto == model.ProtoTCP, ip, src.Port(), localListenPort)
	if inode == "" {
		return ""
	}
	return findLinuxProcessBySocketInode(inode)
}

func findLinuxSocketInode(path string, checkRemote bool, srcIP netip.Addr, srcPort, listenPort uint16) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	wantSrcPort := fmt.Sprintf("%04X", srcPort)
	wantDstPort := fmt.Sprintf("%04X", listenPort)

	sc := bufio.NewScanner(f)
	if !sc.Scan() { // skip header
		return ""
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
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
			if parsed == srcIP || (!checkRemote && parsed.IsUnspecified()) {
				return fields[9]
			}
		}
	}
	return ""
}

func parseProcNetHexIP(hexStr string) (netip.Addr, bool) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return netip.Addr{}, false
	}
	if len(raw) == 4 {
		// Linux /proc/net/tcp stores IPv4 in host (little-endian on x86/arm64) 32-bit word order.
		return netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]}), true
	}
	if len(raw) == 16 {
		var b [16]byte
		for w := 0; w < 4; w++ {
			b[w*4+0] = raw[w*4+3]
			b[w*4+1] = raw[w*4+2]
			b[w*4+2] = raw[w*4+1]
			b[w*4+3] = raw[w*4+0]
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

func findLinuxProcessBySocketInode(inode string) string {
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
		fdDir := filepath.Join("/proc", ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && link == target {
				if comm, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "comm")); err == nil {
					return strings.TrimSpace(string(comm))
				}
				return ""
			}
		}
	}
	return ""
}
