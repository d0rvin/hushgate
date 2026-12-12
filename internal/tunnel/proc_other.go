//go:build !windows && !linux && !darwin

package tunnel

import (
	"net/netip"

	"github.com/d0rvin/hushgate/internal/model"
)

const procLookupAsync = false

func lookupLocalProcess(_ model.Protocol, _ netip.AddrPort, _ uint16) string {
	return ""
}
