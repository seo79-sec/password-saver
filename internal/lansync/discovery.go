package lansync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	DefaultDiscoveryPort = 47979
	discoveryMulticastIP = "239.255.77.79"
	maxDiscoveryPacket   = 512
	probeKind            = "ps-lan-probe"
	announceKind         = "ps-lan-host"
)

// Announcement is a non-secret UDP discovery packet. It NEVER contains keys,
// certificates, tokens, records, pairing codes, or full space identifiers.
type Announcement struct {
	Version    int    `json:"v"`
	Kind       string `json:"kind"`
	DeviceName string `json:"deviceName"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Mode       string `json:"mode"` // "pairing" | "sync"
	SpaceHint  string `json:"spaceHint,omitempty"`
}

// DiscoveredPeer is a UI-safe summary of a LAN host found on the local network.
type DiscoveredPeer struct {
	DeviceName string `json:"deviceName"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Origin     string `json:"origin"`
	Mode       string `json:"mode"`
	SpaceHint  string `json:"spaceHint,omitempty"`
}

// SpaceHint produces a 4-byte truncated hash hint for local discovery matching
// without exposing the actual SpaceID on the LAN.
func SpaceHint(spaceID [16]byte) string {
	if spaceID == [16]byte{} {
		return ""
	}
	sum := sha256.Sum256(append([]byte("PasswordSaver/lan-hint/v1\x00"), spaceID[:]...))
	return hex.EncodeToString(sum[:4])
}

// SanitizeDeviceName strips control/non-printable runes and bounds length for UI display.
// Display names are unverified hints only — never trust roots.
func SanitizeDeviceName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if unicode.IsPrint(r) && !unicode.IsControl(r) {
			b.WriteRune(r)
			if b.Len() >= 48 {
				break
			}
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "Компьютер Windows"
	}
	return out
}

// MarshalAnnouncement encodes a strictly validated non-secret discovery packet.
func MarshalAnnouncement(a Announcement) ([]byte, error) {
	if _, err := ValidateLocalIPv4(a.Host); err != nil {
		return nil, err
	}
	if a.Port < 1 || a.Port > 65535 || (a.Mode != "pairing" && a.Mode != "sync") {
		return nil, net.InvalidAddrError("invalid announcement")
	}
	clean := Announcement{
		Version:    1,
		Kind:       announceKind,
		DeviceName: SanitizeDeviceName(a.DeviceName),
		Host:       a.Host,
		Port:       a.Port,
		Mode:       a.Mode,
		SpaceHint:  a.SpaceHint,
	}
	if len(clean.SpaceHint) > 8 {
		clean.SpaceHint = clean.SpaceHint[:8]
	}
	return json.Marshal(clean)
}

// ParseAnnouncement strictly validates a received UDP discovery packet.
func ParseAnnouncement(raw []byte) (DiscoveredPeer, bool) {
	if len(raw) == 0 || len(raw) > maxDiscoveryPacket {
		return DiscoveredPeer{}, false
	}
	var a Announcement
	if json.Unmarshal(raw, &a) != nil {
		return DiscoveredPeer{}, false
	}
	if a.Version != 1 || a.Kind != announceKind || a.Port < 1 || a.Port > 65535 {
		return DiscoveredPeer{}, false
	}
	if a.Mode != "pairing" && a.Mode != "sync" {
		return DiscoveredPeer{}, false
	}
	if _, err := ValidateLocalIPv4(a.Host); err != nil {
		return DiscoveredPeer{}, false
	}
	if a.SpaceHint != "" {
		b, err := hex.DecodeString(a.SpaceHint)
		if err != nil || len(b) != 4 || hex.EncodeToString(b) != a.SpaceHint {
			return DiscoveredPeer{}, false
		}
	}
	origin := "https://" + net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	return DiscoveredPeer{
		DeviceName: SanitizeDeviceName(a.DeviceName),
		Host:       a.Host,
		Port:       a.Port,
		Origin:     origin,
		Mode:       a.Mode,
		SpaceHint:  a.SpaceHint,
	}, true
}

// DiscoveryResponder listens for LAN UDP probes on a chosen port and replies
// with the host's non-secret Announcement.
type DiscoveryResponder struct {
	mu      sync.Mutex
	payload []byte
	conns   []net.PacketConn
	closed  bool
	wg      sync.WaitGroup
}

// StartDiscoveryResponder starts responding to LAN discovery probes on port.
// Failure to bind a shared UDP discovery port is non-fatal for direct/QR pairing.
func StartDiscoveryResponder(port int, initial Announcement) (*DiscoveryResponder, error) {
	if port <= 0 {
		port = DefaultDiscoveryPort
	}
	payload, err := MarshalAnnouncement(initial)
	if err != nil {
		return nil, err
	}
	r := &DiscoveryResponder{payload: payload}

	// Listen for unicast/broadcast probes on UDP port.
	if pc, err := net.ListenPacket("udp4", ":"+strconv.Itoa(port)); err == nil {
		r.conns = append(r.conns, pc)
	}
	// Also attempt multicast group membership on local interfaces.
	if mc, err := net.ListenMulticastUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(discoveryMulticastIP), Port: port}); err == nil {
		r.conns = append(r.conns, mc)
	}
	if len(r.conns) == 0 {
		return nil, net.InvalidAddrError("could not bind LAN discovery UDP port")
	}
	for _, conn := range r.conns {
		r.wg.Add(1)
		go r.serve(conn)
	}
	return r, nil
}

func (r *DiscoveryResponder) Update(a Announcement) {
	payload, err := MarshalAnnouncement(a)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.payload = payload
	r.mu.Unlock()
}

func (r *DiscoveryResponder) serve(conn net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, maxDiscoveryPacket)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		var probe struct {
			Version int    `json:"v"`
			Kind    string `json:"kind"`
		}
		if json.Unmarshal(buf[:n], &probe) != nil || probe.Version != 1 || probe.Kind != probeKind {
			continue
		}
		r.mu.Lock()
		reply := append([]byte(nil), r.payload...)
		closed := r.closed
		r.mu.Unlock()
		if closed || len(reply) == 0 {
			continue
		}
		_, _ = conn.WriteTo(reply, addr)
	}
}

func (r *DiscoveryResponder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	conns := r.conns
	r.conns = nil
	r.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	r.wg.Wait()
}

// DiscoverPeers sends bounded UDP probes on the local network (multicast,
// broadcast, and loopback for single-host testing) and collects valid non-secret peers.
func DiscoverPeers(ctx context.Context, port int, timeout time.Duration) ([]DiscoveredPeer, error) {
	if port <= 0 {
		port = DefaultDiscoveryPort
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	probeWire, _ := json.Marshal(struct {
		Version int    `json:"v"`
		Kind    string `json:"kind"`
	}{1, probeKind})

	targets := []*net.UDPAddr{
		{IP: net.ParseIP(discoveryMulticastIP), Port: port},
		{IP: net.IPv4bcast, Port: port},
		{IP: net.IPv4(127, 0, 0, 1), Port: port},
	}
	// Also send directed subnet broadcasts on each active private IPv4 interface.
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() || len(ipNet.Mask) != 4 {
				continue
			}
			bcast := net.IPv4(
				ip4[0]|^ipNet.Mask[0],
				ip4[1]|^ipNet.Mask[1],
				ip4[2]|^ipNet.Mask[2],
				ip4[3]|^ipNet.Mask[3],
			)
			targets = append(targets, &net.UDPAddr{IP: bcast, Port: port})
		}
	}

	sendProbes := func() {
		for _, dst := range targets {
			_, _ = conn.WriteTo(probeWire, dst)
		}
	}
	sendProbes()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)

	seen := map[string]DiscoveredPeer{}
	buf := make([]byte, maxDiscoveryPacket)
	resent := false
	mid := time.Now().Add(timeout / 2)
	for {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		stepDeadline := deadline
		if !resent && mid.Before(stepDeadline) {
			stepDeadline = mid
		}
		_ = conn.SetReadDeadline(stepDeadline)
		n, _, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
				if !resent && time.Now().Before(deadline) {
					resent = true
					sendProbes()
					continue
				}
				break
			}
			// On Windows, UDP ReadFrom can surface ICMP Port Unreachable (WSAECONNRESET)
			// from one unreachable probe target while valid responses arrive from others.
			continue
		}
		if peer, ok := ParseAnnouncement(buf[:n]); ok {
			seen[peer.Origin] = peer
		}
	}

	out := make([]DiscoveredPeer, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Origin < out[j].Origin })
	return out, nil
}
