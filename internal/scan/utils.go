package scan

import (
	"fmt"
	"net"
	"strings"

	"github.com/SiriusScan/go-api/sirius/store"
)

// ============================================================================
// String/Slice Helpers
// ============================================================================

// contains checks if a string slice contains a specific string
func contains(slice []string, str string) bool {
	for _, s := range slice {
		if s == str {
			return true
		}
	}
	return false
}

// findHostByIP returns the index of a HostEntry with the given IP, or -1 if not found.
func findHostByIP(hosts []store.HostEntry, ip string) int {
	for i, h := range hosts {
		if h.IP == ip {
			return i
		}
	}
	return -1
}

// mergeHost adds a host to the hosts slice or merges source info if it already exists.
// Returns the updated slice and whether the host was newly added.
func mergeHost(hosts []store.HostEntry, ip, hostname, source string) ([]store.HostEntry, bool) {
	idx := findHostByIP(hosts, ip)
	if idx >= 0 {
		// Host exists — merge source and hostname
		h := &hosts[idx]
		if hostname != "" && h.Hostname == "" {
			h.Hostname = hostname
		}
		if source != "" {
			found := false
			for _, s := range h.Sources {
				if s == source {
					found = true
					break
				}
			}
			if !found {
				h.Sources = append(h.Sources, source)
			}
		}
		return hosts, false
	}
	// New host
	sources := []string{}
	if source != "" {
		sources = []string{source}
	}
	entry := store.HostEntry{
		ID:       ip,
		IP:       ip,
		Hostname: hostname,
		Sources:  sources,
	}
	return append(hosts, entry), true
}

// containsAny checks if any item in a slice contains the target string (case-insensitive)
func containsAny(slice []string, target string) bool {
	for _, item := range slice {
		if strings.Contains(strings.ToLower(item), strings.ToLower(target)) {
			return true
		}
	}
	return false
}

// ============================================================================
// Severity Calculation
// ============================================================================

// calculateSeverity maps a CVSS score to its standard severity band.
// Zero and invalid scores retain the informational fallback.
func calculateSeverity(score float64) string {
	switch {
	case score > 0 && score < 4.0:
		return "low"
	case score >= 4.0 && score < 7.0:
		return "medium"
	case score >= 7.0 && score < 9.0:
		return "high"
	case score >= 9.0 && score <= 10.0:
		return "critical"
	default:
		return "informational"
	}
}

// maxSummaryDescriptionLen bounds what live scan state duplicates from a
// finding. The full evidence lives in the persisted host record; scan
// state is rewritten on every progress update and must stay small.
const maxSummaryDescriptionLen = 512

func truncateForSummary(s string) string {
	if len(s) > maxSummaryDescriptionLen {
		return s[:maxSummaryDescriptionLen]
	}
	return s
}

// ============================================================================
// Network/IP Helpers
// ============================================================================

const maxTargetHostBits = 16
const maxTargetAddresses = 1 << maxTargetHostBits

// expandCIDR takes a CIDR notation string and returns a list of IP addresses
func expandCIDR(cidr string) ([]string, error) {
	// Parse CIDR notation
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR notation: %w", err)
	}

	// Get network details
	network := ipnet.IP.Mask(ipnet.Mask)
	broadcast := getLastIP(network, ipnet.Mask)

	// Check the host-bit count before shifting: large IPv6 networks can
	// overflow an int and otherwise bypass the address limit entirely.
	ones, bits := ipnet.Mask.Size()
	hostBits := bits - ones
	if hostBits > maxTargetHostBits {
		return nil, fmt.Errorf("CIDR range too large: exceeds %d addresses", maxTargetAddresses)
	}

	// Single-host prefixes (/32 IPv4, /128 IPv6) contain only the host address.
	if hostBits == 0 {
		return []string{network.String()}, nil
	}
	// Point-to-point prefixes (/31 IPv4 per RFC 3021, /127 IPv6 per RFC 6164)
	// use both addresses as valid hosts.
	if hostBits == 1 {
		return []string{network.String(), broadcast.String()}, nil
	}

	// Generate all IP addresses in the range
	var result []string
	for currentIP := network; !currentIP.Equal(broadcast); currentIP = getNextIP(currentIP) {
		// Skip network address
		if currentIP.Equal(network) {
			continue
		}
		result = append(result, currentIP.String())
	}

	return result, nil
}

// getNextIP returns the next IP address in sequence
func getNextIP(ip net.IP) net.IP {
	nextIP := make(net.IP, len(ip))
	copy(nextIP, ip)

	for i := len(nextIP) - 1; i >= 0; i-- {
		nextIP[i]++
		if nextIP[i] != 0 {
			break
		}
	}

	return nextIP
}

// getLastIP calculates the last IP address in a network
func getLastIP(network net.IP, mask net.IPMask) net.IP {
	lastIP := make(net.IP, len(network))
	copy(lastIP, network)

	for i := range mask {
		lastIP[i] |= ^mask[i]
	}

	return lastIP
}

// expandIPRange takes a range like "192.168.1.1-192.168.1.255" and returns a list of IPs
func expandIPRange(ipRange string) ([]string, error) {
	// Split the range into start and end IPs
	parts := strings.Split(ipRange, "-")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid IP range format, expected start-end, got: %s", ipRange)
	}

	startIP := net.ParseIP(strings.TrimSpace(parts[0]))
	endIP := net.ParseIP(strings.TrimSpace(parts[1]))

	if startIP == nil || endIP == nil {
		return nil, fmt.Errorf("invalid IP address in range: %s", ipRange)
	}

	// This range format supports IPv4 only. Reject IPv6 and mixed-family
	// ranges before the IPv4 conversion can silently treat an endpoint as zero.
	startIP, endIP = startIP.To4(), endIP.To4()
	if startIP == nil || endIP == nil {
		return nil, fmt.Errorf("IP ranges require two IPv4 addresses")
	}

	// Ensure start IP is less than end IP
	if !isIPLessThan(startIP, endIP) {
		return nil, fmt.Errorf("start IP must be less than end IP")
	}

	// Widen before subtracting and adding so the full IPv4 range does not
	// wrap from 2^32 addresses to zero and bypass the limit.
	numIPs := uint64(ipToUint32(endIP)) - uint64(ipToUint32(startIP)) + 1
	if numIPs > maxTargetAddresses {
		return nil, fmt.Errorf("IP range too large: %d addresses", numIPs)
	}

	var result []string
	for currentIP := startIP; !currentIP.Equal(endIP); currentIP = getNextIP(currentIP) {
		result = append(result, currentIP.String())
	}
	result = append(result, endIP.String()) // Add the last IP

	return result, nil
}

// isIPLessThan compares two IP addresses
func isIPLessThan(ip1, ip2 net.IP) bool {
	return ipToUint32(ip1) < ipToUint32(ip2)
}

// ipToUint32 converts an IPv4 address to uint32
func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// validateIP checks if a string is a valid IP address
func validateIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

// validateCIDR checks if a string is valid CIDR notation
func validateCIDR(cidr string) bool {
	_, _, err := net.ParseCIDR(cidr)
	return err == nil
}
