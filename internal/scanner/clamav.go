package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ggwpLab/Jo-ei/internal/gate"
)

// clamavChunkSize is the size of each INSTREAM data chunk sent to clamd.
const clamavChunkSize = 8192

// ClamAVScanner is a clamd client that scans files via the INSTREAM command.
// It implements gate.AVScanner.
type ClamAVScanner struct {
	network string // "unix" or "tcp"
	addr    string
	timeout time.Duration
	name    string // engine reported in verdicts
}

// NewClamAVScanner creates a scanner for the given clamd address.
// address is "unix:///var/run/clamav/clamd.sock" or "tcp:host:3310".
func NewClamAVScanner(address string, timeout time.Duration) (*ClamAVScanner, error) {
	network, addr, err := parseScannerAddress(address)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &ClamAVScanner{network: network, addr: addr, timeout: timeout, name: "clamav"}, nil
}

// parseScannerAddress splits "unix:///path" or "tcp:host:port" into (network, addr).
// Shared by all socket-based scanners (clamav, icap).
func parseScannerAddress(address string) (network, addr string, err error) {
	switch {
	case strings.HasPrefix(address, "unix://"):
		return "unix", strings.TrimPrefix(address, "unix://"), nil
	case strings.HasPrefix(address, "tcp:"):
		return "tcp", strings.TrimPrefix(address, "tcp:"), nil
	default:
		return "", "", fmt.Errorf("unsupported scanner address %q (want unix:// or tcp:)", address)
	}
}

// Scan implements gate.AVScanner using the clamd INSTREAM protocol.
func (s *ClamAVScanner) Scan(ctx context.Context, filePath string) (*gate.AVResult, error) {
	f, err := os.Open(filePath) // #nosec G304 -- scan target is the proxy's own just-downloaded temp file
	if err != nil {
		return nil, fmt.Errorf("opening artifact for scan: %w", err)
	}
	defer f.Close()

	dialer := net.Dialer{Timeout: s.timeout}
	conn, err := dialer.DialContext(ctx, s.network, s.addr)
	if err != nil {
		return nil, fmt.Errorf("connecting to clamd: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// "z" prefix = NULL-terminated command.
	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return nil, fmt.Errorf("sending INSTREAM command: %w", err)
	}

	// Stream the file as length-prefixed chunks.
	buf := make([]byte, clamavChunkSize)
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			var sizeBuf [4]byte
			binary.BigEndian.PutUint32(sizeBuf[:], uint32(n)) // #nosec G115 -- n <= len(buf) == clamavChunkSize, always fits
			if _, err := conn.Write(sizeBuf[:]); err != nil {
				return nil, fmt.Errorf("sending chunk size: %w", err)
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return nil, fmt.Errorf("sending chunk data: %w", err)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("reading artifact: %w", readErr)
		}
	}

	// Zero-length chunk terminates the stream.
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return nil, fmt.Errorf("sending stream terminator: %w", err)
	}

	respBytes, err := io.ReadAll(conn)
	if err != nil {
		return nil, fmt.Errorf("reading clamd response: %w", err)
	}
	res, err := parseClamAVResponse(string(respBytes))
	if err != nil {
		return nil, err
	}
	res.Engine = s.name
	return res, nil
}

// parseClamAVResponse interprets a clamd INSTREAM reply.
// "stream: OK" → clean; "stream: <sig> FOUND" → infected; anything else → error.
func parseClamAVResponse(resp string) (*gate.AVResult, error) {
	trimmed := strings.TrimRight(resp, "\x00\n ")
	switch {
	case strings.HasSuffix(trimmed, "OK"):
		return &gate.AVResult{Clean: true, Engine: "clamav"}, nil
	case strings.HasSuffix(trimmed, "FOUND"):
		sig := strings.TrimSuffix(trimmed, " FOUND")
		if idx := strings.Index(sig, ": "); idx != -1 {
			sig = sig[idx+2:]
		}
		sig = strings.TrimSpace(sig)
		// AlertExceedsMax reports content clamd gave up on (file count,
		// recursion, size, scan time) as a Heuristics.Limits.Exceeded.*
		// match: an incomplete scan, not malware.
		return &gate.AVResult{
			Clean: false, Signature: sig, Engine: "clamav",
			Incomplete: strings.HasPrefix(sig, "Heuristics.Limits.Exceeded"),
		}, nil
	default:
		return nil, fmt.Errorf("clamd error response: %q", trimmed)
	}
}
