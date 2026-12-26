package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

type captureConn struct {
	*bytes.Reader
	written bytes.Buffer
}

func (c *captureConn) Write(b []byte) (int, error)      { return c.written.Write(b) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

func TestTLSClientHello(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		conn := &captureConn{Reader: bytes.NewReader(nil)}
		client := tls.Client(conn, &tls.Config{ServerName: "example.com", MinVersion: version, MaxVersion: version})
		// EOF is expected: capture a real ClientHello without a TLS server.
		if err := client.Handshake(); err == nil {
			t.Fatal("unexpected completed handshake")
		}
		hello := conn.written.Bytes()
		offset, length, _ := GetSNI(hello)
		if offset < 0 || offset+length > len(hello) || string(hello[offset:offset+length]) != "example.com" {
			t.Fatalf("SNI not parsed: %d %d", offset, length)
		}
		if got := GetTLSVersion(hello); got != version {
			t.Fatalf("TLS version: got %x, want %x", got, version)
		}
		for n := range hello {
			off, size, _ := GetSNI(hello[:n])
			if off < 0 || size < 0 || off+size > n {
				t.Fatalf("invalid SNI bounds for prefix %d", n)
			}
		}
	}
}

// buildClientHelloRecord assembles a minimal TLS 1.2 ClientHello record with the
// given extensions appended verbatim, so callers control whether server_name is
// the last extension and whether its hostname ends exactly at the record end.
func buildClientHelloRecord(t *testing.T, extensions []byte) []byte {
	t.Helper()
	// Handshake header: type(1) + length(3), then client_version(2) + random(32).
	handshake := make([]byte, 4+2+32)
	handshake[0] = tlsHandshakeClientHello
	cipherSuites := []byte{0x00, 0x2f} // TLS_RSA_WITH_AES_128_GCM_SHA256 (any valid suite id)
	body := []byte{0}                    // session ID length: 0
	body = append(body, 0, byte(len(cipherSuites)))
	body = append(body, cipherSuites...)
	body = append(body, 1, 0x00) // one compression method: null
	body = append(body, byte(len(extensions)>>8), byte(len(extensions))&0xff)
	body = append(body, extensions...)
	handshake = append(handshake, body...)
	handshakeLen := len(handshake) - 4
	binary.BigEndian.PutUint32(handshake[1:5], uint32(handshakeLen)) // top byte stays 0

	record := make([]byte, 5, 5+len(handshake))
	record[0] = tlsRecordHandshake
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake)))
	return append(record, handshake...)
}

// serverNameExtension encodes a server_name extension whose single hostname is
// the last bytes of the extension list (RFC 6066).
func serverNameExtension(host string) []byte {
	nameLen := len(host)
	listLen := 1 + 2 + nameLen
	extLen := 2 + listLen
	ext := []byte{byte(tlsExtServerName >> 8), byte(tlsExtServerName) & 0xff, byte(extLen >> 8), byte(extLen) & 0xff}
	ext = append(ext, byte(listLen>>8), byte(listLen)&0xff)
	ext = append(ext, 0x00) // server_name_type: host_name
	ext = append(ext, byte(nameLen>>8), byte(nameLen)&0xff)
	return append(ext, host...)
}

func TestGetSNIServerNameEndsAtRecordEnd(t *testing.T) {
	// Regression: server_name as the only extension, hostname ending exactly at
	// the end of the ClientHello record. This legal layout was rejected by an
	// off-by-one (>= instead of >) and silently killed such ClientHellos.
	host := "api.venice.ai"
	hello := buildClientHelloRecord(t, serverNameExtension(host))
	offset, length, _ := GetSNI(hello)
	if length != len(host) || string(hello[offset:offset+length]) != host {
		t.Fatalf("SNI at record end not parsed: offset=%d length=%d", offset, length)
	}
	if offset+length != len(hello) {
		t.Fatalf("expected hostname to end at record end: %d != %d", offset+length, len(hello))
	}
}

func TestGetSNIServerNameOutOfBoundsStillRejected(t *testing.T) {
	// A genuinely truncated hostname (server_name claims more bytes than the
	// record holds) must still be rejected.
	host := "api.venice.ai"
	ext := serverNameExtension(host)
	hello := buildClientHelloRecord(t, ext)
	hello = hello[:len(hello)-4] // cut into the hostname itself
	offset, length, _ := GetSNI(hello)
	if length != 0 {
		t.Fatalf("truncated SNI must be rejected, got offset=%d length=%d", offset, length)
	}
}

func TestGetTLSVersionTruncatedSupportedVersions(t *testing.T) {
	// Malformed supported_versions extension claiming more bytes than present must not panic.
	ext := []byte{
		byte(tlsExtSupportedVersions >> 8), byte(tlsExtSupportedVersions) & 0xff,
		0x00, 0x01, // extLen = 1
		0x10,       // claims 16 bytes of versions
	}
	hello := buildClientHelloRecord(t, ext)
	hello[9], hello[10] = 0x03, 0x03 // ClientHello legacy_version = TLS 1.2
	if got := GetTLSVersion(hello); got != 0x0303 {
		t.Fatalf("GetTLSVersion = %x, want 0x0303", got)
	}
}

type parsedTLSRecord struct {
	contentType byte
	version     uint16
	payload     []byte
}

func parseTLSRecords(t *testing.T, data []byte) []parsedTLSRecord {
	t.Helper()
	var records []parsedTLSRecord
	for off := 0; off < len(data); {
		if off+5 > len(data) {
			t.Fatalf("truncated record header at offset %d", off)
		}
		recLen := int(binary.BigEndian.Uint16(data[off+3 : off+5]))
		if off+5+recLen > len(data) {
			t.Fatalf("truncated record payload at offset %d: need %d, have %d", off, recLen, len(data)-off-5)
		}
		records = append(records, parsedTLSRecord{
			contentType: data[off],
			version:     binary.BigEndian.Uint16(data[off+1 : off+3]),
			payload:     data[off+5 : off+5+recLen],
		})
		off += 5 + recLen
	}
	return records
}

func captureClientHello(t *testing.T, sni string, version uint16) []byte {
	t.Helper()
	conn := &captureConn{Reader: bytes.NewReader(nil)}
	client := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: version, MaxVersion: version})
	_ = client.Handshake()
	hello := conn.written.Bytes()
	if len(hello) < 10 {
		t.Fatalf("failed to capture ClientHello: len=%d", len(hello))
	}
	return append([]byte(nil), hello...)
}

func generateSelfSignedCert(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestFragmentClientHelloModes(t *testing.T) {
	hello := captureClientHello(t, "www.example.com", tls.VersionTLS13)
	origOffset, origLen, _ := GetSNI(hello)
	if origLen == 0 {
		t.Fatal("expected SNI in captured ClientHello")
	}
	origPayload := hello[5:]
	origVer := binary.BigEndian.Uint16(hello[1:3])

	t.Run("sub_header_fragmentation", func(t *testing.T) {
		out, newOff := FragmentClientHello(hello, origOffset, origLen, FragmentOptions{SubHeader: true})
		recs := parseTLSRecords(t, out)
		if len(recs) != 2 {
			t.Fatalf("expected 2 records, got %d", len(recs))
		}
		if len(recs[0].payload) >= 4 || len(recs[0].payload) == 0 {
			t.Fatalf("first record payload len=%d, want 1..3", len(recs[0].payload))
		}
		if recs[0].version != origVer || recs[1].version != origVer {
			t.Fatalf("unexpected record versions: %#x %#x, want %#x", recs[0].version, recs[1].version, origVer)
		}
		if !bytes.Equal(append(append([]byte(nil), recs[0].payload...), recs[1].payload...), origPayload) {
			t.Fatal("reassembled payload mismatch")
		}
		if string(out[newOff:newOff+origLen]) != "www.example.com" {
			t.Fatalf("updated SNI offset mismatch: got %q", string(out[newOff:newOff+origLen]))
		}
	})

	t.Run("different_version_fragments", func(t *testing.T) {
		out, _ := FragmentClientHello(hello, origOffset, origLen, FragmentOptions{DiffVersions: true})
		recs := parseTLSRecords(t, out)
		if len(recs) != 2 {
			t.Fatalf("expected 2 records, got %d", len(recs))
		}
		if recs[0].version != 0x0303 || recs[1].version != 0x0301 {
			t.Fatalf("versions=%#x,%#x, want 0x0303,0x0301", recs[0].version, recs[1].version)
		}
		if !bytes.Equal(append(append([]byte(nil), recs[0].payload...), recs[1].payload...), origPayload) {
			t.Fatal("reassembled payload mismatch")
		}
	})

	t.Run("combined_sub_header_split_sni_diff_versions", func(t *testing.T) {
		out, _ := FragmentClientHello(hello, origOffset, origLen, FragmentOptions{
			SplitSNI:     true,
			SubHeader:    true,
			DiffVersions: true,
		})
		recs := parseTLSRecords(t, out)
		if len(recs) != 3 {
			t.Fatalf("expected 3 records, got %d", len(recs))
		}
		if len(recs[0].payload) >= 4 || len(recs[0].payload) == 0 {
			t.Fatalf("first record payload len=%d, want 1..3", len(recs[0].payload))
		}
		if recs[0].version != 0x0303 || recs[1].version != 0x0301 || recs[2].version != 0x0301 {
			t.Fatalf("versions=%#x,%#x,%#x, want 0x0303,0x0301,0x0301",
				recs[0].version, recs[1].version, recs[2].version)
		}
		var reassembled []byte
		for _, r := range recs {
			reassembled = append(reassembled, r.payload...)
		}
		if !bytes.Equal(reassembled, origPayload) {
			t.Fatal("reassembled payload mismatch")
		}
	})

	t.Run("tls_frag_split_offsets", func(t *testing.T) {
		fragSize := origOffset + origLen/2
		firstPayloadLen := fragSize/2 - 5
		secondPayloadLen := fragSize - fragSize/2
		thirdPayloadLen := len(hello) - fragSize

		modern, newOff := FragmentClientHello(hello, origOffset, origLen, FragmentOptions{SplitSNI: true})
		recs := parseTLSRecords(t, modern)
		if len(recs) != 3 || len(recs[0].payload) != firstPayloadLen || len(recs[1].payload) != secondPayloadLen || len(recs[2].payload) != thirdPayloadLen {
			t.Fatalf("unexpected record lengths: got %d records", len(recs))
		}
		if newOff != origOffset+2 {
			t.Fatalf("FragmentClientHello(SplitSNI) offset = %d, want %d (origOffset+2)", newOff, origOffset+2)
		}
		_, subAndSplitOff := FragmentClientHello(hello, origOffset, origLen, FragmentOptions{SplitSNI: true, SubHeader: true})
		if subAndSplitOff != origOffset+2 {
			t.Fatalf("FragmentClientHello(SplitSNI|SubHeader) offset = %d, want %d (origOffset+2)", subAndSplitOff, origOffset+2)
		}
	})
}

func TestFragmentClientHelloEndToEndHandshake(t *testing.T) {
	const host = "frag.example.com"
	cert := generateSelfSignedCert(t, host)

	modes := []struct {
		name string
		opts FragmentOptions
	}{
		{"subfrag", FragmentOptions{SubHeader: true}},
		{"diffver", FragmentOptions{DiffVersions: true}},
		{"subfrag_diffver", FragmentOptions{SubHeader: true, DiffVersions: true}},
		{"frag_subfrag_diffver", FragmentOptions{SplitSNI: true, SubHeader: true, DiffVersions: true}},
	}

	for _, ver := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, mode := range modes {
			t.Run(tls.VersionName(ver)+"/"+mode.name, func(t *testing.T) {
				cRaw, proxyC := net.Pipe()
				proxyS, sRaw := net.Pipe()
				defer cRaw.Close()
				defer proxyC.Close()
				defer proxyS.Close()
				defer sRaw.Close()

				// Transparent proxy rewriting only the initial ClientHello record layer (no MITM).
				go func() {
					buf := make([]byte, 4096)
					n, err := proxyC.Read(buf)
					if err != nil {
						return
					}
					hello := buf[:n]
					off, length, _ := GetSNI(hello)
					rewritten, _ := FragmentClientHello(hello, off, length, mode.opts)
					if _, err := proxyS.Write(rewritten); err != nil {
						return
					}
					go io.Copy(proxyS, proxyC)
					io.Copy(proxyC, proxyS)
				}()

				serverErr := make(chan error, 1)
				go func() {
					srv := tls.Server(sRaw, &tls.Config{
						Certificates: []tls.Certificate{cert},
						MinVersion:   ver,
						MaxVersion:   ver,
					})
					if err := srv.Handshake(); err != nil {
						serverErr <- err
						return
					}
					if srv.ConnectionState().ServerName != host {
						serverErr <- io.ErrUnexpectedEOF
						return
					}
					_, err := srv.Write([]byte("pong"))
					serverErr <- err
				}()

				cli := tls.Client(cRaw, &tls.Config{
					ServerName:         host,
					InsecureSkipVerify: true,
					MinVersion:         ver,
					MaxVersion:         ver,
				})
				if err := cli.Handshake(); err != nil {
					t.Fatalf("client Handshake failed: %v", err)
				}
				reply := make([]byte, 4)
				if _, err := io.ReadFull(cli, reply); err != nil {
					t.Fatalf("client Read failed: %v", err)
				}
				if string(reply) != "pong" {
					t.Fatalf("reply=%q, want pong", string(reply))
				}
				if err := <-serverErr; err != nil {
					t.Fatalf("server error: %v", err)
				}
			})
		}
	}
}

func TestGetHostAndGetRequestHost(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantHost    string
		wantReqHost string
	}{
		{
			name:        "standard_http11",
			input:       "GET /index.html HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
			wantHost:    "example.com",
			wantReqHost: "example.com",
		},
		{
			name:        "lowercase_with_port_and_ows",
			input:       "GET / HTTP/1.1\r\nhost:\t  sub.example.com:8080  \r\n\r\n",
			wantHost:    "sub.example.com:8080",
			wantReqHost: "sub.example.com:8080",
		},
		{
			name:        "ignores_host_in_post_body",
			input:       "POST /upload HTTP/1.1\r\nContent-Length: 24\r\n\r\nHost: body.example.com\r\n",
			wantHost:    "",
			wantReqHost: "",
		},
		{
			name:        "body_chunk_starting_with_host",
			input:       "Host: body.example.com\r\nmore data\r\n",
			wantHost:    "body.example.com",
			wantReqHost: "",
		},
		{
			name:        "truncated_without_newline",
			input:       "GET / HTTP/1.1\r\nHost: partial.example",
			wantHost:    "",
			wantReqHost: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := []byte(tt.input)
			off, length := GetHost(b)
			got := ""
			if length > 0 {
				got = string(b[off : off+length])
			}
			if got != tt.wantHost {
				t.Fatalf("GetHost=%q (off=%d len=%d), want %q", got, off, length, tt.wantHost)
			}

			rOff, rLen := GetRequestHost(b)
			gotReq := ""
			if rLen > 0 {
				gotReq = string(b[rOff : rOff+rLen])
			}
			if gotReq != tt.wantReqHost {
				t.Fatalf("GetRequestHost=%q, want %q", gotReq, tt.wantReqHost)
			}
		})
	}
}
