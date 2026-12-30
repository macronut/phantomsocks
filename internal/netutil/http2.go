package netutil

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/http2"
)

// ParseHTTP2MetaResponse converts an HTTP/2 response MetaHeadersFrame into an *http.Response.
func ParseHTTP2MetaResponse(f *http2.MetaHeadersFrame) (*http.Response, error) {
	statusStr := ""
	hdr := make(http.Header)
	for _, hf := range f.Fields {
		if hf.Name == ":status" {
			statusStr = hf.Value
			continue
		}
		if strings.HasPrefix(hf.Name, ":") {
			continue
		}
		hdr.Add(hf.Name, hf.Value)
	}
	code, err := strconv.Atoi(statusStr)
	if err != nil || code < 100 || code > 599 {
		return nil, fmt.Errorf("invalid HTTP/2 response :status %q", statusStr)
	}
	return &http.Response{
		StatusCode: code,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		ProtoMinor: 0,
		Header:     hdr,
	}, nil
}

// WriteHTTP2HeaderBlock fragments an HPACK-encoded header block across HEADERS
// and CONTINUATION frames honoring maxFrame.
func WriteHTTP2HeaderBlock(fr *http2.Framer, streamID uint32, block []byte, maxFrame int, endStream bool) error {
	if maxFrame <= 0 {
		maxFrame = 16384
	}
	first := true
	for len(block) > 0 {
		chunk := min(len(block), maxFrame)
		endHeaders := chunk == len(block)
		var err error
		if first {
			err = fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      streamID,
				BlockFragment: block[:chunk],
				EndHeaders:    endHeaders,
				EndStream:     endStream,
			})
			first = false
		} else {
			err = fr.WriteContinuation(streamID, endHeaders, block[:chunk])
		}
		if err != nil {
			return err
		}
		block = block[chunk:]
	}
	return nil
}
