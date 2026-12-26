//go:build !linux

package quic

func parseUDPSegmentSize([]byte) int { return 0 }

func parseUDPGROReceiveSize([]byte) int { return 0 }

func stripUDPGRO(oob []byte) []byte { return oob }
