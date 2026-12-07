//go:build tunnel

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	heUpdateURL       = "https://ipv4.tunnelbroker.net/nic/update"
	heUserAgent       = "phantomsocks HE endpoint updater"
	heMaxResponse     = 1024
	heDefaultInterval = 5 * time.Minute
	heMinInterval     = time.Minute
)

type heFetch func(ctx context.Context, endpoint, username, key string, local netip.Addr) ([]byte, error)

type heSettings struct {
	tunnelID string
	username string
	key      string
	interval time.Duration
}

func parseHEConfig(cfg *Settings, protocol string) (*heSettings, error) {
	if cfg == nil {
		return nil, nil
	}
	key := cfg.UpdateKey
	if key == "" {
		key = cfg.Password
	}
	if cfg.TunnelID == "" && cfg.Username == "" && key == "" && cfg.Interval == 0 {
		return nil, nil
	}
	if protocol != Protocol6in4 {
		return nil, errors.New("HE endpoint updates require protocol 6in4")
	}
	id, err := strconv.ParseUint(cfg.TunnelID, 10, 64)
	if err != nil || id == 0 || cfg.Username == "" || strings.Contains(cfg.Username, ":") || key == "" {
		return nil, errors.New("HE requires a positive tunnel_id, username, and update_key or password")
	}
	interval := heDefaultInterval
	if cfg.Interval != 0 {
		interval = time.Duration(cfg.Interval) * time.Second
		if interval < heMinInterval {
			return nil, errors.New("HE update interval must be at least 60 seconds")
		}
	}
	return &heSettings{
		tunnelID: cfg.TunnelID,
		username: cfg.Username,
		key:      key,
		interval: interval,
	}, nil
}

type heUpdater struct {
	settings   heSettings
	lastPublic netip.Addr
	// Injectable endpoint for tests; production always uses heUpdateURL.
	endpoint string
}

func (u *heUpdater) update(ctx context.Context, fetch heFetch, public netip.Addr) error {
	if public == u.lastPublic {
		return nil
	}
	endpoint := u.endpoint
	if endpoint == "" {
		endpoint = heUpdateURL
	}
	requestURL, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("invalid HE update request")
	}
	query := requestURL.Query()
	query.Set("hostname", u.settings.tunnelID)
	query.Set("myip", public.String())
	requestURL.RawQuery = query.Encode()

	body, err := fetch(ctx, requestURL.String(), u.settings.username, u.settings.key, public)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 || (fields[0] != "good" && fields[0] != "nochg") {
		if len(fields) > 0 {
			switch fields[0] {
			case "badauth", "nohost", "abuse", "911", "dnserr", "badagent", "!donator", "notfqdn", "numhost":
				return fmt.Errorf("HE update rejected: %s", fields[0])
			}
		}
		return errors.New("HE update returned an unexpected response")
	}
	if len(fields) > 1 && fields[1] != public.String() {
		return errors.New("HE update returned a different IPv4 address")
	}
	u.lastPublic = public
	slog.Info("HE tunnel endpoint updated", "tunnel_id", u.settings.tunnelID, "ipv4", public)
	return nil
}

func (s heSettings) monitor(ctx context.Context, currentIP func() netip.Addr, fetch heFetch) {
	updater := heUpdater{settings: s}
	ticker := time.NewTicker(interfacePoll)
	defer ticker.Stop()

	var retryAfter time.Time
	for {
		local := currentIP()
		if local.IsValid() && local != updater.lastPublic && !time.Now().Before(retryAfter) {
			if err := updater.update(ctx, fetch, local); err != nil && ctx.Err() == nil {
				slog.Error("HE automatic update failed", "tunnel_id", s.tunnelID, "err", err, "retry_in", s.interval)
				retryAfter = time.Now().Add(s.interval)
			} else {
				retryAfter = time.Time{}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func newHEFetcher() heFetch {
	return func(ctx context.Context, endpoint, username, key string, local netip.Addr) ([]byte, error) {
		client, transport := heHTTPClient(local)
		defer transport.CloseIdleConnections()
		return fetchHEHTTP(ctx, client, endpoint, username, key)
	}
}

// Direct IPv4 HTTPS pinned to the same local address as the outer tunnel.
func heHTTPClient(local netip.Addr) (*http.Client, *http.Transport) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: &net.TCPAddr{IP: local.AsSlice()},
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, transport
}

func fetchHEHTTP(ctx context.Context, client *http.Client, endpoint, username, key string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("invalid HE update request")
	}
	req.SetBasicAuth(username, key)
	req.Header.Set("User-Agent", heUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("HE update request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HE update HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, heMaxResponse+1))
	if err != nil || len(body) > heMaxResponse {
		return nil, errors.New("read HE update response failed or response exceeded size limit")
	}
	return body, nil
}
