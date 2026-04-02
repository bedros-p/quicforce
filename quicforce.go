package quicforce

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type Client struct {
	h3Transport  *http3.Transport
	conns        map[string]*http3.ClientConn
	transports   map[string]*quic.Transport
	dnsCache     map[string]*net.UDPAddr
	pinnedAddr   *net.UDPAddr // Global pinned address for the session
	PinToFirstIP bool         // Option to use the first resolved IP for everything
	mu           sync.Mutex
}

func NewClient() *Client {
	return &Client{
		h3Transport: &http3.Transport{
			EnableDatagrams: true,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{http3.NextProtoH3},
			},
		},
		conns:      make(map[string]*http3.ClientConn),
		transports: make(map[string]*quic.Transport),
		dnsCache:   make(map[string]*net.UDPAddr),
	}
}

func (c *Client) resolveOnce(addr string) (*net.UDPAddr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// If PinToFirstIP is enabled and we already have a pinned address, return it
	if c.PinToFirstIP && c.pinnedAddr != nil {
		return c.pinnedAddr, nil
	}

	if resolved, ok := c.dnsCache[addr]; ok {
		return resolved, nil
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}

	c.dnsCache[addr] = udpAddr

	// If this is the first resolution and pinning is enabled, save it
	if c.PinToFirstIP && c.pinnedAddr == nil {
		c.pinnedAddr = udpAddr
	}

	return udpAddr, nil
}

func (c *Client) getConn(ctx context.Context, hostname string, addr string) (*http3.ClientConn, error) {
	udpAddr, err := c.resolveOnce(addr)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// We still key connections by the actual IP+Port we're talking to
	connKey := udpAddr.String()
	if conn, ok := c.conns[connKey]; ok {
		return conn, nil
	}

	rIP := udpAddr.IP.String()
	tr, ok := c.transports[rIP]
	if !ok {
		host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, err
		}
		tr = &quic.Transport{
			Conn: host,
		}
		c.transports[rIP] = tr
	}

	tlsCfg := c.h3Transport.TLSClientConfig.Clone()
	if hostname != "" {
		tlsCfg.ServerName = hostname
	}

	dialer, err := tr.DialEarly(ctx, udpAddr, tlsCfg, c.h3Transport.QUICConfig)
	if err != nil {
		return nil, err
	}

	h3Conn := c.h3Transport.NewClientConn(dialer)
	<-dialer.HandshakeComplete()

	c.conns[connKey] = h3Conn
	return h3Conn, nil
}

type RequestOptions struct {
	Method      string
	URL         string
	Headers     http.Header
	Body        io.Reader
	DiscardBody bool
	RemoteAddr  string
}

func (c *Client) Do(ctx context.Context, opts RequestOptions) (*http.Response, error) {
	req, err := http.NewRequest(opts.Method, opts.URL, opts.Body)
	if err != nil {
		return nil, err
	}

	for k, vs := range opts.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	hostname := req.URL.Hostname()
	addr := opts.RemoteAddr
	if addr == "" {
		port := req.URL.Port()
		if port == "" {
			port = "443"
		}
		addr = net.JoinHostPort(hostname, port)
	}

	conn, err := c.getConn(ctx, hostname, addr)
	if err != nil {
		return nil, err
	}

	str, err := conn.OpenRequestStream(ctx)
	if err != nil {
		udpAddr, _ := c.resolveOnce(addr)
		c.mu.Lock()
		delete(c.conns, udpAddr.String())
		c.mu.Unlock()
		
		conn, err = c.getConn(ctx, hostname, addr)
		if err != nil {
			return nil, err
		}
		str, err = conn.OpenRequestStream(ctx)
		if err != nil {
			return nil, err
		}
	}

	err = str.SendRequestHeader(req)
	if err != nil {
		return nil, err
	}

	if opts.Body != nil && opts.Method != "GET" && opts.Method != "HEAD" {
		go func() {
			defer str.Close()
			io.Copy(str, opts.Body)
		}()
	} else {
		str.Close()
	}

	resp, err := str.ReadResponse()
	if err != nil {
		return nil, err
	}

	if opts.DiscardBody || opts.Method == "HEAD" {
		resp.Body.Close()
		resp.Body = io.NopCloser(io.LimitReader(nil, 0))
	}

	return resp, nil
}

func (c *Client) Head(ctx context.Context, url string, headers http.Header) (*http.Response, error) {
	return c.Do(ctx, RequestOptions{Method: "HEAD", URL: url, Headers: headers, DiscardBody: true})
}

func (c *Client) Get(ctx context.Context, url string, headers http.Header, discardBody bool) (*http.Response, error) {
	return c.Do(ctx, RequestOptions{Method: "GET", URL: url, Headers: headers, DiscardBody: discardBody})
}

func (c *Client) Post(ctx context.Context, url string, headers http.Header, body io.Reader, discardBody bool) (*http.Response, error) {
	return c.Do(ctx, RequestOptions{Method: "POST", URL: url, Headers: headers, Body: body, DiscardBody: discardBody})
}

func (c *Client) Put(ctx context.Context, url string, headers http.Header, body io.Reader, discardBody bool) (*http.Response, error) {
	return c.Do(ctx, RequestOptions{Method: "PUT", URL: url, Headers: headers, Body: body, DiscardBody: discardBody})
}

func (c *Client) Patch(ctx context.Context, url string, headers http.Header, body io.Reader, discardBody bool) (*http.Response, error) {
	return c.Do(ctx, RequestOptions{Method: "PATCH", URL: url, Headers: headers, Body: body, DiscardBody: discardBody})
}
