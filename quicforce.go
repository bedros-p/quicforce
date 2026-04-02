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
	h3Transport *http3.Transport
	conns       map[string]*http3.ClientConn
	transports  map[string]*quic.Transport
	mu          sync.Mutex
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
	}
}

func (c *Client) getConn(ctx context.Context, hostname string, addr string) (*http3.ClientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	connKey := addr
	if conn, ok := c.conns[connKey]; ok {
		return conn, nil
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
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
		addr = hostname + ":443"
		if req.URL.Port() != "" {
			addr = hostname + ":" + req.URL.Port()
		}
	} else if !hasPort(addr) {
		addr = addr + ":443"
	}

	conn, err := c.getConn(ctx, hostname, addr)
	if err != nil {
		return nil, err
	}

	str, err := conn.OpenRequestStream(ctx)
	if err != nil {
		c.mu.Lock()
		delete(c.conns, addr)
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

func hasPort(s string) bool {
	_, _, err := net.SplitHostPort(s)
	return err == nil
}
