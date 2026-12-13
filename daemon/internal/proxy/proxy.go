// Package proxy 是数据入口：本地 MITM 代理。
//
// 黑盒场景下最自然的方式 —— 操作员在浏览器里正常操作目标站点，
// 代理在后台把**所有**流量拦下来，清洗后进折叠层。
//
// 架构上它只是一个"流量源"：真正的发包仍然走 Requester（红线 R2），
// 所以代理本身也要过 Scope / Policy / Audit。这意味着即使浏览器想访问
// 授权范围外的地址，代理也会拒绝 —— 而不是靠操作员自觉。
package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/requester"
)

// CA 本地证书颁发机构。首次运行自动生成，之后复用。
type CA struct {
	Cert  *x509.Certificate
	Key   *rsa.PrivateKey
	PEM   []byte
	dir   string
	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// LoadOrCreateCA 从 dir 载入 CA；不存在则生成 4096 位 RSA 根证书。
func LoadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	crtPath := filepath.Join(dir, "nutex-ca.crt")
	keyPath := filepath.Join(dir, "nutex-ca.key")

	if crt, err := os.ReadFile(crtPath); err == nil {
		if key, err2 := os.ReadFile(keyPath); err2 == nil {
			certBlock, _ := pem.Decode(crt)
			keyBlock, _ := pem.Decode(key)
			if certBlock != nil && keyBlock != nil {
				parsed, err3 := x509.ParseCertificate(certBlock.Bytes)
				if err3 == nil {
					rsaKey, err4 := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
					if err4 == nil {
						return &CA{Cert: parsed, Key: rsaKey, PEM: crt,
							dir: dir, cache: map[string]*tls.Certificate{}}, nil
					}
				}
			}
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"NUTEX Local MITM"},
			CommonName:   "NUTEX Local CA",
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)})
	_ = os.WriteFile(crtPath, crtPEM, 0o600)
	_ = os.WriteFile(keyPath, keyPEM, 0o600)
	return &CA{Cert: cert, Key: key, PEM: crtPEM, dir: dir,
		cache: map[string]*tls.Certificate{}}, nil
}

// CAPath 返回根证书路径，供操作员安装到系统信任区。
func (c *CA) CAPath() string { return filepath.Join(c.dir, "nutex-ca.crt") }

// CertFor 为指定 host 动态签发叶证书（内存缓存）。
func (c *CA) CertFor(host string) (*tls.Certificate, error) {
	h := strings.Split(host, ":")[0]
	c.mu.Lock()
	if cert, ok := c.cache[h]; ok {
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.Unlock()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"NUTEX Local MITM"}, CommonName: h},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(h); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{h}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c.mu.Lock()
	c.cache[h] = cert
	c.mu.Unlock()
	return cert, nil
}

// ─────────────────────────────────────────── 代理

// Proxy 本地 MITM 代理。
type Proxy struct {
	CA     *CA
	RQ     *requester.Requester
	Addr   string
	Server *http.Server
	mu     sync.Mutex
	count  int
}

// New 构造代理。
func New(ca *CA, rq *requester.Requester, addr string) *Proxy {
	p := &Proxy{CA: ca, RQ: rq, Addr: addr}
	p.Server = &http.Server{
		Addr:    addr,
		Handler: p,
		// 代理要处理 CONNECT 隧道，禁用自动 HTTP/2
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	return p
}

// Start 非阻塞启动。返回的 listener 地址可能因 :0 而与 Addr 不同。
func (p *Proxy) Start() (string, error) {
	ln, err := net.Listen("tcp", p.Addr)
	if err != nil {
		return "", err
	}
	real := ln.Addr().String()
	p.Addr = real
	go func() { _ = p.Server.Serve(ln) }()
	return real, nil
}

// Stop 关闭代理。
func (p *Proxy) Stop() error { return p.Server.Close() }

// Count 已拦截请求数。
func (p *Proxy) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleTunnel(w, r)
		return
	}
	p.handlePlain(w, r)
}

// handlePlain 处理明文 HTTP。
func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	ex, err := p.forward(r, "http")
	if err != nil {
		http.Error(w, "nutex proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	p.writeResponse(w, ex)
}

// handleTunnel 处理 HTTPS CONNECT：证书中间人 + 明文解析。
func (p *Proxy) handleTunnel(w http.ResponseWriter, r *http.Request) {
	hij, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hij.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}

	cert, err := p.CA.CertFor(r.Host)
	if err != nil {
		conn.Close()
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"}, // 强制降级，抓包可解析
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(120 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		if req.URL.Host == "" {
			req.URL.Host = r.Host
		}
		ex, err := p.forward(req, "https")
		if err != nil {
			return
		}
		if err := p.serialize(ex).Write(tlsConn); err != nil {
			return
		}
	}
}

// forward 把请求交给 Requester —— 代理自己也过 Scope / Policy / Audit。
func (p *Proxy) forward(r *http.Request, scheme string) (model.Exchange, error) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if r.Body != nil {
		r.Body.Close()
	}
	target := r.URL.String()
	if !strings.HasPrefix(target, "http") {
		host := r.Host
		if host == "" {
			host = r.URL.Host
		}
		target = scheme + "://" + host + r.URL.RequestURI()
	}
	headers := map[string]string{}
	for k, v := range r.Header {
		if isHopByHop(k) {
			continue
		}
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}
	ex, err := p.RQ.SendOnce(model.Request{
		Method: r.Method, URL: target, Headers: headers, Body: body,
		HypothesisID: "proxy", Risk: model.RiskL0, Via: "proxy",
	})
	if err != nil {
		return ex, err
	}
	p.mu.Lock()
	p.count++
	p.mu.Unlock()
	return ex, nil
}

// serialize 把 Exchange 变成 http.Response。
func (p *Proxy) serialize(ex model.Exchange) *http.Response {
	h := http.Header{}
	for k, v := range ex.Resp.Headers {
		if isHopByHop(k) {
			continue
		}
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode:    ex.Resp.Status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(string(ex.Resp.Body))),
		ContentLength: int64(len(ex.Resp.Body)),
		Request:       &http.Request{Method: "GET", URL: mustURL(ex.Req.URL)},
	}
}

func (p *Proxy) writeResponse(w http.ResponseWriter, ex model.Exchange) {
	for k, v := range ex.Resp.Headers {
		if isHopByHop(k) {
			continue
		}
		w.Header().Set(k, v)
	}
	w.WriteHeader(ex.Resp.Status)
	_, _ = w.Write(ex.Resp.Body)
}

func mustURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		return &url.URL{Path: "/"}
	}
	return u
}

var hopByHop = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true,
	"proxy-authenticate": true, "proxy-authorization": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true,
	"content-length": false, // 需要保留
}

func isHopByHop(k string) bool {
	return hopByHop[strings.ToLower(k)]
}

// GenCA 生成独立的 CA 目录（供 CLI --init-ca 使用）。
func GenCA(dir string) (*CA, error) { return LoadOrCreateCA(dir) }

// Describe 给操作员看的一段说明。
func (p *Proxy) Describe() string {
	return fmt.Sprintf(
		"NUTEX MITM 代理已启动: %s\n"+
			"  1) 系统代理指向 http://%s\n"+
			"  2) 信任根证书: %s\n"+
			"  3) 浏览器正常操作目标站点，流量自动入库\n",
		p.Addr, p.Addr, p.CA.CAPath())
}
