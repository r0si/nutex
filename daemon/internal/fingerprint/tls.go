package fingerprint

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// probeTLS 取一次 TLS 握手信息。
//
// 优先走 HTTPS 请求（这样能复用 HTTPS_PROXY / NO_PROXY，和爬虫同一条出口）；
// 直连失败再退回裸握手 —— 有些目标只允许特定出口，裸拨只会超时。
//
// InsecureSkipVerify 是必须的：自签/过期证书本身就是资产信息，
// 不能因为校验失败就看不到。
func probeTLS(host, port string, timeout time.Duration) *TLSInfo {
	if host == "" {
		return nil
	}
	if info := tlsViaProxy(host, port, timeout); info != nil {
		return info
	}
	return tlsDirect(host, port, timeout)
}

func tlsViaProxy(host, port string, timeout time.Duration) *TLSInfo {
	tr := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		ForceAttemptHTTP2: false,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.TLS == nil {
		return nil
	}
	return infoFromState(*resp.TLS)
}

func tlsDirect(host, port string, timeout time.Duration) *TLSInfo {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		return nil
	}
	defer conn.Close()
	return infoFromState(conn.ConnectionState())
}

func infoFromState(st tls.ConnectionState) *TLSInfo {
	info := &TLSInfo{
		Version: tls.VersionName(st.Version),
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
	}
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		info.Issuer = c.Issuer.String()
		info.Subject = c.Subject.String()
		info.NotAfter = c.NotAfter.Format("2006-01-02")
		info.DaysLeft = int(time.Until(c.NotAfter).Hours() / 24)
		info.SelfSigned = c.Subject.String() == c.Issuer.String()
	}
	return info
}
