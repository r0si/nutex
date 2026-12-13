package tests

import (
	"strings"
	"testing"

	"nutex/daemon/internal/requester"
)

// 同一个号的两个会话只差 sid/lastvisit，身份必须算同一个；
// 否则越权对照会拿"自己和自己"比出相似度 1.00，报出假洞。
func TestIdentityKeyIgnoresVolatileCookies(t *testing.T) {
	a := map[string]string{"Cookie": "discuz_2132_auth=AAA; discuz_2132_saltkey=K; discuz_2132_sid=S1; discuz_2132_lastvisit=100"}
	b := map[string]string{"Cookie": "discuz_2132_auth=AAA; discuz_2132_saltkey=K; discuz_2132_sid=S2; discuz_2132_lastvisit=200; discuz_2132_lip=1.2.3.4"}
	if requester.IdentityKey(a) != requester.IdentityKey(b) {
		t.Fatalf("同一 auth 应视为同一身份：%q vs %q", requester.IdentityKey(a), requester.IdentityKey(b))
	}
}

func TestIdentityKeyDistinguishesUsers(t *testing.T) {
	a := map[string]string{"Cookie": "discuz_2132_auth=AAA; discuz_2132_sid=S1"}
	b := map[string]string{"Cookie": "discuz_2132_auth=BBB; discuz_2132_sid=S1"}
	if requester.IdentityKey(a) == requester.IdentityKey(b) {
		t.Fatal("不同 auth 必须是不同身份")
	}
}

// 没有 auth 类 Cookie 时，sessionid 本身就是身份（多数框架如此）。
func TestIdentityKeyFallsBackToSessionCookie(t *testing.T) {
	a := map[string]string{"Cookie": "PHPSESSID=abc; theme=dark"}
	b := map[string]string{"Cookie": "PHPSESSID=xyz; theme=dark"}
	if requester.IdentityKey(a) == "" {
		t.Fatal("PHPSESSID 应被识别为身份")
	}
	if requester.IdentityKey(a) == requester.IdentityKey(b) {
		t.Fatal("不同 PHPSESSID 必须是不同身份")
	}
}

func TestIdentityKeyPrefersAuthorization(t *testing.T) {
	h := map[string]string{"Authorization": "Bearer tok-1", "Cookie": "discuz_2132_auth=AAA"}
	if got := requester.IdentityKey(h); got != "authorization:Bearer tok-1" {
		t.Errorf("应优先用 Authorization，实际 %q", got)
	}
}

func TestIdentityKeyEmpty(t *testing.T) {
	if requester.IdentityKey(nil) != "" {
		t.Error("空头应返回空指纹")
	}
	if requester.IdentityKey(map[string]string{"Cookie": "theme=dark"}) != "" {
		t.Error("只有无关 Cookie 时不应算身份")
	}
}

// 注入时把 sid/lastvisit 这类易变项删掉，但 auth 的配套项（saltkey）必须留。
func TestMinimizeCookieDropsVolatileKeepsCompanion(t *testing.T) {
	raw := "discuz_2132_auth=AAA; discuz_2132_saltkey=K; discuz_2132_sid=S1; discuz_2132_lastvisit=100; xlb_analytics_visitor=v"
	got := requester.MinimizeCookie(raw)
	if !strings.Contains(got, "discuz_2132_auth=AAA") {
		t.Errorf("auth 不能丢：%q", got)
	}
	if !strings.Contains(got, "discuz_2132_saltkey=K") {
		t.Errorf("配套项 saltkey 不能丢：%q", got)
	}
	if strings.Contains(got, "_sid=") || strings.Contains(got, "lastvisit") {
		t.Errorf("易变项应被删掉：%q", got)
	}
}

// 全是易变项时宁可原样返回，也不要把会话弄空。
func TestMinimizeCookieFallsBackWhenAllVolatile(t *testing.T) {
	raw := "sid=1; lastvisit=2; lip=3"
	if got := requester.MinimizeCookie(raw); got != raw {
		t.Errorf("全易变时应原样返回，实际 %q", got)
	}
}
