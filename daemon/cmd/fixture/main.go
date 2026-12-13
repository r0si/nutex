// Command fixture 是一个带洞的演示靶场，用来验证 NUTEX 全链路。
//
//	nutexd -target http://127.0.0.1:18080 -proxy 127.0.0.1:8899 -collect 5s
//
// 仅用于本地演示 / 回归测试。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"html"
	"log"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var filler = strings.Repeat("<div class='row'><span>item</span><p>lorem ipsum dolor sit amet ", 40)

func vitals(n int) string { return strings.Repeat(filler, n) }

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "监听地址")
	flag.Parse()

	mux := http.NewServeMux()

	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("static content ", 50))
	})

	// SQLi：布尔盲注 + 报错注入
	mux.HandleFunc("/product", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(id, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>You have an error in your SQL syntax "+
				"near '%s' at line 1</pre>", id)
			return
		}
		if strings.Contains(strings.ToUpper(id), "AND 1=2") || id == "" || id == "0" {
			fmt.Fprint(w, "<h1>Products</h1><p>No products found.</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Products</h1>%s<div>id=%s</div>", vitals(3), id)
	})

	// 反射型 XSS
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		kw := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(kw, "<svg onload=") {
			fmt.Fprintf(w, `<h1>Search</h1><div class="res">%s</div>%s`, kw, vitals(1))
			return
		}
		fmt.Fprintf(w, `<h1>Search</h1><div class="res">%s</div>%s`,
			html.EscapeString(kw), vitals(1))
	})

	// 开放重定向
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		nxt := r.URL.Query().Get("next")
		if strings.HasPrefix(nxt, "//") || strings.HasPrefix(nxt, "http") {
			w.Header().Set("Location", nxt)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", "/home")
		w.WriteHeader(http.StatusFound)
	})

	// 噪音源：反射参数，但正文长度每次随机（模拟推荐位/广告位抖动）
	mux.HandleFunc("/random", func(w http.ResponseWriter, r *http.Request) {
		ts := r.URL.Query().Get("ts")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<h1>feed</h1><span>%s</span>%s", ts, vitals(rand.Intn(8)+1))
	})

	// ── 命令注入靶点：后端把 cmd 当作系统命令参数（演示用确定性输出，不启动真实 shell）
	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.URL.Query().Get("cmd")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if strings.Contains(cmd, ";id") || strings.Contains(cmd, "|id") || strings.Contains(cmd, "$(id)") {
			fmt.Fprint(w, "uid=1000(nutex) gid=1000(nutex) groups=1000(nutex)\n")
			return
		}
		fmt.Fprintf(w, "command accepted: %s", cmd)
	})

	// 隐藏接口（真实项目里这类接口只在 JS 里出现）
	// ── SSRF 靶点：服务端请求外部 URL（模拟"获取远程图片/文件"）
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<h1>400</h1><p>missing url</p>")
			return
		}
		cl := &http.Client{Timeout: 3 * time.Second}
		resp, err := cl.Get(target)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "<h1>502</h1><p>fetch failed: %s</p>", err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fmt.Fprintf(w, "<h1>远程内容</h1><pre>%s</pre>", body)
	})

	// ── 时间盲注靶点：id 里带 SLEEP 就卡 3 秒
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(strings.ToUpper(id), "SLEEP(") {
			time.Sleep(3 * time.Second)
		}
		fmt.Fprintf(w, "<h1>Item</h1>%s", vitals(2))
	})

	// ── 登录表单靶点：带 CSRF 令牌，字段名不常规（usr/pwd）
	mux.HandleFunc("/signin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.FormValue("usr") == "demo" && r.FormValue("pwd") == "demo123" &&
				r.FormValue("_token") == "csrf-fixed-token" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "DEMO1", Path: "/"})
				fmt.Fprint(w, "<h1>ok</h1>")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<h1>bad creds</h1>")
			return
		}
		fmt.Fprint(w, `<html><body>
<form action="/signin" method="post">
  <input type="hidden" name="_token" value="csrf-fixed-token">
  <input type="text" name="usr" placeholder="账号" required>
  <input type="password" name="pwd" placeholder="密码" required>
  <button type="submit">登录</button>
</form></body></html>`)
	})

	// ── 业务流靶点：下单 → 支付
	// /order/create 不幂等：每次调用都建一个新订单（真实世界里这会导致重复下单）
	// /order/pay    不幂等：重复支付也返回"支付成功"（真实世界里这会导致重复扣款）
	var orderSeq int64
	mux.HandleFunc("/order/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		id := atomic.AddInt64(&orderSeq, 1) + 1000
		price := r.FormValue("price")
		if price == "" {
			price = strconv.Itoa(100 + int(id%7)*10)
		}
		// 刻意不校验 price：负数、0、超大值一律接受 —— "金额可篡改"的逻辑漏洞
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"order_id":%d,"status":"created","amount":%s}`, id, price)
	})

	mux.HandleFunc("/order/pay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"msg":"支付成功","order_id":%s,"paid_at":"%s"}`,
			r.FormValue("order_id"), time.Now().Format(time.RFC3339))
	})

	mux.HandleFunc("/order/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"code":0,"order_id":%s,"status":"paid"}`,
			r.URL.Query().Get("order_id"))
	})

	mux.HandleFunc("/api/v1/user/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0,
			"data": []map[string]any{{"uid": 1, "mail": "a@x.com"}}})
	})

	// ── 越权靶点：/api/invoice?id=N，资源 1-3 属于 A，4-6 属于 B。
	// 服务端只校验"是否登录"，不校验归属 —— 这就是典型的水平越权。
	mux.HandleFunc("/api/invoice", func(w http.ResponseWriter, r *http.Request) {
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if sid == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<h1>401 Unauthorized</h1>")
			return
		}
		id := r.URL.Query().Get("id")
		n, err := strconv.Atoi(id)
		if err != nil || n < 1 || n > 6 {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<h1>404</h1><p>invoice not found</p>")
			return
		}
		owner := "A"
		if n >= 4 {
			owner = "B"
		}
		// 注意：这里刻意不判断 owner 是否等于当前 sid —— 漏洞所在
		fmt.Fprintf(w, `<h1>Invoice #%d</h1>
<table><tr><td>invoice_id</td><td>%d</td></tr>
<tr><td>owner</td><td>%s</td></tr>
<tr><td>amount</td><td>%d.00 CNY</td></tr>
<tr><td>address</td><td>北京市朝阳区示例路 %d 号</td></tr></table>%s`,
			n, n, owner, n*137, n*11, vitals(1))
	})

	// ── 路径参数靶点：/item/{id}（资源 ID 在路径里，不在 query）
	mux.HandleFunc("/item/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/item/")
		id := strings.Trim(rest, "/")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(id, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>SQLState[42000]: Syntax error near '%s'</pre>", id)
			return
		}
		if strings.Contains(strings.ToUpper(id), "AND 1=2") || id == "" {
			fmt.Fprint(w, "<h1>Item</h1><p>not found</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Item %s</h1>%s", html.EscapeString(id), vitals(2))
	})

	// ── Discuz 风格：/thread-12345-1-1.html（复合路径段）
	mux.HandleFunc("/thread-", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		base := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/thread-"), ".html")
		parts := strings.Split(base, "-")
		tid := parts[0]
		if strings.Contains(tid, "'") {
			fmt.Fprintf(w, "<h1>Error</h1><pre>You have an error in your SQL syntax near '%s'</pre>", tid)
			return
		}
		if strings.Contains(strings.ToUpper(tid), "AND 1=2") {
			fmt.Fprint(w, "<h1>Thread</h1><p>帖子不存在</p>")
			return
		}
		fmt.Fprintf(w, "<h1>Thread %s</h1>%s", html.EscapeString(tid), vitals(2))
	})

	// 大量动态 id 资源
	mux.HandleFunc("/user/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<h1>Invoice</h1>%s%s", vitals(2), r.URL.Path)
	})

	// 首页：给爬虫一个入口（真实站点都有导航，靶场也得有，否则起步爬取无从下手）
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<h1>404</h1>")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>NUTEX fixture</title></head><body>
<h1>NUTEX 演示靶场</h1>
<ul>
  <li><a href="/product?id=1">商品详情</a></li>
  <li><a href="/product?id=2">商品详情 2</a></li>
  <li><a href="/search?q=widget">搜索</a></li>
  <li><a href="/redirect?next=/home">跳转</a></li>
  <li><a href="/api/v1/user/list?uid=1">用户列表</a></li>
  <li><a href="/api/invoice?id=1">发票 1</a></li>
  <li><a href="/api/invoice?id=4">发票 4</a></li>
  <li><a href="/fetch?url=https://example.com">远程获取</a></li>
  <li><a href="/exec?cmd=status">命令状态</a></li>
  <li><a href="/signin">登录</a></li>
  <li><a href="/slow?id=1">商品详情（慢查询）</a></li>
  <li><a href="/order/status?order_id=1001">订单状态</a></li>
  <li><a href="/item/123">商品 123（路径参数）</a></li>
  <li><a href="/item/456">商品 456（路径参数）</a></li>
  <li><a href="/thread-12345-1-1.html">帖子（Discuz 风格）</a></li>
  <li><a href="/static/app.js">静态资源</a></li>
</ul>
<div>%s</div>
</body></html>`, vitals(1))
	})

	log.Printf("fixture 靶场: http://%s", *addr)
	log.Printf("  /product?id=1  /search?q=x  /redirect?next=/home  /random?ts=1  /api/v1/user/list?uid=1")
	srv := &http.Server{Addr: *addr, Handler: mux,
		ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
