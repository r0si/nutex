// Package web 把控制台前端嵌进二进制。
//
// 方案三的取舍：前端独立开发（纯静态，随时换框架），构建产物 embed 进 daemon，
// 交付时仍然是一个 exe。后期要用 Tauri 套壳，直接指到这个目录即可，不用改一行 Go。
package web

import (
	_ "embed"
	"net/http"
)

//go:embed index.html
var indexHTML []byte

// Handler 返回前端静态服务。
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})
	return mux
}
