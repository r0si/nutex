package textx

import "testing"

// GBK 编码的「偶久网」标题片段（title 用 GBK 存的国内站很常见）。
func gbkTitle() []byte {
	return []byte{
		0x3c, 0x74, 0x69, 0x74, 0x6c, 0x65, 0x3e, // <title>
		0xc5, 0xbc, 0xbe, 0xc3, 0xcd, 0xf8, // 偶久网 (GBK)
		0x3c, 0x2f, 0x74, 0x69, 0x74, 0x6c, 0x65, 0x3e, // </title>
	}
}

func TestToUTF8UTF8PassThrough(t *testing.T) {
	in := []byte(`<title>魔兽地图</title>`)
	if got := ToUTF8(in, "text/html; charset=utf-8"); got != string(in) {
		t.Fatalf("utf-8 body 不应被改动: %q", got)
	}
}

func TestToUTF8GBKFromContentType(t *testing.T) {
	got := ToUTF8(gbkTitle(), "text/html; charset=gbk")
	want := "<title>偶久网</title>"
	if got != want {
		t.Fatalf("gbk 解码错误: got %q want %q", got, want)
	}
}

func TestToUTF8GBKFromMeta(t *testing.T) {
	body := append([]byte(`<meta charset="gb2312">`), gbkTitle()...)
	got := ToUTF8(body, "text/html")
	if !contains(got, "偶久网") {
		t.Fatalf("meta charset 未生效: %q", got)
	}
}

func TestToUTF8UndelcaredGBK(t *testing.T) {
	// 没有 charset 声明，但正文是 GBK —— 兜底也要能解对。
	got := ToUTF8(gbkTitle(), "")
	if !contains(got, "偶久网") {
		t.Fatalf("gb18030 兜底未生效: %q", got)
	}
}

func TestCharsetAndMeta(t *testing.T) {
	if c := Charset("text/html; charset=GBK"); c != "gbk" {
		t.Fatalf("charset 解析错误: %q", c)
	}
	if c := MetaCharset([]byte(`<meta http-equiv="Content-Type" content="text/html; charset=gb2312">`)); c != "gb2312" {
		t.Fatalf("meta 解析错误: %q", c)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
