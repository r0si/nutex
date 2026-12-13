package tests

import (
	"errors"
	"strings"
	"testing"

	"nutex/daemon/internal/exttool"
)

func defByName(t *testing.T, name string) exttool.Definition {
	t.Helper()
	for _, d := range exttool.Definitions {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("未定义的工具 %s", name)
	return exttool.Definition{}
}

// 外部工具的命令行由固定模板生成，目标必须在 scope 内。
func TestExternalScopeGuard(t *testing.T) {
	def := defByName(t, "whatweb")
	scope := exttool.Scope{Host: "demo.example", Ports: []string{"443"}}

	if _, err := def.Build(exttool.Params{URL: "https://demo.example/a?x=1"}, scope); err != nil {
		t.Fatalf("同 host 应放行: %v", err)
	}
	if _, err := def.Build(exttool.Params{URL: "https://evil.example/"}, scope); !errors.Is(err, exttool.ErrOutOfScope) {
		t.Errorf("外域应 ErrOutOfScope，实际 %v", err)
	}
	if _, err := def.Build(exttool.Params{URL: "https://demo.example:8443/"}, scope); !errors.Is(err, exttool.ErrOutOfScope) {
		t.Errorf("非允许端口应 ErrOutOfScope，实际 %v", err)
	}
}

// sqlmap 只能跑检测档：必须带 param，参数必须真实存在，且模板里不能出现 dump/os-shell。
func TestExternalSQLMapTemplateIsSafe(t *testing.T) {
	def := defByName(t, "sqlmap")
	scope := exttool.Scope{Host: "demo.example", Ports: []string{"443"}}
	u := "https://demo.example/item?id=1"

	if _, err := def.Build(exttool.Params{URL: u}, scope); !errors.Is(err, exttool.ErrUnsupported) {
		t.Errorf("缺 param 应 ErrUnsupported，实际 %v", err)
	}
	if _, err := def.Build(exttool.Params{URL: u, Param: "page"}, scope); !errors.Is(err, exttool.ErrUnsupported) {
		t.Errorf("param 不在查询串应 ErrUnsupported，实际 %v", err)
	}
	args, err := def.Build(exttool.Params{URL: u, Param: "id"}, scope)
	if err != nil {
		t.Fatalf("合法参数被拒: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, must := range []string{"--batch", "--smart", "--level=1", "--risk=1", "--parse-errors"} {
		if !strings.Contains(joined, must) {
			t.Errorf("检测档参数缺 %s：%s", must, joined)
		}
	}
	for _, ban := range []string{"--dump", "--os-shell", "--os-pwn", "--file-write", "--sql-shell", "--passwords"} {
		if strings.Contains(joined, ban) {
			t.Errorf("模板里不该出现 %s（越权到取数据/执行命令）：%s", ban, joined)
		}
	}
}

// nmap 只扫目标自己的端口，不做网段扫描。
func TestExternalNmapPortScope(t *testing.T) {
	def := defByName(t, "nmap")
	scope := exttool.Scope{Host: "demo.example", Ports: []string{"443"}}
	args, err := def.Build(exttool.Params{URL: "https://demo.example/"}, scope)
	if err != nil {
		t.Fatalf("nmap build: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-p 443") {
		t.Errorf("应只扫目标端口: %s", joined)
	}
	if strings.Contains(joined, "-p-") || strings.Contains(joined, "--top-ports") {
		t.Errorf("不该出现全端口/常见端口扫描: %s", joined)
	}
}

// 未安装的工具必须优雅失败，而不是 panic 或静默。
func TestExternalMissingTool(t *testing.T) {
	tool := exttool.Tool{Def: defByName(t, "whatweb"), Available: false, Missing: "install me"}
	_, err := tool.Run(nil, exttool.Params{URL: "https://demo.example/"}, exttool.Scope{Host: "demo.example"})
	if !errors.Is(err, exttool.ErrNotInstalled) {
		t.Errorf("未安装应 ErrNotInstalled，实际 %v", err)
	}
}
