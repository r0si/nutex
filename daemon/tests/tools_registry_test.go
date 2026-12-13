package tests

import (
	"context"
	"strings"
	"testing"

	"nutex/daemon/internal/model"
	"nutex/daemon/internal/policy"
	"nutex/daemon/internal/requester"
	"nutex/daemon/internal/scope"
	"nutex/daemon/internal/skill"
	"nutex/daemon/internal/tool"
)

// TestAllToolsRegistered 全部工具都要出现在 Specs 里 —— 少一个 agent 就少一种能力。
func TestAllToolsRegistered(t *testing.T) {
	g := scope.New(scope.Manifest{
		Target: "http://127.0.0.1:1", ScopeHosts: []string{"127.0.0.1"},
		AllowedPorts: []int{1}, AllowPrivateIPs: true, MaxRPS: 100,
	})
	pl := policy.Default()
	pe, _ := policy.New(pl)
	rq := requester.New(g, pe, nil)

	reg := tool.Build(tool.Deps{
		RQ:        rq,
		Clusters:  func() []model.ClusterCard { return nil },
		Fetch:     func(int64) (model.Exchange, bool) { return model.Exchange{}, false },
		Poll:      func(string, int) []model.OOBCallback { return nil },
		Clamp:     func(u string) (string, bool) { return u, true },
		Sessions:  func() []tool.SessionInfo { return nil },
		Skills:    skill.Load(),
		SessionRoles: func() []string { return nil },
		Recent:    func(int) []tool.PageRef { return nil },
		OnResult:  func(string, string, int, int) {},
	})

	want := []string{
		"list_endpoints", "send_request", "get_response", "remember",
		"login", "set_session", "list_sessions",
		"compare_sessions", "enum_idor",
		"list_forms", "scan_unauth", "map_access",
		"list_skills", "read_skill",
	}
	specs := reg.Specs()
	have := map[string]bool{}
	for _, s := range specs {
		have[s.Name] = true
		if s.Desc == "" {
			t.Errorf("%s 缺描述 —— 模型不知道什么时候用它", s.Name)
		}
		if s.Params == nil {
			t.Errorf("%s 缺参数声明", s.Name)
		}
	}
	var missing []string
	for _, w := range want {
		if !have[w] {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("缺工具: %v\n实际注册: %v", missing, keys(have))
	}
	t.Logf("已注册 %d 个工具: %v", len(specs), keys(have))
}

// TestToolSpecsSerialize 工具声明要能序列化进 prompt。
func TestToolSpecsSerialize(t *testing.T) {
	reg := tool.NewRegistry()
	reg.Add(tool.ListEndpoints{})
	reg.Add(tool.MapAccess{})
	js := tool.SpecsJSON(reg.Specs())
	if !strings.Contains(js, "list_endpoints") || !strings.Contains(js, "map_access") {
		t.Errorf("序列化缺工具: %s", js)
	}
	if t.Failed() {
		return
	}
	t.Logf("序列化 %d 字节", len(js))
}

// TestUnknownToolCall 调不存在的工具要返回错误而不是 panic。
func TestUnknownToolCall(t *testing.T) {
	reg := tool.NewRegistry()
	out := reg.Call(context.Background(), "rm_rf", nil)
	if out.OK {
		t.Error("未知工具不该成功")
	}
	if !strings.Contains(out.Err, "未知工具") {
		t.Errorf("错误信息不对: %s", out.Err)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// 稳定顺序
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
