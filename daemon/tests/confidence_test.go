package tests

import (
	"strings"
	"testing"

	"nutex/daemon/internal/form"
)

// 一份典型的 api 模块：真正的登录接口和一堆长得像的接口混在一起。
// 这是真实场景 —— 上一版把这些全当成登录端点，给 /tokens 也发了凭据。
var apiTableJS = "" +
	"var z={auth:{login:`/login`,logout:`/logout`,me:`/api/me`,extend:`/api/auth/extend`}," +
	"tokens:{list:`/tokens`,refresh:`/tokens/refresh`}," +
	"ai:{sessions:`/ai/sessions`,branch:`/ai/sessions/branch`}," +
	"listeners:{list:`/api/listeners`}" +
	"};\n" +
	"let r=new URLSearchParams;\n" +
	"r.append(`username`,u);r.append(`password`,p);\n" +
	"fetch(z.auth.login,{method:`POST`,headers:{\"Content-Type\":`application/x-www-form-urlencoded`}});\n"

// TestConfidenceRanksLoginHighest 真登录接口的分数必须明显高于形似接口。
func TestConfidenceRanksLoginHighest(t *testing.T) {
	got := form.LoginFromJS(apiTableJS, "https://t.com/")
	if len(got) < 2 {
		t.Fatalf("应提取到多个候选，实际 %d", len(got))
	}

	byPath := map[string]float64{}
	for _, g := range got {
		byPath[g.Action] = g.Confidence
	}
	for p, c := range byPath {
		t.Logf("%-32s %.2f", p, c)
	}

	loginScore, ok := byPath["https://t.com/login"]
	if !ok {
		t.Fatal("没提取到 /login")
	}
	if loginScore < 0.9 {
		t.Errorf("/login 置信度应 >= 0.9，实际 %.2f", loginScore)
	}

	// 形似接口必须显著更低
	for _, p := range []string{
		"https://t.com/tokens",
		"https://t.com/api/auth/extend",
		"https://t.com/ai/sessions",
	} {
		if sc, ok := byPath[p]; ok {
			if sc >= loginScore {
				t.Errorf("%s 分数 %.2f 不应高于 /login %.2f", p, sc, loginScore)
			}
			if sc >= 0.8 {
				t.Errorf("%s 分数 %.2f 太高，会被当成登录端点误发凭据", p, sc)
			}
		}
	}
}

// TestConfidenceOnlyOneAboveThreshold 只有 /login 超过自动登录阈值。
func TestConfidenceOnlyOneAboveThreshold(t *testing.T) {
	got := form.LoginFromJS(apiTableJS, "https://t.com/")
	var qualified []string
	for _, g := range got {
		if g.Confidence >= 0.8 {
			qualified = append(qualified, g.Action)
		}
	}
	if len(qualified) != 1 {
		t.Errorf("应只有 1 个端点过阈值，实际 %d: %v", len(qualified), qualified)
	} else if !strings.HasSuffix(qualified[0], "/login") {
		t.Errorf("过阈值的应是 /login，实际 %s", qualified[0])
	}
	t.Logf("过阈值端点: %v", qualified)
}

// TestConfidenceSortedDescending 输出必须按分数降序 —— 拿第一个就是最好的。
func TestConfidenceSortedDescending(t *testing.T) {
	got := form.LoginFromJS(apiTableJS, "https://t.com/")
	for i := 1; i < len(got); i++ {
		if got[i-1].Confidence < got[i].Confidence {
			t.Errorf("未按分数降序: [%d]=%.2f < [%d]=%.2f",
				i-1, got[i-1].Confidence, i, got[i].Confidence)
		}
	}
	if len(got) > 0 {
		t.Logf("第一个: %s (%.2f)", got[0].Action, got[0].Confidence)
	}
}

// TestConfidenceLowForNoCT 没有明确 Content-Type 时分数要降下来。
func TestConfidenceLowForNoCT(t *testing.T) {
	js := "const {username,password}=form;fetch(\"/login\",{method:\"POST\"});"
	got := form.LoginFromJS(js, "https://t.com/")
	if len(got) == 0 {
		t.Skip("未提取到（可接受）")
	}
	if got[0].Confidence >= 0.9 {
		t.Errorf("缺 Content-Type 不该得满分: %.2f", got[0].Confidence)
	}
	t.Logf("%s → %.2f", got[0].Action, got[0].Confidence)
}
