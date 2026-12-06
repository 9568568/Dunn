package main

import (
	"net/url"
	"strings"
	"testing"
)

// main() 会在 os.Args 后补两个空串再分发，命令处理函数必须先过
// nonEmpty，否则带参数的命令永远拿不到正确个数的参数（hy2-obfs
// 实测踩过：len(args)==3 被当成用法错误）。
func TestNonEmptyPaddedArgs(t *testing.T) {
	got := nonEmpty([]string{"salamander", "", ""})
	if len(got) != 1 || got[0] != "salamander" {
		t.Errorf("nonEmpty padded = %v", got)
	}
	if got := nonEmpty([]string{"", ""}); len(got) != 0 {
		t.Errorf("nonEmpty empty = %v", got)
	}
}

func TestParseObfsType(t *testing.T) {
	for _, s := range []string{"gecko", "salamander"} {
		if got, err := parseObfsType(s); err != nil || got != s {
			t.Errorf("parseObfsType(%q) = %q, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "GECKO", "salamander ", "none", "obfs"} {
		if _, err := parseObfsType(s); err == nil {
			t.Errorf("parseObfsType(%q) should fail", s)
		}
	}
}

// 旧 state 里 ObfsType 为空，必须按默认 gecko 走，不能把已装好的节点
// 升级后悄悄换成 salamander。
func TestHy2ObfsTypeDefault(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "gecko"},
		{"gecko", "gecko"},
		{"salamander", "salamander"},
		{"bogus", "gecko"},
	}
	for _, c := range cases {
		if got := (&Hy2{ObfsType: c.in}).obfsType(); got != c.want {
			t.Errorf("ObfsType %q => %q, want %q", c.in, got, c.want)
		}
	}
	if got := (*Hy2)(nil).obfsType(); got != "gecko" {
		t.Errorf("nil Hy2 obfsType = %q, want gecko", got)
	}
}

func hy2TestState(obfsType string) *State {
	return &State{
		IP4: "1.2.3.4",
		TLS: &TLSHost{Host: "node.example.org"},
		Hy2: &Hy2{
			Port: 28467, PubPort: 28467, Password: "userpw", Obfs: "obfspw",
			ObfsType: obfsType, MinPkt: 774, MaxPkt: 1221, CMinPkt: 877, CMaxPkt: 1218,
			HopStart: 42030, HopEnd: 47691, HopSec: 19,
		},
	}
}

func TestLinkHy2Obfs(t *testing.T) {
	for _, typ := range []string{"gecko", "salamander", ""} {
		link := linkHy2(hy2TestState(typ), "vps-Hy2")
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("link %q: %v", link, err)
		}
		want := typ
		if want == "" {
			want = "gecko"
		}
		if got := u.Query().Get("obfs"); got != want {
			t.Errorf("obfsType %q: link obfs = %q, want %q (%s)", typ, got, want, link)
		}
		if got := u.Query().Get("obfs-password"); got != "obfspw" {
			t.Errorf("obfs-password = %q", got)
		}
	}
}

func findInbound(t *testing.T, cfg map[string]any, tag string) map[string]any {
	t.Helper()
	inb, _ := cfg["inbounds"].([]any)
	for _, v := range inb {
		if m, ok := v.(map[string]any); ok && m["tag"] == tag {
			return m
		}
	}
	t.Fatalf("inbound %q not found in %+v", tag, cfg["inbounds"])
	return nil
}

func TestSbConfigHy2Obfs(t *testing.T) {
	// salamander：obfs 只含 type + password，包长参数必须去掉，
	// 否则 sing-box 校验不通过。
	cfg, _ := sbConfig(hy2TestState("salamander"))
	obfs, _ := findInbound(t, cfg, "hy2")["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != "obfspw" {
		t.Errorf("salamander obfs = %v", obfs)
	}
	if _, ok := obfs["min_packet_size"]; ok {
		t.Errorf("salamander obfs must not have min_packet_size: %v", obfs)
	}
	if _, ok := obfs["max_packet_size"]; ok {
		t.Errorf("salamander obfs must not have max_packet_size: %v", obfs)
	}

	// 默认（空 ObfsType）与显式 gecko：包长参数必须保留。
	for _, typ := range []string{"", "gecko"} {
		cfg, _ := sbConfig(hy2TestState(typ))
		obfs, _ := findInbound(t, cfg, "hy2")["obfs"].(map[string]any)
		if obfs["type"] != "gecko" {
			t.Errorf("obfsType %q: type = %v", typ, obfs["type"])
		}
		if obfs["min_packet_size"] != 774 || obfs["max_packet_size"] != 1221 {
			t.Errorf("obfsType %q: obfs = %v", typ, obfs)
		}
	}
}

func TestBuildNodesHy2Obfs(t *testing.T) {
	// mihomo 配置：salamander 不带包长两行，gecko 必须带。
	for typ, wantPkt := range map[string]bool{"salamander": false, "gecko": true, "": true} {
		var clash string
		for _, n := range buildNodes(hy2TestState(typ)) {
			if strings.Contains(n.name, "Hy2") {
				clash = n.clash
			}
		}
		if clash == "" {
			t.Fatalf("obfsType %q: no Hy2 node", typ)
		}
		want := typ
		if want == "" {
			want = "gecko"
		}
		if !strings.Contains(clash, "obfs: "+want+"\n") {
			t.Errorf("obfsType %q: clash missing obfs line:\n%s", typ, clash)
		}
		hasPkt := strings.Contains(clash, "obfs-min-packet-size: 877") &&
			strings.Contains(clash, "obfs-max-packet-size: 1218")
		if hasPkt != wantPkt {
			t.Errorf("obfsType %q: packet-size lines present = %v, want %v:\n%s", typ, hasPkt, wantPkt, clash)
		}
	}
}

func TestHy2Hint(t *testing.T) {
	if got := hy2Hint(&Hy2{ObfsType: "salamander"}); !strings.Contains(got, "v2rayNG") || strings.Contains(got, "连不上") {
		t.Errorf("salamander hint = %q", got)
	}
	if got := hy2Hint(&Hy2{}); got != hy2ClientHint {
		t.Errorf("default hint = %q", got)
	}
}

// 新装 Hy2 默认 salamander：newHy2 必须显式写上 ObfsType，不能依赖空值
// 回落（空值仍按 gecko，见 TestHy2ObfsTypeDefault，保旧机器不被悄悄切换）。
func TestNewHy2DefaultsSalamander(t *testing.T) {
	h := newHy2(28000, 28000)
	if h.ObfsType != "salamander" {
		t.Errorf("newHy2 ObfsType = %q, want salamander", h.ObfsType)
	}
	if got := h.obfsType(); got != "salamander" {
		t.Errorf("newHy2 obfsType = %q, want salamander", got)
	}
}
