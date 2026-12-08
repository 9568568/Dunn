package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestParseAddr(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		addr string
		port int
	}{
		{"104.16.1.1:2053#家里最快", true, "104.16.1.1", 2053},
		{"[2606:4700::1111]:8443", true, "2606:4700::1111", 8443},
		{"2606:4700::1111", true, "2606:4700::1111", 443},
		{"cf.0sm.com", true, "cf.0sm.com", 443},
		{"cf.0sm.com:2096 # 备注", true, "cf.0sm.com", 2096},
		{"bad:port:x", false, "", 0},
		{"1.2.3.4:99999", false, "", 0},
		{"# 注释", false, "", 0},
		{"中文.com", false, "", 0},
	}
	for _, c := range cases {
		a, ok := parseAddr(c.in)
		if ok != c.ok || (ok && (a.Addr != c.addr || a.Port != c.port)) {
			t.Errorf("%q => %+v %v", c.in, a, ok)
		}
	}
}

func TestIsCFIP(t *testing.T) {
	for ip, want := range map[string]bool{"104.16.1.1": true, "172.66.201.155": true, "47.76.127.217": false, "2606:4700::1111": true, "8.8.8.8": false} {
		if isCFIP(ip) != want {
			t.Errorf("%s", ip)
		}
	}
}

func TestRandPadding(t *testing.T) {
	for i := 0; i < 200; i++ {
		p := randPadding()
		var stop int
		fmt.Sscanf(p[0], "stop=%d", &stop)
		if stop < 6 || stop > 10 || len(p) != stop+1 {
			t.Fatalf("行数不对: %v", p)
		}
		for j, l := range p[1:] {
			k, v, _ := strings.Cut(l, "=")
			if k != strconv.Itoa(j) {
				t.Fatalf("序号不对: %v", p)
			}
			for _, seg := range strings.Split(v, ",") {
				if seg == "c" {
					continue
				}
				var a, b int
				if n, _ := fmt.Sscanf(seg, "%d-%d", &a, &b); n != 2 || a < 1 || a > b || b > 1500 {
					t.Fatalf("区间不对 %q: %v", seg, p)
				}
			}
		}
		if p[1] == "0=30-30" {
			t.Fatal("撞上了官方默认")
		}
	}
}

func TestBuildLogin(t *testing.T) {
	seen := map[string]bool{}
	for s := uint64(1); s <= 50; s++ {
		p := buildLogin(s)
		h := string(p.html)
		if strings.Contains(h, "__") {
			i := strings.Index(h, "__")
			t.Fatalf("seed %d 有没替换的占位符: %q", s, h[i:i+20])
		}
		if !strings.Contains(h, p.endpoint) {
			t.Fatalf("seed %d 页面里没有接口路径", s)
		}
		seen[h] = true
	}
	if len(seen) < 50 {
		t.Fatalf("50 个种子只生成了 %d 种页面", len(seen))
	}
	if string(buildLogin(7).html) != string(buildLogin(7).html) {
		t.Fatal("同一个种子结果不稳定")
	}
}

func TestSniPrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"acck.sf4st.elon.eu.org", "acck"},
		{"acck26.elon.eu.org", "acck26"},
		{"example.com", "example"},
		{"localhost", "localhost"},
		{"", ""},
		{"  mic.sskk.eu.org  ", "mic"},
		{"node.example.com:443", "node"},
	}
	for _, c := range cases {
		if got := sniPrefix(c.in); got != c.want {
			t.Errorf("sniPrefix(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestWithPrefix(t *testing.T) {
	cases := []struct{ base, prefix, want string }{
		{"HKL", "acck", "acck-HKL"},
		{"HKL", "", "HKL"},
		{"acck", "acck", "acck"},
		{"ACCK", "acck", "ACCK"},
		{"优选-example.com", "acck", "acck-优选-example.com"},
	}
	for _, c := range cases {
		if got := withPrefix(c.base, c.prefix); got != c.want {
			t.Errorf("withPrefix(%q, %q) = %q, want %q", c.base, c.prefix, got, c.want)
		}
	}
}

func TestNodeBase(t *testing.T) {
	if got := nodeBase(nil); got != nodeName() {
		t.Errorf("nodeBase(nil) = %q, want %q", got, nodeName())
	}
	if got := nodeBase(&State{}); got != nodeName() {
		t.Errorf("nodeBase(无 TLS) = %q, want %q", got, nodeName())
	}
	if got := nodeBase(&State{TLS: &TLSHost{Host: ""}}); got != nodeName() {
		t.Errorf("nodeBase(空域名) = %q, want %q", got, nodeName())
	}
	want := withPrefix(nodeName(), "acck")
	if got := nodeBase(&State{TLS: &TLSHost{Host: "acck.sf4st.elon.eu.org"}}); got != want {
		t.Errorf("nodeBase = %q, want %q", got, want)
	}
}

func TestBuildNodesSniPrefix(t *testing.T) {
	// 本测试只验 SNI 前缀，不依赖真实 DNS：把解析钉死为 IPv4，
	// 否则在能解析到 AAAA 的环境里节点名会带上 -V6 后缀。
	clearV6Cache()
	oldLookup := lookupIPAddr
	defer func() { lookupIPAddr = oldLookup }()
	lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
	}
	st := &State{
		IP4:   "1.2.3.4",
		TLS:   &TLSHost{Host: "acck.sf4st.elon.eu.org"},
		Token: "testtoken",
		Reality: &Reality{
			PubPort: 443, UUID: "11111111-1111-1111-1111-111111111111",
			PublicKey: "pubkey", ShortID: "abcd",
		},
		Hy2: &Hy2{
			PubPort: 28467, Password: "hy2pass", Obfs: "obfspass", ObfsType: "salamander",
		},
		WS:   &WS{Host: "acck.sf4st.elon.eu.org", UUID: "22222222-2222-2222-2222-222222222222", Path: "/ws", PubPort: 443},
		CFIP: CFIPOpt{NoWetest: true, NoDomains: true},
	}
	base := nodeBase(st)
	ns := buildNodes(st)
	if len(ns) == 0 {
		t.Fatal("buildNodes 返回空")
	}
	want := map[string]bool{
		base + "-Reality": true,
		base + "-Hy2":     true,
		base + "-CF-WS":   true,
	}
	for _, n := range ns {
		if !want[n.name] {
			t.Errorf("节点名 %q 不在预期集合 %v 里", n.name, want)
		}
		if !strings.Contains(n.link, "#"+frag(n.name)) {
			t.Errorf("节点 %q 的链接里没有同名 fragment: %q", n.name, n.link)
		}
	}
	if !strings.HasPrefix(base, "acck-") && base != "acck" {
		t.Errorf("节点名前缀 %q 没有带上 SNI 前缀 acck-", base)
	}
	for _, n := range ns {
		if strings.Contains(n.name, "-Reality") {
			if !strings.Contains(n.link, "@acck.sf4st.elon.eu.org:443?") || strings.Contains(n.link, "@1.2.3.4:") {
				t.Errorf("Reality 链接应使用节点域名：%q", n.link)
			}
			if !strings.Contains(n.clash, "server: acck.sf4st.elon.eu.org") || strings.Contains(n.clash, "server: 1.2.3.4") {
				t.Errorf("Reality Clash 节点应使用节点域名：%q", n.clash)
			}
		}
	}
	raw, err := base64.StdEncoding.DecodeString(subV2ray(st))
	if err != nil {
		t.Fatalf("v2ray 订阅解码失败: %v", err)
	}
	if !strings.Contains(string(raw), "#"+frag(base+"-Hy2")) {
		t.Errorf("v2ray 订阅里没有带前缀的 Hy2 节点名")
	}
	clash := subClash(st)
	if !strings.Contains(clash, base+"-Hy2") {
		t.Errorf("clash 订阅里没有带前缀的 Hy2 节点名")
	}
}

func clearV6Cache() {
	v6HostCache.Lock()
	v6HostCache.m = map[string]v6CacheEntry{}
	v6HostCache.Unlock()
}

func TestIsV6HostLiteral(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"1.2.3.4", false},
		{"141.11.140.94", false},
		{"2602:f93b:131:c001::1043", true},
		{"[2602:f93b:131:c001::1043]", true},
		{"::1", true},
		{"not an ip", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isV6Host(c.host); got != c.want {
			t.Errorf("isV6Host(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestIsV6HostDomain(t *testing.T) {
	clearV6Cache()
	old := lookupIPAddr
	defer func() { lookupIPAddr = old }()
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "v6only.test":
			return []net.IPAddr{{IP: net.ParseIP("2606:4700::1")}}, nil
		case "dual.test":
			return []net.IPAddr{{IP: net.ParseIP("2606:4700::1")}, {IP: net.ParseIP("1.2.3.4")}}, nil
		case "v4only.test":
			return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
		case "fail.test":
			return nil, fmt.Errorf("no such host")
		}
		t.Errorf("意外解析主机 %q", host)
		return nil, fmt.Errorf("unexpected host")
	}
	cases := []struct {
		host string
		want bool
	}{
		{"v6only.test", true},
		{"dual.test", false},
		{"v4only.test", false},
		{"fail.test", false},
	}
	for _, c := range cases {
		if got := isV6Host(c.host); got != c.want {
			t.Errorf("isV6Host(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	// 第二次走缓存，不应再调解析
	lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		t.Errorf("缓存未命中，重复解析")
		return nil, fmt.Errorf("must not resolve")
	}
	if !isV6Host("v6only.test") {
		t.Errorf("缓存里的 v6only.test 应仍为 IPv6")
	}
}

func TestBuildNodesV6Suffix(t *testing.T) {
	clearV6Cache()
	old := lookupIPAddr
	defer func() { lookupIPAddr = old }()
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "v6only.test":
			return []net.IPAddr{{IP: net.ParseIP("2606:4700::1")}}, nil
		case "dual.test":
			return []net.IPAddr{{IP: net.ParseIP("2606:4700::1")}, {IP: net.ParseIP("1.2.3.4")}}, nil
		}
		return nil, fmt.Errorf("unexpected host %q", host)
	}
	st := &State{
		IP6:   "2602:f93b:131:c001::1043",
		TLS:   &TLSHost{Host: "v6only.test"},
		Token: "testtoken",
		Reality: &Reality{
			PubPort: 443, UUID: "11111111-1111-1111-1111-111111111111",
			PublicKey: "pubkey", ShortID: "abcd",
		},
		Hy2: &Hy2{
			PubPort: 28467, Password: "hy2pass", Obfs: "obfspass", ObfsType: "salamander",
		},
		WS:   &WS{Host: "dual.test", UUID: "22222222-2222-2222-2222-222222222222", Path: "/ws", PubPort: 443},
		CFIP: CFIPOpt{NoWetest: true, NoDomains: true},
	}
	base := nodeBase(st)
	ns := buildNodes(st)
	want := map[string]bool{
		base + "-Reality-V6": true,
		base + "-Hy2-V6":     true,
		base + "-CF-WS":      true,
	}
	if len(ns) != len(want) {
		t.Fatalf("buildNodes 返回 %d 个节点，想要 %d 个：%v", len(ns), len(want), ns)
	}
	for _, n := range ns {
		if !want[n.name] {
			t.Errorf("节点名 %q 不在预期集合 %v 里", n.name, want)
		}
		if !strings.Contains(n.link, "#"+frag(n.name)) {
			t.Errorf("节点 %q 的链接里没有同名 fragment", n.name)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(subV2ray(st))
	if err != nil {
		t.Fatalf("v2ray 订阅解码失败: %v", err)
	}
	if !strings.Contains(string(raw), "#"+frag(base+"-Hy2-V6")) {
		t.Errorf("v2ray 订阅里没有带 -V6 的 Hy2 节点名")
	}
	if clash := subClash(st); !strings.Contains(clash, base+"-Hy2-V6") {
		t.Errorf("clash 订阅里没有带 -V6 的 Hy2 节点名")
	}
}

// 首次安装的优选默认：IPv6 优选开，wetest 与内置域名也开；
// 零值 CFIPOpt（旧状态读盘）保持不要 IPv6，老机器的设置不动。
func TestDefaultCFIP(t *testing.T) {
	d := defaultCFIP()
	if !d.V6 || d.NoWetest || d.NoDomains {
		t.Errorf("defaultCFIP = %+v, want {V6:true}", d)
	}
	var zero CFIPOpt
	if zero.V6 {
		t.Errorf("零值 CFIPOpt 的 V6 必须为 false，保旧状态")
	}
}
