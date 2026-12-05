package main

import (
	"net"
	"strings"
	"testing"
)

func TestParseWarp6(t *testing.T) {
	v, err := parseWarp6("on")
	if err != nil || v == nil || !*v {
		t.Errorf("parseWarp6(on) = %v, %v", v, err)
	}
	v, err = parseWarp6("off")
	if err != nil || v == nil || *v {
		t.Errorf("parseWarp6(off) = %v, %v", v, err)
	}
	v, err = parseWarp6("auto")
	if err != nil || v != nil {
		t.Errorf("parseWarp6(auto) = %v, %v", v, err)
	}
	for _, s := range []string{"", "ON", "ipv6", "true", "1"} {
		if _, err := parseWarp6(s); err == nil {
			t.Errorf("parseWarp6(%q) should fail", s)
		}
	}
}

// 默认（EndpointV6 为空）必须沿用旧规则：有 IPv4 走 IPv4 入口，
// 纯 IPv6 机器走 IPv6 入口；显式设置优先于机器地址情况。
func TestWarpWantV6(t *testing.T) {
	on, off := true, false
	cases := []struct {
		name string
		st   *State
		o    *Outbound
		want bool
	}{
		{"双栈默认走 v4", &State{IP4: "1.2.3.4", IP6: "2001:db8::1"}, &Outbound{Warp: &WarpAcct{}}, false},
		{"纯 IPv6 默认走 v6", &State{IP6: "2001:db8::1"}, &Outbound{Warp: &WarpAcct{}}, true},
		{"纯 IPv4 默认走 v4", &State{IP4: "1.2.3.4"}, &Outbound{Warp: &WarpAcct{}}, false},
		{"无 IP 默认走 v4", &State{}, &Outbound{Warp: &WarpAcct{}}, false},
		{"显式 on 压过双栈", &State{IP4: "1.2.3.4"}, &Outbound{Warp: &WarpAcct{EndpointV6: &on}}, true},
		{"显式 off 压过纯 IPv6", &State{IP6: "2001:db8::1"}, &Outbound{Warp: &WarpAcct{EndpointV6: &off}}, false},
		{"无 WARP 账号按机器", &State{IP6: "2001:db8::1"}, &Outbound{}, true},
		{"无出站按机器", &State{IP4: "1.2.3.4"}, nil, false},
	}
	for _, c := range cases {
		if got := warpWantV6(c.st, c.o); got != c.want {
			t.Errorf("%s: warpWantV6 = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseWarpAddArgs(t *testing.T) {
	on, off := true, false
	cases := []struct {
		name    string
		args    []string
		lic     string
		v6      *bool
		wantErr bool
	}{
		{"空参数", nil, "", nil, false},
		{"只有授权码", []string{"xxxxxxxx-xxxxxxxx-xxxxxxxx"}, "xxxxxxxx-xxxxxxxx-xxxxxxxx", nil, false},
		{"--ipv6", []string{"--ipv6"}, "", &on, false},
		{"--ipv4", []string{"--ipv4"}, "", &off, false},
		{"不带横线也认", []string{"ipv6"}, "", &on, false},
		{"选项在授权码后", []string{"xxxxxxxx-xxxxxxxx-xxxxxxxx", "--ipv6"}, "xxxxxxxx-xxxxxxxx-xxxxxxxx", &on, false},
		{"两个地址族冲突", []string{"--ipv6", "--ipv4"}, "", nil, true},
		{"两个授权码", []string{"aaa", "bbb"}, "", nil, true},
	}
	for _, c := range cases {
		lic, v6, err := parseWarpAddArgs(c.args)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: want error, got nil", c.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
			continue
		}
		if lic != c.lic {
			t.Errorf("%s: license = %q, want %q", c.name, lic, c.lic)
		}
		if (v6 == nil) != (c.v6 == nil) || (v6 != nil && *v6 != *c.v6) {
			t.Errorf("%s: v6 = %v, want %v", c.name, v6, c.v6)
		}
	}
}

// resolveWarpV6：显式指定优先，没指定按机器自动（与 ipv6Only 一致）。
func TestResolveWarpV6(t *testing.T) {
	on, off := true, false
	if got := resolveWarpV6(&State{IP6: "2001:db8::1"}, &off); got {
		t.Errorf("explicit off on pure-IPv6 machine = true")
	}
	if got := resolveWarpV6(&State{IP4: "1.2.3.4"}, &on); !got {
		t.Errorf("explicit on on dual-stack machine = false")
	}
	if got := resolveWarpV6(&State{IP6: "2001:db8::1"}, nil); !got {
		t.Errorf("auto on pure-IPv6 machine = false")
	}
	if got := resolveWarpV6(&State{IP4: "1.2.3.4"}, nil); got {
		t.Errorf("auto on dual-stack machine = true")
	}
}

// ipv6Only 与 warpWantV6 的默认规则一致：只有纯 IPv6 机器才走 v6。
func TestIPv6Only(t *testing.T) {
	cases := []struct {
		st   *State
		want bool
	}{
		{&State{IP4: "1.2.3.4", IP6: "2001:db8::1"}, false},
		{&State{IP6: "2001:db8::1"}, true},
		{&State{IP4: "1.2.3.4"}, false},
		{&State{}, false},
	}
	for i, c := range cases {
		if got := c.st.ipv6Only(); got != c.want {
			t.Errorf("case %d: ipv6Only = %v, want %v", i, got, c.want)
		}
	}
}

// 候选入口必须按地址族分开：v4=false 时全是 IPv6 地址，v4=true 时全是 IPv4。
func TestWarpCandidatesFamilies(t *testing.T) {
	o := &Outbound{Warp: &WarpAcct{Peer4: "162.159.192.1", Peer6: "2606:4700:d0::a29f:c001"}}
	for _, v4 := range []bool{true, false} {
		cands := warpCandidates(o, v4)
		if len(cands) == 0 {
			t.Fatalf("v4=%v: no candidates", v4)
		}
		for _, hp := range cands {
			h, _, err := net.SplitHostPort(hp)
			if err != nil {
				t.Fatalf("candidate %q: %v", hp, err)
			}
			ip := net.ParseIP(h)
			if ip == nil {
				t.Fatalf("candidate %q: host %q is not an IP", hp, h)
			}
			if is6 := ip.To4() == nil; v4 && is6 {
				t.Errorf("v4 candidate %q is IPv6", hp)
			} else if !v4 && !is6 {
				t.Errorf("v6 candidate %q is IPv4", hp)
			}
		}
	}
	// 注册时分到的入口必须排在第一个被试。
	if got := warpCandidates(o, true)[0]; !strings.HasPrefix(got, "162.159.192.1:") {
		t.Errorf("v4 first candidate = %q", got)
	}
	if got := warpCandidates(o, false)[0]; !strings.HasPrefix(got, "[2606:4700:d0::a29f:c001]:") {
		t.Errorf("v6 first candidate = %q", got)
	}
}
