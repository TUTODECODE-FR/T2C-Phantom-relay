package main

import "testing"

// -allow-private-probe : refusé dès qu'une adresse n'est pas locale.
func TestLocalOnly(t *testing.T) {
	ok := []struct {
		listen   string
		noListen bool
		urls     []string
	}{
		{"127.0.0.1:8443", false, []string{"http://127.0.0.1:8080", "ws://127.0.0.1:9000/v1/ws#k=00", ""}},
		{":443", true, []string{"ws://[::1]:9000/v1/ws#k=00"}},
	}
	for _, c := range ok {
		if err := localOnly(c.listen, c.noListen, c.urls); err != nil {
			t.Fatalf("%+v : %v", c, err)
		}
	}
	bad := []struct {
		listen   string
		noListen bool
		urls     []string
	}{
		{":8443", false, nil},
		{"0.0.0.0:8443", false, nil},
		{"127.0.0.1:8443", false, []string{"http://100.102.42.17:8080"}},
		{"127.0.0.1:8443", false, []string{"wss://t2cphantom.eu.org/v1/ws#k=00"}},
		{":443", true, []string{"ws://localhost.evil.example:1/v1/ws"}},
		{":443", true, []string{"ws://10.0.0.1:1/v1/ws"}},
	}
	for _, c := range bad {
		if err := localOnly(c.listen, c.noListen, c.urls); err == nil {
			t.Fatalf("%+v accepté", c)
		}
	}
}
