package ferrotls

import "testing"

func caAndRoots(t *testing.T) (*CertificateAuthority, *Roots) {
	t.Helper()
	ca, err := NewCertificateAuthority("go binding CA", 30, "example.test", "10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	pem, err := ca.CertPEM()
	if err != nil {
		t.Fatal(err)
	}
	roots, err := NewRoots()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := roots.AddPEM(pem); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	return ca, roots
}

func serverWith(t *testing.T, ca *CertificateAuthority, fn ServerCertResolver) *ServerConfig {
	t.Helper()
	c, k, err := ca.IssueLeaf(3, "fallback.example.test")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := NewServerConfig(c, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.SetCertResolver(fn); err != nil {
		t.Fatal(err)
	}
	return sc
}

func connect(t *testing.T, sc *ServerConfig, roots *Roots, name string) (*Session, *Session, error) {
	t.Helper()
	cc, err := NewClientConfig(roots)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClientSession(cc, name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServerSession(sc)
	if err != nil {
		t.Fatal(err)
	}
	return c, s, pumpSessions(t, c, s)
}

func TestAuthorityAndSNI(t *testing.T) {
	ca, roots := caAndRoots(t)
	ids := map[string]*ServerIdentity{}
	for _, n := range []string{"a.example.test", "b.example.test"} {
		c, k, err := ca.IssueLeaf(3, n)
		if err != nil {
			t.Fatal(err)
		}
		if ids[n], err = NewServerIdentity(c, k); err != nil {
			t.Fatal(err)
		}
	}
	var seen []string
	sc := serverWith(t, ca, func(name string, alpn [][]byte) *ServerIdentity {
		seen = append(seen, name)
		return ids[name]
	})
	for _, n := range []string{"a.example.test", "b.example.test"} {
		c, s, err := connect(t, sc, roots, n)
		if err != nil || c.Handshaking() || s.Handshaking() {
			t.Fatalf("%s: %v", n, err)
		}
		if got, err := s.ServerName(); err != nil || got != n {
			t.Fatalf("server name %q %v", got, err)
		}
	}
	if len(seen) != 2 || seen[0] != "a.example.test" {
		t.Fatalf("resolver saw %v", seen)
	}
	// no opinion: the fallback certificate is for another name, the client refuses it
	if _, _, err := connect(t, sc, roots, "c.example.test"); err == nil {
		t.Fatal("a certificate for another name was accepted")
	}
}

func TestResolverPanicIsContained(t *testing.T) {
	ca, roots := caAndRoots(t)
	sc := serverWith(t, ca, func(string, [][]byte) *ServerIdentity { panic("boom") })
	if _, _, err := connect(t, sc, roots, "x.example.test"); err == nil {
		t.Fatal("handshake should fail")
	}
	if sc.ResolverError() == nil {
		t.Fatal("panic not recorded")
	}
}

func TestAuthorityReloadAndErrors(t *testing.T) {
	ca, _ := caAndRoots(t)
	cp, _ := ca.CertPEM()
	kp, _ := ca.KeyPEM()
	again, err := LoadCertificateAuthority(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := again.IssueLeaf(2, "www.example.test", "10.1.2.3"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ca.IssueLeaf(2, "bad name"); err == nil {
		t.Fatal("bad name accepted")
	}
	if _, err := NewCertificateAuthority("x", 1, "10.0.0.0/99"); err == nil {
		t.Fatal("bad constraint accepted")
	}
	c, k, _ := ca.IssueLeaf(2, "a.example.test")
	if _, _, err := IssueDelegatedCredential(c, k, 3600); err == nil {
		t.Fatal("ordinary certificate has no DelegationUsage")
	}
	for i := 0; i < 100; i++ { // every call signs anew: sizes vary, the retry must always fit
		if _, _, err := ca.IssueLeaf(2, "www.example.test"); err != nil {
			t.Fatal(i, err)
		}
	}
}
