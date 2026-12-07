package goauth

import (
	"errors"
	"net/http"
	"testing"
)

func TestSignInAs(t *testing.T) {
	m := newTestMFAManager(t)
	defer m.Close()
	mustCreate(t, m, "alice", testPassword, "user")
	c := newTestClient(t, m)
	var err error
	signIn := func(user string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { err = m.SignInAs(r, user, "whmcs") })
	}
	c.do(signIn("alice"), http.MethodGet, "/sso", nil)
	if err != nil {
		t.Fatalf("SignInAs: %v", err)
	}
	if ok, roles := c.authed(); !ok || len(roles) != 1 || roles[0] != "user" {
		t.Fatalf("not signed in: %v %v", ok, roles)
	}
	// an ordinary session: a password change ends it
	if err := m.Users.SetPassword("alice", "a whole new password"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.authed(); ok {
		t.Fatal("SSO session survived a password change")
	}
	// unknown, disabled: refused, nothing signed in
	for _, user := range []string{"nobody", ""} {
		c2 := newTestClient(t, m)
		c2.do(signIn(user), http.MethodGet, "/sso", nil)
		if err == nil {
			t.Fatalf("%q signed in", user)
		}
		if ok, _ := c2.authed(); ok {
			t.Fatalf("%q: session after a refusal", user)
		}
	}
	if err := m.Users.SetActive("alice", false); err != nil {
		t.Fatal(err)
	}
	c3 := newTestClient(t, m)
	c3.do(signIn("alice"), http.MethodGet, "/sso", nil)
	if !errors.Is(err, ErrUserInactive) {
		t.Fatalf("disabled: %v", err)
	}
	// audited
	rows, qerr := m.QueryAuthLog(10)
	if qerr != nil {
		t.Fatal(qerr)
	}
	found := false
	for _, r := range rows {
		found = found || (r.Username == "alice" && r.Event == LogEventSuccess && r.Reason == "sso:whmcs")
	}
	if !found {
		t.Fatalf("no sso audit row: %+v", rows)
	}
}
