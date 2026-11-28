package goauth

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/alexedwards/argon2id"
)

func TestCreateWithHash(t *testing.T) {
	m, err := New(Config{DBPath: filepath.Join(t.TempDir(), "auth.db"), MFAEncryptionKey: "0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// A hash made elsewhere (another app's argon2id, different params) logs in
	// with its original password.
	h, err := argon2id.CreateHash("migrated-password-1", &argon2id.Params{Memory: 64 * 1024, Iterations: 1, Parallelism: 2, SaltLength: 16, KeyLength: 32})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Users.CreateWithHash("alice", h, []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	u, err := m.Users.Authenticate("alice", "migrated-password-1")
	if err != nil || u.Username != "alice" || len(u.Roles) != 1 || u.Roles[0] != "admin" || !u.Active {
		t.Fatalf("authenticate migrated user: %+v %v", u, err)
	}
	if _, err := m.Users.Authenticate("alice", "wrong"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := m.Users.CreateWithHash("alice", h, nil); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate: %v", err)
	}

	// Anything that isn't a decodable argon2id PHC string is refused, and no
	// account is created.
	for _, bad := range []string{
		"$2a$10$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", // bcrypt
		"$argon2id$v=19$garbage",
		"plaintext",
		"",
	} {
		if err := m.Users.CreateWithHash("bob", bad, nil); !errors.Is(err, ErrUnsupportedHash) {
			t.Errorf("%q: want ErrUnsupportedHash, got %v", bad, err)
		}
	}
	if _, err := m.Users.GetByUsername("bob"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("a refused import created the user: %v", err)
	}
}
