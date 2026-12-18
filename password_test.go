package weblogin

import (
	"errors"
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	hash, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}

	if !CheckPassword(hash, "correct horse") || CheckPassword(hash, "wrong horse") {
		t.Error("the wrong password is taken")
	}
	if CheckPassword(nil, "") {
		t.Error("nobody can log in without a hash")
	}
}

func TestPasswordLength(t *testing.T) {
	for password, want := range map[string]error{
		"1234567":               ErrPasswordTooShort,
		strings.Repeat("a", 73): ErrPasswordTooLong,
	} {
		if _, err := HashPassword(password); !errors.Is(err, want) {
			t.Errorf("%d characters: %v", len(password), err)
		}
	}
}
