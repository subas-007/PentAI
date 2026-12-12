package auth

import (
	"errors"
	"strings"
	"testing"
)

const testPassword = "correct horse battery"

// argon2Prefix pins the algorithm, version and cost parameters in every hash.
const argon2Prefix = "$argon2id$v=19$m=65536,t=3,p=2$"

func TestValidatePasswordRejectsShortAndEmptyPasswords(t *testing.T) {
	for _, pw := range []string{"", strings.Repeat("a", 11)} {
		if err := ValidatePassword(pw); !errors.Is(err, ErrPasswordPolicy) {
			t.Errorf("ValidatePassword(%d bytes) = %v, want ErrPasswordPolicy", len(pw), err)
		}
	}
}

// NIST 800-63B: no composition rules, so lowercase-only letters are fine.
func TestValidatePasswordAcceptsTwelveLowercaseCharacters(t *testing.T) {
	if err := ValidatePassword(strings.Repeat("a", 12)); err != nil {
		t.Errorf("ValidatePassword(12 bytes) = %v, want nil", err)
	}
}

func TestValidatePasswordCountsBytesNotCharacters(t *testing.T) {
	// "é" is two bytes: 64 of them fill the 128-byte limit, 65 overflow it.
	if err := ValidatePassword(strings.Repeat("é", 64)); err != nil {
		t.Errorf("ValidatePassword(128 bytes) = %v, want nil", err)
	}
	if err := ValidatePassword(strings.Repeat("é", 65)); err == nil {
		t.Error("ValidatePassword(130 bytes) = nil, want an error")
	}
}

func TestValidatePasswordErrorDoesNotEchoPassword(t *testing.T) {
	const secret = "sh0rt-pw" // too short, so it is rejected
	err := ValidatePassword(secret)
	if err == nil {
		t.Fatal("ValidatePassword() = nil, want an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q echoes the password", err)
	}
}

func TestHashPasswordUsesArgon2idWithPinnedParameters(t *testing.T) {
	hash, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	if !strings.HasPrefix(hash, argon2Prefix) {
		t.Errorf("hash does not start with %q", argon2Prefix)
	}
}

// The refusal must come from the policy, not from some other failure.
func TestHashPasswordRefusesPolicyViolations(t *testing.T) {
	if _, err := HashPassword("short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Errorf("HashPassword(short) = %v, want ErrPasswordPolicy", err)
	}
}

func TestHashPasswordSaltsEachHash(t *testing.T) {
	first, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	second, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	if first == second {
		t.Error("two hashes of the same password are identical, so no salt was used")
	}
}

func TestVerifyPasswordAcceptsOnlyTheRightPassword(t *testing.T) {
	hash, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword() = %v", err)
	}
	if ok, err := VerifyPassword(testPassword, hash); err != nil || !ok {
		t.Errorf("VerifyPassword(right) = %v, %v; want true, nil", ok, err)
	}
	if ok, err := VerifyPassword("wrong password here", hash); err != nil || ok {
		t.Errorf("VerifyPassword(wrong) = %v, %v; want false, nil", ok, err)
	}
}

// A corrupt stored hash must fail loudly, never look like a wrong password.
func TestVerifyPasswordErrorsOnMalformedStoredHash(t *testing.T) {
	ok, err := VerifyPassword(testPassword, "not-a-hash")
	if err == nil {
		t.Error("VerifyPassword(malformed hash) error = nil, want an error")
	}
	if ok {
		t.Error("VerifyPassword(malformed hash) = true, want false")
	}
}
