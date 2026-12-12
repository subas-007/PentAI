// Package auth holds the password policy and hashing for the login flow.
package auth

import (
	"errors"
	"fmt"

	"github.com/alexedwards/argon2id"
)

const (
	minPasswordBytes = 12
	maxPasswordBytes = 128
)

// ErrPasswordPolicy marks a password refused by policy. Callers map it to a
// 400, and any other error to a 500.
var ErrPasswordPolicy = errors.New("password does not meet the policy")

// argon2Params are pinned here, not taken from argon2id.DefaultParams, whose
// parallelism follows the CPU count of whichever machine does the hashing.
var argon2Params = &argon2id.Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

// ValidatePassword applies the NIST 800-63B rules: a length limit counted in
// bytes and no composition rules. The error never includes the password.
func ValidatePassword(password string) error {
	if n := len(password); n < minPasswordBytes || n > maxPasswordBytes {
		return fmt.Errorf("%w: must be %d to %d bytes", ErrPasswordPolicy, minPasswordBytes, maxPasswordBytes)
	}
	return nil
}

// HashPassword validates the password, then returns an Argon2id hash that
// carries its own random salt and cost parameters.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := argon2id.CreateHash(password, argon2Params)
	if err != nil {
		return "", fmt.Errorf("auth: hashing password: %w", err)
	}
	return hash, nil
}

// VerifyPassword reports whether password matches encoded. A malformed hash is
// an error, not a mismatch, so corrupt stored data cannot pass as a wrong password.
func VerifyPassword(password, encoded string) (bool, error) {
	return argon2id.ComparePasswordAndHash(password, encoded)
}
