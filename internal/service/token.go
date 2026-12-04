package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hashOTP peppers a low-entropy code/OTP with HMAC-SHA256 before storage.
// The pepper is keyring's OTPPepper subkey ("goauth-otp-pepper-v1"), never the
// raw app secret and never shared with any other purpose. The hex encoding
// keeps the TEXT token_hash column unchanged; verification must decode back
// to bytes and use hmac.Equal (see verifyOTP), never == on the hex strings.
//
// High-entropy tokens (32-byte crypto/rand session, reset, invite, OAuth
// state) stay on hashToken above — HMAC is for short codes only.
func hashOTP(code string, pepper []byte) string {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// stalePepper reports whether a stored low-entropy code predates the live OTP
// pepper. Callers ask it only after the code failed verifyCode under every
// known pepper: such a code was hashed under a retired pepper and can never
// verify, so they answer expired-style WITHOUT touching any attempt or
// rate-limit counter (the user did nothing wrong). Either timestamp being
// zero (hand-built configs, legacy rows without a created_at) means
// "unknown" and returns false, so the failure stays an ordinary mismatch.
func stalePepper(issuedAt, secretRotatedAt time.Time) bool {
	if issuedAt.IsZero() || secretRotatedAt.IsZero() {
		return false
	}
	return issuedAt.Before(secretRotatedAt)
}

// verifyOTP recomputes the HMAC of a supplied low-entropy code and compares
// it to the stored hex-encoded MAC in constant time. It fails closed on an
// empty pepper or a malformed stored value. Callers must fetch the candidate
// row by ID (or by user+type) first and compare here in app code — never rely
// on a SQL `=` lookup over the MAC as the comparison, and never route this
// through hasher.Compare/bcrypt (slow-hash on an unauthenticated endpoint is
// a DoS amplifier; HMAC + attempt cap + short TTL is the correct primitive).
func verifyOTP(code, storedHex string, pepper []byte) bool {
	if len(pepper) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(code))
	want, err := hex.DecodeString(storedHex)
	if err != nil {
		return false
	}
	return hmac.Equal(mac.Sum(nil), want)
}

// verifyCode reports whether code matches storedHex under the current OTP
// pepper or, during a planned secret rotation, the previous one.
func (c *Config) verifyCode(code, storedHex string) bool {
	return verifyOTP(code, storedHex, c.OTPPepper) ||
		(len(c.PreviousOTPPepper) > 0 && verifyOTP(code, storedHex, c.PreviousOTPPepper))
}

// challengeCodeInput is the HMAC input for a six-digit code stored in a
// verification_tokens row that is always fetched by ID (2FA sign-in, 2FA
// settings, OAuth invite verification).
//
// token_hash is UNIQUE, and a six-digit code alone has only 10^6 values:
// HMAC(pepper, code) for a new challenge collides with a live or recently
// expired row once about N/10^6 of the time, where N counts rows of the same
// kind kept until maintenance deletes them (a day past expiry by default).
// The collision failed the insert, so at 10k 2FA sign-ins a day about one in
// a hundred got an internal error. Mixing in the row ID makes every stored
// value distinct. It needs no hash lookup: these flows name the row.
func challengeCodeInput(id, code string) string {
	return "challenge-code:" + id + ":" + code
}

// hashChallengeCode is the stored form of a code for the row with this ID.
func (c *Config) hashChallengeCode(id, code string) string {
	return hashOTP(challengeCodeInput(id, code), c.OTPPepper)
}

// verifyChallengeCode checks a code against the row it was issued for.
//
// The second form is the bare HMAC(pepper, code) written before v0.5.7. It
// keeps a code mailed just before an upgrade, or by an older node during a
// rolling deploy, valid for the rest of its TTL. It cannot match a row
// written in the new form, whose MAC input always carries the row ID.
func (c *Config) verifyChallengeCode(id, code, storedHex string) bool {
	return c.verifyCode(challengeCodeInput(id, code), storedHex) || c.verifyCode(code, storedHex)
}
