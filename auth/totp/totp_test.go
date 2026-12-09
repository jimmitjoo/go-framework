package totp_test

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth/totp"
)

func secretOf(ascii string) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(ascii))
}

// The test vectors of RFC 6238, appendix B.
func TestCodesMatchTheVectorsOfRFC6238(t *testing.T) {
	secrets := map[totp.Algorithm]string{
		totp.SHA1:   secretOf("12345678901234567890"),
		totp.SHA256: secretOf("12345678901234567890123456789012"),
		totp.SHA512: secretOf("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	vectors := []struct {
		unix      int64
		algorithm totp.Algorithm
		code      string
	}{
		{59, totp.SHA1, "94287082"},
		{59, totp.SHA256, "46119246"},
		{59, totp.SHA512, "90693936"},
		{1111111109, totp.SHA1, "07081804"},
		{1111111109, totp.SHA256, "68084774"},
		{1111111109, totp.SHA512, "25091201"},
		{1111111111, totp.SHA1, "14050471"},
		{1111111111, totp.SHA256, "67062674"},
		{1111111111, totp.SHA512, "99943326"},
		{1234567890, totp.SHA1, "89005924"},
		{1234567890, totp.SHA256, "91819424"},
		{1234567890, totp.SHA512, "93441116"},
		{2000000000, totp.SHA1, "69279037"},
		{2000000000, totp.SHA256, "90698825"},
		{2000000000, totp.SHA512, "38618901"},
		{20000000000, totp.SHA1, "65353130"},
		{20000000000, totp.SHA256, "77737706"},
		{20000000000, totp.SHA512, "47863826"},
	}

	for _, v := range vectors {
		params := totp.Params{Algorithm: v.algorithm, Digits: 8}
		at := time.Unix(v.unix, 0)

		code, err := params.Code(secrets[v.algorithm], at)
		if err != nil {
			t.Fatal(err)
		}
		if code != v.code {
			t.Errorf("%s at %d: got %s, want %s", v.algorithm, v.unix, code, v.code)
		}
		if step, ok := params.Verify(secrets[v.algorithm], v.code, at, 0); !ok || step != v.unix/30 {
			t.Errorf("%s at %d: Verify returned step %d, %t", v.algorithm, v.unix, step, ok)
		}
	}
}

func TestTheDefaultsAreSixDigitsOfSHA1EveryThirtySeconds(t *testing.T) {
	secret := secretOf("12345678901234567890")

	code, err := totp.Code(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Errorf("got %s, want the last six digits of the RFC's 94287082", code)
	}
	if later, _ := totp.Code(secret, time.Unix(60, 0)); later == code {
		t.Error("the code did not change with the time step")
	}
}

func TestVerifyAcceptsNeighboringStepsOnlyWithinTheSkew(t *testing.T) {
	secret := totp.NewSecret()
	at := time.Unix(1_700_000_000, 0)
	previous, _ := totp.Code(secret, at.Add(-30*time.Second))
	next, _ := totp.Code(secret, at.Add(30*time.Second))
	old, _ := totp.Code(secret, at.Add(-60*time.Second))
	current, _ := totp.Code(secret, at)
	now := at.Unix() / 30

	if _, ok := totp.Verify(secret, previous, at, 0); ok {
		t.Error("the previous code passed without skew")
	}
	if step, ok := totp.Verify(secret, previous, at, 1); !ok || step != now-1 {
		t.Errorf("the previous code: step %d, %t", step, ok)
	}
	if step, ok := totp.Verify(secret, next, at, 1); !ok || step != now+1 {
		t.Errorf("the next code: step %d, %t", step, ok)
	}
	if _, ok := totp.Verify(secret, old, at, 1); ok && old != previous && old != current && old != next {
		t.Error("a code two steps old passed with a skew of one")
	}
	if step, ok := totp.Verify(secret, " "+current[:3]+" "+current[3:]+" ", at, 1); !ok || step != now {
		t.Errorf("a code typed with spaces: step %d, %t", step, ok)
	}
}

func TestVerifyRejectsMalformedCodesAndSecrets(t *testing.T) {
	secret := totp.NewSecret()
	at := time.Unix(1_700_000_000, 0)
	code, _ := totp.Code(secret, at)

	for _, wrong := range []string{"", "12345", code + "0", "abcdef", code[:5] + "x", "-" + code[1:]} {
		if _, ok := totp.Verify(secret, wrong, at, 1); ok {
			t.Errorf("%q passed", wrong)
		}
	}
	if _, ok := totp.Verify("not base32!", code, at, 1); ok {
		t.Error("a code passed for a secret that isn't base32")
	}
	if _, ok := totp.Verify("", code, at, 1); ok {
		t.Error("a code passed for an empty secret")
	}
	if _, err := totp.Code("not base32!", at); err == nil {
		t.Error("Code returned no error for a secret that isn't base32")
	}
	if _, err := totp.Code("", at); err == nil {
		t.Error("Code returned no error for an empty secret")
	}
}

func TestSecretsAreRandomAndReadAsAuthenticatorAppsTypeThem(t *testing.T) {
	secret := totp.NewSecret()
	if len(secret) != 32 || secret == totp.NewSecret() {
		t.Fatalf("got %q, want 32 random base32 characters (160 bits)", secret)
	}

	at := time.Unix(1_700_000_000, 0)
	code, _ := totp.Code(secret, at)
	spaced := strings.ToLower(secret[:4] + " " + secret[4:8] + " " + secret[8:])
	if typed, err := totp.Code(spaced, at); err != nil || typed != code {
		t.Errorf("a secret typed in lowercase groups gave %q, %v", typed, err)
	}
}

func TestTheURLFillsAnAuthenticatorApp(t *testing.T) {
	link := totp.URL("Acme & Co", "taylor@laravel.com", "JBSWY3DPEHPK3PXP")

	if want := "otpauth://totp/Acme%20&%20Co:taylor@laravel.com?algorithm=SHA1&digits=6&issuer=Acme%20%26%20Co&period=30&secret=JBSWY3DPEHPK3PXP"; link != want {
		t.Errorf("got  %s\nwant %s", link, want)
	}
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" || parsed.Path != "/Acme & Co:taylor@laravel.com" || parsed.Query().Get("issuer") != "Acme & Co" {
		t.Errorf("parsed as %#v", parsed)
	}

	// A colon would split the label in the wrong place.
	custom := totp.Params{Algorithm: totp.SHA256, Digits: 8, Period: time.Minute}.URL("My: App", "a:b", "JBSWY3DPEHPK3PXP")
	parsed, _ = url.Parse(custom)
	if parsed.Path != "/My App:ab" || parsed.Query().Get("algorithm") != "SHA256" || parsed.Query().Get("digits") != "8" || parsed.Query().Get("period") != "60" {
		t.Errorf("got %s", custom)
	}
}
