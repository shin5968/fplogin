package storekit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
)

const (
	testConfiguratorUA = "Configurator/2.21 Configurator/2.21 (Macintosh; OS X 26.5; 25F71) AppleWebKit/1624.2.5.11.4 AMS/1 (dt:1)"
	termsBagXML        = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>getTermsByCountryAndTypeSrv</key><string>https://amp-account.itunes.apple.com/account/terms/info</string>
<key>terms-check</key><string>https://buy.itunes.apple.com/account/terms</string>
</dict></plist>`
	termsFailurePlist = `<?xml version="1.0"?><plist version="1.0"><dict>
<key>jingleDocType</key><string>buyProductFailure</string>
<key>action</key><dict>
<key>kind</key><string>Goto</string>
<key>url</key><string>https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage</string>
</dict>
</dict></plist>`
)

func termsRequestHeader() http.Header {
	return http.Header{
		"Accept":              {"application/json"},
		"Content-Type":        {"application/json"},
		"User-Agent":          {testConfiguratorUA},
		"X-Dsid":              {"123456789"},
		"iCloud-DSID":         {"123456789"},
		"X-Token":             {"test-token"},
		"X-Apple-Store-Front": {"143442-2,34"},
	}
}

func termsBagStep(body string) applebackemu.Step {
	return applebackemu.Step{
		Name: "terms bag", Method: http.MethodGet,
		Url:    "https://init.itunes.apple.com/bag.xml?guid=001122AABBCC&ix=6",
		Header: http.Header{"Accept": {"application/xml"}, "User-Agent": {testConfiguratorUA}},
		Body:   []byte{},
		Response: applebackemu.Response{
			Header: http.Header{"Content-Type": {"application/xml"}},
			Body:   []byte(body),
		},
	}
}

func termsInfoStep(body string) applebackemu.Step {
	return applebackemu.Step{
		Name: "terms info", Method: http.MethodGet,
		Url:    "https://amp-account.itunes.apple.com/account/terms/info?cc=FR&termsType=MZStore.NewTermsAndConditionsStatement",
		Header: termsRequestHeader(),
		Body:   []byte{},
		Response: applebackemu.Response{
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   []byte(body),
		},
	}
}

func termsAcceptStep(expectedID, expectedVersion, body string) applebackemu.Step {
	return applebackemu.Step{
		Name: "terms accept", Method: http.MethodPost,
		Url:    "https://p42-buy.itunes.apple.com/account/terms",
		Header: termsRequestHeader(),
		Check: func(request applebackemu.Request) error {
			var got struct {
				ID       string      `json:"id"`
				Accepted json.Number `json:"accepted"`
			}
			if err := json.Unmarshal(request.Body, &got); err != nil {
				return err
			}
			if got.ID != expectedID || got.Accepted.String() != expectedVersion {
				return fmt.Errorf("terms acceptance body = %s, want id=%q accepted=%q", request.Body, expectedID, expectedVersion)
			}
			return nil
		},
		Response: applebackemu.Response{
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   []byte(body),
		},
	}
}

func TestAcquireFreeAcceptsTermsAndRetriesPurchase(t *testing.T) {
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		termsInfoStep(`{"status":0,"termsVersionId":111,"latestTermsVersionId":222,"isCurrent":false}`),
		termsAcceptStep("123456789", "222", `{"status":0,"isCurrent":true}`),
		purchaseStep(t, purchaseSuccessPlist()),
	}
	s, _ := purchaseTestSession(t, steps...)
	acquisition, err := s.AcquireFree(context.Background(), 999000001)
	if err != nil {
		t.Fatal(err)
	}
	if !acquisition.TermsAccepted || acquisition.AlreadyOwned || acquisition.Name != "Demo Free App" {
		t.Fatalf("unexpected acquisition: %+v", acquisition)
	}
}

func TestAcquireFreeTermsVersionFallsBackToTermsVersionID(t *testing.T) {
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		termsInfoStep(`{"status":0,"termsVersionId":777,"latestTermsVersionId":null,"isCurrent":false}`),
		termsAcceptStep("123456789", "777", `{"status":0,"isCurrent":true}`),
		purchaseStep(t, purchaseSuccessPlist()),
	}
	s, _ := purchaseTestSession(t, steps...)
	acquisition, err := s.AcquireFree(context.Background(), 999000001)
	if err != nil {
		t.Fatal(err)
	}
	if !acquisition.TermsAccepted {
		t.Fatalf("terms acceptance not reported: %+v", acquisition)
	}
}

func TestAcquireFreeFailsWhenTermsAcceptanceNotConfirmed(t *testing.T) {
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		termsInfoStep(`{"status":0,"latestTermsVersionId":222}`),
		termsAcceptStep("123456789", "222", `{"status":0,"isCurrent":false}`),
	}
	s, _ := purchaseTestSession(t, steps...)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if err == nil || !strings.Contains(err.Error(), "did not confirm acceptance") {
		t.Fatalf("error = %v, want unconfirmed acceptance error", err)
	}
}

func TestAcquireFreeReportsPersistentTermsRequirement(t *testing.T) {
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		termsInfoStep(`{"status":0,"latestTermsVersionId":222}`),
		termsAcceptStep("123456789", "222", `{"status":0,"isCurrent":true}`),
		purchaseStep(t, []byte(termsFailurePlist)),
	}
	s, _ := purchaseTestSession(t, steps...)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if !errors.Is(err, ErrTermsAcceptanceRequired) {
		t.Fatalf("error = %v, want ErrTermsAcceptanceRequired", err)
	}
}

func TestAcquireFreeMapsTermsAuthFailureToExpiredSession(t *testing.T) {
	info := termsInfoStep("")
	info.Response.StatusCode = http.StatusUnauthorized
	info.Response.Body = nil
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		info,
	}
	s, _ := purchaseTestSession(t, steps...)
	_, err := s.AcquireFree(context.Background(), 999000001)
	var rejected *SessionRejection
	if !errors.As(err, &rejected) || !errors.Is(err, ErrSessionExpired) || rejected.Operation != "terms" || rejected.Reason != "token_expired" {
		t.Fatalf("error = %v, want token_expired terms rejection", err)
	}
}

func TestAcquireFreeRejectsUntrustedTermsEndpoint(t *testing.T) {
	bag := strings.Replace(termsBagXML, "https://amp-account.itunes.apple.com/account/terms/info", "https://evil.example/account/terms/info", 1)
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(bag),
	}
	s, _ := purchaseTestSession(t, steps...)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if err == nil || !strings.Contains(err.Error(), "unsupported terms information endpoint") {
		t.Fatalf("error = %v, want unsupported endpoint error", err)
	}
}

func TestAcquireFreeRejectsInvalidTermsVersion(t *testing.T) {
	steps := []applebackemu.Step{
		lookupStep(t, "fr", []int64{999000001}, freeAppJSON),
		purchaseStep(t, []byte(termsFailurePlist)),
		termsBagStep(termsBagXML),
		termsInfoStep(`{"status":0,"latestTermsVersionId":"not-a-number"}`),
	}
	s, _ := purchaseTestSession(t, steps...)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if err == nil || !strings.Contains(err.Error(), "invalid terms version") {
		t.Fatalf("error = %v, want invalid terms version error", err)
	}
}
