package storekit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/applebackemu"
)

const (
	freeAppJSON = `{"results":[{"trackId":999000001,"trackName":"Demo Free App","kind":"software","price":0.0}]}`
	paidAppJSON = `{"results":[{"trackId":999000001,"trackName":"Paid App","kind":"software","price":4.99}]}`
	emptyLookup = `{"results":[]}`
)

func purchaseSuccessPlist() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>jingleDocType</key><string>purchaseSuccess</string>
<key>status</key><integer>0</integer>
</dict></plist>`)
}

func purchaseTestSession(t *testing.T, steps ...applebackemu.Step) (*Session, *applebackemu.Server) {
	t.Helper()
	backend, err := applebackemu.New(applebackemu.InMemory, steps...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		backend.Close()
		if err := backend.Verify(); err != nil {
			t.Error(err)
		}
	})
	return &Session{
		Account: Account{
			DirectoryServicesId: "123456789",
			PasswordToken:       "test-token",
			StoreFront:          "143442-2,34", // FR
			Pod:                 "42",
			Guid:                "001122aabbcc",
		},
		Client: NewSessionHttpClientWithTransport(backend.Client().Transport),
	}, backend
}

func purchaseStep(t *testing.T, body []byte) applebackemu.Step {
	t.Helper()
	step, err := applebackemu.PlistRequest(
		"https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct",
		nil, nil, applebackemu.Response{Header: http.Header{"Content-Type": {"text/xml; charset=UTF-8"}}, Body: body},
	)
	if err != nil {
		t.Fatal(err)
	}
	step.Method = http.MethodPost
	step.Name = "purchase"
	step.Header = nil
	step.Body = nil
	return step
}

func TestAcquireFreeSendsZeroPriceBuyProductRequest(t *testing.T) {
	step := purchaseStep(t, purchaseSuccessPlist())
	var got map[string]any
	var gotHeaders http.Header
	step.Check = func(request applebackemu.Request) error {
		if _, err := plist.Unmarshal(request.Body, &got); err != nil {
			return err
		}
		gotHeaders = request.Header.Clone()
		return nil
	}
	lookup := lookupStep(t, "fr", []int64{999000001}, freeAppJSON)
	s, _ := purchaseTestSession(t, lookup, step)

	acquisition, err := s.AcquireFree(context.Background(), 999000001)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.AppID != 999000001 || acquisition.Name != "Demo Free App" || acquisition.AlreadyOwned {
		t.Fatalf("unexpected acquisition: %+v", acquisition)
	}
	wantPayload := map[string]any{
		"appExtVrsId":               "0",
		"hasAskedToFulfillPreorder": "true",
		"buyWithoutAuthorization":   "true",
		"hasDoneAgeCheck":           "true",
		"guid":                      "001122AABBCC",
		"needDiv":                   "0",
		"origPage":                  "Software-999000001",
		"origPageLocation":          "Buy",
		"price":                     "0",
		"pricingParameters":         "STDQ",
		"productType":               "C",
		"salableAdamId":             uint64(999000001),
	}
	if !reflect.DeepEqual(got, wantPayload) {
		t.Fatalf("purchase payload = %#v, want %#v", got, wantPayload)
	}
	for name, want := range map[string]string{
		"Content-Type":        "application/x-apple-plist",
		"iCloud-DSID":         "123456789",
		"X-Dsid":              "123456789",
		"X-Apple-Store-Front": "143442-2,34",
		"X-Token":             "test-token",
	} {
		if values := gotHeaders.Values(name); len(values) != 1 || values[0] != want {
			t.Fatalf("header %s = %v, want %q", name, values, want)
		}
	}
}

func TestAcquireFreeRejectsPaidAppBeforePurchase(t *testing.T) {
	lookup := lookupStep(t, "fr", []int64{999000001}, paidAppJSON)
	s, _ := purchaseTestSession(t, lookup)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if !errors.Is(err, ErrPaidApp) {
		t.Fatalf("error = %v, want ErrPaidApp", err)
	}
}

func TestAcquireFreeRejectsMissingLookupResult(t *testing.T) {
	lookup := lookupStep(t, "fr", []int64{999000001}, emptyLookup)
	s, _ := purchaseTestSession(t, lookup)
	_, err := s.AcquireFree(context.Background(), 999000001)
	if !errors.Is(err, ErrAppNotFound) {
		t.Fatalf("error = %v, want ErrAppNotFound", err)
	}
}

func TestAcquireFreeTreatsExistingLicenseAsSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"failureType5002", 200, []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>failureType</key><string>5002</string></dict></plist>`)},
		{"emptyHTTP500", 500, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			step := purchaseStep(t, tc.body)
			step.Response.StatusCode = tc.status
			lookup := lookupStep(t, "fr", []int64{999000001}, freeAppJSON)
			s, _ := purchaseTestSession(t, lookup, step)
			acquisition, err := s.AcquireFree(context.Background(), 999000001)
			if err != nil {
				t.Fatal(err)
			}
			if !acquisition.AlreadyOwned || acquisition.Name != "Demo Free App" {
				t.Fatalf("unexpected acquisition: %+v", acquisition)
			}
		})
	}
}

func TestAcquireFreeMapsExpiredToken(t *testing.T) {
	step := purchaseStep(t, []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>failureType</key><string>2034</string></dict></plist>`))
	lookup := lookupStep(t, "fr", []int64{999000001}, freeAppJSON)
	s, _ := purchaseTestSession(t, lookup, step)
	_, err := s.AcquireFree(context.Background(), 999000001)
	var rejected *SessionRejection
	if !errors.As(err, &rejected) || !errors.Is(err, ErrSessionExpired) || rejected.Operation != "purchase" || rejected.Reason != "token_expired" {
		t.Fatalf("error = %v, want token_expired purchase rejection", err)
	}
}

func TestAcquireFreeRetriesCorrectedStorefront(t *testing.T) {
	const mismatch = `<?xml version="1.0"?><plist version="1.0"><dict>
<key>metrics</key><dict><key>dialogId</key><string>MZCommerce.CountryMismatch</string></dict>
<key>failureType</key><string>-128</string>
<key>customerMessage</key><string>Account Not In This Store</string>
<key>dialog</key><dict><key>okButtonAction</key><dict>
<key>kind</key><string>Goto</string>
<key>url</key><string>https://itunes.apple.com/WebObjects/MZStore.woa/wa/resetAndRedirect?dsf=143441</string>
</dict></dict>
</dict></plist>`
	first := purchaseStep(t, []byte(mismatch))
	second := purchaseStep(t, purchaseSuccessPlist())
	var secondHeaders http.Header
	second.Check = func(request applebackemu.Request) error {
		secondHeaders = request.Header.Clone()
		var payload map[string]any
		if _, err := plist.Unmarshal(request.Body, &payload); err != nil {
			return err
		}
		if payload["salableAdamId"] != uint64(999000001) || payload["price"] != "0" {
			return fmt.Errorf("retry changed purchase payload: %#v", payload)
		}
		return nil
	}
	lookup := lookupStep(t, "fr", []int64{999000001}, freeAppJSON)
	s, _ := purchaseTestSession(t, lookup, first, second)
	acquisition, err := s.AcquireFree(context.Background(), 999000001)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.Name != "Demo Free App" || s.Account.StoreFront != "143441-2,34" {
		t.Fatalf("storefront not corrected: %+v storefront=%q", acquisition, s.Account.StoreFront)
	}
	if got := secondHeaders.Get("X-Apple-Store-Front"); got != "143441-2,34" {
		t.Fatalf("retry storefront header = %q", got)
	}
}

func TestAcquireFreeFallsBackToArcadePricing(t *testing.T) {
	first := purchaseStep(t, []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>failureType</key><string>2059</string></dict></plist>`))
	second := purchaseStep(t, purchaseSuccessPlist())
	var secondPricing string
	second.Check = func(request applebackemu.Request) error {
		var payload map[string]any
		if _, err := plist.Unmarshal(request.Body, &payload); err != nil {
			return err
		}
		secondPricing, _ = payload["pricingParameters"].(string)
		return nil
	}
	lookup := lookupStep(t, "fr", []int64{999000001}, freeAppJSON)
	s, _ := purchaseTestSession(t, lookup, first, second)
	acquisition, err := s.AcquireFree(context.Background(), 999000001)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.AlreadyOwned || secondPricing != pricingParameterAppleArcade {
		t.Fatalf("arcade fallback pricing = %q, acquisition=%+v", secondPricing, acquisition)
	}
}
