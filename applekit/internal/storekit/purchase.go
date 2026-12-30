package storekit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"howett.net/plist"

	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
)

const (
	purchasePath                 = "/WebObjects/MZFinance.woa/wa/buyProduct"
	purchaseAttemptLimit         = 6
	pricingParameterAppStore     = "STDQ"
	pricingParameterAppleArcade  = "GAME"
	purchaseTermsDirectAction    = "/WebObjects/MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage"
	maxPurchaseResponseBodyBytes = 4_194_304
)

var (
	// ErrAppNotFound means the public App Store lookup returned no app with the
	// requested ID in the account's storefront.
	ErrAppNotFound = errors.New("app is not available in the account's storefront")
	// ErrPaidApp means the app has a nonzero App Store price. Only free apps can
	// be acquired without a purchase.
	ErrPaidApp = errors.New("paid apps cannot be acquired for free")
	// ErrSubscriptionRequired means Apple requires a subscription (for example
	// an Apple Arcade title) before the license can be acquired.
	ErrSubscriptionRequired = errors.New("subscription required to acquire this app")
	// ErrTermsAcceptanceRequired means Apple still requires App Store terms
	// acceptance after the automatic terms flow was attempted.
	ErrTermsAcceptanceRequired = errors.New("Apple still requires App Store terms acceptance after confirming the current terms")
)

// Acquisition reports a successful free-app acquisition or renewal of the
// account's existing license.
type Acquisition struct {
	AppID         int64
	Name          string
	AlreadyOwned  bool
	TermsAccepted bool
}

// PurchaseError preserves Apple's structured failure fields without dumping
// the complete response body.
type PurchaseError struct {
	Status          int
	FailureType     string
	CustomerMessage string
	Reason          string
}

func (e *PurchaseError) Error() string {
	var parts []string
	parts = append(parts, "purchase failed")
	if e.Status != 0 {
		parts = append(parts, fmt.Sprintf("status=%d", e.Status))
	}
	if e.Reason != "" {
		parts = append(parts, "reason="+e.Reason)
	}
	if e.FailureType != "" {
		parts = append(parts, "failureType="+e.FailureType)
	}
	if e.CustomerMessage != "" {
		parts = append(parts, fmt.Sprintf("message=%q", e.CustomerMessage))
	}
	return strings.Join(parts, " ")
}

type purchaseResponse struct {
	FailureType     string `plist:"failureType"`
	CustomerMessage string `plist:"customerMessage"`
	JingleDocType   string `plist:"jingleDocType"`
	Status          int    `plist:"status"`
	Metrics         struct {
		DialogID string `plist:"dialogId"`
	} `plist:"metrics"`
	Dialog struct {
		OKButtonAction struct {
			Kind string `plist:"kind"`
			URL  string `plist:"url"`
		} `plist:"okButtonAction"`
	} `plist:"dialog"`
	Action struct {
		Kind string `plist:"kind"`
		URL  string `plist:"url"`
	} `plist:"action"`
}

// AcquireFree acquires a free iOS app license for the signed-in account using
// the App Store buyProduct endpoint (price 0). It never attempts to buy a paid
// app: the public lookup must report a zero/missing price, and the request is
// always sent with price "0" and pricingParameters "STDQ".
func (s *Session) AcquireFree(ctx context.Context, appID int64) (Acquisition, error) {
	if appID <= 0 {
		return Acquisition{}, errors.New("invalid App Store ID")
	}
	if s == nil || s.Client == nil {
		return Acquisition{}, errors.New("Store session is unavailable")
	}
	if s.Account.DirectoryServicesId == "" || s.Account.PasswordToken == "" || s.Account.StoreFront == "" || s.Account.Guid == "" {
		return Acquisition{}, errors.New("Store session is incomplete; sign in again")
	}
	ctx = httpx.WithOperation(httpx.WithPlatform(httpx.WithProfile(ctx, httpx.Configurator), s.Platform()), "purchase")

	country := CountryFromStorefront(s.Account.StoreFront)
	if country == "" {
		country = "us"
	}
	listings, err := lookupStoreApps(ctx, s.Client, country, []int64{appID}, nil)
	if err != nil {
		return Acquisition{}, fmt.Errorf("lookup app %d: %w", appID, err)
	}
	app, ok := listings[appID]
	if !ok {
		return Acquisition{}, ErrAppNotFound
	}
	if app.Price != nil && *app.Price > 0 {
		return Acquisition{}, fmt.Errorf("%w (App Store price %.2f)", ErrPaidApp, *app.Price)
	}

	result := Acquisition{AppID: appID, Name: app.Name}
	pricing := pricingParameterAppStore
	arcadeTried, storefrontCorrected, termsAccepted := false, false, false
	for {
		response, status, err := s.sendPurchase(ctx, appID, pricing)
		if err != nil {
			return Acquisition{}, err
		}
		if reason := purchaseReauthenticationReason(response); reason != "" {
			return Acquisition{}, s.rejectedFor("purchase", status, reason)
		}
		if response.FailureType == "5002" {
			result.AlreadyOwned = true
			s.authenticated()
			return result, nil
		}
		if response.FailureType == "-128" && response.Metrics.DialogID == "MZCommerce.CountryMismatch" {
			if !storefrontCorrected {
				if corrected := purchaseStorefrontCorrection(response, s.Account.StoreFront); corrected != "" {
					s.Account.StoreFront = corrected
					s.metadata.Storefront = corrected
					storefrontCorrected = true
					continue
				}
			}
		}
		if (response.JingleDocType == "buyProductFailure" || response.FailureType == "buyProductFailure") && response.Action.Kind == "Goto" && purchaseTermsURL(response.Action.URL, s.buyHost()) {
			if termsAccepted {
				return Acquisition{}, ErrTermsAcceptanceRequired
			}
			if err := s.acceptPurchaseTerms(ctx, country); err != nil {
				return Acquisition{}, fmt.Errorf("accept App Store terms: %w", err)
			}
			termsAccepted = true
			result.TermsAccepted = true
			continue
		}
		if response.CustomerMessage == "Subscription Required" {
			return Acquisition{}, ErrSubscriptionRequired
		}
		if response.FailureType == "2059" && pricing == pricingParameterAppStore && !arcadeTried {
			// Apple Arcade titles can need the GAME pricing parameter even when
			// the public lookup reports price 0.
			pricing = pricingParameterAppleArcade
			arcadeTried = true
			continue
		}
		if response.FailureType != "" {
			return Acquisition{}, &PurchaseError{Status: status, FailureType: response.FailureType, CustomerMessage: response.CustomerMessage}
		}
		if status == http.StatusInternalServerError {
			// Apple sometimes answers a repeat purchase with an empty 500.
			result.AlreadyOwned = true
			s.authenticated()
			return result, nil
		}
		if response.JingleDocType == "purchaseSuccess" && response.Status == 0 {
			s.authenticated()
			return result, nil
		}
		return Acquisition{}, &PurchaseError{Status: status, FailureType: response.FailureType, CustomerMessage: response.CustomerMessage, Reason: "unexpected_response"}
	}
}

func (s *Session) sendPurchase(ctx context.Context, appID int64, pricing string) (purchaseResponse, int, error) {
	for attempt := 0; attempt < purchaseAttemptLimit; attempt++ {
		req, err := s.newPurchaseRequest(ctx, appID, pricing)
		if err != nil {
			return purchaseResponse{}, 0, err
		}
		resp, err := s.Client.Do(req)
		if err != nil {
			return purchaseResponse{}, 0, fmt.Errorf("purchase request: %w", err)
		}
		raw, readErr := httpx.ReadResponseBody(resp, maxPurchaseResponseBodyBytes)
		resp.Body.Close()
		if readErr != nil {
			return purchaseResponse{}, resp.StatusCode, fmt.Errorf("read purchase response: %w", readErr)
		}
		action := resp.Header.Get("X-Apple-AMD-Action")
		if action != "" {
			if s.amd.Provider == nil {
				return purchaseResponse{}, resp.StatusCode, &PurchaseError{Status: resp.StatusCode, Reason: "amd_action_required"}
			}
			if attempt == purchaseAttemptLimit-1 {
				return purchaseResponse{}, resp.StatusCode, &PurchaseError{Status: resp.StatusCode, Reason: "amd_action_limit"}
			}
			handled, err := s.amd.HandleAction(ctx, s.Client, s.metadata, resp.Header, s.Account.Guid, s.now())
			if err != nil {
				return purchaseResponse{}, resp.StatusCode, fmt.Errorf("purchase AMD action: %w", err)
			}
			if handled {
				continue
			}
		}
		if authenticationRejected(resp.StatusCode, raw) {
			return purchaseResponse{}, resp.StatusCode, s.rejected("purchase", resp.StatusCode)
		}
		var result purchaseResponse
		decodeErr := decodePlist(raw, &result)
		if resp.StatusCode == http.StatusInternalServerError && decodeErr != nil {
			// Apple sometimes answers a repeat purchase with an empty 500.
			// Preserve that as the "license already exists" path.
			return result, resp.StatusCode, nil
		}
		if decodeErr != nil {
			return purchaseResponse{}, resp.StatusCode, &PurchaseError{Status: resp.StatusCode, Reason: "invalid_response"}
		}
		return result, resp.StatusCode, nil
	}
	return purchaseResponse{}, 0, &PurchaseError{Reason: "amd_action_limit"}
}

func (s *Session) newPurchaseRequest(ctx context.Context, appID int64, pricing string) (*http.Request, error) {
	body, err := plist.Marshal(map[string]any{
		"appExtVrsId":               "0",
		"hasAskedToFulfillPreorder": "true",
		"buyWithoutAuthorization":   "true",
		"hasDoneAgeCheck":           "true",
		"guid":                      strings.ToUpper(s.Account.Guid),
		"needDiv":                   "0",
		"origPage":                  fmt.Sprintf("Software-%d", appID),
		"origPageLocation":          "Buy",
		"price":                     "0",
		"pricingParameters":         pricing,
		"productType":               "C",
		"salableAdamId":             appID,
	}, plist.XMLFormat)
	if err != nil {
		return nil, fmt.Errorf("encode purchase request: %w", err)
	}
	endpoint := "https://" + s.buyHost() + purchasePath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if s.amd.Provider != nil {
		headers, err := s.metadata.Headers()
		if err != nil {
			return nil, err
		}
		req.Header = headers
	}
	httpx.SetHeader(req.Header, "Content-Type", "application/x-apple-plist")
	httpx.SetHeader(req.Header, "User-Agent", httpx.UserAgentFor(ctx))
	httpx.SetHeader(req.Header, "iCloud-DSID", s.Account.DirectoryServicesId)
	httpx.SetHeader(req.Header, "X-Dsid", s.Account.DirectoryServicesId)
	httpx.SetHeader(req.Header, "X-Apple-Store-Front", s.Account.StoreFront)
	httpx.SetHeader(req.Header, "X-Token", s.Account.PasswordToken)
	if err := s.addAmdHeaders(req.Header); err != nil {
		return nil, err
	}
	return req, nil
}

func purchaseReauthenticationReason(response purchaseResponse) string {
	switch response.FailureType {
	case "2034":
		return "token_expired"
	case "2042":
		return "sign_in_required"
	case "1008":
		return "device_verification"
	}
	if response.CustomerMessage == "Your password has changed." {
		return "password_changed"
	}
	return ""
}

func purchaseStorefrontCorrection(result purchaseResponse, current string) string {
	if result.FailureType != "-128" || result.Metrics.DialogID != "MZCommerce.CountryMismatch" || result.Dialog.OKButtonAction.Kind != "Goto" {
		return ""
	}
	u, err := url.Parse(result.Dialog.OKButtonAction.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() != "itunes.apple.com" ||
		(u.Port() != "" && u.Port() != "443") || u.User != nil || u.Fragment != "" || u.RawPath != "" ||
		u.Path != "/WebObjects/MZStore.woa/wa/resetAndRedirect" {
		return ""
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query["dsf"]) != 1 {
		return ""
	}
	identifier := query.Get("dsf")
	number, err := strconv.ParseUint(identifier, 10, 32)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != identifier {
		return ""
	}
	current = strings.TrimSpace(current)
	previous := storefrontIdentifier(current)
	if identifier == previous {
		return ""
	}
	return identifier + strings.TrimPrefix(current, previous)
}

func storefrontIdentifier(storefront string) string {
	identifier, _, _ := strings.Cut(strings.TrimSpace(storefront), ",")
	identifier, _, _ = strings.Cut(identifier, "-")
	return identifier
}

func purchaseTermsURL(raw, buyHost string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawPath != "" ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	if !httpx.IsAppleUrl(raw) {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != strings.ToLower(buyHost) && host != "buy.itunes.apple.com" {
		return false
	}
	return u.Path == purchaseTermsDirectAction
}
