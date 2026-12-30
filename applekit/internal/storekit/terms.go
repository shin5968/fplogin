package storekit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hyperion-cs/appleseum/applekit/internal/httpx"
	"github.com/hyperion-cs/appleseum/applekit/internal/plistutil"
)

const (
	termsTypeNewTerms       = "MZStore.NewTermsAndConditionsStatement"
	termsCheckLoginRequired = "MZFinance.TermsCheckLoginRequired"
	termsInfoPath           = "/account/terms/info"
	termsCheckPath          = "/account/terms"
	termsCheckLegacyPath    = "/WebObjects/MZFinance.woa/wa/termsCheckSrv"
	termsResponseBodyLimit  = 1_048_576
	termsBagBodyLimit       = 2_097_152
	termsInfoHost           = "amp-account.itunes.apple.com"
)

type termsResponse struct {
	Status               *int            `json:"status"`
	TermsVersionID       json.RawMessage `json:"termsVersionId"`
	LatestTermsVersionID json.RawMessage `json:"latestTermsVersionId"`
	IsCurrent            bool            `json:"isCurrent"`
	ErrorMessageKey      string          `json:"errorMessageKey"`
}

type termsBag struct {
	URLBag struct {
		TermsInfoEndpoint  string `plist:"getTermsByCountryAndTypeSrv"`
		TermsCheckEndpoint string `plist:"terms-check"`
	} `plist:"urlBag"`
	TermsInfoEndpoint  string `plist:"getTermsByCountryAndTypeSrv"`
	TermsCheckEndpoint string `plist:"terms-check"`
}

// acceptPurchaseTerms runs Apple's Store terms flow after buyProduct reports
// that the account has not accepted the current App Store terms:
// fetch the init bag for the terms endpoints, read the current terms version,
// then POST that version to the terms-check endpoint.
func (s *Session) acceptPurchaseTerms(ctx context.Context, country string) error {
	if s == nil || s.Client == nil {
		return errors.New("Store session is unavailable")
	}
	if _, err := strconv.ParseUint(s.Account.DirectoryServicesId, 10, 64); err != nil || s.Account.DirectoryServicesId == "" {
		return errors.New("account identifier is required for terms acceptance")
	}
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		return errors.New("storefront country is required for terms acceptance")
	}

	infoEndpoint, checkEndpoint, err := s.fetchTermsEndpoints(ctx)
	if err != nil {
		return err
	}
	infoURL, err := termsInfoURL(infoEndpoint, country)
	if err != nil {
		return err
	}
	checkURL, err := s.termsCheckURL(checkEndpoint)
	if err != nil {
		return err
	}

	info, err := s.sendTermsRequest(ctx, infoURL, http.MethodGet, nil)
	if err != nil {
		return fmt.Errorf("retrieve current terms: %w", err)
	}
	version, err := termsVersion(info)
	if err != nil {
		return err
	}

	body, err := json.Marshal(map[string]any{
		"id":       s.Account.DirectoryServicesId,
		"accepted": version,
	})
	if err != nil {
		return fmt.Errorf("encode terms acceptance: %w", err)
	}
	accepted, err := s.sendTermsRequest(ctx, checkURL, http.MethodPost, body)
	if err != nil {
		return fmt.Errorf("submit terms acceptance: %w", err)
	}
	if !accepted.IsCurrent {
		return errors.New("Apple did not confirm acceptance of the current terms")
	}
	s.authenticated()
	return nil
}

func (s *Session) fetchTermsEndpoints(ctx context.Context) (string, string, error) {
	endpoint := &url.URL{Scheme: "https", Host: "init.itunes.apple.com", Path: "/bag.xml"}
	query := url.Values{"ix": {"6"}}
	if s.Account.Guid != "" {
		query.Set("guid", strings.ToUpper(s.Account.Guid))
	}
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", "", err
	}
	httpx.SetHeader(req.Header, "Accept", "application/xml")
	httpx.SetHeader(req.Header, "User-Agent", httpx.UserAgentFor(ctx))
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("fetch terms bag: %w", err)
	}
	raw, readErr := httpx.ReadResponseBody(resp, termsBagBodyLimit)
	resp.Body.Close()
	if readErr != nil {
		return "", "", fmt.Errorf("read terms bag: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		if authenticationRejected(resp.StatusCode, raw) {
			return "", "", s.rejectedFor("terms", resp.StatusCode, "authentication")
		}
		return "", "", fmt.Errorf("terms bag HTTP %d", resp.StatusCode)
	}
	var bag termsBag
	if _, err := plistutil.Unmarshal(raw, &bag); err != nil {
		return "", "", fmt.Errorf("decode terms bag: %w", err)
	}
	info := bag.TermsInfoEndpoint
	if info == "" {
		info = bag.URLBag.TermsInfoEndpoint
	}
	check := bag.TermsCheckEndpoint
	if check == "" {
		check = bag.URLBag.TermsCheckEndpoint
	}
	if info == "" {
		return "", "", errors.New("terms bag is missing getTermsByCountryAndTypeSrv")
	}
	if check == "" {
		return "", "", errors.New("terms bag is missing terms-check")
	}
	return info, check, nil
}

func termsInfoURL(raw, country string) (string, error) {
	u, err := parseTermsEndpoint(raw)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Hostname(), termsInfoHost) || u.Path != termsInfoPath {
		return "", errors.New("unsupported terms information endpoint in bag")
	}
	query := u.Query()
	query.Set("cc", country)
	query.Set("termsType", termsTypeNewTerms)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func (s *Session) termsCheckURL(raw string) (string, error) {
	u, err := parseTermsEndpoint(raw)
	if err != nil {
		return "", err
	}
	if !isTermsBuyHost(u.Hostname()) || (u.Path != termsCheckPath && u.Path != termsCheckLegacyPath) {
		return "", errors.New("unsupported terms acceptance endpoint in bag")
	}
	if strings.EqualFold(u.Hostname(), "buy.itunes.apple.com") && s.Account.Pod != "" {
		host := "p" + s.Account.Pod + "-buy.itunes.apple.com"
		if !isTermsBuyHost(host) {
			return "", errors.New("invalid account pod for terms acceptance")
		}
		u.Host = host
	}
	return u.String(), nil
}

func parseTermsEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawPath != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("invalid terms endpoint in bag")
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, errors.New("invalid terms endpoint query in bag")
	}
	return u, nil
}

func isTermsBuyHost(host string) bool {
	host = strings.ToLower(host)
	if host == "buy.itunes.apple.com" {
		return true
	}
	pod, ok := strings.CutSuffix(host, "-buy.itunes.apple.com")
	if !ok || len(pod) < 2 || pod[0] != 'p' {
		return false
	}
	for _, digit := range pod[1:] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func (s *Session) sendTermsRequest(ctx context.Context, endpoint, method string, payload []byte) (termsResponse, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return termsResponse{}, err
	}
	httpx.SetHeader(req.Header, "Accept", "application/json")
	httpx.SetHeader(req.Header, "Content-Type", "application/json")
	httpx.SetHeader(req.Header, "User-Agent", httpx.UserAgentFor(ctx))
	httpx.SetHeader(req.Header, "X-Dsid", s.Account.DirectoryServicesId)
	httpx.SetHeader(req.Header, "iCloud-DSID", s.Account.DirectoryServicesId)
	httpx.SetHeader(req.Header, "X-Token", s.Account.PasswordToken)
	httpx.SetHeader(req.Header, "X-Apple-Store-Front", s.Account.StoreFront)

	resp, err := s.Client.Do(req)
	if err != nil {
		return termsResponse{}, fmt.Errorf("terms request failed: %w", err)
	}
	raw, readErr := httpx.ReadResponseBody(resp, termsResponseBodyLimit)
	resp.Body.Close()
	if readErr != nil {
		return termsResponse{}, fmt.Errorf("read terms response: %w", readErr)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return termsResponse{}, s.rejectedFor("terms", resp.StatusCode, "token_expired")
	}
	if authenticationRejected(resp.StatusCode, raw) {
		return termsResponse{}, s.rejectedFor("terms", resp.StatusCode, "authentication")
	}
	var result termsResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		if resp.StatusCode != http.StatusOK {
			return termsResponse{}, fmt.Errorf("terms request HTTP %d", resp.StatusCode)
		}
		return termsResponse{}, fmt.Errorf("decode terms response: %w", err)
	}
	if result.ErrorMessageKey == termsCheckLoginRequired {
		return termsResponse{}, s.rejectedFor("terms", resp.StatusCode, "token_expired")
	}
	if resp.StatusCode != http.StatusOK {
		return termsResponse{}, fmt.Errorf("terms request HTTP %d", resp.StatusCode)
	}
	if result.Status == nil {
		return termsResponse{}, errors.New("terms response is missing status")
	}
	if *result.Status != 0 {
		return termsResponse{}, fmt.Errorf("terms request failed with status %d", *result.Status)
	}
	return result, nil
}

func termsVersion(result termsResponse) (json.RawMessage, error) {
	version := result.LatestTermsVersionID
	if len(version) == 0 || string(version) == "null" {
		version = result.TermsVersionID
	}
	var number json.Number
	if err := json.Unmarshal(version, &number); err != nil {
		return nil, errors.New("Apple returned an invalid terms version")
	}
	value, err := strconv.ParseUint(number.String(), 10, 64)
	if err != nil || value == 0 || strconv.FormatUint(value, 10) != number.String() {
		return nil, errors.New("Apple returned an invalid terms version")
	}
	return version, nil
}
