# App Store free-app acquisition and automatic terms acceptance

**English** | [한국어](ko/appstore-acquisition.md)

Stage 3 of `fplogin get <adamID>` (or `fplogin login --acquire --app <adamID>`)
acquires a **free app (price 0)** license only, for the signed-in Apple ID.
Paid-app purchasing and subscription bypass are not implemented.

## 1. Price-0 guard (blocked before any request)

`Session.AcquireFree` checks the app through the public iTunes lookup **before**
sending `buyProduct`:

```
GET https://itunes.apple.com/lookup?id=<adamID>&country=<storefront country>
```

- The country comes from the storefront prefix (e.g. storefront
  `143442-...` maps to `fr`).
- If the ID is missing from the lookup result: `ErrAppNotFound` (delisted,
  wrong region, or invalid ID).
- If `price` (or `trackPrice`) is greater than 0: returns `ErrPaidApp` and
  **sends no purchase request**.
- Only when the price is 0 or absent from the lookup does it proceed.

> Fields such as `is-purchased-redownload=true` are synthesized by the client,
> not returned by Apple, so they are not used to determine ownership history.

## 2. buyProduct request

```
POST https://p<pod>-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct
```

- If `Pod` is empty, fall back to `buy.itunes.apple.com`.
- Request profile: `httpx.Configurator` (User-Agent `Configurator/2.21 ...`),
  including AMD (Anisette) headers.
- `Content-Type: application/x-apple-plist`, XML plist body:

| Key | Value |
| --- | --- |
| `salableAdamId` | app ID |
| `price` | `"0"` (always 0) |
| `pricingParameters` | `STDQ` (default); on a `2059` response, retry once with `GAME` for Arcade |
| `productType` | `C` |
| `origPage` | `Software-<adamID>` |
| `origPageLocation` | `Buy` |
| `guid` | account session GUID (uppercase hex) |
| `appExtVrsId` | `"0"` |
| `hasAskedToFulfillPreorder` | `true` |
| `buyWithoutAuthorization` | `true` |
| `hasDoneAgeCheck` | `true` |
| `needDiv` | `"0"` |

- Headers: `iCloud-DSID`, `X-Dsid`, `X-Apple-Store-Front`, `X-Token`, AMD
  headers, Configurator User-Agent.
- If Apple responds with an `X-Apple-AMD-Action` challenge, the AMD controller
  handles it and the request is retried up to 6 times.

## 3. Response handling

| Response | Handling |
| --- | --- |
| `jingleDocType=purchaseSuccess` + `status=0` | success (`Acquisition{AppID, Name}`) |
| `failureType=5002` | license already exists → success with `AlreadyOwned=true` |
| empty HTTP 500 body | Apple occasionally returns this for a repeat purchase → treated as already owned |
| `failureType=2034/2042/1008`, `"Your password has changed."` | session must be renewed (`SessionRejection`/`ErrSessionExpired`) |
| `failureType=-128` + `metrics.dialogId=MZCommerce.CountryMismatch` | validate the `dsf=<storefront id>` in `dialog.okButtonAction.url`, correct the storefront, retry once |
| `failureType=2059` | possible Apple Arcade free title → retry once with `pricingParameters=GAME` |
| `customerMessage="Subscription Required"` | `ErrSubscriptionRequired` |
| `buyProductFailure` + Goto `termsPage` (`.../MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage`) | run the automatic terms flow and retry once |
| any other failure | report structured `PurchaseError{Status, FailureType, CustomerMessage}` |

Response bodies are read up to 4 MiB; the full body is never dumped to logs.

## 4. Automatic terms acceptance (`internal/storekit/terms.go`)

Accounts that have not accepted the current App Store terms are redirected to
`termsPage` on the first `buyProduct`. `acceptPurchaseTerms` runs:

1. **Discover endpoints** — `GET https://init.itunes.apple.com/bag.xml?guid=<GUID>&ix=6`
   (plist) and read `getTermsByCountryAndTypeSrv` (terms info) and
   `terms-check` (acceptance submission). Both URLs must be HTTPS, no
   port/443, no userinfo/fragment, and parseable query.
2. **Read current terms version** — verify the host is
   `amp-account.itunes.apple.com` and path `/account/terms/info`, then:
   ```
   GET https://amp-account.itunes.apple.com/account/terms/info?cc=<CC>&termsType=MZStore.NewTermsAndConditionsStatement
   ```
   Use `latestTermsVersionId` from the JSON (or `termsVersionId` if absent).
3. **Submit acceptance** — verify the `terms-check` host is
   `buy.itunes.apple.com` or `p<digits>-buy.itunes.apple.com`; if it is
   `buy.itunes.apple.com`, switch to the account's pod host. Body:
   ```json
   {"id": "<DSID>", "accepted": <termsVersionId>}
   ```
   Success requires `isCurrent` to be `true`.
4. **Error mapping** — HTTP 401 or `errorMessageKey=MZFinance.TermsCheckLoginRequired`
   maps to an expired session (`SessionRejection`, operation `terms`). If Apple
   still redirects to `termsPage` after an acceptance attempt, return
   `ErrTermsAcceptanceRequired`.
5. On success, retry `buyProduct` once with the same session and report
   `Acquisition.TermsAccepted=true`.

In live testing, a freshly created account that had not accepted the terms
printed `PASS accepted current App Store terms` and then acquired its first
free app.

## 5. FairPlay lazy issuance after acquisition

For a fresh account, the license alone did not produce a FairPlay keybag.
`fplogin` attempts `machine/authorize` right after acquisition; if there is no
keybag, it sends **one real encrypted IPA download request** with the same
session and retries authorization. See
[`fairplay-enrollment.md`](fairplay-enrollment.md).
