# App Store 무료앱 취득과 약관 자동 동의

[English](../appstore-acquisition.md) | **한국어**

`fplogin get <adamID>` (또는 `fplogin login --acquire --app <adamID>`)의
3단계에서는 로그인한 Apple ID로 **무료 앱(가격 0)** 라이선스만 취득합니다.
유료 앱 구매나 구독 우회는 구현되어 있지 않습니다.

## 1. 가격 0 가드 (요청 전 차단)

`Session.AcquireFree`는 `buyProduct`를 보내기 **전에** 공개 iTunes lookup으로
앱을 확인합니다.

```
GET https://itunes.apple.com/lookup?id=<adamID>&country=<storefront country>
```

- 국가는 storefront 앞부분에서 결정합니다 (예: storefront 숫자
  `143442-...` → `fr`).
- 결과에 해당 ID가 없으면 `ErrAppNotFound` — 딜리스트/지역 불일치/잘못된 ID.
- `price`(또는 `trackPrice`)가 0보다 크면 `ErrPaidApp`을 반환하고
  **구매 요청 자체를 보내지 않습니다.**
- 가격이 0이거나 lookup에 가격이 없을 때만 다음 단계로 진행합니다.

> `is-purchased-redownload=true` 같은 필드는 Apple 응답 값이 아니라 클라이언트가
> 만들어 넣는 값이므로 소유 이력 판별에는 사용하지 않습니다.

## 2. buyProduct 요청

```
POST https://p<pod>-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct
```

- Pod가 비어 있으면 `buy.itunes.apple.com`으로 폴백.
- 요청 프로필: `httpx.Configurator` (User-Agent `Configurator/2.21 ...` 계열),
  AMD(Anisette) 헤더 포함.
- `Content-Type: application/x-apple-plist` XML plist 본문:

| 키 | 값 |
| --- | --- |
| `salableAdamId` | 앱 ID |
| `price` | `"0"` (항상 0) |
| `pricingParameters` | `STDQ` (기본), `2059` 응답 시 Arcade용 `GAME`으로 1회 재시도 |
| `productType` | `C` |
| `origPage` | `Software-<adamID>` |
| `origPageLocation` | `Buy` |
| `guid` | 계정 세션의 GUID (대문자 hex) |
| `appExtVrsId` | `"0"` |
| `hasAskedToFulfillPreorder` | `true` |
| `buyWithoutAuthorization` | `true` |
| `hasDoneAgeCheck` | `true` |
| `needDiv` | `"0"` |

- 헤더: `iCloud-DSID`, `X-Dsid`, `X-Apple-Store-Front`, `X-Token`, AMD 계열
  헤더, Configurator User-Agent.
- `X-Apple-AMD-Action` 챌린지가 오면 AMD 컨트롤러로 처리한 뒤 최대 6회까지
  같은 요청을 재시도합니다.

## 3. 응답 처리

| 응답 | 처리 |
| --- | --- |
| `jingleDocType=purchaseSuccess` + `status=0` | 취득 성공 (`Acquisition{AppID, Name}`) |
| `failureType=5002` | 라이선스가 이미 존재 → 이미 보유로 성공 처리 (`AlreadyOwned=true`) |
| 빈 HTTP 500 본문 | Apple이 재구매에 대해 간헐적으로 주는 응답 → 이미 보유로 처리 |
| `failureType=2034/2042/1008`, `"Your password has changed."` | 세션 재인증 필요 (`SessionRejection`/`ErrSessionExpired`) |
| `failureType=-128` + `metrics.dialogId=MZCommerce.CountryMismatch` | 응답 `dialog.okButtonAction.url`의 `dsf=<storefront id>`를 검증해 storefront 보정 후 1회 재시도 |
| `failureType=2059` | Arcade 무료 타이틀 가능성 → `pricingParameters=GAME`으로 1회 재시도 |
| `customerMessage="Subscription Required"` | `ErrSubscriptionRequired` |
| `buyProductFailure` + Goto `termsPage` (`.../MZFinance.woa/wa/com.apple.jingle.app.finance.DirectAction/termsPage`) | 약관 자동 동의 플로우 실행 후 1회 재시도 |
| 위 외 실패 | `PurchaseError{Status, FailureType, CustomerMessage}`로 구조화해 보고 |

응답 본문은 최대 4 MiB까지만 읽고, 전체 본문을 로그로 덤프하지 않습니다.

## 4. 약관 자동 동의 (`internal/storekit/terms.go`)

약관 미동의 계정은 첫 `buyProduct`에서 `termsPage`로 리다이렉트됩니다.
`acceptPurchaseTerms`는 다음 순서로 진행합니다.

1. **엔드포인트 조회** — `GET https://init.itunes.apple.com/bag.xml?guid=<GUID>&ix=6`
   (plist)에서 `getTermsByCountryAndTypeSrv`(정보 조회)와 `terms-check`(동의 제출)
   URL을 읽습니다. 두 URL 모두 HTTPS, 포트 없음/443, userinfo·fragment 없음,
   query 파싱 가능해야 합니다.
2. **현재 약관 버전 조회** — 호스트가 `amp-account.itunes.apple.com`이고 경로가
   `/account/terms/info`인지 검증한 뒤:
   ```
   GET https://amp-account.itunes.apple.com/account/terms/info?cc=<CC>&termsType=MZStore.NewTermsAndConditionsStatement
   ```
   JSON의 `latestTermsVersionId`(없으면 `termsVersionId`)를 사용합니다.
3. **동의 제출** — `terms-check` URL의 호스트가 `buy.itunes.apple.com` 또는
   `p<digits>-buy.itunes.apple.com`인지 검증하고, `buy.itunes.apple.com`이면 계정
   Pod 호스트로 바꿉니다. 본문:
   ```json
   {"id": "<DSID>", "accepted": <termsVersionId>}
   ```
   응답의 `isCurrent`가 `true`여야 성공입니다.
4. **오류 매핑** — HTTP 401 또는 `errorMessageKey=MZFinance.TermsCheckLoginRequired`는
   세션 만료(`SessionRejection` op `terms`)로 처리합니다. 약관 동의를 시도한
   뒤에도 Apple이 다시 `termsPage`를 주면 `ErrTermsAcceptanceRequired`입니다.
5. 성공하면 같은 세션으로 `buyProduct`를 한 번 재시도하고,
   `Acquisition.TermsAccepted=true`로 보고합니다.

라이브 검증에서는 가입 직후 약관 미동의 상태였던 계정이 이 플로우로
`PASS accepted current App Store terms`를 출력하고 첫 무료 앱을 취득했습니다.

## 5. 취득 후 FairPlay 지연 발급

새 계정은 라이선스 취득만으로는 FairPlay keybag이 생기지 않았습니다.
`fplogin`은 취득 직후 `machine/authorize`를 시도하고, keybag이 없으면 같은
세션으로 **실제 암호화 IPA 다운로드 요청을 1회** 보낸 뒤 authorization을
재시도합니다. 자세한 내용은 [`fairplay-enrollment.md`](fairplay-enrollment.md)를
참고하세요.
