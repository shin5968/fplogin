# fplogin — 터미널 Apple ID 로그인 + FairPlay enrollment 테스트

[English](README-FPLOGIN.md) | **한국어**

`appleseum` v1.3.3 `applekit` 기반. Termux(Go 바이너리) 또는 XCover 5 iOS 16.5
게스트에서 실행하며 Mac, 탈옥 iPhone, SEP가 필요 없습니다. `login`을 실행하면
실제 Apple 로그인 플로우를 수행하고, `selftest`는 오프라인입니다.

현재 버전(fplogin 1.3)은 XCover 5 iOS 16.5 포트를 포함합니다: Go 인프로세스
FairPlay 복호화와 CodeDirectory 검증(`decrypt` 서브커맨드, hakios-appinst
`--install`), `fplogin sapd`(루프백 SAP 서명기 + stock App Store 셰임용
software-ADI anisette/Store AMD 제공자), 비대화형 콘솔용
`put`/`putb64` + `--password-file`/`--code-file`, iOS 크로스 빌드 스크립트
(`build_ios.sh`, `patch_go_runtime.py`). 자세한 내용은
[`docs/xcover5-ios16-port.md`](docs/xcover5-ios16-port.md).

전체 구조·프로토콜·알고리즘 설명은 [`README.ko.md`](README.ko.md)와 `docs/ko/`
([`architecture.md`](docs/ko/architecture.md),
[`appstore-acquisition.md`](docs/ko/appstore-acquisition.md),
[`fairplay-enrollment.md`](docs/ko/fairplay-enrollment.md),
[`offline-decryption.md`](docs/ko/offline-decryption.md),
[`verification.md`](docs/ko/verification.md),
[`privacy-audit.md`](docs/ko/privacy-audit.md))에 있습니다.

## 명령

```sh
cd ~/fplogin

./fplogin version
./fplogin selftest                       # 오프라인: keyring + credential + FairPlay fixture (10개 체크)
./fplogin login                          # 실제 Apple ID 로그인 + 2FA + enrollment
./fplogin login --sms                    # 신뢰 기기 푸시 대신 SMS로 2FA 코드 요청
./fplogin login --ipa /path/to/App.ipa   # + 새 credential로 해당 IPA 테스트 복호화
./fplogin login --sms --app 999000001   # 보유 앱 다운로드(adam ID는 2단계에서 확인) 및 복호화
./fplogin get 999000001 --sms           # 무료 앱(가격 0) 취득, enrollment, 다운로드, 복호화
./fplogin login --sms --app 999000001 --acquire   # 위 줄과 동일
./fplogin decrypt --ipa App.ipa --out DIR [--install]   # 오프라인 복호화 + 검증 (+ 설치)
./fplogin sapd --listen 127.0.0.1:8099 --state FILE     # 로컬 SAP 서명기 + anisette/Store AMD 제공자
./fplogin put FILE VALUE        # VALUE + 줄바꿈을 FILE에 기록 (0600), --password-file/--code-file용
./fplogin putb64 FILE BASE64    # base64 디코딩한 값 + 줄바꿈을 FILE에 기록 (0600)
```

옵션: `-sms`, `-email`, `-code`(2FA), `-password-file FILE`, `-code-file FILE`,
`-state FILE`(저장되는 기기 ID, 기본값 `~/.local/share/fplogin/apple-device.json`;
iOS 게스트에서는 `/private/var/mobile/Library/fplogin/`), `-out DIR`(기본값
`~/.local/share/fplogin/out`), `-skip-apps`, `-apps-limit N`, `-timeout 20m`,
`-machine-name NAME`, `-app ADAM_ID`, `-acquire`(또는 `-get`), `-install`,
`-appinst PATH`.

## 무료 앱 취득 (`get` / `--acquire`)

`fplogin get <adamID>`는 `fplogin login --acquire --app <adamID>`의 축약형입니다.
Store 세션 테스트와 FairPlay enrollment 사이에 취득 단계를 추가합니다.

1. **Lookup 가드** — 계정 storefront 국가로 `itunes.apple.com/lookup`을
   조회합니다. 앱이 해당 국가에 존재하고 가격이 `0`이어야 합니다. 없는 앱은
   `not available in the account's storefront`, 유료 앱은 `this app is paid`로
   실패하며 **구매 요청을 보내기 전에** 차단됩니다.
2. **buyProduct** — XML plist(`price=0`, `pricingParameters=STDQ`,
   `productType=C`, `salableAdamId=<id>`, `origPage=Software-<id>`,
   `guid=<account guid>`)를
   `https://p<pod>-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct`로
   POST합니다(Pod가 비어 있으면 `buy.itunes.apple.com`으로 폴백). 헤더는
   `Content-Type: application/x-apple-plist`, `iCloud-DSID`, `X-Dsid`,
   `X-Apple-Store-Front`, `X-Token`, Configurator AMD 헤더입니다.
   `X-Apple-AMD-Action` 챌린지는 AMD 컨트롤러로 처리한 뒤 요청을 재시도합니다.
3. **결과 처리** — `jingleDocType=purchaseSuccess` + `status=0`은 성공입니다.
   `failureType=5002`(라이선스 이미 존재)와 빈 HTTP 500은 이미 보유로 처리합니다.
   `2034/2042/1008`은 Store 세션 갱신 필요(재실행)입니다. 국가 불일치
   (`-128` + `MZCommerce.CountryMismatch`)는 Apple의 `resetAndRedirect` 액션에
   있는 `dsf` storefront를 채택해 1회 재시도합니다. `2059`는 Apple Arcade
   무료 타이틀일 수 있으므로 `pricingParameters=GAME`으로 1회 재시도합니다.
   `buyProductFailure` 약관 리다이렉트는 약관 자동 동의 플로우를 실행합니다:
   `init.itunes.apple.com/bag.xml` 조회 → `GET
   amp-account.itunes.apple.com/account/terms/info?cc=<CC>&termsType=MZStore.NewTermsAndConditionsStatement`
   → `POST {"id":"<DSID>","accepted":<latestTermsVersionId>}`를
   `p<pod>-buy.itunes.apple.com/account/terms` 또는 bag의 `terms-check`
   엔드포인트로 전송 → `isCurrent=true` 확인 → `PASS accepted current App Store
   terms` 출력 → `buyProduct` 1회 재시도. `Subscription Required`는 구독 전용
   앱으로 보고합니다.

취득은 `FetchFairPlayKeys` **전에** 실행되므로, 다운로드 이력이 없는 새 Apple
ID도 첫 무료 앱을 취득할 수 있습니다. 0앱 계정으로 라이브 테스트한 결과:
취득 직후 machine authorization은 keybag을 주지 않았지만, 같은 세션으로 실제
다운로드 요청을 1회 보내자 Apple이 첫 재시도에서 keybag을 발급했고 이후
enrollment와 복호화가 성공했습니다. 기존 6단계가 그 앱을
`<out>/<id>.encrypted.ipa`로 다운로드하고 `<out>/<id>.decrypted.ipa`로
복호화합니다.

입력을 파이프로 넘길 수 있습니다: 이메일, 비밀번호, (2FA가 필요하면) 6자리
코드를 한 줄씩 입력합니다. 터미널에서는 비밀번호 프롬프트가 에코를 끕니다.

## 로그인 단계 (라이브)

1. **Apple ID 로그인** — Apple에 비밀번호를 보내고, 2FA 코드를 요구하면 같은
   대기 중인 챌린지에 코드를 제출합니다. `--sms`를 주면
   `PUT gsa.apple.com/auth/verify/phone`(mode `sms`; HTTP 412이면 계정의 SMS
   가능 신뢰 전화번호로 재시도)로 SMS 코드를 요청하고 신뢰 기기 푸시 대신
   `/auth/verify/phone/securitycode`로 검증합니다. 신뢰 전화번호가 없는
   계정은 `--sms`를 사용할 수 없습니다. 기기 ID는 생성·저장됩니다(가상 Mac,
   소프트웨어 Anisette/ADI; 하드웨어 불필요).
2. **Store 세션 테스트** — Store 세션으로 보유 앱 목록을 조회합니다.
3. **무료 앱 취득** — `--acquire`/`--get`(또는 `fplogin get`)일 때만 실행:
   `--app` ID에 대해 `price=0`으로 `buyProduct`를 호출합니다. 위 절을 참고하세요.
4. **FairPlay machine authorization** — Store `X-Token`, DSID,
   `kbsync(dsid, hardware6)`, Anisette/Store AMD 헤더로
   `POST commerce/machine/authorize`를 호출합니다. 반환된 keybag을 복호화하고
   SIDB를 파싱해 type-110 `(key_id, model_key)` 쌍을 추출합니다. Apple이
   keybag 없이 응답했고 앱이 지정됐다면, fplogin은 같은 세션으로 해당 앱의
   암호화 IPA를 1회 다운로드한 뒤 machine authorization을 최대 3회
   (3초/6초/9초 간격) 재시도합니다. 새 App Store 계정이 실제 다운로드 후
   DRM keybag을 지연 발급하는 경우를 처리하기 위해서입니다.
5. **Enrollment 저장** — `out/keyring.json`(Appleseum 휴대용 형식, model key),
   `out/credentials/credential_<user8>_<keyid8>.bin`(각 16바이트,
   `credential = model_key XOR 0x30`, 0600),
   `out/enrollment.json`. 비밀 값은 출력하지 않습니다.
6. **테스트 IPA 다운로드/복호화** — `--app <adam id>`가 있으면 해당 보유(또는
   방금 취득한) 앱을 `<out>/<id>.encrypted.ipa`로 다운로드한 뒤 `--ipa`와
   마찬가지로 **Go 인프로세스**로 복호화합니다(SINF work key, SUPF v3/v5,
   thin/FAT arm64, 4 KB 페이지 AES-128-CBC). 이어서 모든 페이지를
   CodeDirectory 사전 암호화 해시와 검증합니다. `--install`을 주면
   `hakios-appinst install <decrypted.ipa>`도 실행합니다. 로그인 없이 같은
   작업을 하는 오프라인 서브커맨드
   `fplogin decrypt --ipa App.ipa --out DIR [--install]`도 있습니다.
   `fairplay-lab/fairplay.py`는 Python 참조 구현으로 남아 있습니다.

## 자주 보는 오류

| 메시지 | 의미 |
| --- | --- |
| `Apple rejected the Apple ID or password` | 자격증명 오류 |
| `verification code rejected` / `expired` | 코드 오류; 로그인 다시 실행 |
| `maximum authorized computers reached` | Apple ID에 이미 5대 등록; 한 대 해제 필요 |
| `returned no FairPlay keybag` | Apple이 machine authorization은 수락했지만 아직 이 계정에 DRM 키를 발급하지 않음. 앱이 지정됐다면 fplogin이 1회 다운로드 후 3회 재시도. 그래도 실패하면 같은 `--state`로 나중에 다시 실행하거나 실제 Apple 기기의 App Store에서 이 Apple ID로 무료 앱을 한 번 설치 |
| `this app is paid; only free apps` | lookup 가격이 0이 아님. 구매하거나 소유 계정을 사용. fplogin은 유료 앱 구매 요청을 보내지 않음 |
| `not in this account's storefront` | 딜리스트된 앱, 지역 불일치, 또는 잘못된 App Store ID |
| `Apple still requires App Store terms acceptance after automatic acceptance` | Apple이 약관 동의를 저장하지 않음. 실제 Apple 기기의 App Store에서 현재 약관에 동의한 뒤 재시도 |
| `Apple says a subscription is required` | Apple Arcade / 구독 전용 타이틀; 일반 무료 라이선스 취득 불가 |
| `buyProduct failed status=... failureType=...` | Apple이 요청을 거부; failureType/customerMessage 필드 출력 |
| `Store session expired` | 로그인 다시 실행 |

## 여기서 테스트하지 않은 것

**미검증:** XCover 5 iOS 16.5 이식 기기에 복호화된 IPA를 실제로 설치하고
실행하는 것은 테스트하지 않았습니다. `fairplay-lab`의 install/launch는 합성
fixture를 대상으로 한 mock이며 실제 기기 테스트가 아닙니다.

`selftest` 경로(변환/작성)는 Termux에서 검증했습니다. 6개 라이브 단계 전체
(로그인, 보유 앱 목록, 약관 자동 동의 포함 무료 앱 취득, 다운로드 트리거
FairPlay enrollment, keyring 저장, 다운로드 및 복호화)는 2026-12-30 Termux에서
기존 계정과 신규 0앱 계정 모두로 실제 Apple 서버를 상대로 검증했습니다.

기기 ID/상태 파일, `keyring.json`, credential 파일은 계정 비밀입니다.
`~/.local/share/fplogin`과 `out/`을 비공개로 유지하세요.
