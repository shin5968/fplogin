# fplogin — App Store 무료앱 취득 · FairPlay 오프라인 복호화 (Termux)

[English](README.md) | **한국어**

Mac, 탈옥 iPhone, SEP(Secure Enclave) 없이 Android **Termux**에서 Apple ID
로그인부터 FairPlay 복호화까지 수행하는 연구용 도구와 기술 문서입니다.

현재 바이너리(fplogin 1.3)는 XCover 5 iOS 16.5 게스트에서도 실행됩니다:
무료 앱 취득(`get` / `--acquire`), Go 인프로세스 복호화(`decrypt` 서브커맨드,
`--install`), 로컬 `sapd` SAP/anisette/Store-AMD 서명기는
[`docs/xcover5-ios16-port.md`](docs/xcover5-ios16-port.md)에 정리했습니다.

실제 Apple 서버를 상대로 아래 전체 흐름을 검증했습니다.

```
Apple ID 로그인 (비밀번호 + 2FA, SMS 코드 지원)
  → Store 세션 (DSID / X-Token / Storefront / Pod)
  → App Store 약관 자동 동의
  → 무료 앱 라이선스 신규 취득 (buyProduct, price=0)
  → 실제 다운로드로 FairPlay keybag 발급 유도
  → commerce/machine/authorize → keybag → SIDB → 16-byte credential
  → 암호화 IPA 다운로드
  → 오프라인 FairPlay 복호화 → cryptid=0
  → CodeDirectory 사전 암호화(pre-encrypt) 해시로 평문 페이지 검증
```

> **범위**: 자신의 Apple ID로 무료 앱만 취득합니다. 유료 앱은 공개 lookup
> 단계에서 가격이 0이 아니면 **구매 요청 자체를 보내지 않습니다**. Apple 서비스
> 약관과 해당 지역 법규를 준수하세요. 이 저장소에는 Apple 앱 바이너리, IPA,
> IPSW, 계정 비밀, FairPlay 키가 포함되지 않습니다.

---

## 검증 요약 (Termux)

- **신규 0앱 계정**: `owned apps: 0` 상태에서 현재 App Store 약관에 동의하지
  않은 계정이었습니다. 약관 자동 동의 플로우(`terms/info` + `terms-check`)가
  성공했고, `buyProduct`로 첫 무료 앱을 취득했습니다 (`owned apps: 0 → 1`).
- **FairPlay keybag**: 취득 직후 `commerce/machine/authorize`는 `status=0`만
  반환하고 keybag이 없었습니다. 같은 세션으로 실제 IPA 다운로드 요청을 1회
  보내자 **첫 재시도에서 keybag이 발급**됐고, 이후 enrollment와 복호화가
  성공했습니다.
- **복호화 검증**: 서로 다른 테스트 계정 2개에서 다운로드한 실제 App Store IPA
  여러 개를 오프라인 복호화했습니다. 모든 암호화 Mach-O 슬라이스의
  `LC_ENCRYPTION_INFO_64.cryptid`가 `1 → 0`이 되었고, ZIP 무결성 검사를
  통과했으며, Apple CodeDirectory의 pre-encrypt 해시와 비교한 모든 페이지가
  일치했습니다 (**불일치 0 페이지**).
- **자격증명 검증**: credential = `model_key XOR 0x30` (16바이트, 0600).
  다른 계정의 credential은 SINF 단계에서 거부됐고, 정상 credential로 다시
  복호화한 결과는 바이트 단위로 동일했습니다. 자세한 내용은
  [`docs/ko/verification.md`](docs/ko/verification.md).
- **미검증 — 설치/실행**: XCover 5 iOS 16.5 이식 기기에 복호화된 IPA를 실제로
  **설치하고 실행하는 것은 검증하지 않았습니다**. 이 저장소의 검증 범위는
  라이선스 취득, FairPlay enrollment, IPA 다운로드, 오프라인 복호화, 평문 해시
  검증까지입니다.

*검증에 사용한 특정 App Store ID, 앱 이름, bundle ID, 파일 크기, 페이지 수,
계정 storefront, 계정 식별자는 의도적으로 포함하지 않았습니다.*

---

## 저장소 구성

| 경로 | 설명 |
| --- | --- |
| `applekit/` | `hyperion-cs/appleseum` v1.3.3 기반 Go 라이브러리. 무료앱 취득(`AcquireFree`), 약관 자동 동의, 다운로드 트리거 FairPlay keybag 재시도 추가 |
| `cmd/fplogin/` | CLI: `login`, `get <adamID>`, `selftest`, `version` |
| `fairplay-lab/` | Python 오프라인 FairPlay 복호화기(`fairplay.py`), CodeDirectory 평문 검증기(`verify_plaintext.py`), 합성 fixture·자체 테스트(`fixture.py`, `lab.py`) |
| `docs/architecture.md` | 전체 구조와 데이터 흐름 (영어) |
| `docs/appstore-acquisition.md` | `buyProduct` 요청/응답 처리와 약관 자동 동의 (영어) |
| `docs/fairplay-enrollment.md` | kbsync → machine authorize → keybag/SIDB → credential, 지연 keybag 발급 (영어) |
| `docs/offline-decryption.md` | SINF/SUPF 구조, 페이지 키 유도, 페이지 AES-CBC 복호화, pre-encrypt 해시 검증 (영어) |
| `docs/verification.md` | 라이브 검증 시나리오, 산출물 검증, 테스트 (영어) |
| `docs/privacy-audit.md` | 개인정보·비밀정보 부재 검증 범위와 결과 (영어) |
| `README-FPLOGIN.md` | CLI 옵션·오류 표 (영어) |
| `docs/ko/` | `docs/` 페이지의 한국어 번역 |
| `README-FPLOGIN.ko.md` | `README-FPLOGIN.md`의 한국어 번역 |

---

## 빌드 및 실행

요구 사항: Go 1.27+ (Termux), Python 3.9+와 `cryptography`.

```sh
go build -o fplogin ./cmd/fplogin
./fplogin selftest

# 오프라인 합성 fixture 테스트
python3 fairplay-lab/lab.py selftest

# 실제 Apple ID 로그인 + 2FA + FairPlay 키링/credential 저장
./fplogin login --sms --email <your-apple-id> --timeout 30m

# 무료 앱 취득 → keybag 발급 → 암호화 IPA 다운로드 → 복호화
./fplogin get <adamID> --sms --email <your-apple-id> --timeout 30m

# 이미 받은 IPA를 저장된 credential로 복호화
python3 fairplay-lab/fairplay.py decrypt App.encrypted.ipa App.decrypted.ipa \
  --credential credential_<user>_<keyid>.bin
python3 fairplay-lab/verify_plaintext.py App.decrypted.ipa
```

> **보안 주의**: `~/.local/share/fplogin/apple-device.json`, `keyring.json`,
> `enrollment.json`, `credentials/`, `*.ipa`는 계정 비밀/Apple 앱
> 바이너리입니다. 절대 커밋하거나 공유하지 마세요. `.gitignore`가 이들을
> 제외합니다.

---

## 라이선스 및 출처

- `applekit`은 [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)
  v1.3.3을 기반으로 하며 Apache License 2.0을 따릅니다 (`LICENSE`, `NOTICE`).
- 이 저장소의 변경 사항: 무료앱 취득(`buyProduct` 가격 0 가드/응답 처리),
  App Store 약관 자동 동의, 다운로드 기반 FairPlay keybag 발급 재시도,
  `fplogin` CLI, `fairplay-lab` 오프라인 복호화·평문 검증 도구.
- 프로토콜/알고리즘 참고: 공개 FairPlay 앱 암호화 연구(`fairplay-decrypt`,
  `ipadecrypt`, `iOSStore`), `majd/ipatool`, `apple-auth/apple-auth`.
- 문제가 있으면 자신의 계정/기기에서만 사용하고, Apple 서버에 과도한 요청을
  보내지 마세요.
