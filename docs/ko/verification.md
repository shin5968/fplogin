# 검증 기록

[English](../verification.md) | **한국어**

2026-12-30 Termux (Android, arm64)에서 실제 Apple 서버를 상대로 수행한
검증입니다. 테스트 계정의 계정 식별자, storefront, 앱 이름/ID, bundle ID, 파일
크기, 페이지 수는 의도적으로 기록하지 않습니다.

## 1. 라이브 흐름

### 1.1 신규 0앱 계정

| 실행 | 관찰 |
| --- | --- |
| 1차 | `PASS sign-in` → `PASS owned apps: 0` → `buyProduct`가 약관 페이지로 리다이렉트 → `PASS accepted current App Store terms` → `PASS acquired free app` (계정 최초의 무료 앱 라이선스 취득) |
| 2차 | `PASS owned apps: 1` → 같은 앱에 대해 `PASS already owned` → `machine/authorize` `status=0`이지만 keybag 없음 (`returned no FairPlay keybag`) |
| 3차 | keybag 없음 → 같은 세션으로 실제 암호화 IPA 다운로드 → `retry FairPlay authorization 1/3`에서 `PASS enrollment: ... keys=1` → keyring/credential 저장 → `PASS test-decrypt` |

핵심 발견: 신규 계정은 라이선스 취득만으로는 keybag이 생기지 않고, **실제
다운로드 요청(`volumeStoreDownloadProduct`) 후** 첫 재시도에서 keybag이
발급됩니다.

### 1.2 기존 계정

- 이미 정상 FairPlay enrollment가 가능했던 기존 계정에서도 `login` →
  enrollment → keyring 저장 → `--app` 다운로드/복호화가 성공했습니다.

### 1.3 2FA

- 기본: 신뢰 기기 푸시.
- `--sms`: `PUT gsa.apple.com/auth/verify/phone` (mode `sms`, HTTP 412 시 SMS
  가능 번호로 재시도) → `/auth/verify/phone/securitycode`로 코드 검증.

## 2. 복호화 산출물 검증

테스트 계정 2개에서 다운로드한 실제 App Store IPA 여러 개를 검증했습니다.

- `zipfile.testzip()` 결과 `None` (ZIP 무결성 정상), 모든 `SC_Info` 엔트리 보존.
- 모든 FairPlay 암호화 Mach-O 슬라이스의 `LC_ENCRYPTION_INFO_64.cryptid`가
  `1 → 0`으로 변경.
- 원본부터 `cryptid=0`이던 바이너리(일부 번들 SDK 프레임워크 등)는 변경하지
  않고 그대로 유지.
- `verify_plaintext.py`: thin/FAT 슬라이스 전체에서 CodeDirectory pre-encrypt 해시
  테이블을 가진 모든 바이너리를 검사 → **불일치 0페이지**.
- 단위 테스트뿐 아니라 실제 출력 파일에서 다시 검증.

*특정 앱 이름, App Store ID, bundle ID, 버전, 크기, 바이너리 수, 페이지 수는
테스트 계정과 특정 App Store 다운로드를 연결하지 않기 위해 기록하지 않습니다.*

## 3. credential 검증

- `credential = model_key XOR 0x30`, 16바이트, 파일 모드 0600.
- `keyring.json`/`enrollment.json`의 DSID, user, key_id가 credential 파일명과
  내용에 일치.
- **교차 계정 키 거부**: 계정 A의 credential로 계정 B의 SINF를 풀면
  `credential does not decode this SINF priv record`로 실패, 반대 방향도 실패.
- **결정적 재복호화**: 같은 credential로 다시 복호화한 IPA의 SHA-256이 동일.
- 권한: 상태/출력 디렉터리 0700, IPA·keyring·credential 파일 0600.

## 4. 자동화 테스트

| 테스트 | 결과 |
| --- | --- |
| `go vet ./...` (applekit + cmd/fplogin + 루트 모듈) | 통과 |
| `go test ./... -count=1` (applekit 전체 패키지) | 전부 통과 |
| `storekit` `TestAcquireFree*` | 통과 — 가격 0 가드, 유료 앱 차단, 약관 동의/재시도, storefront 보정, Arcade fallback, 세션 만료 등 |
| `./fplogin selftest` | 9/9 PASS |
| `fairplay-lab/lab.py selftest` | 19/19 PASS |
| `fplogin` 바이너리 SHA-256 == 소스 클린 재빌드 결과 | 일치 |

## 5. 한계

- Apple 서버 응답 형식/정책은 바뀔 수 있습니다.
- `verify_plaintext.py`는 pre-encrypt 해시 테이블이 있는 Mach-O만 검증합니다.
  테이블이 없는 구형 바이너리는 별도 검증이 필요합니다.
- **미검증 — XCover 5 iOS 16.5 이식 환경에서의 실제 설치/실행.** 이 저장소의
  검증 범위는 라이선스 취득, FairPlay enrollment, IPA 다운로드, 오프라인 복호화,
  평문 해시 검증까지입니다. `fairplay-lab`의 `install`/`launch`는 합성 fixture를
  대상으로 한 mock 체크이며 실제 기기 설치/실행이 아닙니다.
