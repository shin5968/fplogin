# 개인정보·비밀정보 부재 검증

[English](../privacy-audit.md) | **한국어**

저장소에 계정 비밀, 로컬 경로, 개인 식별 정보, Apple 앱 바이너리, IPA가
포함되지 않았음을 확인한 기록입니다. 검증 스크립트는 비밀 값을 출력하지 않고
"발견 여부"만 보고합니다.

## 1. 저장소에 넣지 않은 것

| 항목 | 실제 위치 (저장소 밖) |
| --- | --- |
| 계정 이메일, 비밀번호, 2FA 코드, `X-Token` | 입력/메모리만; 디스크 저장 없음 |
| 가상 기기 상태 (`UUID`, `LocalUser`, `IDMS`, `AMD`) | `~/.local/share/fplogin/apple-device.json` |
| FairPlay keyring (model key) | `~/.local/share/fplogin/out/keyring.json` |
| 16바이트 credential | `~/.local/share/fplogin/out/credentials/credential_*.bin` |
| enrollment 요약 | `~/.local/share/fplogin/out/enrollment.json` |
| 암호화/복호화 IPA | `~/.local/share/fplogin/out/*.ipa` |
| GitHub OAuth 토큰 | `~/.config/gh/hosts.yml` |

`.gitignore`는 `apple-device.json`, `keyring.json`, `enrollment.json`,
`credential_*.bin`, `*.ipa`, `*.ipsw`, `out/`, `state/`, `lab-state/`, `*.log`,
`*.har`, `*.pcap`, `*.p12`, `*.key`, `*.pem` 등을 제외합니다. 빌드에 필요한
`applekit/**/assets/*.bin` 같은 업스트림 프로토콜 상수는
`!/applekit/**/assets/**`, `!/applekit/**/testdata/**`로 명시적으로 다시
포함합니다.

## 2. 검증 방법

1. **추적 중인 모든 파일(바이너리 포함) 바이트 단위 검사** — 로컬 상태에서
   파생한 비밀 값과 비교:
   - `apple-device.json`의 비식별 설정을 제외한 모든 문자열/숫자:
     16바이트 UUID(raw, hex, UUID 표기, base64, 하드웨어 앞 6바이트),
     `LocalUser`, `IDMS`, `AMD`
   - `keyring.json`의 모든 model key(raw, hex, base64)와 파생 credential
   - `enrollment.json` / `keyring.json`의 DSID, user 값
   - 테스트에 사용한 계정 이메일, DSID, user hex
   - 가상 기기 이름
   - 로컬 `gh` 설정의 OAuth 토큰
   - GitHub 로그인명과 숫자 사용자 ID
   - 절대 홈 경로 (Termux 앱 저장소 경로, Unix/macOS 사용자 홈, Windows 사용자
     프로필 경로 패턴)
2. **텍스트 패턴 검사**
   - 모든 이메일 형태 토큰 추출 → 도메인 분포 확인, 개인 메일 제공자
     (gmail/icloud/naver 등) 0건 확인
   - 11자리 숫자(D-SID 형태) 추출 → 알려진 계정 DSID와 대조, 나머지 히트는
     업스트림/합성 테스트 값임을 확인
   - 절대 경로, 계정/storefront 문자열 검사
3. **파일 유형/크기 점검**
   - `.ipa`, `.ipsw`, `apple-device.json`, `keyring.json`, `enrollment.json`,
     `credential_*.bin`, `*.log`, `lab-state/` 부재 확인
   - 모든 바이너리 파일 점검: 업스트림 `applekit` 프로토콜 상수/테스트
     벡터/테스트 TLS 캡처뿐
4. **git 추적 파일/이력 점검**
   - `git ls-files`가 의도한 소스/문서 트리와 일치하는지 확인
   - 작성자/커미터 이메일이 GitHub noreply 주소만 사용하는지 확인
   - 최종 커밋 트리와 모든 이름 있는 git 오브젝트 검사; 이력은 단일 루트 커밋
5. **검증용 앱 메타데이터 제거**
   - 라이브 검증에 사용한 App Store ID, 앱 이름, bundle ID, 버전, 크기,
     바이너리/페이지 수, storefront는 저장소와 문서에 저장하지 않음

## 3. 검증 결과

| 검사 | 결과 |
| --- | --- |
| 로컬 상태 파생 비밀 값(이메일·DSID·user·model key·credential·UUID·IDMS·AMD·LocalUser·기기 이름·GH 토큰) | **0건** |
| 개인 메일 제공자(gmail/icloud/naver 등) | **0건** |
| 절대 홈 경로 | **0건** |
| 저장소 파일 내 GitHub 로그인명 문자열 | **0건** |
| 알려진 계정 DSID | **0건** (다른 11자리 숫자는 업스트림/합성 테스트 값) |
| 검증 앱의 App Store ID·이름·bundle ID·버전·크기·페이지 수·storefront | **0건** |
| 사용자 `.ipa` / `.ipsw` / 기기 상태 파일 / `credential_*.bin` | **0개** |
| 이메일 패턴 | 테스트용 예약 도메인만 존재 (`example.com`, `example.invalid`, `example.test`, `apps.example.test`, 일부 Apple URL/파서 테스트 픽스처) |
| 바이너리 파일 | 업스트림 `applekit` 프로토콜 상수(`adi`, `cryptoutil`, `fairplay`, `kbsync`, `sapkey`), HTTP/2 테스트 캡처, 테스트 시드뿐 |

## 4. 저장소에 포함된 공개/합성 정보

- **합성 테스트 데이터**: `fairplay-lab/fixture.py`가 만드는 가짜
  `DemoApp`/`Widget` IPA, 가짜 credential/keyring, Go 테스트의 `example.*`
  이메일, `123456789` 같은 합성 DSID, `001122AABBCC` 같은 합성 GUID.
- **업스트림 `applekit` 소스/테스트**: `hyperion-cs/appleseum` v1.3.3의 코드와
  테스트 벡터. 사용자 계정·기기에서 수집한 값이 아닙니다.
- **프로토콜 상수**: FairPlay 페이지 키 믹서 상수, kbsync/ADI 상수 등 공개
  연구·업스트림 코드에 있는 값.
- 업스트림 `applekit/internal/sapkey/assets/credential.bin`은 `appleseum`이
  제공하는 공개 프로토콜 자산이며 사용자 credential이 아닙니다.

## 5. 참고

- 이 저장소에는 Apple의 독점 바이너리, IPA, 펌웨어, FairPlay 키가 없습니다.
- 개인 정보로 보이는 값이 발견되면 공개 이슈 대신 저장소 소유자에게 비공개로
  알려 주세요.
- 이 검증은 커밋 시점의 저장소 스냅샷 기준입니다. 이후 커밋에서
  `apple-device.json`, `out/`, credential, IPA를 추가하지 않도록 `.gitignore`를
  유지하세요.
