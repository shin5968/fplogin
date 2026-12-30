# fairplay-lab — Termux FairPlay / App Store 테스트 벤치

[English](README.md) | **한국어**

모든 코드는 Termux(Python 3.9+, `cryptography`)에서 실행됩니다. Mac, 탈옥
iPhone, SEP 없이 XCover 5 이식에 필요한 FairPlay / App Store 체인을
테스트합니다.

```
mock App Store  →  sign-in  →  machine-authorize keyring  →  16-byte credentials
                →  encrypted IPA download  →  offline FairPlay decrypt  →  cryptid=0
                →  mock installd verification  →  mock launch
```

Apple 자산은 포함하지 않습니다. fixture IPA, SINF/SUPF, keyring은
`fixture.py`가 합성해 만듭니다. 실제 16바이트 credential을 주면 실제 App Store
IPA도 복호화할 수 있습니다. 실제 Apple 플로우(로그인, 무료앱 취득, FairPlay
keybag enrollment)는 저장소 루트의 [`README.ko.md`](../README.ko.md)와
[`README-FPLOGIN.ko.md`](../README-FPLOGIN.ko.md)를 참고하세요.

## 파일

| 파일 | 용도 |
| --- | --- |
| `fairplay.py` | 오프라인 FairPlay IPA 복호화기 (SINF 440/448, SUPF v3/v5, thin/FAT arm64, 다중 credential) + `inspect`/`decrypt` CLI |
| `verify_plaintext.py` | 복호화된 Mach-O 페이지를 CodeDirectory pre-encrypt 해시와 비교 검증 |
| `fixture.py` | 합성 암호화 IPA(`DemoApp` 3페이지 + FAT `Widget` 프레임워크 1페이지, v5 SUPF), credential, decoy credential, Appleseum 형식 DRM keyring 생성 |
| `lab.py` | mock App Store + FairPlay 데몬(`serve`), 종단간 `selftest`, keyring 변환, inspect/decrypt 래퍼 |
| `lab-state/` | `serve`가 생성 (fixture, credentials, 설치된 앱, mock 세션) |

## 빠른 테스트

```sh
python3 fairplay-lab/lab.py selftest
```

기대 결과: 19개 `PASS` 줄 끝에 `ALL PASS (19 checks)`.

## 대화형 데몬

```sh
python3 fairplay-lab/lab.py serve --port 8765 --state ./lab-state
```

다른 Termux 세션에서:

```sh
B=http://127.0.0.1:8765
curl -s -X POST -H 'Content-Type: application/json' -d '{"email":"lab@example.invalid"}' $B/v1/store/signin
curl -s -X POST $B/v1/fairplay/enroll
curl -s -X POST -H 'Content-Type: application/json' -d '{"bundle_id":"com.example.demoapp"}' $B/v1/store/install
curl -s -X POST -H 'Content-Type: application/json' -d '{}' $B/v1/store/launch
curl -s $B/v1/fairplay/status
```

`install`은 `fixture.ipa`를 `lab-state/apps/com.example.demoapp/decrypted.ipa`로
복호화하고 두 바이너리를 원본 평문 페이지 해시와 비교 검증합니다. `launch`는
평문 마커 `FAIRPLAY-LAB-PLAINTEXT:DemoApp:page0`를 반환합니다.

### 엔드포인트

| 메서드 | 경로 | 본문 | 결과 |
| --- | --- | --- | --- |
| GET | `/health` | — | 서비스 상태 |
| GET | `/v1/fairplay/status` | — | `available`, credential 수, key_ids, installed |
| POST | `/v1/store/signin` | `{"email":"..."}` | mock Store 세션 (상태에 저장) |
| POST | `/v1/store/signout` | — | 세션 삭제 |
| GET | `/v1/store/apps` | — | DemoApp 카탈로그 |
| GET | `/v1/store/ipa/com.example.demoapp` | — | 암호화 fixture IPA |
| GET | `/v1/store/drm-keyring` | — | mock Appleseum 형식 keyring (로그인 필요) |
| POST | `/v1/fairplay/import` | 16 raw bytes, 또는 `{"credential":"hex|base64","key_id":N}`, 또는 `{"keyring":{...}}` | credential 저장 |
| POST | `/v1/fairplay/enroll` | — | mock machine authorize: keyring 가져오기 (model_key XOR 0x30 → credential) |
| POST | `/v1/fairplay/erase` | — | credential 삭제 |
| POST | `/v1/fairplay/decrypt` | raw IPA bytes | 복호화된 IPA bytes (409 credential 없음, 422 일치 없음) |
| POST | `/v1/store/install` | `{"bundle_id":"com.example.demoapp"}` | 다운로드 + 복호화 + 검증 + 설치 |
| POST | `/v1/store/launch` | `{}` | 평문 + cryptid=0 확인 후 앱 "실행" |

Lockout 데모:

```sh
# 잘못된 credential만 있을 때 -> install이 credential_no_match로 실패해야 함
curl -s $B/v1/fairplay/erase -X POST
curl -s -X POST --data-binary @lab-state/fixture/fixture_decoy_credential.bin \
  -H 'Content-Type: application/octet-stream' $B/v1/fairplay/import
curl -s -X POST -H 'Content-Type: application/json' -d '{"bundle_id":"com.example.demoapp"}' $B/v1/store/install
# {"ok":false,"error":"credential_no_match",...}
curl -s -X POST $B/v1/fairplay/enroll   # 이제 두 credential이 모두 등록되어 install 성공
```

## 실제 IPA 복호화

```sh
python3 fairplay-lab/fairplay.py inspect App.ipa
python3 fairplay-lab/fairplay.py decrypt App.ipa App.decrypted.ipa \
  --credential credential.bin [--credential credential2.bin ...]
python3 fairplay-lab/verify_plaintext.py App.decrypted.ipa
```

- credential은 16바이트이며 Apple 계정/key_id당 하나입니다. `--credential`을
  여러 개 주면 각 SINF에 대해 순서대로 시도합니다.
- `fairplay.py`는 기존 출력을 덮어쓰지 않고 복호화된 IPA를 작성하며
  (`--force`로 허용), 마지막에 `LC_ENCRYPTION_INFO_64.cryptid`를 0으로
  바꿉니다.
- `verify_plaintext.py`는 하나 이상의 CodeDirectory pre-encrypt 테이블이 있고
  검사한 모든 페이지가 일치할 때만 `PASS`를 출력합니다.
- 실제 App Store IPA는 arm64이며 extension/framework를 포함할 수 있습니다.
  `fairplay.py`는 모든 `SC_Info/*.supf` / `*.v5.supf` 쌍을 순회합니다.

### Appleseum keyring → credential (Mac/탈옥 없는 경로)

```sh
# Appleseum v1.3.3에서: Settings -> DRM keyring -> Export -> keyring.json
python3 fairplay-lab/lab.py keyring-to-credentials keyring.json -o credentials/
wc -c credentials/*          # 각각 16바이트여야 함
python3 fairplay-lab/fairplay.py decrypt App.ipa App.decrypted.ipa \
  --credential credentials/credential_<user>_<keyid>.bin
```

Appleseum keyring은 model key를 저장하며 `credential = model_key XOR 0x30`
입니다. 합성 selftest도 같은 변환(`keyring model_key -> credential`)을
검사합니다.

## 이 랩이 증명하는 것과 증명하지 않는 것

이 랩과 라이브 fplogin 플로우로 증명된 것:

- `fairplay.py`는 실제 형식의 SINF/SUPF를 복호화하며, 결과가 평문 페이지 해시와
  `cryptid=0`에 일치합니다. 업스트림 `fairplay-decrypt` 합성 fixture를
  복호화하고, `fairplay-decrypt/decrypt.py`도 이 랩의 fixture(v3+v5 SUPF, FAT
  framework)를 복호화합니다.
- Mock 플로우: 로그인 게이트, decoy credential 거부, enrollment, install,
  launch, 19개 체크.
- Appleseum 형식 keyring → credential 변환과 `model_key XOR 0x30`.
- 라이브 Apple 플로우(이 랩의 mock과 별개): 로그인, 약관 자동 동의 포함 무료앱
  취득, 다운로드 트리거 `commerce/machine/authorize` keybag 발급, SIDB 추출,
  `verify_plaintext.py`로 검증된 실제 IPA 복호화.

**미검증** (실제 이식 기기 필요):

- XCover 5 iOS 16.5 이식 환경에서 복호화된 앱의 실제 설치/실행 및 `libmis` 해시
  허용 목록 / 커널 페이지 로더 경로. 이 랩의 `install`/`launch` 체크는 합성
  fixture를 대상으로 한 mock이며 실제 기기 설치/실행이 아닙니다.

## XCover 5 이식과의 연결

| 랩 요소 | 이식 대상 |
| --- | --- |
| `/v1/store/signin`, `/v1/store/install` 게이트 | crownlte의 `prefs_anisette.m` / `appstored` 훅 |
| `/v1/fairplay/enroll` | `hakios-anisetted` 내부의 `redwood_fp_enroll` / appleseum machine-authorize 플로우 |
| `/v1/fairplay/import`, `status`, `erase` | `hakios-fairplayd` 데몬 상태 (loopback JSON/HTTP) |
| `fairplay.py` decrypt | `hakios-fairplayd`용 C/C++ 포트 (`iOSStore` 엔진 또는 `hk_fpdecrypt.c`) |
| install 검증 + launch | `installd`/libmis 허용 목록 (또는 추후 커널 `text_crypter` HAL) |

알고리즘 헤더 주석: 페이지 키 믹서 상수는 공개 FairPlay 앱 암호화 연구
(`fairplay-decrypt`, GPL-3.0, 및 iOSStore)에서 가져왔습니다. 재배포 포트를
만들 때는 독립적으로 재구현하거나 해당 라이선스를 따르세요.
