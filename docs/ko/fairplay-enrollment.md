# FairPlay enrollment — kbsync → machine authorize → keybag/SIDB → credential

[English](../fairplay-enrollment.md) | **한국어**

SEP나 하드웨어 키 저장소 없이 Apple 계정의 FairPlay **model key**를 Apple
서버에서 받아오는 과정입니다. `applekit/fairplay.go`,
`applekit/machine_authorize.go`, `applekit/internal/ams/machine_authorize.go`,
`applekit/internal/kbsync/`, `applekit/internal/fairplay/{keybag,sidb}`에
구현되어 있습니다.

## 1. 가상 기기 상태

`Authenticator`는 Termux 로컬의 `apple-device.json`(기본
`~/.local/share/fplogin/apple-device.json`, 0600)에 합성 Mac 기기 상태를
저장합니다.

- UUID 기반 하드웨어 식별자 (machine authorize에서는 앞 6바이트를 `hardware`로 사용)
- IDMS/ADI/AMD 상태와 파생 키
- 기본 머신 이름은 UUID에서 파생 (`deviceMachineName`)

이 파일은 계정 비밀에 준해 취급하며 저장소에 포함하지 않습니다.

## 2. machine authorize 요청

`FetchFairPlayKeys(ctx, client, machineName)`:

1. Store 세션에서 `X-Token`, DSID, GUID/Pod/Storefront를 읽습니다.
2. `kbsync.DeriveMachineAuthorizeWithPayload(hardware[6], dsid)`로 **type-2
   (Store) kbsync 패킷**(base64로 본문에 들어감)과, 반환 keybag을 복호화할
   **52바이트 랜덤 payload**를 생성합니다. 다운로드용 캐시 `kbsync`와 별개로
   새로 만듭니다.
3. XML plist 본문을 만듭니다.

   | 필드 | 값 |
   | --- | --- |
   | `kbsync` | base64(type-2 kbsync, DSID 포함) |
   | `guid` | `hardware` 6바이트의 대문자 hex |
   | `machineName` | 지정값 또는 가상 기기 이름 |
   | `ownerDsid` | 계정 DSID |
   | `needDiv` | `"1"` |
   | `xToken` | Store `X-Token` |
   | `reason` | `"refetchApps"` |

4. 엔드포인트는 서비스 bag의 `AuthorizeMachineURL`을 우선 사용하고,
   없으면(현재 Accounts/Configurator bag에는 없음) 계정의 buy pod로
   `https://p<pod>-buy.itunes.apple.com/commerce/machine/authorize`를 사용합니다.
5. 헤더: `X-Apple-I-MD*`(IDMS/ADI), `X-Apple-AMD`/`X-Apple-AMD-M`(AMD OTP/머신
   ID), `X-MMe-Client-Info`, `X-FM-Dsid`/`X-Dsid`/`ICloud-DSID`, `X-Token`,
   `Content-Type: application/x-apple-plist`, NativeAuthentication 프로필.

## 3. 오류 분류

| 조건 | 결과 |
| --- | --- |
| HTTP 401/403, `failureType` 2002/2034/2042/5000 | `ErrSessionExpired` (재로그인) |
| `failureType` 2015/3005/5002 또는 "5 computers"/"deauthorize" 문구 | `ErrMachineAuthorizationLimit` (최대 5대) |
| 응답은 성공(`status=0`)인데 `keybag`이 없음 | `ErrAccountDrmKeysAbsent` |
| 그 외 실패 | failureType/상태를 담은 진단 오류 |

## 4. keybag → SIDB → model key

응답의 `keybag` 바이트는 다음 단계로 복호화·검증됩니다.

1. **`keybag.Import(keybag, payload[52], hardware[6], dsid)`**
   - 52바이트 kbsync payload와 hardware/DSID로부터 키를 유도
     (`DeriveHardwareSeed`, `DeriveSeed`, `DeriveSessionKey`)해 keybag 암호화
     바디를 복호화합니다.
   - 내부 SIDB 인증 태그를 검증하고 SIDB 바이트를 반환합니다.
2. **`sidb.DeriveOuter(sidb, hardware)`**
   - 가상 하드웨어에서 유도한 codec/layout으로 SIDB의 바깥 겹(outer layer)을
     벗겨내고 검증합니다.
3. **`sidb.DecodeWithSource(...)`** — SIDB 컨테이너를 해독합니다.
4. **`sidb.ExtractAccountKeys(decoded, hardware)`** — 계정 `user`(uint32)와
   type-110 레코드의 `(key_id, model_key[16])` 목록을 추출합니다.
5. 중간 keybag/SIDB/payload/토큰 버퍼는 `Clear`/`clear`로 메모리에서 지웁니다.

최종 반환값은 `FairPlayAccountKeys{Dsid, User, Keys []FairPlayKey}`입니다.

## 5. 16바이트 credential

SINF private 레코드를 풀기 위한 16바이트 값은 model key를 다음과 같이 변환해
만듭니다.

```
credential[i] = model_key[i] XOR 0x30   (i = 0..15)
```

`fplogin`은 다음 파일을 0600으로 저장합니다.

- `out/keyring.json` — Appleseum 휴대용 형식의 keyring (DSID, user, key id, model key)
- `out/credentials/credential_<user8hex>_<keyid8dec>.bin` — 16바이트 credential
- `out/enrollment.json` — DSID, user, key id 목록 등 요약

비밀 값 자체는 표준출력에 찍지 않습니다.

## 6. 신규 계정의 지연 keybag 발급 (라이브 발견)

가입 직후 보유 앱이 0개인 계정에서 관측한 순서입니다.

1. `buyProduct`로 무료 앱 라이선스 신규 취득 (`owned apps: 0 → 1`).
2. 같은 세션에서 `commerce/machine/authorize` → `status=0`이지만 **keybag
   없음** (`ErrAccountDrmKeysAbsent`).
3. 같은 세션으로 해당 앱의 실제 다운로드 티켓 요청
   (`volumeStoreDownloadProduct`; `client.Download`가 `kbsync(dsid, hardware6)`를
   포함한 티켓 요청을 전송)을 1회 실행.
4. 3초 후 `machine/authorize` 재시도 → **첫 재시도에서 keybag 발급**
   (`PASS enrollment: ... keys=1`).
5. 이미 받은 암호화 IPA를 그 credential로 오프라인 복호화.

`fplogin`은 이 순서를 자동화했습니다.

```
FetchFairPlayKeys → ErrAccountDrmKeysAbsent && --app 있음
  → encrypted IPA 1회 다운로드
  → 3초 / 6초 / 9초 간격으로 machine authorize 최대 3회 재시도
  → 성공 시 keyring 저장 및 step 6에서 복호화
```

즉 새 계정은 **라이선스 취득 → 실제 다운로드 요청 → machine authorize** 순서가
되어야 FairPlay keybag이 발급됩니다.
