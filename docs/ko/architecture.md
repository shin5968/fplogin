# 전체 구조와 원리

[English](../architecture.md) | **한국어**

## 1. 왜 오프라인 FairPlay 복호화인가

정상 iOS 기기에서는 `fairplayd`가 `FairPlayIOKit`/SEP와 함께 FairPlay 키를
다룹니다. XCover 5 iOS 16.5 이식 환경에는 SEP도, `FairPlayIOKit`을 구동할
하드웨어 키 저장소도 없습니다. crownlte 실험에서 `FairPlayIOKit::start()`가
SEP `ProvInfoIOKit` 단계에서 실패하는 것이 확인됐습니다.

그래서 이 프로젝트는 기기 내 FairPlay 데몬을 살리는 대신, **Apple 계정의
FairPlay 키를 서버에서 받아 온 뒤 사용자 영역에서 IPA를 오프라인으로
복호화**합니다. 복호화된 IPA는 FairPlay 페이지 암호화가 제거된 평문 Mach-O를
가지며, CodeDirectory의 pre-encrypt 해시로 각 페이지가 원본과 일치하는지
검증할 수 있습니다.

## 2. 전체 데이터 흐름

```
Termux (Android) — fplogin / fairplay-lab
│
├─ [1] GrandSlam 로그인 + Anisette/ADI (합성 Mac 기기 ID)
│       └─ Apple ID + 비밀번호 + 2FA(SMS/신뢰 기기)
│       └─ 결과: Store 세션 (DSID, X-Token, StoreFront, Pod, GUID)
│
├─ [2] Store 세션 테스트
│       └─ 보유 앱 목록 조회 (owned apps 0 → N 확인)
│
├─ [3] 무료 앱 라이선스 취득 (--acquire / `fplogin get`)
│       ├─ iTunes lookup: 가격 == 0 확인 (유료면 요청 전 차단)
│       ├─ POST buyProduct (price=0, STDQ, productType=C)
│       └─ 약관 리다이렉트 시: terms/info → terms-check → buyProduct 재시도
│
├─ [4] FairPlay enrollment
│       ├─ (신규 계정) keybag이 없으면 실제 IPA 다운로드 1회 요청
│       ├─ POST commerce/machine/authorize (kbsync 포함)
│       ├─ 응답 keybag → SIDB 복호화/검증
│       └─ account user + type-110 (key_id, model_key[16]) 추출
│
├─ [5] 키링/credential 저장
│       ├─ keyring.json (model_key, 0600)
│       └─ credential_<user8>_<keyid8>.bin = model_key XOR 0x30 (16 bytes, 0600)
│
└─ [6] IPA 다운로드 + 오프라인 복호화
        ├─ volumeStoreDownloadProduct → <adamID>.encrypted.ipa
        ├─ fairplay.py decrypt (credential 사용) → <adamID>.decrypted.ipa
        └─ verify_plaintext.py → 모든 페이지 pre-encrypt 해시 일치 확인
```

## 3. 단계별 핵심

### 3.1 로그인과 Store 세션

`applekit`이 GrandSlam 인증과 Anisette/ADI 기기 프로비저닝을 사용해 Apple ID에
로그인합니다. 2FA는 기본적으로 신뢰 기기 푸시를 사용하고, `--sms`를 주면
Apple에 SMS 코드 발송을 요청한 뒤 `verify/phone/securitycode`로 검증합니다.

로그인 결과로 Store API에 필요한 값들이 만들어집니다.

- `DSID`(DirectoryServicesId): Account 식별자
- `X-Token`(PasswordToken): Store 요청 인증 토큰
- `StoreFront`: 국가/상점 코드 (예: `143442-2,34`, 프랑스)
- `Pod`: buy/download 서버 샤드 번호
- `GUID`: 합성 기기의 하드웨어 식별자(6바이트 hex)

기기 상태(`apple-device.json`)에는 합성 기기 ID와 ADI/AMD 상태가 저장되며,
재실행 시 같은 가상 기기를 재사용합니다. 이 파일은 계정 비밀에 준해 다뤄야
합니다.

### 3.2 무료 앱 취득과 약관 자동 동의

`buyProduct`의 상세 요청/응답은
[`appstore-acquisition.md`](appstore-acquisition.md)에 정리했습니다. 핵심 원칙:

1. 공개 iTunes lookup으로 가격이 0인지 먼저 확인한다. 가격이 0보다 크면
   `buyProduct`를 **호출하지 않는다** (`ErrPaidApp`).
2. `price=0`, `pricingParameters=STDQ`, `productType=C`로만 요청한다.
3. 응답의 `purchaseSuccess` + `status=0`을 성공으로 본다.
4. `buyProductFailure`가 약관 페이지 URL을 주면 `init.itunes.apple.com` bag에서
   terms 엔드포인트를 얻어 현재 약관 버전을 조회하고, DSID와 버전을
   `terms-check`에 제출해 `isCurrent=true`를 확인한 뒤 `buyProduct`를 한 번
   재시도한다.
5. `5002`/빈 HTTP 500은 이미 보유, `-128`+`MZCommerce.CountryMismatch`는 응답의
   storefront로 교정 후 재시도, `2059`는 Arcade용 `GAME` 파라미터로 한 번
   재시도한다.

### 3.3 FairPlay keybag과 지연 프로비저닝

`commerce/machine/authorize`에 `kbsync` 패킷을 보내면 Apple이 계정의 FairPlay
keybag을 반환합니다. keybag은 `kbsync`의 논리 페이로드와 기기 하드웨어 ID로
복호화·검증되며, 내부 SIDB에서 type-110 레코드 `(key_id, model_key)`를 꺼냅니다.

**라이브에서 확인한 특성**: 새로 만든 계정이 무료 앱 라이선스를 막 취득한
직후에는 `machine/authorize`가 `status=0`을 반환하면서도 `keybag`을 주지
않았습니다. 그런데 같은 세션으로 실제 `volumeStoreDownloadProduct` 다운로드
요청을 한 번 보내자 Apple이 keybag을 발급했고, `machine/authorize` 첫 재시도에서
정상 수신됐습니다.

`fplogin`은 이를 자동 처리합니다:

```
FetchFairPlayKeys 실패(ErrAccountDrmKeysAbsent) && --app 있음
  → encrypted IPA 1회 다운로드
  → 3초/6초/9초 간격으로 machine authorize 최대 3회 재시도
  → 성공 시 keyring 저장 및 이미 받은 IPA 복호화
```

자세한 내용은 [`fairplay-enrollment.md`](fairplay-enrollment.md).

### 3.4 16-byte credential과 키링

SIDB에서 얻은 16바이트 `model_key`는 그대로 저장하지 않고 다음과 같이 변환해
오프라인 복호화기에 전달합니다.

```
credential[i] = model_key[i] XOR 0x30   (i = 0..15)
```

`keyring.json`에는 model key가, `credentials/credential_<user8>_<keyid8>.bin`에는
16바이트 credential이 0600 권한으로 저장됩니다. 복호화기는 credential을 다시
`XOR 0x30` 하여 model key를 복원해 SINF private 레코드를 푸는 데 사용합니다.

### 3.5 오프라인 복호화

iPhone/iPad에서 쓰는 FairPlay 앱 암호화는 Mach-O의 암호화 범위를 4096바이트
페이지 단위 AES-CBC로 암호화합니다. IPA의 `SC_Info`에는:

- `*.sinf`: 바이너리별 SINF 레코드 (`name`, `iviv`, `priv` 등)
- `*.supf` / `*.v5.supf`: 페이지별 wrapped key와 IV 테이블

`fairplay.py`는 credential로 SINF의 `priv`를 풀어 16바이트 work key를 얻고,
SUPF 레코드와 페이지 번호로 각 페이지의 AES 키를 계산해 페이지를 복호화한 뒤
`cryptid`를 0으로 바꿉니다. 상세 알고리즘은
[`offline-decryption.md`](offline-decryption.md).

### 3.6 평문 검증

단순히 `cryptid=0`으로 바꾼 것만으로는 복호화가 맞는지 알 수 없습니다.
최신 Mach-O의 CodeDirectory에는 `preEncryptOffset` 테이블이 있어, FairPlay로
암호화되기 **이전** 평문 페이지의 해시가 들어 있습니다. `verify_plaintext.py`는
각 페이지를 다시 해시해 이 값과 비교합니다. 테스트한 모든 실제 앱에서 검사한
페이지가 전부 일치했습니다 (불일치 0페이지).

## 4. XCover 5 이식과의 관계

**미검증:** XCover 5 iOS 16.5 이식 기기에서 복호화된 앱의 실제 설치·실행·동작은
검증하지 않았습니다. 아래 연결 경로는 의도한 설계이며 이 저장소에서 검증된
동작이 아닙니다.

이 저장소가 제공하는 것은 **계정 단위 FairPlay credential과 검증된 오프라인
복호화기**입니다. 이식 대상인 iOS 16.5 기기에서는 다음 중 하나로 이어집니다.

1. 복호화한 평문 IPA를 `installd`/`libmis` 허용 목록 경로로 설치, 또는
2. 커널/페이지 로더 단계에서 credential로 페이지를 복호화하며 로드

또한 App Store 앱이 기기에서 동작하려면 Store 세션용 Anisette/AMD와
`appstored`/`appstoreagent` 훅이 필요합니다. 이 저장소의 Termux 도구는 그
서버 프로토콜을 사용자 영역에서 먼저 검증한 참조 구현 역할을 합니다.

## 5. 보안/한계

- Apple ID 비밀번호, 2FA 코드, `apple-device.json`, `keyring.json`,
  `credentials/*.bin`, IPA는 모두 민감 정보입니다. 저장소에 넣지 마세요.
- 유료 앱 취득, 구독 우회, DRM 제거 도구의 재배포는 이 저장소의 범위가
  아닙니다.
- Apple 서버 응답 형식/정책은 변경될 수 있습니다. 실패 시 `fplogin`의 오류
  메시지와 실제 응답 필드를 확인해 매핑을 갱신해야 합니다.
- `verify_plaintext.py`는 pre-encrypt 테이블이 있는 Mach-O만 검증합니다.
  테이블이 없는 구형 바이너리는 별도 검증이 필요합니다.
