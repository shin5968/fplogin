# 오프라인 FairPlay 복호화 원리

[English](../offline-decryption.md) | **한국어**

`fairplay-lab/fairplay.py`(복호화)와 `fairplay-lab/verify_plaintext.py`(평문
검증) 구현 기준 설명입니다. 공개 FairPlay 앱 암호화 연구(`fairplay-decrypt`,
`iOSStore`, `ipadecrypt` 등)의 알고리즘을 사용합니다. 필요한 것은 계정의
**16바이트 credential** 하나이며 SEP/기기는 필요 없습니다.

## 1. IPA 구조

앱 IPA는 ZIP입니다.

- `Payload/<App>.app/<Binary>` — Mach-O 실행 파일/프레임워크/dylib
- `Payload/<App>.app/SC_Info/<Binary>.sinf` — 바이너리별 SINF
- `Payload/<App>.app/SC_Info/<Binary>.supf` 또는 `<Binary>.v5.supf` — 페이지 키 테이블

`fairplay.py`는 모든 `SC_Info/*.supf` / `*.v5.supf`를 찾아 대응 바이너리와
SINF를 짝지어 처리합니다.

## 2. Mach-O 암호화 범위

`LC_ENCRYPTION_INFO_64`(0x2C)에서 다음을 읽습니다.

- `cryptoff`: 암호문 시작 오프셋
- `cryptsize`: 암호문 길이 (4096바이트 페이지의 배수)
- `cryptid`: 0이면 평문, 1이면 FairPlay 암호화

Thin arm64(`MH_MAGIC_64`)뿐 아니라 FAT32/FAT64 안의 각 arm64 슬라이스도
`(cpu, subtype)`별로 처리합니다. `cryptid=1`인 슬라이스만 복호화하고 마지막에
`cryptid` 필드를 0으로 바꿉니다.

## 3. SINF 파싱과 work key 유도

SINF는 big-endian atom 트리입니다. `sinf` → `schi` 안에 `name`, `iviv`, `priv`,
`user`, `key ` 등의 필드가 있습니다.

- `priv`는 440바이트 또는 448바이트입니다. 440이면 끝의 8바이트가 0인지 확인하고
  제거해 440바이트로 맞춥니다.
- `iv = MD5(name + iviv)` (16바이트)
- `model_key = credential XOR 0x30...0x30` (16바이트)
- `clear = AES-128-CBC-decrypt(key=model_key, iv=iv, priv)`
- `clear[0:4] == "itun"`, `clear[20:24] == "key "`, `clear[44:48] == "iviv"`를
  확인합니다. 다르면 그 credential은 이 SINF용이 아닙니다.
- `work_key = clear[24:40]` (16바이트)

credential이 틀리면 이 단계에서 패딩/매직 검증이 실패해
`credential does not decode this SINF priv record` 오류가 납니다. 여러
credential을 넘기면 각 SINF마다 풀리는 것을 찾을 때까지 순서대로 시도합니다.

## 4. SUPF와 페이지 레코드

SUPF 헤더:

- byte 0: 버전 `3` 또는 `5`
- byte 1..3: `507` / `510` / `612`
- big-endian `count`: 아키텍처 수 (1..64)
- 각 아키텍처: `length`, `cpu`, `subtype`, `pages`
- 각 페이지 레코드 32바이트 = `wrapped[16] || iv[16]`

`(cpu, subtype)`으로 레코드 목록을 찾고, 슬라이스의 `cryptoff`가 위치한 절대
페이지 번호를 기준으로 각 페이지에 대응시킵니다.

```
first_abs = (slice_base + cryptoff) / 4096
page_index = first_abs + local_page
```

## 5. 페이지 키 유도

16바이트 `work_key`, 16바이트 `wrapped`, 절대 페이지 번호 `page_index`로
페이지 키를 계산합니다.

```
offset8 = big_endian_uint64(page_index << 12)
first  = wrapped[8:16] || offset8
second = wrapped[0:16]
third  = offset8 || wrapped[0:8]

a = AES-128-ECB-encrypt(work_key, first)  → 8 × uint16 (big-endian)
b = AES-128-ECB-encrypt(work_key, second) → 8 × uint16
c = AES-128-ECB-encrypt(work_key, third)  → 8 × uint16

mixed_ab = mix_finish( mix_finish(a) XOR b )
final    = mix_finish( mixed_ab XOR c )
page_key = final의 8 × uint16 → 16 bytes (big-endian)
```

`mix_finish(state[8] of uint16)`는 4라운드의 선택자/상수 기반 32비트 정수
제곱 믹싱과 4개의 최종 결합 단계를 수행한 뒤 원래 `state`와 XOR합니다
(`ROUND_SELECTORS`, `ROUND_CONSTANTS`, `FINAL_SELECTORS`, `FINAL_CONSTANTS`).

## 6. 페이지 복호화

각 4096바이트 페이지를 유도한 페이지 키와 SUPF 레코드의 16바이트 IV로
AES-128-CBC 복호화합니다.

```
page = AES-128-CBC-decrypt(key=page_key, iv=iv, ciphertext)
```

모든 페이지를 처리한 뒤 해당 슬라이스의 `cryptid`를 0으로 기록합니다.
`fairplay.py`는 원본 ZIP 엔트리 순서/권한/시각을 보존해 임시 파일에 쓴 뒤
원자적으로 출력 경로로 옮깁니다 (`--force` 없이는 기존 출력 덮어쓰기 방지).

## 7. 평문 검증 (`verify_plaintext.py`)

`cryptid=0`은 "암호가 풀렸다"는 표시일 뿐, 평문이 올바른지 증명하지 않습니다.
최신 Mach-O의 코드 서명 슈퍼블롭에는 **pre-encrypt 해시 테이블**이 있습니다.

1. `LC_CODE_SIGNATURE`(0x1D)에서 코드 서명 데이터를 찾습니다.
2. 슈퍼블롭 magic `0xFADE0CC0` (`CSMAGIC_EMBEDDED_SIGNATURE`)을 확인하고 각
   CodeDirectory(`magic 0xFADE0C02`)를 순회합니다.
3. 버전 `>= 0x20500`이고 `preEncryptOffset != 0`인 CodeDirectory만 사용합니다.
4. `hashType`에 따라 SHA-1 / SHA-256 / SHA-256(truncated) / SHA-384 / SHA-512 중
   하나로, `pageSize = 1 << pageShift` (기본 4096) 단위로 `nCodeSlots` 페이지를
   해시합니다.
5. `preEncryptOffset` 테이블의 저장 해시와 비교합니다.

FairPlay 암호화 이전 평문 페이지를 해시한 값이므로, 페이지 키/IV/순서/슬라이스
매핑이 하나라도 틀리면 불일치가 발생합니다. 테스트한 모든 실제 앱에서 불일치
0페이지가 나왔습니다.

## 8. 합성 fixture

`fixture.py`는 실제와 같은 구조의 합성 IPA를 만듭니다.

- `DemoApp` thin arm64 3페이지 + FAT 안의 `Widget` 프레임워크 1페이지
- v5 SUPF, SINF(440/448), 임의 credential과 model key
- Appleseum 형식 keyring export

`lab.py selftest`는 mock App Store/FairPlay 데몬으로 로그인 게이트, 잘못된
credential 거부, enrollment, 설치, 실행까지 19개 체크를 수행합니다. Apple
바이너리나 실제 키는 포함하지 않습니다.
