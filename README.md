# Intune 정책 최적화 도구 (Intune Policy Optimizer, IPO)

> 오래 쌓인 Intune 정책의 **중복·충돌 설정**을 설정 단위로 찾아내고, 사용자·그룹·디바이스 기준의 **실효 충돌**까지 분석해 **최적화된 정책 설계안**을 만들어 주는 PowerShell 메뉴형 도구입니다.

<img width="1800" height="1000" alt="ipo_architecture" src="https://github.com/user-attachments/assets/2b4f2d6d-66e0-40d7-861f-bd91cd91658a" />

---

## 왜 필요한가요?

새로 Intune 담당이 되면 이전 담당자가 만든 수십~수백 개 정책을 하나씩 열어 보기 어렵습니다. 같은 설정이 여러 정책에 흩어져 있거나(중복), 같은 설정이 정책마다 다른 값으로 들어가 있으면(충돌) 디바이스에 **Conflict**로 보고되고 어느 값도 보장되지 않습니다.

IPO는 다음을 자동으로 수행합니다.

| 단계 | 결과물 |
|---|---|
| 전체 정책 수집 및 설정 평탄화 | 인벤토리 캐시 (JSON) |
| **보고서 A**: 전체 정책 간 중복 / 충돌 | HTML |
| **보고서 B**: 사용자 / 그룹 / 디바이스 기준 실효 중복 · 충돌 | HTML + JSON |
| **보고서 C**: A + B 를 종합한 최적화 설계안 | HTML + 권고 CSV + Settings Catalog JSON |

## 주요 특징

- **Windows PowerShell 5.1 / PowerShell 7.x 동시 지원**, 한글 메뉴와 한글 보고서
- **읽기 전용 분석** (Microsoft Graph beta) — 분석 단계에서는 테넌트를 변경하지 않음
- **로그인 3가지 방식**: 브라우저 대화형 / 디바이스 코드(ISE 호환, 코드 자동 복사 + Edge InPrivate) / 앱 전용 인증(인증서 또는 Secret)
- **사전 점검**: PS 버전·호스트, 언어 모드, 실행 정책, .NET, TLS 1.2, 스크립트 인코딩, Graph 모듈, 네트워크, 작업 폴더
- **State 관리**: 중단돼도 저장된 단계부터 이어서 실행, 생성한 모든 테넌트 객체를 즉시 추적
- **완전한 Cleanup**: 추적 객체 삭제 + 접두사(IPO-Demo- / IPO-Proposed-) 잔여 객체 검색 + 삭제된 사용자 영구 삭제 + 로컬 데이터 삭제
- **결과 확인 UI 경로**: 모든 보고서와 메뉴에 Intune / Entra 포털 확인 경로 제공
- **고객 데모 모드**: 샘플 사용자·중첩 그룹과 일부러 겹치게 만든 정책을 생성한 뒤 A → B → C 분석까지 자동 실행

## 분석 범위

Settings Catalog, Endpoint security / Security baseline, Device configuration(Templates, Custom OMA-URI), Compliance, Administrative templates(ADMX), 레거시 Intents, 할당(Include/Exclude, All users/All devices), **중첩 그룹 상속**, 할당 필터(조건부 적용으로 표시).

## 요구 사항

| 항목 | 내용 |
|---|---|
| PowerShell | Windows PowerShell 5.1 또는 PowerShell 7.x |
| 모듈 | Microsoft.Graph.Authentication (사전 점검에서 설치 제안) |
| 분석 권한 (위임) | DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All, Directory.Read.All |
| 데모 추가 권한 | DeviceManagementConfiguration.ReadWrite.All, User.ReadWrite.All, Group.ReadWrite.All, Directory.AccessAsUser.All |
| 역할 | 분석: Intune 읽기 권한 / 데모: Intune Administrator + User/Group 관리 권한 |

## 빠른 시작

```powershell
# 1. 스크립트 실행 (UTF-8 BOM 저장 상태 유지)
Set-ExecutionPolicy -Scope Process Bypass
.\Invoke-IntunePolicyOptimizer_v1.6.ps1

# 테넌트와 로그인 방식을 지정하는 경우 (ISE 권장: DeviceCode)
.\Invoke-IntunePolicyOptimizer_v1.6.ps1 -TenantId contoso.onmicrosoft.com -AuthMethod DeviceCode
```

권장 순서: `[0] 사전 점검` → `[1] Graph 연결` → `[2] 인벤토리` → `[6] 전체 분석(A → B → C)` → 보고서 검토 → (선택) `[7] 미할당 배포`

## 메뉴 구성

| 메뉴 | 기능 |
|---|---|
| [0] | 사전 점검 (Local PowerShell 환경 확인) |
| [1] | Microsoft Graph 연결 · 로그인 방식 선택 (브라우저 / 디바이스 코드 / 앱 인증) |
| [2] | Intune 정책 인벤토리 수집 / 새로 고침 |
| [3] | 보고서 A : 전체 정책 간 중복 / 충돌 설정 |
| [4] | 보고서 B : 사용자 / 그룹 / 디바이스 대상별 실효 중복 · 충돌 |
| [5] | 보고서 C : 최적화 설계안 (A + B → 제안 정책 설계) |
| [6] | 전체 분석 일괄 실행 (A → B(선택) → C) |
| [7] | 제안 Settings Catalog 정책 배포 (미할당 상태, 검토용) |
| [D] | 고객 데모 메뉴 |
| [U] / [S] / [R] | 결과 확인 UI 경로 / 상태·추적 객체 / 보고서 폴더 |
| [C] | 정리(Cleanup) 메뉴 |

## 보고서 B 대상 입력 Best Practice

| 우선순위 | 유형 | 권장 입력값 |
|---|---|---|
| ① | 디바이스 (디바이스 그룹 + 기본 사용자 그룹까지 평가) | Entra Object ID |
| ② | 사용자 | UPN |
| ③ | 그룹 (상위 중첩 그룹 상속 포함) | Object ID |
| ④ | 혼합 | `device:PC-001; user:kim@contoso.com; group:Sales` |
| ⑤ | CSV | 열 `Type,Value` (User / Group / Device) |

전체 디바이스보다 **역할(페르소나)별 대표 디바이스·사용자 1개씩** 넣으면 결과 해석이 쉽습니다.

## 최적화 알고리즘 (보고서 C)

1. **폐기 (Retire)** — 미할당 / 빈 정책, 다른 정책의 부분집합이면서 할당 범위도 포함되는 정책
2. **해소 (Resolve)** — 충돌 설정은 한 값으로 표준화 (최다 사용값, 동률 시 최근 수정). 보고서 B 에서 실제 대상에 확인된 충돌은 **P1-긴급**
3. **통합 (Consolidate)** — 같은 유형·플랫폼·템플릿·할당 범위 정책은 1개로
4. **상속 정리 (Hoist)** — 상위 범위(전사·부모 그룹) 정책과 같은 값은 하위 정책에서 제거 → "기준 + 예외" 구조
5. **현대화 (Modernize)** — 레거시 유형은 Settings Catalog 로 재구성

## 데모 결과 예시 (실제 데모 테넌트 실행)

| 지표 | 결과 |
|---|---|
| 보고서 A | 정책 8개, 설정 인스턴스 23개, 중복 설정 6개, 충돌 설정 3개, 제거 가능한 중복 인스턴스 12개 |
| 보고서 B | User3(Sales+IT): 적용 정책 7개, 중복 6, 충돌 3 · IT 그룹(AllStaff 상속): 적용 5, 중복 4, 충돌 2 |
| 보고서 C | **정책 8 → 5 (-37.5%)**, **설정 인스턴스 23 → 14 (-39.1%)**, 폐기 후보 2개, P1 충돌 3개 |

## 전환 Runbook

백업 → 충돌 결정(P1 → P2) → `[7]`로 제안 정책 미할당 생성 → 파일럿(제안 정책 할당 + 기존 정책에서 파일럿 Exclude) → 모니터링(Conflict/Error 0) → 확대 및 기존 정책 폐기 → `[2]`→`[6]` 재측정

## 정리(Cleanup)와 보안

- 데모 사용자는 **로그인 차단** 상태로 생성되며, 모든 객체는 `IPO-Demo-` 접두사로 추적·정리됩니다.
- `[C]` 메뉴: 추적 객체 삭제 → 잔여 객체 검색(0개 확인) → 삭제된 사용자 영구 삭제
- 로그인 시 **"조직 대신 동의"** 를 선택했다면 테넌트 전체 동의가 남습니다. 회수: Entra admin center › Enterprise applications › Microsoft Graph Command Line Tools › Permissions
- 작업 폴더: `Documents\IntunePolicyOptimizer` (state.json, cache, reports, proposed, logs)

## 알려진 사항

- Windows PowerShell 5.1 에서 `New-Object` 로 만든 `List[object]` 를 `@()` 로 감싸면 "Argument types do not match" 오류가 발생합니다(PowerShell 이슈 #27558). v1.6 은 모든 목록을 `[List[T]]::new()` 로 생성해 해결했습니다.
- 서로 다른 엔진(Template vs Settings Catalog)의 같은 의미 설정은 키 체계가 달라 자동 매칭하지 않고 "현대화" 권고로 표시합니다.
- 권장값은 출발점이며, 최종 정책 결정은 고객(보안·업무 담당자) 소유입니다.

## 버전 이력

| 버전 | 내용 |
|---|---|
| v1.6 | PS 5.1 List[object] 버그 근본 수정 |
| v1.5 | 보고서 A 루프 안정성 강화 |
| v1.4 | 데모 객체 추적 오류 수정, 기존 데모 객체 State 편입 |
| v1.3 | 오류 위치 표시, 한글 폭 정렬 표, 정책 0개 안내 |
| v1.2 | 로그인 3가지 방식 (디바이스 코드 ISE 호환) |
| v1.1 | 한글 UI |
| v1.0 | 최초 버전 |
