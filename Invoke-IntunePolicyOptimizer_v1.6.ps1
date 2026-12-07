#Requires -Version 5.1
<#
.SYNOPSIS
    Intune Policy Optimizer (IPO) v1.6  (한글 UI)
    Intune 정책 중복/충돌 분석 · 대상(사용자/그룹/디바이스)별 실효 정책 분석 · 최적화 재설계안(Blueprint) 도출 Menu Launcher

.DESCRIPTION
    [목적]
      전임자가 만든 수많은 Intune 정책을 하나씩 열어보지 않고도
        A) 전체 정책 간 "중복(Duplicate: 같은 설정 + 같은 값)" 과 "충돌(Conflict: 같은 설정 + 다른 값)" 을 찾고
        B) 특정 사용자 / 그룹 / 디바이스(Entra ID 객체, Intune 관리 디바이스) 기준으로
           "실제로 적용되는" 정책만 골라 그 안의 중복/충돌을 찾으며
        C) A + B 를 종합하여 통합(Consolidate) · 상속(Hoist) · 폐기(Retire) · 충돌해소(Resolve) 원칙의
           최적 정책 설계안(Blueprint)과 Settings Catalog 가져오기용 JSON 을 도출합니다.

    [분석 대상 정책 유형]
      - Settings Catalog (configurationPolicies)  : 신규 Endpoint security / Security baseline 포함
      - Device configuration Templates (deviceConfigurations) : Custom OMA-URI 포함
      - Compliance (deviceCompliancePolicies)
      - Administrative Templates (groupPolicyConfigurations)
      - Endpoint security / Security baseline (legacy intents)

    [설계 원칙]
      - 분석은 읽기 전용(Read scopes). 테넌트 쓰기는 Demo / Proposed 배포 메뉴에서만, 확인 후 수행.
      - 스크립트가 만든 모든 테넌트 객체는 생성 "직후" state.json 에 기록 → Cleanup 메뉴로 완전 원복.
      - State 기반 재개: 인벤토리 캐시, 마지막 보고서, Demo 단계(Stage)를 기억하여 중단 지점부터 재개.
      - Windows PowerShell 5.1 / PowerShell 7.x 동시 지원 (?? , ?: , -Parallel 등 7 전용 문법 미사용).

.PARAMETER WorkRoot
    작업 폴더 (기본: 문서\IntunePolicyOptimizer). state.json / cache / reports / proposed / logs 생성.
.PARAMETER TenantId
    특정 테넌트로 로그인할 때 지정 (예: contoso.onmicrosoft.com).
.PARAMETER UseDeviceCode
    -AuthMethod DeviceCode 와 동일 (v1.0 호환).
.PARAMETER AuthMethod
    로그인 방식 고정: Interactive(브라우저 대화형) | DeviceCode(디바이스 코드, ISE 권장) | App(앱 전용: 인증서/Client Secret).
    지정하지 않으면 메뉴 [1] 에서 선택합니다.
.PARAMETER IncludeFalseBooleans
    Template(deviceConfigurations / Compliance) 정책의 false 값도 "구성됨"으로 간주.
    (기본값: false = 미구성으로 간주하여 노이즈 제거)

.EXAMPLE
    .\Invoke-IntunePolicyOptimizer_v1.6.ps1
.EXAMPLE
    .\Invoke-IntunePolicyOptimizer_v1.6.ps1 -TenantId contoso.onmicrosoft.com -AuthMethod DeviceCode

.NOTES
    ※ 반드시 "UTF-8 with BOM" 으로 저장 (Windows PowerShell 5.1 에서 한글 깨짐/파싱 오류 방지).
    필요 모듈 : Microsoft.Graph.Authentication 2.x   (Invoke-MgGraphRequest 만 사용 → 의존성 최소화)
    필요 역할 : 분석 = Intune Administrator / Policy and Profile Manager / Read Only Operator / Global Reader 중 하나
               Demo  = Intune Administrator + User Administrator + Groups Administrator (또는 Global Administrator)
    API      : Microsoft Graph beta (Intune 정책 상세 속성 대부분이 beta 에서 제공)
    변경 이력 : v1.6.0 - "인수 형식이 일치하지 않습니다" 근본 원인 수정: New-Object 로 만든 List[object] 를 @() 로 감싸면
                         Windows PowerShell 5.1 에서 예외 발생 (PowerShell 이슈 #27558) → 모든 List 를 [List[T]]::new() 로 생성
                v1.5.0 - 보고서 A 중복 분석 엔진 "인수 형식이 일치하지 않습니다" 오류 수정 (PS 5.1 루프 컴파일 시 '속성++' 버그 회피),
                         값을 반환하는 루프의 continue 제거 (안정성 강화)
                v1.4.0 - 데모 객체 추적 시 'op_Addition' 오류 수정 (2번째 객체부터 State 기록 실패),
                         State 에 없는 기존 IPO-Demo-* 사용자/그룹/디바이스는 재생성 대신 State 에 편입(Adopt) → 재실행 안전 + 완전한 Cleanup
                v1.3.0 - 보고서 C "인수 형식이 일치하지 않습니다" 오류 수정 (PS 5.1 컴파일러 버그 회피), 오류 발생 위치(줄 번호) 표시 + 스택 로그,
                         한글 폭 정렬 콘솔 표 (사전 점검 / UI 경로 / 작업 이력), 정책 0개 수집 시 안내
                v1.2.0 - Graph 로그인 3가지 방식 (브라우저 대화형 / 디바이스 코드(ISE 호환, 코드 복사 + InPrivate) / 앱 전용 인증)
               v1.1.0 - 메뉴 / 콘솔 메시지 / HTML 보고서 / CSV 열 이름 전체 한글화 (내부 판정 로직은 영문 키 유지)
#>
[CmdletBinding()]
param(
    [string]$WorkRoot,
    [string]$TenantId,
    [switch]$UseDeviceCode,
    [ValidateSet('Interactive','DeviceCode','App')][string]$AuthMethod,
    [switch]$IncludeFalseBooleans
)

#region ===== 0. Globals / Configuration ======================================
$ErrorActionPreference = 'Stop'

# PS 5.1 에는 $IsWindows 자동변수가 없음 → 5.x 는 무조건 Windows 로 판단
$script:IsWin        = ($PSVersionTable.PSVersion.Major -lt 6) -or ($IsWindows -eq $true)
$script:IncludeFalse = [bool]$IncludeFalseBooleans
$script:TenantHint   = $TenantId
$script:AuthParam    = $AuthMethod                  # 로그인 방식 고정 (없으면 메뉴에서 선택)
if ($UseDeviceCode -and -not $script:AuthParam) { $script:AuthParam = 'DeviceCode' }   # v1.0 호환 스위치
$script:Inventory    = $null      # 메모리 캐시 (메뉴 간 재사용)

$script:IPO = @{
    Name            = 'Intune Policy Optimizer'
    Version         = '1.6.0'
    GraphBase       = 'https://graph.microsoft.com/beta'
    GraphModule     = 'Microsoft.Graph.Authentication'
    MinGraphVersion = [version]'2.0.0'
    DemoPrefix      = 'IPO-Demo-'        # Demo 객체 접두사 (Residue Scan 기준)
    ProposedPrefix  = 'IPO-Proposed-'    # 제안 정책 배포 시 접두사
    SmallPolicyMax  = 5                  # 이 이하 설정 수 = "파편화된 소형 정책"
    # 분석(읽기 전용) 권한
    ReadScopes      = @('DeviceManagementConfiguration.Read.All','DeviceManagementManagedDevices.Read.All','Directory.Read.All')
    # 제안 정책 배포(쓰기) 권한
    WriteScopes     = @('DeviceManagementConfiguration.ReadWrite.All')
    # Demo 객체 생성/삭제 권한 (Directory.AccessAsUser.All = Entra 디바이스 생성/영구삭제용)
    DemoScopes      = @('DeviceManagementConfiguration.ReadWrite.All','User.ReadWrite.All','Group.ReadWrite.All','Directory.AccessAsUser.All')
}

# 작업 폴더 경로 (Linux/macOS 의 PS7 에서는 MyDocuments 가 비어 있을 수 있음 → $HOME 사용)
if (-not $WorkRoot) {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if (-not $docs) { $docs = $HOME }
    $WorkRoot = Join-Path $docs 'IntunePolicyOptimizer'
}
$script:Paths = @{
    Root     = $WorkRoot
    State    = (Join-Path $WorkRoot 'state.json')
    Cache    = (Join-Path $WorkRoot 'cache')
    Reports  = (Join-Path $WorkRoot 'reports')
    Proposed = (Join-Path $WorkRoot 'proposed')
    Logs     = (Join-Path $WorkRoot 'logs')
}

# Template/Compliance 정책에서 "설정"이 아닌 메타데이터 속성 (중복 비교에서 제외)
$script:IPOExcludedProps = @(
    'id','displayName','description','createdDateTime','lastModifiedDateTime','version','roleScopeTagIds',
    'supportsScopeTags','deviceManagementApplicabilityRuleOsEdition','deviceManagementApplicabilityRuleOsVersion',
    'deviceManagementApplicabilityRuleDeviceMode','assignments','scheduledActionsForRule','deviceStatuses',
    'userStatuses','deviceStatusOverview','userStatusOverview','deviceSettingStateSummaries','groupAssignments'
)

# ---- Demo 시나리오 정의 (Settings Catalog 정의 ID 는 Windows Policy CSP 기반) -----------------
# 테넌트에서 특정 정의가 폐기된 경우 여기만 수정하면 됨
$script:DemoSettings = @{
    RTM       = 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring'
    Cloud     = 'device_vendor_msft_policy_config_defender_allowcloudprotection'
    Camera    = 'device_vendor_msft_policy_config_camera_allowcamera'
    Telemetry = 'device_vendor_msft_policy_config_system_allowtelemetry'
    Cortana   = 'device_vendor_msft_policy_config_experience_allowcortana'
    Bluetooth = 'device_vendor_msft_policy_config_bluetooth_allowdiscoverablemode'
}
# 그룹 구조: AllStaff ⊃ (Sales, IT)  /  User1=Sales, User2=IT, User3=Sales+IT, PC01=IT
$script:DemoPolicyPlan = @(
    [pscustomobject]@{ Name='SC-Baseline-Security';    Settings='RTM=1,Cloud=1,Telemetry=1';   Assign='AllStaff'; Story='전사 기준 정책 (Baseline)' }
    [pscustomobject]@{ Name='SC-Sales-Defender';       Settings='RTM=1,Cloud=1,Camera=1';      Assign='Sales';    Story='Baseline 과 Defender 설정 중복 (Duplicate)' }
    [pscustomobject]@{ Name='SC-IT-Restrictions';      Settings='Camera=0,Telemetry=3,Bluetooth=0'; Assign='IT';  Story='Camera 충돌(User3), Telemetry 충돌(Baseline)' }
    [pscustomobject]@{ Name='SC-Legacy-Defender-Copy'; Settings='RTM=1,Cloud=1';               Assign='Sales';    Story='완전 중복 사본 (Retire 대상)' }
    [pscustomobject]@{ Name='SC-Cortana-Only';         Settings='Cortana=0';                   Assign='AllStaff'; Story='설정 1개짜리 파편 정책 (Merge 대상)' }
    [pscustomobject]@{ Name='SC-Unassigned-Old';       Settings='Camera=1';                    Assign='';         Story='미할당 잔재 정책 (Retire 대상)' }
)
$script:DemoCompliancePlan = @(
    [pscustomobject]@{ Name='CP-Win-Baseline'; OsMin='10.0.19045'; Assign='AllStaff'; Story='전사 준수 정책' }
    [pscustomobject]@{ Name='CP-Win-IT';       OsMin='10.0.22631'; Assign='IT';       Story='암호/BitLocker 중복 + OS 최소버전 상이' }
)
#endregion

#region ===== 1. Logging / Console UI helpers =================================
function Write-IPOLog {
    <# 콘솔(색상) + 일자별 로그 파일 동시 기록 #>
    param([string]$Message, [ValidateSet('INFO','OK','WARN','ERROR','STEP','DEBUG')][string]$Level = 'INFO')
    $colors = @{ INFO='Gray'; OK='Green'; WARN='Yellow'; ERROR='Red'; STEP='Cyan'; DEBUG='DarkGray' }
    $line = '[{0}] [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line -ForegroundColor $colors[$Level]
    if ($script:LogFile) { try { Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 } catch { } }
}

function Write-IPOErrorRecord {
    <# v1.3: 오류 메시지 + 발생 위치(줄 번호) 콘솔 표시, 전체 스택은 로그 파일에 기록 → 문제 보고 시 원인 위치 즉시 확인 #>
    param($ErrorRecord)
    $msg = [string]$ErrorRecord.Exception.Message
    $ln = 0; $code = ''
    try { $ln = [int]$ErrorRecord.InvocationInfo.ScriptLineNumber; $code = ([string]$ErrorRecord.InvocationInfo.Line).Trim() } catch { }
    if ($code.Length -gt 90) { $code = $code.Substring(0, 90) + '...' }
    Write-IPOLog $msg ERROR
    if ($ln -gt 0) { Write-IPOLog ('  위치: {0}번째 줄 → {1}' -f $ln, $code) ERROR }
    if ($script:LogFile) {
        try {
            Add-Content -Path $script:LogFile -Value ('  [STACK] ' + ([string]$ErrorRecord.ScriptStackTrace -replace "`r?`n", ' <- ')) -Encoding UTF8
            Add-Content -Path $script:LogFile -Value ('  [TYPE ] ' + $ErrorRecord.Exception.GetType().FullName) -Encoding UTF8
        } catch { }
        Write-Host ('  (상세 스택은 로그 파일 참조: {0})' -f $script:LogFile) -ForegroundColor DarkGray
    }
}

function Get-IPODisplayWidth {
    <# 콘솔 표시 폭: 한글/CJK/전각 문자 = 2칸, 그 외 = 1칸 (ISE · 콘솔 한글 표 정렬용) #>
    param([string]$Text)
    $w = 0
    foreach ($ch in ([string]$Text).ToCharArray()) {
        $c = [int]$ch
        if (($c -ge 0x1100 -and $c -le 0x115F) -or ($c -ge 0x2E80 -and $c -le 0xA4CF) -or ($c -ge 0xAC00 -and $c -le 0xD7A3) -or
            ($c -ge 0xF900 -and $c -le 0xFAFF) -or ($c -ge 0xFE30 -and $c -le 0xFE4F) -or ($c -ge 0xFF00 -and $c -le 0xFF60) -or ($c -ge 0xFFE0 -and $c -le 0xFFE6)) { $w += 2 } else { $w += 1 }
    }
    return $w
}

function Split-IPOByWidth {
    <# 지정 표시 폭으로 문자열 줄바꿈 (한글 2칸 계산) #>
    param([string]$Text, [int]$Width)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($para in (([string]$Text) -split "`r?`n")) {
        $cur = ''; $cw = 0
        foreach ($ch in $para.ToCharArray()) {
            $chw = Get-IPODisplayWidth ([string]$ch)
            if (($cw + $chw) -gt $Width -and $cur.Length -gt 0) { $out.Add($cur); $cur = ''; $cw = 0 }
            $cur += $ch; $cw += $chw
        }
        $out.Add($cur)
    }
    return ,$out.ToArray()
}

function Write-IPOTable {
    <#
      v1.3: 한글 폭을 고려한 콘솔 표 출력 (Format-Table 은 한글을 1칸으로 계산하여 ISE/콘솔에서 열이 어긋남)
        -Columns : 표시할 속성 이름 (순서대로)  /  -Headers : 열 제목 (생략 시 속성 이름)
        -MaxWidth: 열당 최대 표시 폭 (초과 시 줄바꿈)  /  -StatusColumn: PASS/WARN/FAIL 색상 적용 열
    #>
    param([object[]]$Rows, [string[]]$Columns, [string[]]$Headers, [int]$MaxWidth = 48, [string]$StatusColumn)
    $Rows = @(@($Rows) | Where-Object { $null -ne $_ })
    if (-not $Headers) { $Headers = $Columns }
    if ($Rows.Count -eq 0) { Write-Host '  (항목 없음)' -ForegroundColor DarkGray; return }
    $w = @(); for ($i = 0; $i -lt $Columns.Count; $i++) {
        $m = Get-IPODisplayWidth $Headers[$i]
        foreach ($r in $Rows) { foreach ($ln in (([string]$r.($Columns[$i])) -split "`r?`n")) { $x = Get-IPODisplayWidth $ln; if ($x -gt $m) { $m = $x } } }
        if ($m -gt $MaxWidth) { $m = $MaxWidth }
        $w += $m
    }
    $pad = { param($t, $width) $t + (' ' * [math]::Max(0, $width - (Get-IPODisplayWidth $t))) }
    $hdr = '  '; $sep = '  '
    for ($i = 0; $i -lt $Columns.Count; $i++) { $hdr += (& $pad $Headers[$i] $w[$i]) + '  '; $sep += ('-' * $w[$i]) + '  ' }
    Write-Host ''
    Write-Host $hdr.TrimEnd() -ForegroundColor Cyan
    Write-Host $sep.TrimEnd() -ForegroundColor DarkGray
    foreach ($r in $Rows) {
        $cells = @(); $h = 1
        for ($i = 0; $i -lt $Columns.Count; $i++) { $parts = Split-IPOByWidth ([string]$r.($Columns[$i])) $w[$i]; $cells += ,$parts; if ($parts.Count -gt $h) { $h = $parts.Count } }
        for ($l = 0; $l -lt $h; $l++) {
            Write-Host '  ' -NoNewline
            for ($i = 0; $i -lt $Columns.Count; $i++) {
                $t = ''; if ($l -lt $cells[$i].Count) { $t = [string]$cells[$i][$l] }
                $fc = 'Gray'
                if ($StatusColumn -and $Columns[$i] -eq $StatusColumn) {
                    $sv = [string]$r.($Columns[$i])
                    if ($sv -eq 'PASS') { $fc = 'Green' } elseif ($sv -eq 'WARN') { $fc = 'Yellow' } elseif ($sv -eq 'FAIL') { $fc = 'Red' }
                }
                Write-Host ((& $pad $t $w[$i]) + '  ') -NoNewline -ForegroundColor $fc
            }
            Write-Host ''
        }
    }
    Write-Host ''
}

function Write-IPOBanner {
    param([string]$Text)
    $bar = '=' * 78
    Write-Host ''
    Write-Host $bar -ForegroundColor DarkCyan
    Write-Host (' ' + $Text) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor DarkCyan
}

function Suspend-IPO { [void](Read-Host '  계속하려면 Enter 를 누르세요') }

function Read-IPOYesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    $a = Read-Host ('{0} {1}' -f $Prompt, $suffix)
    if ([string]::IsNullOrWhiteSpace($a)) { return $Default }
    return (@('Y','YES') -contains $a.Trim().ToUpper())
}

function Open-IPOPath {
    <# 보고서/폴더 열기 (Windows / macOS / Linux) #>
    param([string]$Path)
    if (-not $Path -or -not (Test-Path $Path)) { Write-IPOLog "경로를 찾을 수 없음: $Path" WARN; return }
    try {
        if ($script:IsWin) { Start-Process -FilePath $Path }
        elseif ($IsMacOS) { & open $Path }
        else { & xdg-open $Path }
    } catch { Write-IPOLog "자동으로 열 수 없습니다. 직접 여세요: $Path" WARN }
}

#region ----- 1b. 한글 표시(Localization) 도우미 -----
# 내부 로직은 영문 키/값(Duplicate, Conflict, Applies ...)을 그대로 사용하고,
# 화면(HTML / CSV / 콘솔)에 보여줄 때만 아래 표로 한글 변환합니다. → 로직 안정성 + 한글 UI 동시 확보
$script:CsvEnc = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }   # Excel 에서 한글이 깨지지 않도록 BOM 포함

$script:KoCol = @{
    Status='상태'; Setting='설정'; PolicyCount='정책 수'; Platform='플랫폼'; PolicyType='정책 유형'; Values='값 (값별 정책)'
    Policies='정책'; RecommendedValue='권장값'; Key='설정 키'; Policy='정책'; Type='유형'; Settings='설정 수'
    DuplicateSettings='중복 설정 수'; ConflictSettings='충돌 설정 수'; OverlapPct='중첩률(%)'; Assignments='할당'; LastModified='최종 수정'
    UiPath='UI 확인 경로'; Relationship='관계'; PolicyA='정책 A'; PolicyB='정책 B'; SettingsA='A 설정 수'; SettingsB='B 설정 수'
    Shared='공통 설정'; SameValue='동일 값'; Conflicting='충돌 값'; Area='영역'; Item='항목'; Error='오류'; SettingInstances='설정 인스턴스'
    Target='대상'; Input='입력값'; Resolved='확인 여부'; Groups='소속 그룹 수'; Applicable='적용 정책 수'; Excluded='제외 정책 수'
    Duplicates='중복'; Conflicts='충돌'; Notes='비고'; State='적용 상태'; Via='적용 경로'; ExcludedBy='제외 그룹'; Filters='할당 필터'
    Priority='우선순위'; Category='분류'; Finding='발견 사항'; Action='조치'; Recommended='권장값'; ObservedOnTargets='실제 충돌 대상'
    ProposedName='제안 정책명'; Scope='할당 범위'; SourcePolicies='원본 정책'; SettingsBefore='설정 수(전)'; SettingsAfter='설정 수(후)'
    ConflictsResolved='해소된 충돌'; Hoisted='상속 제거'; Json='JSON 파일'; Value='값'; Sources='출처 정책'; Note='비고'; Reason='사유'
}
$script:KoVal = @{
    'Duplicate'='중복'; 'Conflict'='충돌'
    'P1-Critical'='P1-긴급'; 'P2-High'='P2-높음'; 'P3-Medium'='P3-보통'; 'P4-Low'='P4-낮음'
    'Applies'='적용'; 'AppliesWithFilter'='적용 (필터 조건부)'; 'Excluded'='제외됨'; 'PlatformMismatch'='플랫폼 불일치'; 'NotTargeted'='미대상'
    'IDENTICAL (A = B)'='완전 동일 (A = B)'
    'A is subset of B (A fully redundant)'='A 가 B 의 부분집합 (A 완전 중복)'
    'B is subset of A (B fully redundant)'='B 가 A 의 부분집합 (B 완전 중복)'
    'Overlap with CONFLICT'='중첩 + 충돌'; 'Partial duplicate'='부분 중복'
    'User'='사용자'; 'Group'='그룹'; 'Device'='디바이스'; 'True'='예'; 'False'='아니요'
}
$script:KoValCols = @('Status', 'Priority', 'State', 'Relationship', 'Type', 'Resolved')
$script:KoKind  = @{ User='사용자'; Group='그룹'; Device='디바이스'; SCPolicy='Settings Catalog 정책'; CompliancePolicy='Compliance 정책'; ProposedPolicy='제안 정책' }
$script:KoStage = @{ None='없음'; ObjectsCreated='1단계 완료 (객체 생성)'; PoliciesCreated='2단계 완료 (정책 생성)'; Analyzed='3단계 완료 (분석)' }

function Get-IPOKoCol { param([string]$Name) if ($script:KoCol.ContainsKey($Name)) { return $script:KoCol[$Name] }; return $Name }
function Get-IPOKoVal {
    param([string]$Column, [string]$Value)
    if ($script:KoValCols -contains $Column -and $script:KoVal.ContainsKey($Value)) { return $script:KoVal[$Value] }
    return $Value
}
function Get-IPOKindKo  { param([string]$Kind)  if ($script:KoKind.ContainsKey($Kind))   { return $script:KoKind[$Kind] };   return $Kind }
function Get-IPOStageKo { param([string]$Stage) if ($Stage -and $script:KoStage.ContainsKey($Stage)) { return $script:KoStage[$Stage] }; return $Stage }

function Export-IPOCsv {
    <# 열 이름 / 상태값을 한글로 바꿔 CSV 저장 (PS 5.1 / 7.x 모두 UTF-8 BOM) #>
    param([object[]]$Rows, [string[]]$Columns, [string]$Path)
    $out = foreach ($r in @(@($Rows) | Where-Object { $_ })) {
        $o = [ordered]@{}
        foreach ($c in $Columns) { $o[(Get-IPOKoCol $c)] = (Get-IPOKoVal $c ([string]$r.$c)) }
        [pscustomobject]$o
    }
    @($out) | Export-Csv -Path $Path -NoTypeInformation -Encoding $script:CsvEnc
}
#endregion

function ConvertTo-IPOSafeName { param([string]$Text) return (($Text -replace '[^A-Za-z0-9\-_\.\+]', '_') -replace '_{2,}', '_') }

function Get-IPOStamp { return (Get-Date -Format 'yyyyMMdd_HHmmss') }

function Get-IPOIso {
    <# 날짜를 "yyyy-MM-dd HH:mm UTC" 문자열로 통일
       (PS7 ConvertFrom-Json 의 ISO 날짜 자동변환 차이를 피하고, 문자열 정렬 = 시간 정렬이 되도록) #>
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    try {
        if ($Value -is [datetime]) { $d = $Value } else { $d = [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture) }
        return ($d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC')
    } catch { return [string]$Value }
}

function Wait-IPOReplication {
    <# Entra ID 복제 지연 대기 (그룹 멤버십/신규 객체가 Graph 조회에 반영될 때까지) #>
    param([int]$Seconds = 30, [string]$Reason = 'Entra ID 복제')
    for ($i = $Seconds; $i -gt 0; $i--) {
        Write-Progress -Activity "$Reason 대기 중" -Status "$i 초 남음" -PercentComplete ([int](100 * ($Seconds - $i) / $Seconds))
        Start-Sleep -Seconds 1
    }
    Write-Progress -Activity "$Reason 대기 중" -Completed
}
#endregion

#region ===== 2. State management ==============================================
<#
  state.json 구조
    - PrereqPassed / PrereqCheckedAt  : 사전점검 결과
    - TenantId / Account              : 마지막 연결 정보
    - InventoryFile / InventoryAt / InventoryScope / InventoryPolicyCount : 인벤토리 캐시
    - LastReportA / LastReportB / LastReportBData / LastReportC / LastBlueprint : 마지막 산출물
    - DemoRunId / DemoStage           : Demo 진행 단계 (None → ObjectsCreated → PoliciesCreated → Analyzed)
    - CreatedObjects[]                : 스크립트가 테넌트에 만든 "모든" 객체 (Cleanup 근거)
    - History[]                       : 최근 50개 작업 이력
#>
function Initialize-IPOFolders {
    foreach ($k in @('Root','Cache','Reports','Proposed','Logs')) {
        if (-not (Test-Path $script:Paths[$k])) { [void](New-Item -ItemType Directory -Path $script:Paths[$k] -Force) }
    }
}

function New-IPOState {
    [pscustomobject]@{
        SchemaVersion        = 1
        ScriptVersion        = $script:IPO.Version
        CreatedAt            = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        UpdatedAt            = $null
        TenantId             = $null
        Account              = $null
        PrereqPassed         = $false
        PrereqCheckedAt      = $null
        InventoryFile        = $null
        InventoryAt          = $null
        InventoryScope       = $null
        InventoryPolicyCount = 0
        LastReportA          = $null
        LastReportB          = $null
        LastReportBData      = $null
        LastReportC          = $null
        LastBlueprint        = $null
        DemoRunId            = $null
        DemoStage            = 'None'
        AuthMethod           = $null
        AppTenantId          = $null
        AppClientId          = $null
        AppCertThumbprint    = $null
        WamDisabledByIPO     = $false
        CreatedObjects       = @()
        History              = @()
    }
}

function Get-IPOState {
    if (Test-Path $script:Paths.State) {
        try {
            $s = Get-Content -Path $script:Paths.State -Raw -Encoding UTF8 | ConvertFrom-Json
            # 스키마 보정: 신규 버전에서 추가된 속성이 없으면 기본값으로 추가
            $tmpl = New-IPOState
            foreach ($p in $tmpl.PSObject.Properties) {
                if (-not ($s.PSObject.Properties.Name -contains $p.Name)) { $s | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
            }
            return $s
        } catch {
            $bak = $script:Paths.State + '.corrupt_' + (Get-IPOStamp)
            Copy-Item -Path $script:Paths.State -Destination $bak -Force
            Write-IPOLog "State 파일을 읽을 수 없어 $bak 로 백업 후 새로 초기화했습니다." WARN
        }
    }
    return (New-IPOState)
}

function Save-IPOState {
    $script:State.UpdatedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    $script:State | ConvertTo-Json -Depth 10 | Set-Content -Path $script:Paths.State -Encoding UTF8
}

function Set-IPOState {
    param([string]$Name, $Value)
    if ($script:State.PSObject.Properties.Name -contains $Name) { $script:State.$Name = $Value }
    else { $script:State | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force }
    Save-IPOState
}

function Add-IPOHistory {
    param([string]$Action, [string]$Result)
    $h = @(@($script:State.History) | Where-Object { $_ })
    $h += [pscustomobject]@{ At = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Action = $Action; Result = $Result }
    $script:State.History = @($h | Select-Object -Last 50)
    Save-IPOState
}

function Get-IPOCreated {
    param([string]$Kind)
    $all = @(@($script:State.CreatedObjects) | Where-Object { $_ })
    if ($Kind) { $all = @($all | Where-Object { $_.Kind -eq $Kind }) }
    return $all
}

function Add-IPOCreatedObject {
    <# 생성 직후 즉시 기록 → 중간에 오류/중단되어도 Cleanup 가능 #>
    param([string]$Kind, [string]$Id, [string]$Name, [string]$DeleteUri, [string]$Note)
    $o = [pscustomobject]@{
        Kind = $Kind; Id = $Id; Name = $Name; DeleteUri = $DeleteUri; Note = $Note
        CreatedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); RunId = $script:State.DemoRunId
    }
    # v1.4: 함수 반환값은 항목이 1개면 배열이 아닌 단일 객체로 풀려(unroll) PSObject + PSObject → 'op_Addition' 오류
    #       → 양쪽을 @() 로 감싸 항상 배열 결합
    $script:State.CreatedObjects = @(@(Get-IPOCreated) + @($o))
    Save-IPOState
}

function Remove-IPOCreatedObject {
    param([string]$Id)
    $script:State.CreatedObjects = @(Get-IPOCreated | Where-Object { $_.Id -ne $Id })
    Save-IPOState
}

function Find-IPOTenantObject {
    <#
      v1.4: State 에는 없지만 테넌트에 이미 존재하는 데모 객체를 표시 이름으로 검색
            (이전 실행이 생성 직후 오류로 중단된 경우) → 새로 만들지 않고 State 에 편입(Adopt) 하여 Cleanup 대상에 포함
    #>
    param([ValidateSet('users', 'groups', 'devices')][string]$Collection, [string]$Name)
    $n = $Name -replace "'", "''"
    try {
        $r = @(Get-GraphAll -Uri ('{0}?$select=id,displayName&$filter={1}' -f $Collection, [uri]::EscapeDataString("displayName eq '$n'")))
        if ($r.Count -gt 0) { return $r[0] }
    } catch { Write-IPOLog "기존 객체 확인 실패 ($Name): $($_.Exception.Message)" DEBUG }
    return $null
}

function Find-IPOCreated {
    param([string]$Kind, [string]$Name)
    return (Get-IPOCreated -Kind $Kind | Where-Object { $_.Name -eq $Name } | Select-Object -First 1)
}
#endregion

#region ===== 3. Prerequisite check (Local PowerShell) =========================
function Invoke-IPOPrereqCheck {
    <#
      로컬 환경 사전 점검
        1) PowerShell 버전/에디션   2) Language Mode   3) Execution Policy
        4) .NET Framework 4.7.2+ (5.1)   5) TLS 1.2 (5.1)   6) 스크립트 파일 BOM (5.1)
        7) Microsoft.Graph.Authentication 2.x (미설치 시 설치 제안)   8) 다중 버전 로드 충돌
        9) 네트워크 (login.microsoftonline.com / graph.microsoft.com :443)   10) 작업 폴더 쓰기 권한
    #>
    Write-IPOBanner '사전 점검 (Local PowerShell 환경)'
    $results = [System.Collections.Generic.List[object]]::new()
    function Add-R { param($Item, $Status, $Detail, $Fix) $results.Add([pscustomobject]@{ Check = $Item; Status = $Status; Detail = $Detail; Fix = $Fix }) }

    # 1) PowerShell version
    $v = $PSVersionTable.PSVersion
    $ed = if ($PSVersionTable.PSEdition) { $PSVersionTable.PSEdition } else { 'Desktop' }
    if (($v.Major -eq 5 -and $v.Minor -ge 1) -or $v.Major -ge 7) { Add-R 'PowerShell 버전' 'PASS' "$v ($ed)" '' }
    else { Add-R 'PowerShell 버전' 'FAIL' "$v ($ed)" 'Windows PowerShell 5.1 또는 PowerShell 7.x 사용' }

    # 2) Language mode (Constrained Language Mode 에서는 Graph SDK 사용 불가)
    $lm = $ExecutionContext.SessionState.LanguageMode
    if (Test-IPOIse) { Add-R 'PowerShell 호스트' 'WARN' 'Windows PowerShell ISE' '로그인은 [2] 디바이스 코드 방식 권장 (브라우저 방식 실패 가능)' }
    else { Add-R 'PowerShell 호스트' 'PASS' $Host.Name '' }
    if ($lm -eq 'FullLanguage') { Add-R '언어 모드' 'PASS' $lm '' } else { Add-R '언어 모드' 'FAIL' $lm 'WDAC/AppLocker CLM 정책 예외 필요' }

    # 3) Execution policy
    try {
        $ep = [string](Get-ExecutionPolicy)
        if ($ep -eq 'Restricted') { Add-R '실행 정책' 'FAIL' $ep 'Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass' }
        elseif ($ep -eq 'AllSigned') { Add-R '실행 정책' 'WARN' $ep '스크립트 서명 필요 또는 -Scope Process Bypass' }
        else { Add-R '실행 정책' 'PASS' $ep '' }
    } catch { Add-R '실행 정책' 'WARN' '알 수 없음' '' }

    if ($v.Major -lt 6) {
        # 4) .NET Framework 4.7.2+ (Graph SDK v2 요구사항)
        try {
            $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction Stop).Release
            if ($rel -ge 461808) { Add-R '.NET Framework' 'PASS' "Release $rel (>= 4.7.2)" '' }
            else { Add-R '.NET Framework' 'FAIL' "Release $rel" '.NET Framework 4.7.2 이상 설치' }
        } catch { Add-R '.NET Framework' 'WARN' '레지스트리를 읽을 수 없음' '' }

        # 5) TLS 1.2 강제 (PSGallery/Graph 연결용)
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Add-R 'TLS 1.2' 'PASS' '현재 세션에 활성화됨' ''
        } catch { Add-R 'TLS 1.2' 'WARN' $_.Exception.Message '' }

        # 6) 스크립트 파일 인코딩 (BOM 없으면 5.1 이 한글을 ANSI 로 해석)
        if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
            $fs = [IO.File]::OpenRead($PSCommandPath)
            try { $b = New-Object byte[] 3; [void]$fs.Read($b, 0, 3) } finally { $fs.Close() }
            if ($b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { Add-R '스크립트 인코딩' 'PASS' 'UTF-8 with BOM' '' }
            else { Add-R '스크립트 인코딩' 'WARN' 'UTF-8 BOM 없음' 'VS Code: Save with Encoding > UTF-8 with BOM 으로 다시 저장' }
        }
    } else {
        Add-R '.NET 런타임' 'PASS' ([Runtime.InteropServices.RuntimeInformation]::FrameworkDescription) ''
    }

    # 7) Graph 모듈
    $mods = @(Get-Module -ListAvailable -Name $script:IPO.GraphModule | Sort-Object Version -Descending)
    if ($mods.Count -eq 0) {
        Add-R 'Graph 모듈' 'FAIL' "$($script:IPO.GraphModule) 미설치" 'Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    } elseif ($mods[0].Version -lt $script:IPO.MinGraphVersion) {
        Add-R 'Graph 모듈' 'FAIL' "설치 버전 $($mods[0].Version)" 'Update-Module Microsoft.Graph.Authentication (2.x 필요)'
    } else {
        $detail = "최신 $($mods[0].Version)"
        if ($mods.Count -gt 1) { $detail += " (이전 버전 $($mods.Count - 1)개 공존)" }
        Add-R 'Graph 모듈' 'PASS' $detail ''
    }

    # 8) 이미 세션에 서로 다른 버전이 로드되어 있으면 어셈블리 충돌 가능
    $loaded = @(Get-Module -Name 'Microsoft.Graph.*')
    $verSet = @($loaded | ForEach-Object { $_.Version.ToString() } | Sort-Object -Unique)
    if ($verSet.Count -gt 1) { Add-R '로드된 Graph 모듈' 'WARN' ("서로 다른 버전이 로드됨: " + ($verSet -join ', ')) '새 PowerShell 창에서 다시 실행' }
    else { Add-R '로드된 Graph 모듈' 'PASS' ("{0}개 로드됨" -f $loaded.Count) '' }

    # 9) 네트워크 (TcpClient: 5.1/7/Linux 공통)
    foreach ($h in @('login.microsoftonline.com', 'graph.microsoft.com')) {
        $ok = $false
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ar = $tcp.BeginConnect($h, 443, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(4000) -and $tcp.Connected
            $tcp.Close()
        } catch { $ok = $false }
        if ($ok) { Add-R "네트워크 $h" 'PASS' 'TCP 443 연결 가능' '' } else { Add-R "네트워크 $h" 'FAIL' 'TCP 443 연결 불가' 'Proxy / Firewall 확인' }
    }

    # 10) 작업 폴더 쓰기
    try {
        $t = Join-Path $script:Paths.Root ('write_test_' + [guid]::NewGuid().ToString('N') + '.tmp')
        Set-Content -Path $t -Value 'ok'; Remove-Item $t -Force
        Add-R '작업 폴더' 'PASS' $script:Paths.Root ''
    } catch { Add-R '작업 폴더' 'FAIL' $script:Paths.Root '쓰기 가능한 경로로 -WorkRoot 지정' }

    Write-IPOTable -Rows $results -Columns @('Check', 'Status', 'Detail', 'Fix') -Headers @('점검 항목', '결과', '상세', '조치 방법') -MaxWidth 46 -StatusColumn 'Status'

    # 모듈 미설치 시 설치 제안
    $modFail = @($results | Where-Object { $_.Check -eq 'Graph 모듈' -and $_.Status -eq 'FAIL' })
    if ($modFail.Count -gt 0 -and (Read-IPOYesNo 'Microsoft.Graph.Authentication 모듈을 지금 CurrentUser 범위로 설치/업데이트할까요?' $true)) {
        try {
            if ($v.Major -lt 6) {
                if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
                }
            }
            Install-Module -Name $script:IPO.GraphModule -Scope CurrentUser -MinimumVersion $script:IPO.MinGraphVersion -Force -AllowClobber
            Write-IPOLog 'Graph 모듈 설치 완료. 사전 점검을 다시 실행하세요.' OK
        } catch { Write-IPOLog "모듈 설치 실패: $($_.Exception.Message)" ERROR }
    }

    $failed = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
    Set-IPOState -Name PrereqPassed -Value ($failed -eq 0)
    Set-IPOState -Name PrereqCheckedAt -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    if ($failed -eq 0) { Write-IPOLog '필수 사전 점검을 모두 통과했습니다.' OK } else { Write-IPOLog "$failed 개 항목 실패. Graph 연결 전에 조치하세요." ERROR }
    Add-IPOHistory '사전 점검' ("실패 $failed 건")
}
#endregion

#region ===== 4. Graph connection & request helpers ============================
function Import-IPOGraphModule {
    if (-not (Get-Module -Name $script:IPO.GraphModule)) {
        try { Import-Module $script:IPO.GraphModule -MinimumVersion $script:IPO.MinGraphVersion -ErrorAction Stop }
        catch { throw "Microsoft.Graph.Authentication 2.x 모듈이 필요합니다. 먼저 메뉴 [0] 사전 점검을 실행하세요. ($($_.Exception.Message))" }
    }
}

#region ----- 4a. 로그인 방식 3가지 (v1.2) -----
# [1] 브라우저 대화형 : Connect-MgGraph 기본 방식 (Windows 는 WAM 계정 선택 창).
#                      창이 콘솔 뒤에 숨거나 취소되면 → WAM 끄고 기본 브라우저로 재시도 / 디바이스 코드로 전환 제안
# [2] 디바이스 코드   : ISE · 원격 세션 · 팝업 차단 환경용. OAuth 2.0 Device Code Flow 를 직접 구현
#                      → 코드를 콘솔에 크게 표시 + 클립보드 복사 + Edge InPrivate 창 자동 열기 + 만료 전 자동 토큰 갱신
#                      (Connect-MgGraph -UseDeviceCode 는 ISE 에서 코드가 보이지 않는 문제가 있어 직접 구현)
# [3] 앱 전용 인증    : 앱 등록(Client ID) + 인증서 지문 또는 Client Secret. 무인/반복 실행용 (응용 프로그램 권한 + 관리자 동의 필요)
#                      Client Secret 은 화면에 표시하지 않고 파일/State 에 저장하지 않음
$script:Auth = @{ Method = $null; Token = $null; Refresh = $null; ExpiresAt = [datetime]::MinValue; Scopes = @(); Tenant = $null; Account = $null }
$script:GraphCliAppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'   # Microsoft Graph Command Line Tools (Connect-MgGraph 기본 공용 클라이언트)

function Test-IPOIse { return ($Host.Name -eq 'Windows PowerShell ISE Host') }

function Get-IPOAuthLabel {
    param([string]$Method)
    switch ($Method) {
        'Interactive' { return '브라우저 대화형' }
        'DeviceCode'  { return '디바이스 코드' }
        'App'         { return '앱 전용 인증' }
        'AppCert'     { return '앱 전용 인증 (인증서)' }
        'AppSecret'   { return '앱 전용 인증 (Client Secret)' }
        default       { return '미선택' }
    }
}

function Select-IPOAuthMethod {
    <# 로그인 방식 선택 메뉴 (기본값: ISE = 디바이스 코드, 그 외 = 마지막 사용 방식 또는 브라우저) #>
    $def = '1'
    if (Test-IPOIse) { $def = '2' }
    elseif ($script:State.AuthMethod -eq 'DeviceCode') { $def = '2' }
    elseif ([string]$script:State.AuthMethod -like 'App*') { $def = '3' }
    Write-Host ''
    Write-Host '  Microsoft Graph 로그인 방식 선택' -ForegroundColor Cyan
    Write-Host '   [1] 브라우저 대화형 로그인  (기본 · Windows 계정 선택 창 또는 브라우저)'
    Write-Host '   [2] 디바이스 코드 로그인    (ISE · 원격 세션 · 팝업 차단 환경 권장 / 코드 자동 복사 + InPrivate 창)'
    Write-Host '   [3] 앱 전용 인증            (앱 등록 Client ID + 인증서 지문 또는 Client Secret / 무인 실행용)'
    Write-Host '   [B] 취소'
    if (Test-IPOIse) { Write-Host '   ※ PowerShell ISE 에서는 [1] 방식이 실패할 수 있어 [2] 를 권장합니다.' -ForegroundColor Yellow }
    $c = (Read-Host ('  선택 (Enter = {0})' -f $def)).Trim().ToUpper()
    if (-not $c) { $c = $def }
    if ($c -eq '1') { return 'Interactive' }
    if ($c -eq '2') { return 'DeviceCode' }
    if ($c -eq '3') { return 'App' }
    if ($c -ne 'B') { Write-IPOLog '잘못된 선택입니다.' WARN }
    return $null
}

function Set-IPOWamOption {
    <#
      Windows 계정 선택 창(WAM) 사용 여부 변경. Graph SDK 설정 파일에 영구 저장되므로
      변경 사실을 State 에 기록하고 Cleanup(Graph 세션 연결 해제) 시 원래대로 복원합니다.
      SDK 버전에 따라 -DisableLoginByWAM 또는 -EnableLoginByWAM 파라미터를 사용.
    #>
    param([bool]$UseWam)
    $cmd = Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue
    if (-not $cmd) { return $false }
    if ($cmd.Parameters.ContainsKey('DisableLoginByWAM')) { Set-MgGraphOption -DisableLoginByWAM (-not $UseWam); return $true }
    if ($cmd.Parameters.ContainsKey('EnableLoginByWAM'))  { Set-MgGraphOption -EnableLoginByWAM $UseWam; return $true }
    return $false
}

function Connect-IPOInteractive {
    <# [1] 브라우저 대화형 로그인 #>
    param([string[]]$Scopes)
    $p = @{ Scopes = $Scopes; ErrorAction = 'Stop' }
    if ($script:TenantHint) { $p.TenantId = $script:TenantHint }
    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) { $p.NoWelcome = $true }
    if ($script:IsWin) { Write-Host '   → 로그인 창이 보이지 않으면 작업 표시줄에서 "Microsoft 계정" 창을 확인하세요 (콘솔 뒤에 열릴 수 있음).' -ForegroundColor DarkGray }
    try { Connect-MgGraph @p | Out-Null; return 'Interactive' }
    catch {
        Write-IPOLog ('브라우저 로그인 실패: ' + $_.Exception.Message) WARN
        Write-Host '   흔한 원인: 로그인 창이 콘솔 뒤에 숨음 / 창을 닫음 / ISE 환경 / 조건부 액세스(CA) 차단' -ForegroundColor DarkGray
    }
    # 재시도 1: WAM 대신 기본 브라우저
    if ($script:IsWin -and -not $script:State.WamDisabledByIPO -and (Read-IPOYesNo '  Windows 계정 선택 창(WAM) 대신 기본 브라우저로 다시 시도할까요?' $true)) {
        if (Set-IPOWamOption -UseWam $false) {
            Set-IPOState -Name WamDisabledByIPO -Value $true
            Write-IPOLog 'WAM 사용 안 함으로 변경 (정리 메뉴 [6] Graph 세션 연결 해제 시 자동 복원).' INFO
            try { Connect-MgGraph @p | Out-Null; return 'Interactive' }
            catch { Write-IPOLog ('기본 브라우저 로그인도 실패: ' + $_.Exception.Message) WARN }
        } else { Write-IPOLog '현재 Graph 모듈 버전은 WAM 설정 변경을 지원하지 않습니다.' WARN }
    }
    # 재시도 2: 디바이스 코드
    if (Read-IPOYesNo '  디바이스 코드 방식으로 다시 시도할까요?' $true) { return (Connect-IPODeviceCode -Scopes $Scopes) }
    throw '로그인이 취소되었습니다.'
}

function ConvertFrom-IPOJwt {
    <# Access Token(JWT) 의 Payload 를 디코딩 (계정 / 테넌트 표시용, 서명 검증 아님) #>
    param([string]$Token)
    try {
        $part = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        $pad = $part.Length % 4
        if ($pad -eq 2) { $part += '==' } elseif ($pad -eq 3) { $part += '=' }
        return ([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)) | ConvertFrom-Json)
    } catch { return $null }
}

function Invoke-IPOTokenRequest {
    <# 토큰 엔드포인트 호출. 400 응답(authorization_pending 등)도 예외 대신 오류 객체로 반환 (PS 5.1 / 7.x 공통) #>
    param([hashtable]$Body)
    $tenant = 'organizations'; if ($script:TenantHint) { $tenant = $script:TenantHint }
    $uri = 'https://login.microsoftonline.com/{0}/oauth2/v2.0/token' -f $tenant
    try {
        $d = Invoke-RestMethod -Method POST -Uri $uri -Body $Body -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
        return [pscustomobject]@{ Ok = $true; Data = $d; Error = $null }
    } catch {
        $err = $null
        try { $err = ($_.ErrorDetails.Message | ConvertFrom-Json) } catch { }
        if (-not $err) { $err = [pscustomobject]@{ error = 'request_failed'; error_description = $_.Exception.Message } }
        return [pscustomobject]@{ Ok = $false; Data = $null; Error = $err }
    }
}

function Set-IPOGraphToken {
    <# 토큰 응답 저장 + Graph SDK 세션을 Access Token 으로 연결 #>
    param($Response)
    $script:Auth.Token     = [string]$Response.access_token
    if ($Response.refresh_token) { $script:Auth.Refresh = [string]$Response.refresh_token }
    $script:Auth.ExpiresAt = (Get-Date).AddSeconds([int]$Response.expires_in)
    $script:Auth.Scopes    = @(([string]$Response.scope -split ' ') | ForEach-Object { $_ -replace '^https://graph\.microsoft\.com/', '' } | Where-Object { $_ })
    $claims = ConvertFrom-IPOJwt $script:Auth.Token
    if ($claims) {
        $acct = [string]$claims.upn
        if (-not $acct) { $acct = [string]$claims.preferred_username }
        if (-not $acct) { $acct = [string]$claims.unique_name }
        $script:Auth.Account = $acct
        $script:Auth.Tenant  = [string]$claims.tid
    }
    $sec = ConvertTo-SecureString -String $script:Auth.Token -AsPlainText -Force
    $p = @{ AccessToken = $sec; ErrorAction = 'Stop' }
    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) { $p.NoWelcome = $true }
    Connect-MgGraph @p | Out-Null
}

function Connect-IPODeviceCode {
    <# [2] 디바이스 코드 로그인 (ISE 호환) #>
    param([string[]]$Scopes)
    $tenant = 'organizations'; if ($script:TenantHint) { $tenant = $script:TenantHint }
    $scopeStr = ((@($Scopes) | ForEach-Object { 'https://graph.microsoft.com/' + $_ }) + @('offline_access', 'openid', 'profile')) -join ' '
    $dc = Invoke-RestMethod -Method POST -Uri ('https://login.microsoftonline.com/{0}/oauth2/v2.0/devicecode' -f $tenant) `
          -Body @{ client_id = $script:GraphCliAppId; scope = $scopeStr } -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
    $mins = [int]([math]::Floor([int]$dc.expires_in / 60))
    $star = '*' * 70
    Write-Host ''
    Write-Host $star -ForegroundColor Yellow
    Write-Host '  디바이스 코드 로그인' -ForegroundColor Yellow
    Write-Host ('  1) 브라우저 주소 : {0}' -f $dc.verification_uri)
    Write-Host ('  2) 입력할 코드   : {0} ' -f $dc.user_code) -ForegroundColor Black -BackgroundColor Yellow
    Write-Host ('  3) 제한 시간     : {0}분 (관리자 계정은 InPrivate 창 권장)' -f $mins)
    Write-Host $star -ForegroundColor Yellow
    try { Set-Clipboard -Value ([string]$dc.user_code) -ErrorAction Stop; Write-Host '   → 코드가 클립보드에 복사되었습니다 (Ctrl+V).' -ForegroundColor Green } catch { }
    if ($script:IsWin -and (Read-IPOYesNo '  InPrivate(Edge) 창으로 로그인 페이지를 바로 열까요?' $true)) {
        try { Start-Process -FilePath 'msedge.exe' -ArgumentList @('--inprivate', [string]$dc.verification_uri) -ErrorAction Stop }
        catch {
            try { Start-Process -FilePath ([string]$dc.verification_uri) -ErrorAction Stop }
            catch { Write-IPOLog '브라우저를 자동으로 열 수 없습니다. 위 주소를 직접 여세요.' WARN }
        }
    }
    Write-Host '   로그인 완료를 기다리는 중... (취소: Ctrl+C / State 는 보존됨)' -ForegroundColor DarkGray
    $interval = [int]$dc.interval; if ($interval -lt 1) { $interval = 5 }
    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        $r = Invoke-IPOTokenRequest -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $script:GraphCliAppId; device_code = [string]$dc.device_code }
        if ($r.Ok) { Set-IPOGraphToken -Response $r.Data; return 'DeviceCode' }
        $e = [string]$r.Error.error
        if ($e -eq 'authorization_pending') { Write-Host '.' -NoNewline -ForegroundColor DarkGray }
        elseif ($e -eq 'slow_down') { $interval += 5 }
        elseif ($e -eq 'authorization_declined') { throw '사용자가 로그인을 거부했습니다.' }
        elseif ($e -eq 'expired_token') { break }
        else { throw ('디바이스 코드 로그인 실패: {0} - {1}' -f $e, $r.Error.error_description) }
    }
    throw '디바이스 코드 제한 시간이 지났습니다. 메뉴 [1] 에서 다시 시도하세요.'
}

function Update-IPOToken {
    <# 디바이스 코드 방식은 SDK 가 토큰을 갱신하지 않으므로 만료 5분 전 Refresh Token 으로 자동 갱신 #>
    if ($script:Auth.Method -ne 'DeviceCode' -or -not $script:Auth.Refresh) { return }
    if ((Get-Date).AddMinutes(5) -lt $script:Auth.ExpiresAt) { return }
    $scopeStr = ((@($script:Auth.Scopes) | Where-Object { @('offline_access', 'openid', 'profile', 'email') -notcontains $_ } | ForEach-Object { 'https://graph.microsoft.com/' + $_ }) + @('offline_access')) -join ' '
    $r = Invoke-IPOTokenRequest -Body @{ grant_type = 'refresh_token'; client_id = $script:GraphCliAppId; refresh_token = $script:Auth.Refresh; scope = $scopeStr }
    if ($r.Ok) { Set-IPOGraphToken -Response $r.Data; Write-IPOLog 'Access Token 자동 갱신 완료 (디바이스 코드 세션).' DEBUG }
    else { Write-IPOLog ('토큰 자동 갱신 실패 - 메뉴 [1] 로 다시 로그인하세요: ' + [string]$r.Error.error_description) WARN }
}

function Connect-IPOApp {
    <# [3] 앱 전용 인증 (인증서 지문 / Client Secret) #>
    Write-Host ''
    Write-Host '  앱 전용 인증 (App-only)' -ForegroundColor Cyan
    Write-Host '   필요: Entra 앱 등록 + 응용 프로그램 권한(관리자 동의)' -ForegroundColor DarkGray
    Write-Host '         분석 : DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All, Directory.Read.All' -ForegroundColor DarkGray
    Write-Host '         데모 : + DeviceManagementConfiguration.ReadWrite.All, User.ReadWrite.All, Group.ReadWrite.All' -ForegroundColor DarkGray
    Write-Host '         (데모의 Entra 디바이스 생성 / 사용자 영구 삭제는 위임 로그인 [1]/[2] 권장)' -ForegroundColor DarkGray
    $tenant = $script:TenantHint
    if (-not $tenant) {
        $tenant = (Read-Host ('  테넌트 ID 또는 도메인 (Enter = {0})' -f $script:State.AppTenantId)).Trim()
        if (-not $tenant) { $tenant = [string]$script:State.AppTenantId }
    }
    $appId = (Read-Host ('  앱(Client) ID (Enter = {0})' -f $script:State.AppClientId)).Trim()
    if (-not $appId) { $appId = [string]$script:State.AppClientId }
    if (-not $tenant -or -not $appId) { throw '테넌트 ID 와 앱(Client) ID 가 필요합니다.' }
    Write-Host '   [1] 인증서 지문 (CurrentUser\My 또는 LocalMachine\My 에 설치된 인증서, 권장)'
    Write-Host '   [2] Client Secret (입력값은 화면에 표시되지 않으며 파일/State 에 저장하지 않음)'
    $k = (Read-Host '  선택 (Enter = 1)').Trim()
    $p = @{ TenantId = $tenant; ClientId = $appId; ErrorAction = 'Stop' }
    if ((Get-Command Connect-MgGraph).Parameters.ContainsKey('NoWelcome')) { $p.NoWelcome = $true }
    $method = 'AppCert'
    if ($k -eq '2') {
        $sec = Read-Host '  Client Secret' -AsSecureString
        $p.ClientSecretCredential = New-Object System.Management.Automation.PSCredential ($appId, $sec)
        $method = 'AppSecret'
    } else {
        $tp = (Read-Host ('  인증서 지문 (Enter = {0})' -f $script:State.AppCertThumbprint)).Trim()
        if (-not $tp) { $tp = [string]$script:State.AppCertThumbprint }
        if (-not $tp) { throw '인증서 지문이 필요합니다.' }
        $p.CertificateThumbprint = $tp
    }
    Connect-MgGraph @p | Out-Null
    Set-IPOState -Name AppTenantId -Value $tenant
    Set-IPOState -Name AppClientId -Value $appId
    if ($method -eq 'AppCert') { Set-IPOState -Name AppCertThumbprint -Value $p.CertificateThumbprint }
    return $method
}

function Get-IPOConnectedAccount {
    <# 헤더/State 표시용 계정 (Access Token 연결 시 Get-MgContext.Account 가 비어 있을 수 있음) #>
    $ctx = $null; try { $ctx = Get-MgContext } catch { }
    if (-not $ctx) { return $null }
    $acct = [string]$ctx.Account
    if (-not $acct) { $acct = [string]$script:Auth.Account }
    if (-not $acct -and $ctx.AppName) { $acct = '앱: ' + [string]$ctx.AppName }
    if (-not $acct) { $acct = '(알 수 없음)' }
    $tid = [string]$ctx.TenantId; if (-not $tid) { $tid = [string]$script:Auth.Tenant }
    return [pscustomobject]@{ Account = $acct; TenantId = $tid; Method = $script:Auth.Method; AuthType = [string]$ctx.AuthType }
}

function Connect-IPOGraph {
    <#
      Mode: Read  = 분석 전용 권한
            Write = Read + 정책 쓰기 (Proposed 배포)
            Demo  = Read + 사용자/그룹/디바이스/정책 생성·삭제
      - 이미 연결되어 있고 필요한 권한이 모두 있으면 재로그인하지 않음
      - 로그인 방식: -AuthMethod 파라미터 > 이 세션에서 마지막 사용 방식 > 선택 메뉴
      - -ChooseMethod : 항상 로그인 방식 선택 메뉴 표시 (메인 메뉴 [1])
    #>
    param([ValidateSet('Read','Write','Demo')][string]$Mode = 'Read', [switch]$Force, [switch]$ChooseMethod)
    Import-IPOGraphModule
    $need = @($script:IPO.ReadScopes)
    if ($Mode -eq 'Write') { $need += $script:IPO.WriteScopes }
    if ($Mode -eq 'Demo')  { $need += $script:IPO.DemoScopes }
    $need = @($need | Sort-Object -Unique)

    $ctx = Get-MgContext
    if ($ctx -and -not $Force) {
        if ([string]$ctx.AuthType -eq 'AppOnly') { return }   # 앱 권한은 앱 등록에서 관리 (재로그인으로 추가 불가)
        $granted = @($ctx.Scopes); if ($script:Auth.Method -eq 'DeviceCode') { $granted = @($script:Auth.Scopes) }
        $missing = @($need | Where-Object { $granted -notcontains $_ })
        if ($missing.Count -eq 0) { return }
        Write-IPOLog ('추가 동의(Consent)가 필요한 권한: ' + ($missing -join ', ')) WARN
    }

    $method = $null
    if (-not $ChooseMethod) {
        if ($script:AuthParam) { $method = $script:AuthParam }
        elseif ($script:Auth.Method) { $method = ($script:Auth.Method -replace '^App(Cert|Secret)$', 'App') }
    }
    if (-not $method) { $method = Select-IPOAuthMethod }
    if (-not $method) { Write-IPOLog '로그인을 취소했습니다.' INFO; return }

    Write-IPOLog ('Microsoft Graph 연결 중 ({0} 모드 / {1})...' -f $Mode, (Get-IPOAuthLabel $method)) STEP
    # 이전 세션 정리 (다른 계정/방식 혼용 방지)
    try { if (Get-MgContext) { Disconnect-MgGraph | Out-Null } } catch { }
    $script:Auth.Token = $null; $script:Auth.Refresh = $null; $script:Auth.Scopes = @(); $script:Auth.Account = $null; $script:Auth.Method = $null

    $used = $null
    if ($method -eq 'Interactive')    { $used = Connect-IPOInteractive -Scopes $need }
    elseif ($method -eq 'DeviceCode') { $used = Connect-IPODeviceCode -Scopes $need }
    else                              { $used = Connect-IPOApp }
    $used = [string](@($used) | Select-Object -Last 1)

    $script:Auth.Method = $used
    Set-IPOState -Name AuthMethod -Value $used
    $ci = Get-IPOConnectedAccount
    Set-IPOState -Name TenantId -Value $ci.TenantId
    Set-IPOState -Name Account -Value $ci.Account
    Write-Host ''
    Write-IPOLog ('[OK] 연결 완료: {0} / 테넌트 {1} / 방식 {2}' -f $ci.Account, $ci.TenantId, (Get-IPOAuthLabel $used)) OK
    if ($used -like 'App*' -and $Mode -ne 'Read') { Write-IPOLog '앱 전용 인증: 쓰기/데모 권한은 앱 등록의 응용 프로그램 권한으로 부여되어 있어야 합니다.' WARN }
    # Intune 접근 가능 여부 확인 (라이선스/역할 문제 조기 발견)
    try { [void](Invoke-Graph -Uri 'deviceManagement/configurationPolicies?$top=1') }
    catch { Write-IPOLog 'Intune 읽기 테스트 실패. Intune 라이선스와 역할(Intune Administrator / Read Only Operator / Global Reader) 또는 앱 권한을 확인하세요.' WARN }
    Add-IPOHistory 'Graph 연결' ('{0} 모드 / {1}' -f $Mode, (Get-IPOAuthLabel $used))
}
#endregion


function Assert-IPOConnected { if (-not (Get-MgContext)) { Connect-IPOGraph -Mode Read } }

function Invoke-Graph {
    <#
      Invoke-MgGraphRequest 래퍼
        - 상대 경로 → beta 기본 경로 자동 결합
        - Body: Hashtable/PSObject 는 JSON 변환, 문자열은 그대로 전송
        - 429 / 5xx 지수 백오프 재시도 (Intune 스로틀링 대응)
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body, [int]$MaxRetry = 5)
    if ($Uri -notmatch '^https://') { $Uri = '{0}/{1}' -f $script:IPO.GraphBase, $Uri.TrimStart('/') }
    Update-IPOToken   # 디바이스 코드 세션: 만료 임박 시 자동 갱신
    $attempt = 0
    while ($true) {
        try {
            $p = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject'; ErrorAction = 'Stop' }
            if ($null -ne $Body) {
                if ($Body -is [string]) { $p.Body = $Body } else { $p.Body = ($Body | ConvertTo-Json -Depth 50 -Compress) }
                $p.ContentType = 'application/json'
            }
            return (Invoke-MgGraphRequest @p)
        } catch {
            $attempt++
            $msg = $_.Exception.Message
            $code = 0
            try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            $retryable = ($code -eq 429 -or $code -ge 500 -or $msg -match 'TooManyRequests|ServiceUnavailable|GatewayTimeout|InternalServerError')
            if ($retryable -and $attempt -le $MaxRetry) {
                $wait = [int][math]::Min(60, [math]::Pow(2, $attempt))
                Write-IPOLog "Graph 요청 제한/일시 오류 ($code). $wait 초 후 재시도 ($attempt/$MaxRetry)" DEBUG
                Start-Sleep -Seconds $wait
                continue
            }
            throw
        }
    }
}

function Get-GraphAll {
    <# @odata.nextLink 페이징을 끝까지 따라가 모든 항목을 반환 #>
    param([Parameter(Mandatory)][string]$Uri)
    $next = $Uri
    while ($next) {
        $r = Invoke-Graph -Uri $next
        $next = $null
        if ($null -eq $r) { break }
        $names = $r.PSObject.Properties.Name
        if ($names -contains 'value') { foreach ($v in @($r.value)) { if ($null -ne $v) { $v } } }
        else { $r }
        if ($names -contains '@odata.nextLink') { $next = [string]$r.'@odata.nextLink' }
    }
}

function Test-IPONotFound { param($ErrorRecord) return ([string]$ErrorRecord.Exception.Message -match 'NotFound|404|Request_ResourceNotFound|does not exist') }
#endregion

#region ===== 5. Normalization (settings flatten / assignments / platform) =====
function Get-IPOFriendlyName {
    <# Settings Catalog 정의 ID 를 읽기 쉬운 이름으로 축약 #>
    param([string]$Key)
    $n = $Key -replace '^device_vendor_msft_policy_config_', '' -replace '^user_vendor_msft_policy_config_', '(User) ' `
              -replace '^device_vendor_msft_', '' -replace '^user_vendor_msft_', '(User) '
    return $n
}

function New-IPOSettingRow {
    <# 정규화된 설정 1행: Key(비교 기준) / Value(비교 값) / DisplayValue(보기용) #>
    param([string]$Key, [string]$Value)
    $disp = $Value
    if ($Key -and $Value -and $Value.StartsWith($Key + '_')) { $disp = $Value.Substring($Key.Length + 1) }   # ..._allowcamera_1 → 1
    [pscustomobject]@{ Key = $Key; Name = (Get-IPOFriendlyName $Key); Value = $Value; DisplayValue = $disp }
}

function Expand-IPOSettingInstance {
    <#
      Settings Catalog settingInstance 재귀 평탄화
        choice / choiceCollection / simple / simpleCollection / group / groupCollection 모두 처리
        자식(children) 설정까지 각각 독립된 Key 로 펼쳐 비교 → 하위 옵션 단위의 중복/충돌까지 탐지
    #>
    param($Instance)
    if ($null -eq $Instance) { return }
    $def  = [string]$Instance.settingDefinitionId
    $type = [string]$Instance.'@odata.type'
    if ($type -like '*choiceSettingCollectionInstance') {
        $vals = @(@($Instance.choiceSettingCollectionValue) | Where-Object { $_ } | ForEach-Object { [string]$_.value } | Sort-Object)
        New-IPOSettingRow -Key $def -Value ($vals -join ';')
        foreach ($cv in @($Instance.choiceSettingCollectionValue)) { if ($cv) { foreach ($c in @($cv.children)) { if ($c) { Expand-IPOSettingInstance -Instance $c } } } }
    }
    elseif ($type -like '*choiceSettingInstance') {
        $cv = $Instance.choiceSettingValue
        New-IPOSettingRow -Key $def -Value ([string]$cv.value)
        if ($cv) { foreach ($c in @($cv.children)) { if ($c) { Expand-IPOSettingInstance -Instance $c } } }
    }
    elseif ($type -like '*simpleSettingCollectionInstance') {
        $vals = @(@($Instance.simpleSettingCollectionValue) | Where-Object { $_ } | ForEach-Object { [string]$_.value } | Sort-Object)
        New-IPOSettingRow -Key $def -Value ($vals -join ';')
    }
    elseif ($type -like '*simpleSettingInstance') {
        $sv = $Instance.simpleSettingValue
        $val = [string]$sv.value
        if ([string]$sv.'@odata.type' -like '*secretSettingValue') { $val = '(비밀값:' + [string]$sv.valueState + ')' }
        New-IPOSettingRow -Key $def -Value $val
    }
    elseif ($type -like '*groupSettingCollectionInstance') {
        foreach ($gv in @($Instance.groupSettingCollectionValue)) { if ($gv) { foreach ($c in @($gv.children)) { if ($c) { Expand-IPOSettingInstance -Instance $c } } } }
    }
    elseif ($type -like '*groupSettingInstance') {
        if ($Instance.groupSettingValue) { foreach ($c in @($Instance.groupSettingValue.children)) { if ($c) { Expand-IPOSettingInstance -Instance $c } } }
    }
    else { New-IPOSettingRow -Key $def -Value ($Instance | ConvertTo-Json -Depth 20 -Compress) }
}

function Expand-IPOFlatObject {
    <#
      Template(deviceConfigurations) / Compliance 정책 평탄화
        - 메타데이터 제외, null / '' / 'notConfigured' / 빈 배열 제외
        - false 는 기본적으로 '미구성' 으로 간주 (-IncludeFalseBooleans 로 변경)
        - Custom OMA-URI 는 omaUri 단위로 Key 생성
    #>
    param($Object)
    $typeShort = ([string]$Object.'@odata.type') -replace '^#microsoft\.graph\.', ''
    foreach ($p in $Object.PSObject.Properties) {
        $n = $p.Name
        if ($script:IPOExcludedProps -contains $n -or $n -like '*@odata*') { continue }
        $v = $p.Value
        if ($null -eq $v) { continue }
        if ($n -eq 'omaSettings') {
            foreach ($o in @($v)) {
                if (-not $o) { continue }
                $ov = ''
                if ($o.PSObject.Properties.Name -contains 'value') { $ov = [string]$o.value }
                if ($o.PSObject.Properties.Name -contains 'isEncrypted' -and $o.isEncrypted) { $ov = '(암호화됨)' }
                $r = New-IPOSettingRow -Key ('OMA::' + [string]$o.omaUri) -Value $ov
                $r.Name = 'OMA-URI ' + [string]$o.omaUri
                $r
            }
            continue
        }
        if ($v -is [string]) { if ($v -eq '' -or $v -eq 'notConfigured') { continue }; $val = $v }
        elseif ($v -is [bool]) { if ((-not $v) -and (-not $script:IncludeFalse)) { continue }; $val = $v.ToString() }
        elseif ($v -is [ValueType]) { $val = [string]$v }
        else {
            if (@($v).Count -eq 0) { continue }
            $val = ($v | ConvertTo-Json -Depth 10 -Compress)
        }
        $r = New-IPOSettingRow -Key ('{0}::{1}' -f $typeShort, $n) -Value $val
        $r.Name = '{0} > {1}' -f $typeShort, $n
        $r
    }
}

function ConvertTo-IPOAssignment {
    <# Intune 할당 대상을 공통 형태로 정규화 (Include/Exclude Group, All Users, All Devices, Filter) #>
    param($Assignment)
    $t = $Assignment.target
    if (-not $t) { return }
    $ot = [string]$t.'@odata.type'
    $kind = switch -Wildcard ($ot) {
        '*exclusionGroupAssignmentTarget'   { 'ExcludeGroup'; break }   # 반드시 groupAssignmentTarget 보다 먼저
        '*groupAssignmentTarget'            { 'IncludeGroup'; break }
        '*allLicensedUsersAssignmentTarget' { 'AllUsers'; break }
        '*allDevicesAssignmentTarget'       { 'AllDevices'; break }
        default                             { $ot }
    }
    $names = $t.PSObject.Properties.Name
    $gid = $null; if ($names -contains 'groupId') { $gid = [string]$t.groupId }
    $fid = $null; $ftype = 'none'
    if ($names -contains 'deviceAndAppManagementAssignmentFilterId') {
        $fid = [string]$t.deviceAndAppManagementAssignmentFilterId
        $ftype = [string]$t.deviceAndAppManagementAssignmentFilterType
    }
    if (-not $fid -or $fid -eq '00000000-0000-0000-0000-000000000000' -or $ftype -eq 'none') { $fid = $null; $ftype = 'none' }
    [pscustomobject]@{ Kind = $kind; GroupId = $gid; GroupName = $null; Orphaned = $false; FilterId = $fid; FilterType = $ftype; FilterName = $null }
}

function Get-IPOGroupLabel { param($A) if ($A.GroupName) { return [string]$A.GroupName }; return [string]$A.GroupId }

function Format-IPOAssignments {
    param($Policy)
    $parts = foreach ($a in @($Policy.Assignments)) {
        if (-not $a) { continue }
        $f = ''; if ($a.FilterId) { $f = ' [{0} 필터: {1}]' -f $a.FilterType, $a.FilterName }
        switch ($a.Kind) {
            'IncludeGroup' { '포함: ' + (Get-IPOGroupLabel $a) + $f }
            'ExcludeGroup' { '제외: ' + (Get-IPOGroupLabel $a) }
            'AllUsers'     { '모든 사용자(All users)' + $f }
            'AllDevices'   { '모든 디바이스(All devices)' + $f }
            default        { [string]$a.Kind }
        }
    }
    $s = (@($parts) -join '; ')
    if (-not $s) { $s = '(unassigned)' }
    return $s
}

function Get-IPOScopeSignature {
    <# 할당 범위 서명: 동일 서명 = 동일 대상 → 통합(Merge) 후보 클러스터 키 #>
    param($Policy)
    $parts = foreach ($a in @($Policy.Assignments)) {
        if (-not $a) { continue }
        $f = ''; if ($a.FilterId) { $f = '[{0}:{1}]' -f $a.FilterType, $a.FilterName }
        switch ($a.Kind) {
            'IncludeGroup' { '+G:' + (Get-IPOGroupLabel $a) + $f }
            'ExcludeGroup' { '-G:' + (Get-IPOGroupLabel $a) }
            'AllUsers'     { '+AllUsers' + $f }
            'AllDevices'   { '+AllDevices' + $f }
            default        { '?' + [string]$a.Kind }
        }
    }
    $s = (@($parts) | Sort-Object) -join ' ; '
    if (-not $s) { $s = '(unassigned)' }
    return $s
}

function Get-IPOPlatformFamily {
    param([string]$Platform, [string]$OdataType)
    $s = ('{0} {1}' -f $Platform, $OdataType).ToLower()
    if ($s -match 'windows')           { return 'Windows' }
    if ($s -match 'macos|macmdm')      { return 'macOS' }
    if ($s -match 'ios|ipad|iphone')   { return 'iOS/iPadOS' }
    if ($s -match 'android|aosp')      { return 'Android' }
    if ($s -match 'linux')             { return 'Linux' }
    return 'Other'
}

function Get-IPOUiPath {
    <# 결과 확인용 Intune 관리 센터 UI 경로 #>
    param([string]$Type)
    switch -Wildcard ($Type) {
        'SettingsCatalog'     { return 'Intune admin center > Devices > Manage devices > Configuration > Policies (프로필 유형: Settings catalog)' }
        'DeviceConfiguration' { return 'Intune admin center > Devices > Manage devices > Configuration > Policies (프로필 유형: Templates)' }
        'AdminTemplate'       { return 'Intune admin center > Devices > Manage devices > Configuration > Policies (프로필 유형: Administrative templates)' }
        'Compliance'          { return 'Intune admin center > Devices > Manage devices > Compliance > Policies' }
        'SecurityBaseline*'   { return 'Intune admin center > Endpoint security > Security baselines' }
        'EndpointSecurity*'   { return 'Intune admin center > Endpoint security > (Antivirus / Firewall / Disk encryption / ASR / Account protection ...)' }
        default               { return 'Intune admin center (https://intune.microsoft.com)' }
    }
}

function Get-IPOTypeShort {
    param([string]$Type)
    switch -Wildcard ($Type) {
        'SettingsCatalog'          { return 'SC' }
        'DeviceConfiguration'      { return 'DC' }
        'Compliance'               { return 'CP' }
        'AdminTemplate'            { return 'ADMX' }
        'EndpointSecurity(Legacy)' { return 'ESL' }
        'SecurityBaseline(Legacy)' { return 'SBL' }
        'EndpointSecurity*'        { return 'ES' }
        'SecurityBaseline*'        { return 'SB' }
        default                    { return 'POL' }
    }
}

function New-IPOPolicyRecord {
    <# 모든 정책 유형을 하나의 공통 레코드로 정규화 #>
    param($Id, $Name, $Type, $Platform, $OdataType, $TemplateId, $TemplateName, $Technologies, $LastModified, $RawAssignments, $Settings, $TopLevel)
    $asg = @(@($RawAssignments) | Where-Object { $_ } | ForEach-Object { ConvertTo-IPOAssignment $_ } | Where-Object { $_ })
    $set = @(@($Settings) | Where-Object { $_ -and $_.Key })
    [pscustomobject]@{
        PolicyId       = [string]$Id
        PolicyName     = [string]$Name
        PolicyType     = $Type
        Platform       = [string]$Platform
        PlatformFamily = (Get-IPOPlatformFamily ([string]$Platform) ([string]$OdataType))
        OdataType      = [string]$OdataType
        TemplateId     = $TemplateId
        TemplateName   = $TemplateName
        Technologies   = [string]$Technologies
        LastModified   = (Get-IPOIso $LastModified)
        Assignments    = $asg
        Scope          = ''
        Settings       = $set
        SettingCount   = @($set | ForEach-Object { $_.Key } | Sort-Object -Unique).Count
        TopLevel       = @(@($TopLevel) | Where-Object { $_ })
        UiPath         = (Get-IPOUiPath $Type)
    }
}
#endregion

#region ===== 6. Inventory collection ==========================================
function Invoke-IPOSafeList {
    param([string]$Uri, [string]$Label, $Warnings)
    try { return @(Get-GraphAll -Uri $Uri) }
    catch {
        $Warnings.Add([pscustomobject]@{ Area = $Label; Item = '(list)'; Error = $_.Exception.Message })
        Write-IPOLog "$Label 목록 조회 실패: $($_.Exception.Message)" WARN
        return @()
    }
}

function Resolve-IPODirectoryNames {
    <# 그룹 ID → 표시 이름 (getByIds 로 1000개씩 일괄 조회) #>
    param([string[]]$Ids)
    $map = @{}
    $list = @($Ids | Where-Object { $_ } | Sort-Object -Unique)
    for ($i = 0; $i -lt $list.Count; $i += 1000) {
        $chunk = @($list[$i..([math]::Min($i + 999, $list.Count - 1))])
        try {
            $r = Invoke-Graph -Method POST -Uri 'directoryObjects/getByIds' -Body @{ ids = $chunk; types = @('group') }
            foreach ($o in @($r.value)) { if ($o) { $map[[string]$o.id] = [string]$o.displayName } }
        } catch { Write-IPOLog "그룹 이름 확인 실패: $($_.Exception.Message)" WARN }
    }
    return $map
}

function Invoke-IPOInventory {
    <#
      전체(또는 접두사 범위) Intune 정책 인벤토리 수집 → cache\inventory_*.json 저장
      -NamePrefix : Demo 처럼 특정 접두사 정책만 빠르게 수집할 때 사용
    #>
    param([string]$NamePrefix)
    Connect-IPOGraph -Mode Read
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $policies = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[object]]::new()
    $scopeLabel = '전체 정책'
    if ($NamePrefix) { $scopeLabel = "이름 접두사 '$NamePrefix*'" }
    Write-IPOBanner "정책 인벤토리 수집 - $scopeLabel"

    # ---- A. Settings Catalog (+ 신규 Endpoint security / Security baseline) ----
    Write-IPOLog 'Settings Catalog 정책 수집 중...' STEP
    $list = @(Invoke-IPOSafeList -Uri 'deviceManagement/configurationPolicies' -Label 'Settings Catalog' -Warnings $warnings)
    if ($NamePrefix) { $list = @($list | Where-Object { ([string]$_.name).StartsWith($NamePrefix, [StringComparison]::OrdinalIgnoreCase) }) }
    $i = 0
    foreach ($p in $list) {
        $i++; Write-Progress -Activity 'Settings Catalog 정책 수집' -Status ([string]$p.name) -PercentComplete ([int](100 * $i / [math]::Max(1, $list.Count)))
        try {
            $flat = [System.Collections.Generic.List[object]]::new()
            $top  = [System.Collections.Generic.List[object]]::new()
            foreach ($s in @(Get-GraphAll -Uri ('deviceManagement/configurationPolicies/{0}/settings' -f $p.id))) {
                $inst = $s.settingInstance
                if (-not $inst) { continue }
                # TopLevel 원본 JSON 보존 → 제안 정책(JSON) 생성 시 그대로 재사용
                $top.Add([pscustomobject]@{ DefId = [string]$inst.settingDefinitionId; Json = ($inst | ConvertTo-Json -Depth 50 -Compress) })
                foreach ($r in @(Expand-IPOSettingInstance -Instance $inst)) { if ($r) { $flat.Add($r) } }
            }
            $asg = @(Get-GraphAll -Uri ('deviceManagement/configurationPolicies/{0}/assignments' -f $p.id))
            $tid = $null; $tname = $null; $tfam = 'none'
            if ($p.templateReference) {
                $tid = [string]$p.templateReference.templateId; $tname = [string]$p.templateReference.templateDisplayName; $tfam = [string]$p.templateReference.templateFamily
            }
            if (-not $tid) { $tid = $null }
            $type = 'SettingsCatalog'
            if ($tfam -like 'endpointSecurity*') { $type = 'EndpointSecurity' }
            elseif ($tfam -like '*aseline*')     { $type = 'SecurityBaseline' }
            elseif ($tfam -and $tfam -ne 'none') { $type = 'SettingsCatalog' }
            $policies.Add((New-IPOPolicyRecord -Id $p.id -Name $p.name -Type $type -Platform ([string]$p.platforms) -OdataType 'configurationPolicy' `
                -TemplateId $tid -TemplateName $tname -Technologies ([string]$p.technologies) -LastModified $p.lastModifiedDateTime `
                -RawAssignments $asg -Settings $flat.ToArray() -TopLevel $top.ToArray()))
        } catch { $warnings.Add([pscustomobject]@{ Area = 'Settings Catalog'; Item = [string]$p.name; Error = $_.Exception.Message }) }
    }
    Write-Progress -Activity 'Settings Catalog 정책 수집' -Completed

    # ---- B. Device configuration (Templates, Custom OMA-URI) ----
    Write-IPOLog 'Device configuration (Templates) 프로필 수집 중...' STEP
    $list = @(Invoke-IPOSafeList -Uri 'deviceManagement/deviceConfigurations' -Label 'Device configuration' -Warnings $warnings)
    if ($NamePrefix) { $list = @($list | Where-Object { ([string]$_.displayName).StartsWith($NamePrefix, [StringComparison]::OrdinalIgnoreCase) }) }
    $i = 0
    foreach ($p in $list) {
        $i++; Write-Progress -Activity 'Device configuration 프로필 수집' -Status ([string]$p.displayName) -PercentComplete ([int](100 * $i / [math]::Max(1, $list.Count)))
        try {
            $obj = $p
            $ot = ([string]$p.'@odata.type') -replace '^#microsoft\.graph\.', ''
            if ($ot -like '*CustomConfiguration') { $obj = Invoke-Graph -Uri ('deviceManagement/deviceConfigurations/{0}' -f $p.id) }  # OMA 설정 전체 확보
            $flat = @(Expand-IPOFlatObject -Object $obj)
            $asg = @(Get-GraphAll -Uri ('deviceManagement/deviceConfigurations/{0}/assignments' -f $p.id))
            $policies.Add((New-IPOPolicyRecord -Id $p.id -Name $p.displayName -Type 'DeviceConfiguration' -Platform $ot -OdataType $ot `
                -LastModified $p.lastModifiedDateTime -RawAssignments $asg -Settings $flat))
        } catch { $warnings.Add([pscustomobject]@{ Area = 'Device configuration'; Item = [string]$p.displayName; Error = $_.Exception.Message }) }
    }
    Write-Progress -Activity 'Device configuration 프로필 수집' -Completed

    # ---- C. Compliance ----
    Write-IPOLog 'Compliance(규정 준수) 정책 수집 중...' STEP
    $list = @(Invoke-IPOSafeList -Uri 'deviceManagement/deviceCompliancePolicies' -Label 'Compliance' -Warnings $warnings)
    if ($NamePrefix) { $list = @($list | Where-Object { ([string]$_.displayName).StartsWith($NamePrefix, [StringComparison]::OrdinalIgnoreCase) }) }
    foreach ($p in $list) {
        try {
            $ot = ([string]$p.'@odata.type') -replace '^#microsoft\.graph\.', ''
            $flat = @(Expand-IPOFlatObject -Object $p)
            $asg = @(Get-GraphAll -Uri ('deviceManagement/deviceCompliancePolicies/{0}/assignments' -f $p.id))
            $policies.Add((New-IPOPolicyRecord -Id $p.id -Name $p.displayName -Type 'Compliance' -Platform $ot -OdataType $ot `
                -LastModified $p.lastModifiedDateTime -RawAssignments $asg -Settings $flat))
        } catch { $warnings.Add([pscustomobject]@{ Area = 'Compliance'; Item = [string]$p.displayName; Error = $_.Exception.Message }) }
    }

    # ---- D. Administrative Templates (ADMX) ----
    Write-IPOLog 'Administrative templates (ADMX) 수집 중...' STEP
    $list = @(Invoke-IPOSafeList -Uri 'deviceManagement/groupPolicyConfigurations' -Label 'Administrative templates' -Warnings $warnings)
    if ($NamePrefix) { $list = @($list | Where-Object { ([string]$_.displayName).StartsWith($NamePrefix, [StringComparison]::OrdinalIgnoreCase) }) }
    foreach ($p in $list) {
        try {
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($dv in @(Get-GraphAll -Uri ('deviceManagement/groupPolicyConfigurations/{0}/definitionValues?$expand=definition' -f $p.id))) {
                if (-not $dv -or -not $dv.definition) { continue }
                $def = $dv.definition
                $pvs = @()
                try { $pvs = @(Get-GraphAll -Uri ('deviceManagement/groupPolicyConfigurations/{0}/definitionValues/{1}/presentationValues?$expand=presentation' -f $p.id, $dv.id)) }
                catch { try { $pvs = @(Get-GraphAll -Uri ('deviceManagement/groupPolicyConfigurations/{0}/definitionValues/{1}/presentationValues' -f $p.id, $dv.id)) } catch { } }
                $pvText = (@($pvs | Where-Object { $_ } | ForEach-Object {
                    $pv = $_
                    $lbl = 'value'; if ($pv.presentation) { $lbl = [string]$pv.presentation.label }
                    $val = ''
                    if ($pv.PSObject.Properties.Name -contains 'value') { $val = [string]$pv.value }
                    elseif ($pv.PSObject.Properties.Name -contains 'values') { $val = ($pv.values | ConvertTo-Json -Depth 5 -Compress) }
                    '{0}={1}' -f $lbl, $val
                }) | Sort-Object) -join '; '
                $value = 'enabled=' + [string]$dv.enabled
                if ($pvText) { $value += '; ' + $pvText }
                $r = New-IPOSettingRow -Key ('ADMX::{0}::{1}' -f [string]$def.classType, [string]$def.id) -Value $value
                $r.Name = '{0} > {1} ({2})' -f [string]$def.categoryPath, [string]$def.displayName, [string]$def.classType
                $rows.Add($r)
            }
            $asg = @(Get-GraphAll -Uri ('deviceManagement/groupPolicyConfigurations/{0}/assignments' -f $p.id))
            $policies.Add((New-IPOPolicyRecord -Id $p.id -Name $p.displayName -Type 'AdminTemplate' -Platform 'windows10' -OdataType 'groupPolicyConfiguration' `
                -LastModified $p.lastModifiedDateTime -RawAssignments $asg -Settings $rows.ToArray()))
        } catch { $warnings.Add([pscustomobject]@{ Area = 'Administrative templates'; Item = [string]$p.displayName; Error = $_.Exception.Message }) }
    }

    # ---- E. Legacy Endpoint security / Security baseline (intents) ----
    Write-IPOLog '레거시 Endpoint security / Baseline (intents) 수집 중...' STEP
    $list = @(Invoke-IPOSafeList -Uri 'deviceManagement/intents' -Label 'Intents' -Warnings $warnings)
    if ($NamePrefix) { $list = @($list | Where-Object { ([string]$_.displayName).StartsWith($NamePrefix, [StringComparison]::OrdinalIgnoreCase) }) }
    $tcache = @{}
    foreach ($p in $list) {
        try {
            $tpl = $null
            if ($p.templateId) {
                if (-not $tcache.ContainsKey([string]$p.templateId)) {
                    try { $tcache[[string]$p.templateId] = Invoke-Graph -Uri ('deviceManagement/templates/{0}' -f $p.templateId) } catch { $tcache[[string]$p.templateId] = $null }
                }
                $tpl = $tcache[[string]$p.templateId]
            }
            $flat = [System.Collections.Generic.List[object]]::new()
            foreach ($s in @(Get-GraphAll -Uri ('deviceManagement/intents/{0}/settings' -f $p.id))) {
                if (-not $s) { continue }
                $vj = [string]$s.valueJson
                if (-not $vj -or $vj -eq 'null' -or $vj -eq '"notConfigured"' -or $vj -eq '[]') { continue }
                $flat.Add((New-IPOSettingRow -Key ('INTENT::' + [string]$s.definitionId) -Value $vj))
            }
            $asg = @(Get-GraphAll -Uri ('deviceManagement/intents/{0}/assignments' -f $p.id))
            $ttype = ''; $plat = 'windows10'; $tname = $null
            if ($tpl) { $ttype = [string]$tpl.templateType; $plat = [string]$tpl.platformType; $tname = [string]$tpl.displayName }
            $type = 'EndpointSecurity(Legacy)'; if ($ttype -like '*aseline*') { $type = 'SecurityBaseline(Legacy)' }
            $policies.Add((New-IPOPolicyRecord -Id $p.id -Name $p.displayName -Type $type -Platform $plat -OdataType 'intent' -TemplateId ([string]$p.templateId) `
                -TemplateName $tname -LastModified $p.lastModifiedDateTime -RawAssignments $asg -Settings $flat.ToArray()))
        } catch { $warnings.Add([pscustomobject]@{ Area = 'Intents'; Item = [string]$p.displayName; Error = $_.Exception.Message }) }
    }

    # ---- F. 그룹 이름 / 중첩(부모) 그룹 / 필터 이름 해석 ----
    Write-IPOLog '할당 그룹 · 중첩 그룹 · 할당 필터 정보 확인 중...' STEP
    $gids = @($policies | ForEach-Object { $_.Assignments } | Where-Object { $_ -and $_.GroupId } | ForEach-Object { $_.GroupId } | Sort-Object -Unique)
    $gnames = Resolve-IPODirectoryNames -Ids $gids
    $parents = @{}   # groupId → 상위 그룹 ID 목록 (중첩 그룹 상속 판단용)
    foreach ($g in $gids) {
        try { $parents[$g] = @(Get-GraphAll -Uri ('groups/{0}/transitiveMemberOf/microsoft.graph.group?$select=id' -f $g) | ForEach-Object { [string]$_.id }) }
        catch { $parents[$g] = @() }
    }
    $fmap = @{}
    try { foreach ($f in @(Get-GraphAll -Uri 'deviceManagement/assignmentFilters')) { $fmap[[string]$f.id] = [string]$f.displayName } } catch { }
    foreach ($p in $policies) {
        foreach ($a in @($p.Assignments)) {
            if (-not $a) { continue }
            if ($a.GroupId) {
                if ($gnames.ContainsKey($a.GroupId)) { $a.GroupName = $gnames[$a.GroupId] }
                else { $a.GroupName = '(deleted/unresolved) ' + $a.GroupId; $a.Orphaned = $true }
            }
            if ($a.FilterId) { $a.FilterName = $fmap[$a.FilterId]; if (-not $a.FilterName) { $a.FilterName = $a.FilterId } }
        }
        $p.Scope = Get-IPOScopeSignature $p
    }

    $ctx = Get-MgContext
    $inv = [pscustomobject]@{
        CollectedAt  = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        Scope        = $scopeLabel
        TenantId     = $ctx.TenantId
        Account      = $ctx.Account
        Policies     = $policies.ToArray()
        GroupParents = $parents
        Warnings     = $warnings.ToArray()
    }
    $file = Join-Path $script:Paths.Cache ('inventory_{0}.json' -f (Get-IPOStamp))
    $inv | ConvertTo-Json -Depth 15 | Set-Content -Path $file -Encoding UTF8
    $script:Inventory = $inv
    Set-IPOState -Name InventoryFile -Value $file
    Set-IPOState -Name InventoryAt -Value $inv.CollectedAt
    Set-IPOState -Name InventoryScope -Value $scopeLabel
    Set-IPOState -Name InventoryPolicyCount -Value $policies.Count
    $sw.Stop()
    $byType = ($policies | Group-Object PolicyType | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }) -join ', '
    Write-IPOLog ("인벤토리 수집 완료: 정책 {0}개 ({1}), 소요 {2:N0}초, 경고 {3}건" -f $policies.Count, $byType, $sw.Elapsed.TotalSeconds, $warnings.Count) OK
    Write-IPOLog "캐시 파일: $file" INFO
    if ($policies.Count -eq 0 -and $warnings.Count -eq 0) {
        Write-IPOLog '수집된 정책이 0개입니다 (조회 권한 · 연결은 정상). 테넌트에 Intune 정책이 없거나, 지정한 이름 접두사에 해당하는 정책이 없습니다.' WARN
        Write-IPOLog '  → 포털 확인: Intune admin center > Devices > Manage devices > Configuration / Compliance' INFO
        Write-IPOLog '  → 테넌트가 비어 있다면 [D] 고객 데모 메뉴로 중복 정책을 만든 뒤 분석하세요.' INFO
    }
    Add-IPOHistory '인벤토리 수집' ("정책 {0}개 / {1}" -f $policies.Count, $scopeLabel)
}

function Get-IPOInventory {
    <# 메모리 → 캐시 파일 → 신규 수집 순으로 인벤토리 확보 #>
    if ($script:Inventory) { return $script:Inventory }
    $f = $script:State.InventoryFile
    if ($f -and (Test-Path $f)) {
        Write-IPOLog "캐시된 인벤토리 사용 ($($script:State.InventoryAt), $($script:State.InventoryScope))" INFO
        $script:Inventory = Get-Content -Path $f -Raw -Encoding UTF8 | ConvertFrom-Json
        return $script:Inventory
    }
    Write-IPOLog '인벤토리가 없어 지금 수집합니다.' WARN
    Invoke-IPOInventory
    return $script:Inventory
}

function Get-IPOGroupParents {
    <# 메모리(Hashtable) / 캐시(JSON→PSObject) 모두 지원 #>
    param($Inventory, [string]$GroupId)
    $gp = $Inventory.GroupParents
    if ($null -eq $gp -or -not $GroupId) { return @() }
    if ($gp -is [hashtable]) { if ($gp.ContainsKey($GroupId)) { return @($gp[$GroupId]) }; return @() }
    $prop = $gp.PSObject.Properties[$GroupId]
    if ($prop) { return @($prop.Value) }
    return @()
}
#endregion

#region ===== 7. Analysis engine ===============================================
function Get-IPOPolicyMap {
    <# 정책 1개 → Key→Value 맵 (동일 정책 안에 같은 Key 가 여러 번이면 값 합침) #>
    param($Policy)
    $kv = @{}; $disp = @{}; $names = @{}
    foreach ($s in @($Policy.Settings)) {
        if (-not $s -or -not $s.Key) { continue }
        if ($kv.ContainsKey($s.Key)) {
            $existing = @($kv[$s.Key] -split ' \| ')
            if ($existing -notcontains [string]$s.Value) {
                $kv[$s.Key]   = ((@($existing) + [string]$s.Value) | Sort-Object) -join ' | '
                $disp[$s.Key] = $disp[$s.Key] + ' | ' + [string]$s.DisplayValue
            }
        } else {
            $kv[$s.Key] = [string]$s.Value; $disp[$s.Key] = [string]$s.DisplayValue; $names[$s.Key] = [string]$s.Name
        }
    }
    [pscustomobject]@{ KV = $kv; Disp = $disp; Names = $names }
}

function Get-IPORecommendedValue {
    <# 충돌 시 권장값: ① 가장 많은 정책이 쓰는 값 ② 동률이면 가장 최근 수정된 정책의 값 #>
    param($Groups)
    $best = @($Groups) | Sort-Object @{ Expression = { $_.Count }; Descending = $true },
                                     @{ Expression = { @($_.Group | ForEach-Object { [string]$_.LastModified } | Sort-Object -Descending)[0] }; Descending = $true } |
                        Select-Object -First 1
    $rule = '단일 값'
    if (@($Groups).Count -gt 1) { $rule = '최다 사용 값 (동률 시 최근 수정 정책의 값)' }
    [pscustomobject]@{ Value = [string]$best.Name; Display = [string]$best.Group[0].Display; Source = ((@($best.Group) | ForEach-Object { $_.PolicyName }) -join ', '); Rule = $rule }
}

function Get-IPOOverlap {
    <#
      핵심 중복/충돌 엔진
        Rows          : 2개 이상 정책에 존재하는 설정 Key 별 상태 (Duplicate / Conflict)
        Pairs         : 정책 쌍별 공유 설정 수, 동일값/충돌 수, 중첩률, 포함관계(Subset)
        PolicySummary : 중복/충돌을 가진 정책 목록
    #>
    param([object[]]$Policies, [switch]$SkipPairs)
    $maps = @{}; $index = @{}; $names = @{}
    foreach ($p in @($Policies)) {
        if (-not $p) { continue }
        $m = Get-IPOPolicyMap $p
        $maps[$p.PolicyId] = $m
        foreach ($k in @($m.KV.Keys)) {
            if (-not $index.ContainsKey($k)) { $index[$k] = [System.Collections.Generic.List[object]]::new() }
            $index[$k].Add([pscustomobject]@{
                PolicyId = $p.PolicyId; PolicyName = $p.PolicyName; PolicyType = $p.PolicyType; Platform = $p.PlatformFamily
                Value = $m.KV[$k]; Display = $m.Disp[$k]; LastModified = $p.LastModified; Scope = $p.Scope
            })
            if (-not $names.ContainsKey($k)) { $names[$k] = $m.Names[$k] }
        }
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $pairAcc = @{}
    foreach ($k in @($index.Keys)) {
        $e = @($index[$k])
        if ($e.Count -lt 2) { continue }
        $groups = @($e | Group-Object Value)
        $status = 'Duplicate'; if ($groups.Count -gt 1) { $status = 'Conflict' }
        $valueSummary = (@($groups | ForEach-Object { '[{0}] <= {1}' -f $_.Group[0].Display, ((@($_.Group) | ForEach-Object { $_.PolicyName }) -join ', ') })) -join "`n"
        $rec = Get-IPORecommendedValue $groups
        $rows.Add([pscustomobject]@{
            Status           = $status
            Setting          = $names[$k]
            PolicyCount      = $e.Count
            Platform         = (@($e | ForEach-Object { $_.Platform } | Sort-Object -Unique) -join ', ')
            PolicyType       = (@($e | ForEach-Object { $_.PolicyType } | Sort-Object -Unique) -join ', ')
            Values           = $valueSummary
            Policies         = (@($e | ForEach-Object { '{0}  ({1})' -f $_.PolicyName, $_.Scope }) -join "`n")
            RecommendedValue = $rec.Display
            Key              = $k
            PolicyIds        = (@($e | ForEach-Object { $_.PolicyId }) -join ';')
        })
        if (-not $SkipPairs -and $e.Count -le 200) {
            for ($i = 0; $i -lt $e.Count; $i++) {
                for ($j = $i + 1; $j -lt $e.Count; $j++) {
                    $a = $e[$i]; $b = $e[$j]
                    if ([string]::CompareOrdinal($a.PolicyId, $b.PolicyId) -gt 0) { $t = $a; $a = $b; $b = $t }
                    $pk = $a.PolicyId + '|' + $b.PolicyId
                    if (-not $pairAcc.ContainsKey($pk)) {
                        $pairAcc[$pk] = [pscustomobject]@{ A = $a.PolicyId; B = $b.PolicyId; AName = $a.PolicyName; BName = $b.PolicyName; Shared = 0; Same = 0; Conflict = 0 }
                    }
                    $pa = $pairAcc[$pk]
                    # v1.5: PS 5.1 에서 루프가 컴파일될 때 '객체.속성++' 가 "인수 형식이 일치하지 않습니다" 오류를 유발
                    #       → 명시적 대입(속성 = 속성 + 1) 으로 변경
                    $pa.Shared = [int]$pa.Shared + 1
                    if ($a.Value -eq $b.Value) { $pa.Same = [int]$pa.Same + 1 } else { $pa.Conflict = [int]$pa.Conflict + 1 }
                }
            }
        }
    }

    $pairs = foreach ($pa in @($pairAcc.Values)) {
        $ca = $maps[$pa.A].KV.Count; $cb = $maps[$pa.B].KV.Count
        $ov = [math]::Round(100.0 * $pa.Shared / [math]::Max(1, [math]::Min($ca, $cb)), 1)
        if ($pa.Same -eq $ca -and $pa.Same -eq $cb) { $rel = 'IDENTICAL (A = B)' }
        elseif ($pa.Same -eq $ca)                  { $rel = 'A is subset of B (A fully redundant)' }
        elseif ($pa.Same -eq $cb)                  { $rel = 'B is subset of A (B fully redundant)' }
        elseif ($pa.Conflict -gt 0)                { $rel = 'Overlap with CONFLICT' }
        else                                       { $rel = 'Partial duplicate' }
        [pscustomobject]@{ PolicyA = $pa.AName; PolicyB = $pa.BName; SettingsA = $ca; SettingsB = $cb; Shared = $pa.Shared
                           SameValue = $pa.Same; Conflicting = $pa.Conflict; OverlapPct = $ov; Relationship = $rel; AId = $pa.A; BId = $pa.B }
    }

    $polSum = [System.Collections.Generic.List[object]]::new()   # v1.5: 값을 반환하는 foreach 안의 continue 제거 (PS 5.1 안정성)
    foreach ($p in @(@($Policies) | Where-Object { $_ })) {
        $m = $maps[$p.PolicyId]; $dup = 0; $con = 0
        foreach ($k in @($m.KV.Keys)) {
            $e = @($index[$k])
            if ($e.Count -ge 2) {
                if (@($e | ForEach-Object { $_.Value } | Sort-Object -Unique).Count -gt 1) { $con++ } else { $dup++ }
            }
        }
        if (($dup + $con) -gt 0) {
            $polSum.Add([pscustomobject]@{
                Policy = $p.PolicyName; Type = $p.PolicyType; Platform = $p.PlatformFamily; Settings = $m.KV.Count
                DuplicateSettings = $dup; ConflictSettings = $con
                OverlapPct = [math]::Round(100.0 * ($dup + $con) / [math]::Max(1, $m.KV.Count), 1)
                Assignments = (Format-IPOAssignments $p); LastModified = $p.LastModified; UiPath = $p.UiPath; PolicyId = $p.PolicyId
            })
        }
    }

    $rowsArr = @($rows.ToArray() | Sort-Object @{ Expression = { if ($_.Status -eq 'Conflict') { 0 } else { 1 } } }, @{ Expression = 'PolicyCount'; Descending = $true })
    $totalInst = 0; foreach ($m in $maps.Values) { $totalInst += $m.KV.Count }
    $stats = [pscustomobject]@{
        Policies          = @($Policies).Count
        SettingInstances  = $totalInst
        UniqueSettings    = $index.Count
        DuplicateKeys     = @($rowsArr | Where-Object { $_.Status -eq 'Duplicate' }).Count
        ConflictKeys      = @($rowsArr | Where-Object { $_.Status -eq 'Conflict' }).Count
        PoliciesInvolved  = $polSum.Count
        RedundantInstances = ($totalInst - $index.Count)
    }
    [pscustomobject]@{
        Rows = $rowsArr
        Pairs = @(@($pairs) | Sort-Object @{ Expression = 'Conflicting'; Descending = $true }, @{ Expression = 'OverlapPct'; Descending = $true })
        PolicySummary = @(@($polSum.ToArray()) | Sort-Object @{ Expression = 'ConflictSettings'; Descending = $true }, @{ Expression = 'DuplicateSettings'; Descending = $true })
        Maps = $maps; Index = $index; Stats = $stats
    }
}

# ---------------- Target (User / Group / Device) resolution ----------------
function ConvertTo-IPOTargetType {
    param([string]$Text)
    switch -Regex (([string]$Text).Trim().ToLower()) {
        '^(u|user|users|사용자)$'   { return 'User' }
        '^(g|group|groups|그룹)$'   { return 'Group' }
        '^(d|device|devices|디바이스|장치)$' { return 'Device' }
        default { return $null }
    }
}

function Resolve-IPOTarget {
    <#
      입력 대상 → 평가 컨텍스트 (소속 그룹 전체(중첩 포함), All users/All devices 적용 여부, 플랫폼)
        User   : UPN 또는 ObjectId → transitiveMemberOf
        Group  : 이름 또는 ObjectId → 자기 자신 + 상위(중첩) 그룹, 구성원 유형에 따라 All users/All devices
        Device : 이름 / Entra ObjectId / Entra deviceId / Intune managedDeviceId
                 → Entra 디바이스 그룹 + (옵션) 기본 사용자(Primary user) 의 사용자 그룹
    #>
    param([string]$Type, [string]$Value, [bool]$IncludePrimaryUser = $true)
    $ctx = [pscustomobject]@{
        InputType = $Type; Input = $Value; Resolved = $false; DisplayName = $Value; ObjectId = $null
        GroupIds = @(); GroupNames = @(); AllUsers = $false; AllDevices = $false; PlatformFamily = $null; Notes = @()
    }
    $g = [guid]::Empty
    $isGuid = [guid]::TryParse($Value, [ref]$g)
    try {
        switch ($Type) {
            'User' {
                $u = Invoke-Graph -Uri ('users/{0}?$select=id,displayName,userPrincipalName' -f [uri]::EscapeDataString($Value))
                $ctx.ObjectId = [string]$u.id
                $ctx.DisplayName = '{0} <{1}>' -f $u.displayName, $u.userPrincipalName
                $grp = @(Get-GraphAll -Uri ('users/{0}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName' -f $u.id))
                $ctx.GroupIds = @($grp | ForEach-Object { [string]$_.id }); $ctx.GroupNames = @($grp | ForEach-Object { [string]$_.displayName })
                $ctx.AllUsers = $true
                $ctx.Notes += '사용자 기준: 사용자 대상 할당 + 모든 사용자(All users) 할당을 평가. 디바이스 대상 할당은 실제 사용하는 디바이스에 따라 달라짐.'
            }
            'Group' {
                if ($isGuid) { $grpObj = Invoke-Graph -Uri ('groups/{0}?$select=id,displayName' -f $Value) }
                else {
                    $n = $Value -replace "'", "''"
                    $found = @(Get-GraphAll -Uri ('groups?$select=id,displayName&$filter=' + [uri]::EscapeDataString("displayName eq '$n'")))
                    if ($found.Count -eq 0) { throw "그룹을 찾을 수 없음: $Value" }
                    if ($found.Count -gt 1) { $ctx.Notes += "'$Value' 이름의 그룹이 여러 개 - 첫 번째 그룹 사용 ($($found[0].id))." }
                    $grpObj = $found[0]
                }
                $ctx.ObjectId = [string]$grpObj.id; $ctx.DisplayName = [string]$grpObj.displayName
                $par = @(Get-GraphAll -Uri ('groups/{0}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName' -f $grpObj.id))
                $ctx.GroupIds = @([string]$grpObj.id) + @($par | ForEach-Object { [string]$_.id })
                $ctx.GroupNames = @([string]$grpObj.displayName) + @($par | ForEach-Object { [string]$_.displayName })
                if ($par.Count -gt 0) { $ctx.Notes += "상속되는 상위(중첩) 그룹 수: $($par.Count)" }
                # 구성원 유형 확인 → All users / All devices 할당이 이 그룹 구성원에게도 적용되는지 판단
                $hasUser = @((Invoke-Graph -Uri ('groups/{0}/transitiveMembers/microsoft.graph.user?$top=1&$select=id' -f $grpObj.id)).value).Count -gt 0
                $hasDev  = @((Invoke-Graph -Uri ('groups/{0}/transitiveMembers/microsoft.graph.device?$top=1&$select=id' -f $grpObj.id)).value).Count -gt 0
                $ctx.AllUsers = $hasUser; $ctx.AllDevices = $hasDev
                $ctx.Notes += ('멤버 구성: 사용자={0}, 디바이스={1} (이에 따라 All users / All devices 할당 평가)' -f $hasUser, $hasDev)
            }
            'Device' {
                $dev = $null; $md = $null
                if ($isGuid) {
                    try { $dev = Invoke-Graph -Uri ('devices/{0}' -f $Value) } catch { }
                    if (-not $dev) { $r = @(Get-GraphAll -Uri ('devices?$filter=' + [uri]::EscapeDataString("deviceId eq '$Value'"))); if ($r.Count) { $dev = $r[0] } }
                    if (-not $dev) {
                        try { $md = Invoke-Graph -Uri ('deviceManagement/managedDevices/{0}' -f $Value) } catch { }
                        if ($md -and $md.azureADDeviceId) { $r = @(Get-GraphAll -Uri ('devices?$filter=' + [uri]::EscapeDataString("deviceId eq '$($md.azureADDeviceId)'"))); if ($r.Count) { $dev = $r[0] } }
                    }
                } else {
                    $n = $Value -replace "'", "''"
                    $r = @(Get-GraphAll -Uri ('devices?$filter=' + [uri]::EscapeDataString("displayName eq '$n'")))
                    if ($r.Count -gt 1) {
                        $ctx.Notes += "'$Value' 이름의 Entra 디바이스가 $($r.Count)개 - 가장 최근 활동한 디바이스 사용."
                        $r = @($r | Sort-Object { [string](Get-IPOIso $_.approximateLastSignInDateTime) } -Descending)
                    }
                    if ($r.Count) { $dev = $r[0] }
                    if (-not $dev) {
                        try { $mr = @(Get-GraphAll -Uri ('deviceManagement/managedDevices?$filter=' + [uri]::EscapeDataString("deviceName eq '$n'"))); if ($mr.Count) { $md = $mr[0] } } catch { }
                    }
                }
                if ($dev -and -not $md -and $dev.deviceId) {
                    try { $mr = @(Get-GraphAll -Uri ('deviceManagement/managedDevices?$filter=' + [uri]::EscapeDataString("azureADDeviceId eq '$($dev.deviceId)'"))); if ($mr.Count) { $md = $mr[0] } } catch { }
                }
                if (-not $dev -and -not $md) { throw "Entra ID / Intune 에서 디바이스를 찾을 수 없음: $Value" }
                $os = ''
                if ($dev) {
                    $ctx.ObjectId = [string]$dev.id; $ctx.DisplayName = [string]$dev.displayName; $os = [string]$dev.operatingSystem
                    $grp = @(Get-GraphAll -Uri ('devices/{0}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName' -f $dev.id))
                    $ctx.GroupIds = @($grp | ForEach-Object { [string]$_.id }); $ctx.GroupNames = @($grp | ForEach-Object { [string]$_.displayName })
                } else {
                    $ctx.ObjectId = [string]$md.id; $ctx.DisplayName = [string]$md.deviceName
                    $ctx.Notes += 'Entra 디바이스 객체 없음 - 디바이스 그룹 할당은 평가할 수 없고 All devices 할당만 평가.'
                }
                if ($md) { if (-not $os) { $os = [string]$md.operatingSystem }; $ctx.Notes += "Intune 관리 디바이스: $($md.deviceName) (소유 유형: $($md.managedDeviceOwnerType))" }
                else { $ctx.Notes += 'Intune 미등록 (Entra 객체만 존재) - Entra 그룹 멤버십 기준으로 평가.' }
                $ctx.AllDevices = $true
                $ctx.PlatformFamily = Get-IPOPlatformFamily $os ''
                if ($ctx.PlatformFamily -eq 'Other') { $ctx.PlatformFamily = $null }
                # Primary user 의 사용자 대상 정책도 이 디바이스에 적용됨 (사용자 로그인 시)
                if ($IncludePrimaryUser -and $md -and $md.userId) {
                    try {
                        $ug = @(Get-GraphAll -Uri ('users/{0}/transitiveMemberOf/microsoft.graph.group?$select=id,displayName' -f $md.userId))
                        $ctx.GroupIds += @($ug | ForEach-Object { [string]$_.id }); $ctx.GroupNames += @($ug | ForEach-Object { '(user) ' + [string]$_.displayName })
                        $ctx.AllUsers = $true
                        $ctx.Notes += "기본 사용자(Primary user) 포함: $($md.userPrincipalName)"
                    } catch { $ctx.Notes += '기본 사용자의 그룹을 읽을 수 없음.' }
                }
            }
            default { throw "알 수 없는 대상 유형: $Type" }
        }
        $ctx.Resolved = $true
    } catch { $ctx.Notes += ('대상 확인 실패: ' + $_.Exception.Message) }
    return $ctx
}

function Test-IPOPolicyApplies {
    <#
      정책이 대상 컨텍스트에 적용되는지 판정
        Applies / AppliesWithFilter / Excluded / PlatformMismatch / NotTargeted
      (Intune 규칙: 같은 대상이 Include 와 Exclude 에 동시에 해당하면 Exclude 우선)
    #>
    param($Policy, $Ctx)
    $set = @{}; foreach ($gid in @($Ctx.GroupIds)) { if ($gid) { $set[[string]$gid] = $true } }
    $via = @(); $excludedBy = @(); $filters = @()
    foreach ($a in @($Policy.Assignments)) {
        if (-not $a) { continue }
        $hit = $false
        switch ($a.Kind) {
            'IncludeGroup' { if ($a.GroupId -and $set.ContainsKey([string]$a.GroupId)) { $hit = $true; $via += ('그룹: ' + (Get-IPOGroupLabel $a)) } }
            'AllUsers'     { if ($Ctx.AllUsers)   { $hit = $true; $via += '모든 사용자(All users)' } }
            'AllDevices'   { if ($Ctx.AllDevices) { $hit = $true; $via += '모든 디바이스(All devices)' } }
            'ExcludeGroup' { if ($a.GroupId -and $set.ContainsKey([string]$a.GroupId)) { $excludedBy += (Get-IPOGroupLabel $a) } }
        }
        if ($hit -and $a.FilterId) { $filters += ('{0} 필터 "{1}"' -f $a.FilterType, $a.FilterName) }
    }
    $state = 'Applies'
    if ($via.Count -eq 0) { $state = 'NotTargeted' }
    elseif ($excludedBy.Count -gt 0) { $state = 'Excluded' }
    if ($state -eq 'Applies' -and $Ctx.PlatformFamily -and $Policy.PlatformFamily -ne 'Other' -and $Policy.PlatformFamily -ne $Ctx.PlatformFamily) { $state = 'PlatformMismatch' }
    if ($state -eq 'Applies' -and $filters.Count -gt 0) { $state = 'AppliesWithFilter' }
    [pscustomobject]@{ State = $state; Via = ($via -join '; '); ExcludedBy = ($excludedBy -join '; '); Filters = ($filters -join '; ') }
}

function Test-IPOScopeCovers {
    <#
      Broad 정책의 할당 범위가 Narrow 정책 범위를 "완전히 포함" 하는지 (보수적 판정)
        - Broad 에 필터가 있으면 포함으로 보지 않음
        - Narrow 의 Include 그룹 = Broad Include 그룹 이거나, 그 그룹의 상위(중첩) 그룹이 Broad Include 에 있거나,
          Broad 가 All users/All devices 이면 포함
        - Broad 의 Exclude 는 Narrow 의 Exclude 에도 있어야 함
    #>
    param($Broad, $Narrow, $Inventory)
    $bA = @(@($Broad.Assignments) | Where-Object { $_ }); $nA = @(@($Narrow.Assignments) | Where-Object { $_ })
    if ($bA.Count -eq 0 -or $nA.Count -eq 0) { return $false }
    if (@($bA | Where-Object { $_.FilterId }).Count -gt 0) { return $false }
    $bAllU = @($bA | Where-Object { $_.Kind -eq 'AllUsers' }).Count -gt 0
    $bAllD = @($bA | Where-Object { $_.Kind -eq 'AllDevices' }).Count -gt 0
    $bInc  = @($bA | Where-Object { $_.Kind -eq 'IncludeGroup' } | ForEach-Object { [string]$_.GroupId })
    $bExc  = @($bA | Where-Object { $_.Kind -eq 'ExcludeGroup' } | ForEach-Object { [string]$_.GroupId })
    $nExc  = @($nA | Where-Object { $_.Kind -eq 'ExcludeGroup' } | ForEach-Object { [string]$_.GroupId })
    foreach ($x in $bExc) { if ($nExc -notcontains $x) { return $false } }
    foreach ($a in $nA) {
        switch ($a.Kind) {
            'AllUsers'     { if (-not $bAllU) { return $false } }
            'AllDevices'   { if (-not $bAllD) { return $false } }
            'IncludeGroup' {
                $ok = ($bInc -contains [string]$a.GroupId) -or $bAllU -or $bAllD
                if (-not $ok) {
                    foreach ($pg in @(Get-IPOGroupParents -Inventory $Inventory -GroupId ([string]$a.GroupId))) { if ($bInc -contains [string]$pg) { $ok = $true; break } }
                }
                if (-not $ok) { return $false }
            }
        }
    }
    return $true
}
#endregion

#region ===== 8. Optimization blueprint (A + B 종합) ===========================
function New-IPOBlueprint {
    <#
      최적화 설계 알고리즘
        STEP 1  Hygiene   : 미할당 / 빈 정책 / 삭제된 그룹 할당 / 레거시 유형
        STEP 2  Retire    : 다른 정책의 부분집합(Subset)이면서 범위도 포함되는 정책 → 폐기
        STEP 3  Resolve   : 충돌 설정 → 권장값 + (B 보고서에서 실제 대상에 발생한 충돌은 P1-Critical)
        STEP 4  Consolidate : 같은 유형/플랫폼/템플릿/할당범위 정책 → 1개로 통합
        STEP 5  Hoist     : 상위 범위(예: AllStaff, All devices) 정책에 같은 값이 있으면 하위 범위 정책에서 제거
        STEP 6  Export    : Settings Catalog 제안 정책은 Graph POST 가능한 JSON 으로 출력
    #>
    param($Inventory, $TargetData)
    $pols = @(@($Inventory.Policies) | Where-Object { $_ })
    $ov = Get-IPOOverlap -Policies $pols
    $recs = [System.Collections.Generic.List[object]]::new()
    function Add-Rec { param($Priority, $Category, $Policies, $Finding, $Action, $UiPath)
        $recs.Add([pscustomobject]@{ Priority = $Priority; Category = $Category; Policies = $Policies; Finding = $Finding; Action = $Action; UiPath = $UiPath }) }
    $byId = @{}; foreach ($p in $pols) { $byId[$p.PolicyId] = $p }
    $retire = @{}

    # 대상(B) 보고서에서 실제 발생한 충돌 Key
    $effConf = @{}
    if ($TargetData) {
        foreach ($t in @($TargetData.Targets)) { foreach ($k in @($t.ConflictKeys)) { if ($k) { if (-not $effConf.ContainsKey($k)) { $effConf[$k] = @() }; $effConf[$k] += [string]$t.Target } } }
    }

    # STEP 1. Hygiene
    foreach ($p in $pols) {
        if (@($p.Assignments).Count -eq 0) {
            Add-Rec 'P2-High' '폐기: 미할당' $p.PolicyName '할당이 없는 정책 (적용 효과는 없으나 검토·관리 부담 증가).' 'JSON 백업 → 담당자 확인 후 삭제.' $p.UiPath
            $retire[$p.PolicyId] = 'Unassigned'
        }
        elseif ($p.SettingCount -eq 0) {
            Add-Rec 'P3-Medium' '폐기: 빈 정책' $p.PolicyName '구성된 설정이 없는 정책.' '할당 해제 후 삭제.' $p.UiPath
            $retire[$p.PolicyId] = 'Empty'
        }
        $orph = @(@($p.Assignments) | Where-Object { $_ -and $_.Orphaned })
        if ($orph.Count -gt 0) { Add-Rec 'P3-Medium' '정리: 고아(Orphan) 할당' $p.PolicyName ("삭제되었거나 확인할 수 없는 그룹 {0}개에 할당됨." -f $orph.Count) '고아 할당 제거.' $p.UiPath }
        $hasU = @(@($p.Assignments) | Where-Object { $_ -and $_.Kind -eq 'AllUsers' }).Count -gt 0
        $hasD = @(@($p.Assignments) | Where-Object { $_ -and $_.Kind -eq 'AllDevices' }).Count -gt 0
        if ($hasU -and $hasD) { Add-Rec 'P4-Low' '정리: 이중 대상 지정' $p.PolicyName 'All users 와 All devices 에 동시에 할당됨.' '대상 지정 방식을 하나로 통일 (디바이스 설정은 디바이스 대상 지정 권장).' $p.UiPath }
        if ($p.PolicyType -in @('AdminTemplate', 'EndpointSecurity(Legacy)', 'SecurityBaseline(Legacy)') -or ($p.PolicyType -eq 'DeviceConfiguration' -and $p.OdataType -match 'windows10GeneralConfiguration|windows10EndpointProtectionConfiguration|windows10CustomConfiguration')) {
            Add-Rec 'P4-Low' '현대화: 레거시 유형' $p.PolicyName ("레거시 프로필 유형 ({0} / {1})." -f $p.PolicyType, $p.OdataType) '통합 시 Settings Catalog 로 재구성 (단일 엔진 → 설정별 보고, 중복 관리 용이).' $p.UiPath
        }
    }

    # STEP 2. Retire (Subset + scope covered)
    foreach ($pr in @($ov.Pairs)) {
        $cand = $null; $keep = $null
        if ($pr.Relationship -like 'IDENTICAL*') {
            $a = $byId[$pr.AId]; $b = $byId[$pr.BId]
            if ([string]$a.LastModified -le [string]$b.LastModified) { $cand = $a; $keep = $b } else { $cand = $b; $keep = $a }
        }
        elseif ($pr.Relationship -like 'A is subset*') { $cand = $byId[$pr.AId]; $keep = $byId[$pr.BId] }
        elseif ($pr.Relationship -like 'B is subset*') { $cand = $byId[$pr.BId]; $keep = $byId[$pr.AId] }
        if (-not $cand -or $retire.ContainsKey($cand.PolicyId) -or $retire.ContainsKey($keep.PolicyId)) { continue }
        if (Test-IPOScopeCovers -Broad $keep -Narrow $cand -Inventory $Inventory) {
            $retire[$cand.PolicyId] = "'$($keep.PolicyName)' 정책에 포함됨"
            Add-Rec 'P2-High' '폐기: 완전 중복' $cand.PolicyName ("설정 {0}개 전부가 '{1}' 에 같은 값으로 존재하며, 그 정책의 할당 범위가 이 정책의 범위를 포함함." -f $pr.Shared, $keep.PolicyName) "할당 해제 → 1~2주 모니터링 → 삭제. '$($keep.PolicyName)' 는 유지." $cand.UiPath
        } else {
            Add-Rec 'P3-Medium' '축소: 중복 설정' $cand.PolicyName ("모든 설정이 '{0}' 와 중복되지만 할당 범위가 다름 ({1} vs {2})." -f $keep.PolicyName, $cand.Scope, $keep.Scope) '범위 정렬(유지할 정책에 그룹 추가) 후 폐기, 또는 범위 차이가 의도된 경우에만 유지.' $cand.UiPath
        }
    }

    # STEP 3. Conflicts
    $conflicts = foreach ($r in @($ov.Rows | Where-Object { $_.Status -eq 'Conflict' })) {
        $eff = @(); if ($effConf.ContainsKey($r.Key)) { $eff = @($effConf[$r.Key] | Sort-Object -Unique) }
        $prio = 'P2-High'; if ($eff.Count -gt 0) { $prio = 'P1-Critical' }
        $note = '구성 충돌: 디바이스에 "Conflict" 로 보고되며 어느 값도 보장되지 않음.'
        if ($r.PolicyType -match 'Compliance') { $note = 'Compliance: 할당된 모든 정책이 평가되므로 가장 엄격한 값이 실효 - 하나의 정책에 명시적으로 정의.' }
        Add-Rec $prio '해소: 충돌' ($r.Policies -replace "`n", ' / ') ("설정 '{0}' 의 값이 정책마다 다름: {1}" -f $r.Setting, ($r.Values -replace "`n", ' | ')) ("하나의 정책에서 [{0}] 로 표준화 (규칙: 최다 사용 값, 동률 시 최신 정책) 하고, 다른 정책에서는 제거하거나 Exclude 로 범위 분리. {1}" -f $r.RecommendedValue, $note) 'Intune admin center > Devices > All devices > (device) > Device configuration (상태 = Conflict)'
        [pscustomobject]@{ Priority = $prio; Setting = $r.Setting; Values = $r.Values; Recommended = $r.RecommendedValue; ObservedOnTargets = ($eff -join ', '); PolicyType = $r.PolicyType; Key = $r.Key }
    }

    # STEP 3b. 높은 중첩률 (부분집합 아님)
    foreach ($pr in @($ov.Pairs | Where-Object { $_.OverlapPct -ge 50 -and $_.Relationship -in @('Partial duplicate', 'Overlap with CONFLICT') })) {
        Add-Rec 'P3-Medium' '통합: 높은 중첩률' ('{0} / {1}' -f $pr.PolicyA, $pr.PolicyB) ("중첩률 {0}% (공통 {1}개, 충돌 {2}개)." -f $pr.OverlapPct, $pr.Shared, $pr.Conflicting) '공통 설정을 하나의 정책으로 이동 (제안 정책 설계 참조).' 'Intune admin center > Devices > Manage devices > Configuration'
    }

    # STEP 4. Consolidate - 클러스터링 (유형|플랫폼|템플릿/기술|할당서명)
    $clusters = [ordered]@{}
    foreach ($p in $pols) {
        if ($retire.ContainsKey($p.PolicyId)) { continue }
        $tmpl = [string]$p.TemplateId
        if (-not $tmpl) { $tmpl = '{0}/{1}' -f $p.OdataType, $p.Technologies }
        $ck = '{0}|{1}|{2}|{3}' -f $p.PolicyType, $p.PlatformFamily, $tmpl, $p.Scope
        if (-not $clusters.Contains($ck)) { $clusters[$ck] = [System.Collections.Generic.List[object]]::new() }
        $clusters[$ck].Add($p)
    }

    $proposed = [System.Collections.Generic.List[object]]::new()
    $usedNames = @{}
    foreach ($ck in @($clusters.Keys)) {
        $members = @($clusters[$ck])
        $first = $members[0]
        # 설정 병합
        $entries = @{}
        foreach ($m in $members) {
            $mp = $ov.Maps[$m.PolicyId]
            foreach ($k in @($mp.KV.Keys)) {
                if (-not $entries.ContainsKey($k)) { $entries[$k] = [System.Collections.Generic.List[object]]::new() }
                $entries[$k].Add([pscustomobject]@{ Value = $mp.KV[$k]; Display = $mp.Disp[$k]; Name = $mp.Names[$k]; PolicyName = $m.PolicyName; LastModified = $m.LastModified })
            }
        }
        $settings = [System.Collections.Generic.List[object]]::new()
        $resolved = 0
        foreach ($k in @($entries.Keys | Sort-Object)) {
            $grp = @($entries[$k] | Group-Object Value)
            $note = ''
            if ($grp.Count -gt 1) { $resolved++; $note = '통합 대상 내 충돌 → 권장값 선택됨, 담당자 결정 필요' }
            elseif (@($entries[$k]).Count -gt 1) { $note = '중복 병합' }
            $rec = Get-IPORecommendedValue $grp
            $settings.Add([pscustomobject]@{ Setting = $entries[$k][0].Name; Value = $rec.Display; RawValue = $rec.Value; Sources = ((@($entries[$k]) | ForEach-Object { $_.PolicyName } | Sort-Object -Unique) -join ', '); Note = $note; Key = $k })
        }
        # 이름 규칙: IPO-Proposed-<Platform>-<Type>-<Scope>
        $scopeLabel = (($first.Scope -replace '\+G:', '' -replace '-G:', 'excl-' -replace '\+', '' -replace ' ; ', '+') -replace '\[.*?\]', '')
        if ($scopeLabel.Length -gt 40) { $scopeLabel = $scopeLabel.Substring(0, 40) }
        $base = ConvertTo-IPOSafeName ('{0}{1}-{2}-{3}' -f $script:IPO.ProposedPrefix, ($first.PlatformFamily -replace '/', ''), (Get-IPOTypeShort $first.PolicyType), $scopeLabel)
        $name = $base; $n = 2
        while ($usedNames.ContainsKey($name)) { $name = '{0}-{1:D2}' -f $base, $n; $n++ }
        $usedNames[$name] = $true
        # v1.3: PS 5.1 컴파일러 버그 회피 - continue 가 있는 루프 안의 해시테이블 리터럴에서 $(if ...) 하위식을 쓰면
        #       "인수 형식이 일치하지 않습니다 (Argument types do not match)" 오류 발생 → 값을 미리 계산
        $tmplLabel = [string]$first.OdataType; if ($first.TemplateName) { $tmplLabel = [string]$first.TemplateName }
        $action = '유지 (표준 이름으로 변경)'
        if ($members.Count -gt 1) { $action = '병합 {0} → 1' -f $members.Count }
        $proposed.Add([pscustomobject]@{
            ProposedName = $name; PolicyType = $first.PolicyType; Platform = $first.PlatformFamily; Template = $tmplLabel
            Scope = $first.Scope; Action = $action; SourcePolicies = ((@($members) | ForEach-Object { $_.PolicyName }) -join ', ')
            SourceIds = @($members | ForEach-Object { $_.PolicyId }); SettingsBefore = (@($members) | Measure-Object -Property SettingCount -Sum).Sum
            Settings = $settings; ConflictsResolved = $resolved; Hoisted = 0; HoistNotes = @()
            RepPolicy = $first; ClusterKey = $ck; JsonPath = $null; Deployable = $false
        })
    }

    # STEP 5. Hoist - 상위 범위가 같은 값을 가지면 하위 범위에서 제거
    foreach ($x in @($proposed)) {
        foreach ($y in @($proposed)) {
            if ($x -eq $y) { continue }
            if ($x.PolicyType -ne $y.PolicyType -or $x.Platform -ne $y.Platform -or $x.Template -ne $y.Template) { continue }
            $yCoversX = Test-IPOScopeCovers -Broad $y.RepPolicy -Narrow $x.RepPolicy -Inventory $Inventory
            $xCoversY = Test-IPOScopeCovers -Broad $x.RepPolicy -Narrow $y.RepPolicy -Inventory $Inventory
            if (-not $yCoversX -or $xCoversY) { continue }
            $yMap = @{}; foreach ($s in $y.Settings) { $yMap[$s.Key] = $s.RawValue }
            foreach ($s in @($x.Settings)) {
                if ($yMap.ContainsKey($s.Key)) {
                    if ($yMap[$s.Key] -eq $s.RawValue) {
                        [void]$x.Settings.Remove($s); $x.Hoisted = [int]$x.Hoisted + 1   # v1.5: 속성++ 회피 (PS 5.1)
                        $x.HoistNotes = @(@($x.HoistNotes) + @("'{0}' 는 {1} 에서 상속" -f $s.Setting, $y.ProposedName))
                    } else {
                        $s.Note = ('상위 범위 정책 {0} 와 범위 충돌 (값 {1}) → 결정 필요: 한 값만 유지하거나 상위 정책에서 이 범위를 Exclude' -f $y.ProposedName, ($y.Settings | Where-Object { $_.Key -eq $s.Key } | Select-Object -First 1).Value)
                    }
                }
            }
        }
    }
    foreach ($x in @($proposed)) {
        if ($x.Hoisted -gt 0) {
            Add-Rec 'P3-Medium' '상속: 상위 정책과 중복' $x.SourcePolicies ("설정 {0}개가 이미 상위 범위 정책에서 같은 값으로 적용됨." -f $x.Hoisted) ('하위 범위 정책에서 제거: ' + ($x.HoistNotes -join '; ')) $x.RepPolicy.UiPath
        }
    }
    $final = @($proposed | Where-Object { $_.Settings.Count -gt 0 })
    $absorbed = @($proposed | Where-Object { $_.Settings.Count -eq 0 })
    foreach ($x in $absorbed) {
        Add-Rec 'P2-High' '폐기: 상속으로 흡수' $x.SourcePolicies '모든 설정이 상위 범위 정책에서 같은 값으로 상속됨.' '할당 해제 → 모니터링 → 삭제.' $x.RepPolicy.UiPath
    }

    # STEP 6. Settings Catalog 제안 정책 JSON 생성 (Graph POST body)
    $bpDir = Join-Path $script:Paths.Proposed ('blueprint_' + (Get-IPOStamp))
    [void](New-Item -ItemType Directory -Path $bpDir -Force)
    foreach ($x in $final) {
        if ($x.PolicyType -notin @('SettingsCatalog', 'EndpointSecurity', 'SecurityBaseline')) { continue }
        $keep = @($x.Settings | ForEach-Object { $_.Key })
        $winnerVal = @{}; foreach ($s in $x.Settings) { $winnerVal[$s.Key] = $s.RawValue }
        $tl = [ordered]@{}
        foreach ($srcId in @($x.SourceIds)) {
            $src = $byId[$srcId]
            foreach ($t in @($src.TopLevel)) {
                if (-not $t) { continue }
                if (-not $tl.Contains($t.DefId)) { $tl[$t.DefId] = [System.Collections.Generic.List[object]]::new() }
                $tl[$t.DefId].Add([pscustomobject]@{ Json = $t.Json; Policy = $src.PolicyName; LastModified = $src.LastModified })
            }
        }
        $instances = [System.Collections.Generic.List[object]]::new()
        foreach ($def in @($tl.Keys)) {
            # 남아 있는(Hoist 되지 않은) Key 가 이 최상위 설정(또는 자식)에 하나라도 있으면 포함
            $related = @($keep | Where-Object { $_ -eq $def -or $_.StartsWith($def + '_') })
            if ($related.Count -eq 0) { continue }
            $cands = @($tl[$def])
            # 권장값과 일치하는 인스턴스 우선, 없으면 최다/최신
            $pick = $null
            if ($winnerVal.ContainsKey($def)) {
                foreach ($c in ($cands | Sort-Object LastModified -Descending)) {
                    $vals = @(Expand-IPOSettingInstance -Instance ($c.Json | ConvertFrom-Json) | Where-Object { $_.Key -eq $def } | ForEach-Object { $_.Value })
                    if (($vals -join ';') -eq $winnerVal[$def]) { $pick = $c; break }
                }
            }
            if (-not $pick) { $pick = @($cands | Group-Object Json | Sort-Object Count -Descending | Select-Object -First 1)[0].Group | Sort-Object LastModified -Descending | Select-Object -First 1 }
            $instances.Add(@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = ($pick.Json | ConvertFrom-Json) })
        }
        if ($instances.Count -eq 0) { continue }
        $rp = $x.RepPolicy
        $body = [ordered]@{
            name            = $x.ProposedName
            description     = ('Intune Policy Optimizer 생성 ({0}). 원본 정책: {1}. 제안 할당 범위: {2}' -f (Get-Date -Format 'yyyy-MM-dd'), $x.SourcePolicies, $x.Scope)
            platforms       = $rp.Platform
            technologies    = $rp.Technologies
            roleScopeTagIds = @('0')
            settings        = $instances.ToArray()
        }
        if ($rp.TemplateId) { $body.templateReference = @{ templateId = $rp.TemplateId } }
        $jp = Join-Path $bpDir ($x.ProposedName + '.json')
        $body | ConvertTo-Json -Depth 60 | Set-Content -Path $jp -Encoding UTF8
        $x.JsonPath = $jp
        $x.Deployable = ($x.PolicyType -eq 'SettingsCatalog')
    }

    $before = $pols.Count
    $after = $final.Count
    $instBefore = ($pols | Measure-Object -Property SettingCount -Sum).Sum
    $instAfter = 0; foreach ($x in $final) { $instAfter += $x.Settings.Count }
    $stats = [pscustomobject]@{
        PoliciesBefore = $before; PoliciesAfter = $after
        PolicyReductionPct = [math]::Round(100.0 * ($before - $after) / [math]::Max(1, $before), 1)
        SettingInstancesBefore = $instBefore; SettingInstancesAfter = $instAfter
        InstanceReductionPct = [math]::Round(100.0 * ($instBefore - $instAfter) / [math]::Max(1, $instBefore), 1)
        RetireCandidates = $retire.Count + $absorbed.Count; ConflictsToDecide = @($conflicts).Count
        CriticalConflicts = @(@($conflicts) | Where-Object { $_.Priority -eq 'P1-Critical' }).Count
        Recommendations = $recs.Count
    }
    [pscustomobject]@{
        GeneratedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Stats = $stats; Folder = $bpDir
        Recommendations = @($recs.ToArray() | Sort-Object Priority, Category)
        Conflicts = @(@($conflicts) | Sort-Object Priority)
        Proposed = $final; Absorbed = $absorbed
        Retire = @(foreach ($k in $retire.Keys) { [pscustomobject]@{ Policy = $byId[$k].PolicyName; Type = $byId[$k].PolicyType; Reason = $retire[$k]; Assignments = (Format-IPOAssignments $byId[$k]); UiPath = $byId[$k].UiPath } })
        Overlap = $ov
    }
}
#endregion

#region ===== 9. HTML rendering ===============================================
function ConvertTo-IPOHtmlText { param([string]$Text) return ([System.Net.WebUtility]::HtmlEncode($Text) -replace "`r?`n", '<br>') }

function ConvertTo-IPOHtmlTable {
    <# 필터 입력창 + 클릭 정렬 + Status/Priority 배지 지원 테이블 #>
    param([object[]]$Rows, [string[]]$Columns, [string]$Id)
    $Rows = @(@($Rows) | Where-Object { $_ })
    if ($Rows.Count -eq 0) { return '<p class="muted">해당 항목 없음</p>' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(('<input class="flt" placeholder="검색 (필터)..." onkeyup="fltTable(this,''{0}'')"><div class="tw"><table id="{0}"><thead><tr>' -f $Id))
    for ($c = 0; $c -lt $Columns.Count; $c++) { [void]$sb.Append(('<th onclick="sortTable(''{0}'',{1})">{2}</th>' -f $Id, $c, (ConvertTo-IPOHtmlText (Get-IPOKoCol $Columns[$c])))) }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($col in $Columns) {
            $v = [string]$r.$col
            $cell = ConvertTo-IPOHtmlText (Get-IPOKoVal $col $v)   # 화면 표시는 한글, 배지 색상 판정은 원본(영문) 값
            if ($col -in @('Status', 'Priority', 'State', 'Relationship', 'Action')) {
                $cls = 'b-neutral'
                if ($v -match 'Conflict|CONFLICT|P1|Critical') { $cls = 'b-red' }
                elseif ($v -match 'Duplicate|subset|IDENTICAL|P2|Excluded|병합') { $cls = 'b-amber' }
                elseif ($v -match 'Applies|유지|P3') { $cls = 'b-green' }
                elseif ($v -match 'P4|Mismatch') { $cls = 'b-blue' }
                $cell = '<span class="badge {0}">{1}</span>' -f $cls, $cell
            }
            [void]$sb.Append('<td>' + $cell + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}

function New-IPOKpi { param([string]$Label, $Value, [string]$Class = '') return ('<div class="kpi {0}"><div class="v">{1}</div><div class="l">{2}</div></div>' -f $Class, (ConvertTo-IPOHtmlText ([string]$Value)), (ConvertTo-IPOHtmlText $Label)) }

function New-IPOSection { param([string]$Title, [string]$Html, [string]$Note) $n = ''; if ($Note) { $n = '<p class="note">' + $Note + '</p>' }; return ('<section><h2>{0}</h2>{1}{2}</section>' -f (ConvertTo-IPOHtmlText $Title), $n, $Html) }

function Get-IPOHtmlPage {
    param([string]$Title, [string]$Subtitle, [string]$Body)
    $t = ConvertTo-IPOHtmlText $Title; $s = ConvertTo-IPOHtmlText $Subtitle
    $foot = ConvertTo-IPOHtmlText ('{0} v{1} | 생성 시각 {2} | 테넌트 {3} | 계정 {4} | PowerShell {5}' -f $script:IPO.Name, $script:IPO.Version, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $script:State.TenantId, $script:State.Account, $PSVersionTable.PSVersion)
@"
<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$t</title>
<style>
 body{font-family:'Segoe UI','Malgun Gothic',Arial,sans-serif;margin:0;background:#f4f6f9;color:#1f2937;font-size:13px}
 header{background:linear-gradient(90deg,#0f2b5b,#0078d4);color:#fff;padding:22px 32px}
 header h1{margin:0;font-size:22px} header .sub{opacity:.85;margin-top:6px}
 main{padding:18px 32px} section{background:#fff;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:16px 20px;margin-bottom:18px}
 h2{font-size:16px;margin:0 0 10px;color:#0f2b5b;border-left:4px solid #0078d4;padding-left:8px} h3{font-size:14px;color:#0f2b5b}
 .kpis{display:flex;flex-wrap:wrap;gap:12px}.kpi{flex:1 1 150px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;padding:12px}
 .kpi .v{font-size:24px;font-weight:700;color:#0f2b5b}.kpi .l{color:#6b7280;margin-top:4px}
 .kpi.red .v{color:#c62828}.kpi.amber .v{color:#b26a00}.kpi.green .v{color:#2e7d32}
 .tw{overflow-x:auto} table{border-collapse:collapse;width:100%;margin-top:6px} th{background:#eef2f7;text-align:left;padding:7px;cursor:pointer;position:sticky;top:0;white-space:nowrap}
 td{border-top:1px solid #edf0f3;padding:6px 7px;vertical-align:top} tr:hover td{background:#f9fbff}
 .badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
 .b-red{background:#fde2e1;color:#b71c1c}.b-amber{background:#fff1d6;color:#8a5300}.b-green{background:#e3f4e5;color:#1b5e20}.b-blue{background:#e3effd;color:#0d47a1}.b-neutral{background:#eceff1;color:#37474f}
 .flt{width:320px;padding:6px 8px;border:1px solid #cfd8e3;border-radius:6px;margin:4px 0}
 .note{color:#4b5563;background:#f8fafc;border-left:3px solid #94a3b8;padding:6px 10px} .muted{color:#9ca3af}
 details{margin:6px 0;border:1px solid #e5e7eb;border-radius:6px;padding:6px 10px} summary{cursor:pointer;font-weight:600;color:#0f2b5b}
 code{background:#eef2f7;padding:1px 4px;border-radius:4px} ol li,ul li{margin:3px 0}
 footer{color:#6b7280;padding:10px 32px 30px;font-size:11px}
</style>
<script>
function fltTable(inp,id){var f=inp.value.toLowerCase();var rows=document.getElementById(id).tBodies[0].rows;for(var i=0;i<rows.length;i++){rows[i].style.display=rows[i].innerText.toLowerCase().indexOf(f)>-1?'':'none';}}
function sortTable(id,col){var t=document.getElementById(id);var b=t.tBodies[0];var r=Array.prototype.slice.call(b.rows);var asc=t.getAttribute('data-sort')!=(col+'a');r.sort(function(x,y){var a=x.cells[col].innerText,c=y.cells[col].innerText;var na=parseFloat(a),nc=parseFloat(c);if(!isNaN(na)&&!isNaN(nc)){return asc?na-nc:nc-na;}return asc?a.localeCompare(c):c.localeCompare(a);});for(var i=0;i<r.length;i++){b.appendChild(r[i]);}t.setAttribute('data-sort',asc?(col+'a'):(col+'d'));}
</script></head>
<body><header><h1>$t</h1><div class="sub">$s</div></header><main>
$Body
</main><footer>$foot</footer></body></html>
"@
}

function Get-IPOMethodHtml {
    return @'
<ul>
<li><b>Duplicate</b> = 같은 설정(Key)이 2개 이상 정책에 <b>같은 값</b>으로 존재 → 관리 부담·변경 누락 위험 (통합 대상)</li>
<li><b>Conflict</b> = 같은 설정이 <b>다른 값</b>으로 존재 → 동시에 적용되는 디바이스/사용자에서 Intune 이 "Conflict" 보고, 어느 값도 보장되지 않음 (Compliance 는 모든 정책 평가 → 가장 엄격한 값이 실효)</li>
<li>Settings Catalog 는 자식(child) 설정까지 개별 Key 로 펼쳐 비교 / Template·Compliance 는 속성 단위, OMA-URI 는 URI 단위, ADMX 는 정의 ID + 표시값 단위로 비교</li>
<li>Template 정책의 <code>false</code>, <code>notConfigured</code>, 빈 값은 "미구성"으로 간주 (스크립트 <code>-IncludeFalseBooleans</code> 로 변경 가능)</li>
<li>서로 다른 엔진(예: Template vs Settings Catalog)의 동일 의미 설정은 Key 체계가 달라 자동 매칭하지 않음 → 레거시 유형은 "Modernize" 권고로 별도 표시</li>
<li>대상 분석은 Entra ID 그룹 <b>중첩(transitive)</b> 멤버십, Include/Exclude, All users/All devices, 플랫폼, Assignment Filter 존재 여부를 반영 (Filter 규칙 자체의 평가는 디바이스 속성 기반이므로 "AppliesWithFilter" 로 표시)</li>
</ul>
'@
}

function Get-IPOUiVerifyHtml {
    return @'
<ul>
<li>정책 목록 / 할당 확인: <b>Intune admin center &gt; Devices &gt; Manage devices &gt; Configuration &gt; Policies</b> (정책 선택 &gt; Properties &gt; Assignments)</li>
<li>Compliance 정책: <b>Intune admin center &gt; Devices &gt; Manage devices &gt; Compliance</b></li>
<li>Endpoint security / Baseline: <b>Intune admin center &gt; Endpoint security</b></li>
<li>디바이스 별 실제 충돌 확인: <b>Intune admin center &gt; Devices &gt; All devices &gt; (디바이스) &gt; Device configuration</b> → 상태 <b>Conflict</b> 항목 선택 시 충돌 설정 표시</li>
<li>정책별 상태: 정책 선택 &gt; <b>Monitor</b> (Device and user check-in status / View report / Per-setting status)</li>
<li>사용자 / 그룹 / 디바이스: <b>Entra admin center &gt; Users</b>, <b>Groups &gt; All groups</b> (Members / Group memberships), <b>Devices &gt; All devices</b></li>
</ul>
'@
}
#endregion

#region ===== 10. Reports A / B / C ===========================================
function Invoke-IPOReportA {
    <# Report A: 전체 정책 대상 중복/충돌 설정 + 정책 쌍 중첩 + 관련 정책 목록 (HTML + CSV) #>
    param([switch]$NoOpen)
    $inv = Get-IPOInventory
    $pols = @(@($inv.Policies) | Where-Object { $_ })
    Write-IPOLog "보고서 A - 정책 $($pols.Count)개 분석 중..." STEP
    $ov = Get-IPOOverlap -Policies $pols
    $st = $ov.Stats
    $stamp = Get-IPOStamp
    $file = Join-Path $script:Paths.Reports "A_Global_Duplicates_$stamp.html"

    $kpi = '<div class="kpis">' + (New-IPOKpi '분석 정책 수' $st.Policies) + (New-IPOKpi '설정 인스턴스' $st.SettingInstances) +
           (New-IPOKpi '고유 설정' $st.UniqueSettings) + (New-IPOKpi '중복 설정' $st.DuplicateKeys 'amber') +
           (New-IPOKpi '충돌 설정' $st.ConflictKeys 'red') + (New-IPOKpi '관련 정책' $st.PoliciesInvolved) +
           (New-IPOKpi '중복 인스턴스 (제거 가능)' $st.RedundantInstances 'amber') + '</div>'
    $typeRows = @($pols | Group-Object PolicyType | ForEach-Object { [pscustomobject]@{ PolicyType = $_.Name; Policies = $_.Count; SettingInstances = ($_.Group | Measure-Object -Property SettingCount -Sum).Sum } })

    $body = New-IPOSection '요약' ($kpi + (ConvertTo-IPOHtmlTable -Rows $typeRows -Columns @('PolicyType', 'Policies', 'SettingInstances') -Id 'tType')) ("인벤토리: {0} ({1})" -f $inv.CollectedAt, $inv.Scope)
    $body += New-IPOSection '1. 중복 / 충돌 설정 (설정별)' (ConvertTo-IPOHtmlTable -Rows $ov.Rows -Columns @('Status', 'Setting', 'PolicyCount', 'Platform', 'PolicyType', 'Values', 'Policies', 'RecommendedValue') -Id 'tRows') '값 열: [값] &lt;= 해당 값을 가진 정책. 정책 열: 정책명 (할당 범위).'
    $body += New-IPOSection '2. 중복 설정을 포함한 정책 (정책별)' (ConvertTo-IPOHtmlTable -Rows $ov.PolicySummary -Columns @('Policy', 'Type', 'Platform', 'Settings', 'DuplicateSettings', 'ConflictSettings', 'OverlapPct', 'Assignments', 'LastModified', 'UiPath') -Id 'tPol') '중첩률(%) = 이 정책 설정 중 다른 정책에도 존재하는 비율'
    $body += New-IPOSection '3. 정책 쌍 중첩 / 포함 관계' (ConvertTo-IPOHtmlTable -Rows $ov.Pairs -Columns @('Relationship', 'PolicyA', 'PolicyB', 'SettingsA', 'SettingsB', 'Shared', 'SameValue', 'Conflicting', 'OverlapPct') -Id 'tPair') '부분집합 = 한 정책의 모든 설정이 다른 정책에 같은 값으로 존재 → 폐기 후보 (범위 포함 여부는 Report C 에서 판정)'
    $body += New-IPOSection '판정 기준' (Get-IPOMethodHtml)
    $body += New-IPOSection '결과 확인 UI 경로' (Get-IPOUiVerifyHtml)
    if (@($inv.Warnings).Count -gt 0) { $body += New-IPOSection '수집 경고' (ConvertTo-IPOHtmlTable -Rows @($inv.Warnings) -Columns @('Area', 'Item', 'Error') -Id 'tWarn') }

    Get-IPOHtmlPage -Title 'Intune 정책 최적화 - 보고서 A: 전체 정책 중복 · 충돌 분석' -Subtitle '모든 Intune 정책의 설정 단위 중복(같은 값) / 충돌(다른 값) 분석' -Body $body | Set-Content -Path $file -Encoding UTF8
    Export-IPOCsv -Rows $ov.Rows -Columns @('Status', 'Setting', 'PolicyCount', 'Platform', 'PolicyType', 'Values', 'Policies', 'RecommendedValue', 'Key') -Path ($file -replace '\.html$', '_settings.csv')
    Export-IPOCsv -Rows $ov.Pairs -Columns @('Relationship', 'PolicyA', 'PolicyB', 'SettingsA', 'SettingsB', 'Shared', 'SameValue', 'Conflicting', 'OverlapPct') -Path ($file -replace '\.html$', '_pairs.csv')
    Set-IPOState -Name LastReportA -Value $file
    Write-IPOLog ("보고서 A: 중복 설정 {0}건, 충돌 설정 {1}건, 관련 정책 {2}개" -f $st.DuplicateKeys, $st.ConflictKeys, $st.PoliciesInvolved) OK
    Write-IPOLog "저장됨: $file" OK
    Add-IPOHistory '보고서 A' ("중복 {0} / 충돌 {1}" -f $st.DuplicateKeys, $st.ConflictKeys)
    if (-not $NoOpen) { Open-IPOPath $file }
}

function Read-IPOTargets {
    <# 대상 입력: 단일 유형 / 혼합 / CSV #>
    Write-Host ''
    Write-Host '  분석 대상 입력' -ForegroundColor Cyan
    Write-Host '   [1] 사용자   - UPN 또는 ObjectId (쉼표로 구분)'
    Write-Host '   [2] 그룹     - 표시 이름 또는 ObjectId (쉼표로 구분)'
    Write-Host '   [3] 디바이스 - 이름 / Entra ObjectId / Entra DeviceId / Intune DeviceId (쉼표로 구분)'
    Write-Host '   [4] 혼합     - 예) user:kim@contoso.com; group:Sales; device:PC-001  (사용자: / 그룹: / 디바이스: 도 가능)'
    Write-Host '   [5] CSV      - 열: Type,Value  (Type = User | Group | Device 또는 사용자 | 그룹 | 디바이스)'
    $c = (Read-Host '  선택').Trim()
    $list = @()
    switch ($c) {
        '1' { $list = @((Read-Host '  사용자 (쉼표 구분)') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Type = 'User'; Value = $_ } }) }
        '2' { $list = @((Read-Host '  그룹 (쉼표 구분)') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Type = 'Group'; Value = $_ } }) }
        '3' { $list = @((Read-Host '  디바이스 (쉼표 구분)') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Type = 'Device'; Value = $_ } }) }
        '4' {
            foreach ($tok in ((Read-Host '  대상 (세미콜론 구분)') -split ';')) {
                $tok = $tok.Trim(); if (-not $tok) { continue }
                $i = $tok.IndexOf(':')
                if ($i -lt 1) { Write-IPOLog "건너뜀 (형식은 유형:값): $tok" WARN; continue }
                $t = ConvertTo-IPOTargetType $tok.Substring(0, $i)
                if (-not $t) { Write-IPOLog "알 수 없는 유형: $tok" WARN; continue }
                $list += [pscustomobject]@{ Type = $t; Value = $tok.Substring($i + 1).Trim() }
            }
        }
        '5' {
            $path = (Read-Host '  CSV 파일 경로').Trim().Trim('"')
            if (Test-Path $path) {
                $list = @(Import-Csv -Path $path | ForEach-Object { $t = ConvertTo-IPOTargetType $_.Type; if ($t -and $_.Value) { [pscustomobject]@{ Type = $t; Value = ([string]$_.Value).Trim() } } })
            } else { Write-IPOLog "CSV 파일 없음: $path" WARN }
        }
        default { Write-IPOLog '잘못된 선택입니다.' WARN }
    }
    return $list
}

function Invoke-IPOReportB {
    <# Report B: 대상(사용자/그룹/디바이스)에 실제 적용되는 정책 → 그 안의 중복/충돌 (HTML + JSON) #>
    param([object[]]$Targets, [switch]$NoPrompt, [switch]$NoOpen)
    $Targets = @(@($Targets) | Where-Object { $_ -and $_.Value })
    if ($Targets.Count -eq 0) { Write-IPOLog '입력된 대상이 없습니다.' WARN; return }
    $inv = Get-IPOInventory
    Connect-IPOGraph -Mode Read
    $pols = @(@($inv.Policies) | Where-Object { $_ })
    $incPU = $true
    if (-not $NoPrompt -and @($Targets | Where-Object { $_.Type -eq 'Device' }).Count -gt 0) {
        $incPU = Read-IPOYesNo '  디바이스 기본 사용자(Primary user)의 사용자 대상 정책도 포함할까요? (권장)' $true
    }
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $Targets) {
        Write-IPOLog ("보고서 B - 대상 확인 [{0}] {1}" -f (Get-IPOKoVal 'Type' $t.Type), $t.Value) STEP
        $ctx = Resolve-IPOTarget -Type $t.Type -Value $t.Value -IncludePrimaryUser $incPU
        $evalRows = [System.Collections.Generic.List[object]]::new()
        $applicable = [System.Collections.Generic.List[object]]::new()
        if ($ctx.Resolved) {
            foreach ($p in $pols) {
                $r = Test-IPOPolicyApplies -Policy $p -Ctx $ctx
                if ($r.State -eq 'NotTargeted') { continue }
                $evalRows.Add([pscustomobject]@{ State = $r.State; Policy = $p.PolicyName; Type = $p.PolicyType; Platform = $p.PlatformFamily; Settings = $p.SettingCount; Via = $r.Via; ExcludedBy = $r.ExcludedBy; Filters = $r.Filters })
                if ($r.State -eq 'Applies' -or $r.State -eq 'AppliesWithFilter') { $applicable.Add($p) }
            }
        }
        $ov = Get-IPOOverlap -Policies $applicable.ToArray() -SkipPairs
        $results.Add([pscustomobject]@{ Ctx = $ctx; Eval = @($evalRows.ToArray() | Sort-Object State, Policy); Applicable = $applicable.ToArray(); Overlap = $ov })
        if ($ctx.Resolved) { Write-IPOLog ("  {0}: 적용 정책 {1}개, 중복 {2}건, 충돌 {3}건" -f $ctx.DisplayName, $applicable.Count, $ov.Stats.DuplicateKeys, $ov.Stats.ConflictKeys) OK }
        else { Write-IPOLog ("  대상 확인 실패: {0}" -f ($ctx.Notes -join ' ')) WARN }
    }

    $stamp = Get-IPOStamp
    $file = Join-Path $script:Paths.Reports "B_Target_Duplicates_$stamp.html"
    $sumRows = foreach ($r in $results) {
        [pscustomobject]@{ Target = $r.Ctx.DisplayName; Type = $r.Ctx.InputType; Input = $r.Ctx.Input; Resolved = $r.Ctx.Resolved; Groups = @($r.Ctx.GroupIds).Count
                           Applicable = @($r.Applicable).Count; Excluded = @($r.Eval | Where-Object { $_.State -eq 'Excluded' }).Count
                           Duplicates = $r.Overlap.Stats.DuplicateKeys; Conflicts = $r.Overlap.Stats.ConflictKeys; Notes = ($r.Ctx.Notes -join "`n") }
    }
    $body = New-IPOSection '대상별 요약' (ConvertTo-IPOHtmlTable -Rows @($sumRows) -Columns @('Target', 'Type', 'Input', 'Resolved', 'Groups', 'Applicable', 'Excluded', 'Duplicates', 'Conflicts', 'Notes') -Id 'tSum') '소속 그룹 수 = 중첩 포함 전체 소속 그룹 수. 제외 정책 수 = 할당은 되었으나 Exclude 그룹에 의해 제외된 정책 수.'
    $n = 0
    foreach ($r in $results) {
        $n++
        $c = $r.Ctx
        $kpi = '<div class="kpis">' + (New-IPOKpi '적용 정책' @($r.Applicable).Count) + (New-IPOKpi '제외된 정책' @($r.Eval | Where-Object { $_.State -eq 'Excluded' }).Count) +
               (New-IPOKpi '플랫폼 불일치' @($r.Eval | Where-Object { $_.State -eq 'PlatformMismatch' }).Count) + (New-IPOKpi '중복 설정' $r.Overlap.Stats.DuplicateKeys 'amber') +
               (New-IPOKpi '충돌 설정' $r.Overlap.Stats.ConflictKeys 'red') + '</div>'
        $grpHtml = '<details><summary>실효 소속 그룹 (중첩 포함, ' + @($c.GroupNames).Count + ')</summary>' + (ConvertTo-IPOHtmlText ((@($c.GroupNames) | Sort-Object) -join "`n")) + '</details>'
        $notes = '<p class="note">' + (ConvertTo-IPOHtmlText (($c.Notes) -join "`n")) + '</p>'
        $inner = $kpi + $grpHtml + $notes
        $inner += '<h3>이 대상에 할당된 정책</h3>' + (ConvertTo-IPOHtmlTable -Rows $r.Eval -Columns @('State', 'Policy', 'Type', 'Platform', 'Settings', 'Via', 'ExcludedBy', 'Filters') -Id "tE$n")
        $inner += '<h3>실효 중복 · 충돌 설정</h3>' + (ConvertTo-IPOHtmlTable -Rows $r.Overlap.Rows -Columns @('Status', 'Setting', 'PolicyCount', 'Values', 'Policies', 'RecommendedValue') -Id "tR$n")
        $body += New-IPOSection ("대상 {0}: [{1}] {2}" -f $n, (Get-IPOKoVal 'Type' $c.InputType), $c.DisplayName) $inner
    }
    $body += New-IPOSection '판정 기준' (Get-IPOMethodHtml)
    $body += New-IPOSection '결과 확인 UI 경로' (Get-IPOUiVerifyHtml)
    Get-IPOHtmlPage -Title 'Intune 정책 최적화 - 보고서 B: 대상별 실효 정책 중복 · 충돌' -Subtitle '사용자 / 그룹 / 디바이스 기준으로 실제 적용되는 정책의 중복 · 충돌 분석' -Body $body | Set-Content -Path $file -Encoding UTF8

    # Report C 가 참조할 데이터 (실제 대상에서 발생한 충돌 = P1-Critical)
    $data = [pscustomobject]@{
        GeneratedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        Targets = @(foreach ($r in $results) {
            [pscustomobject]@{
                Target = ('{0}: {1}' -f $r.Ctx.InputType, $r.Ctx.DisplayName); Resolved = $r.Ctx.Resolved; Applicable = @($r.Applicable).Count
                ConflictKeys  = @($r.Overlap.Rows | Where-Object { $_.Status -eq 'Conflict' } | ForEach-Object { $_.Key })
                DuplicateKeys = @($r.Overlap.Rows | Where-Object { $_.Status -eq 'Duplicate' } | ForEach-Object { $_.Key })
                Conflicts     = @($r.Overlap.Rows | Where-Object { $_.Status -eq 'Conflict' } | Select-Object Setting, Values, Policies, RecommendedValue)
            }
        })
    }
    $dataFile = $file -replace '\.html$', '.json'
    $data | ConvertTo-Json -Depth 8 | Set-Content -Path $dataFile -Encoding UTF8
    Set-IPOState -Name LastReportB -Value $file
    Set-IPOState -Name LastReportBData -Value $dataFile
    Write-IPOLog "저장됨: $file" OK
    Add-IPOHistory '보고서 B' ("대상 {0}개" -f $results.Count)
    if (-not $NoOpen) { Open-IPOPath $file }
}

function Invoke-IPOReportC {
    <# Report C: A + B 종합 최적화 설계안 (HTML + blueprint.json + 권고 CSV + Settings Catalog JSON) #>
    param([switch]$NoOpen)
    $inv = Get-IPOInventory
    $td = $null
    if ($script:State.LastReportBData -and (Test-Path $script:State.LastReportBData)) {
        $td = Get-Content -Path $script:State.LastReportBData -Raw -Encoding UTF8 | ConvertFrom-Json
        Write-IPOLog "마지막 보고서 B 의 대상별 결과 반영 ($($script:State.LastReportBData))" INFO
    } else { Write-IPOLog '보고서 B 데이터 없음 - 대상 근거 없이 충돌 우선순위 산정 (P1-긴급 판정을 위해 먼저 [4] 실행 권장).' WARN }
    if (@($inv.Policies | Where-Object { $_ }).Count -eq 0) { Write-IPOLog '인벤토리 정책이 0개입니다 - 보고서 C 는 빈 설계안으로 생성됩니다. ([D] 데모 또는 [2] 재수집 권장)' WARN }
    Write-IPOLog '보고서 C - 최적화 설계안(Blueprint) 작성 중...' STEP
    $bp = New-IPOBlueprint -Inventory $inv -TargetData $td
    $st = $bp.Stats
    $stamp = Get-IPOStamp
    $file = Join-Path $script:Paths.Reports "C_Optimization_Blueprint_$stamp.html"

    $kpi = '<div class="kpis">' +
        (New-IPOKpi '정책 수 (전 → 후)' ('{0} → {1}' -f $st.PoliciesBefore, $st.PoliciesAfter) 'green') +
        (New-IPOKpi '정책 감소율' ('{0}%' -f $st.PolicyReductionPct) 'green') +
        (New-IPOKpi '설정 인스턴스 (전 → 후)' ('{0} → {1}' -f $st.SettingInstancesBefore, $st.SettingInstancesAfter)) +
        (New-IPOKpi '설정 감소율' ('{0}%' -f $st.InstanceReductionPct) 'green') +
        (New-IPOKpi '폐기 후보' $st.RetireCandidates 'amber') +
        (New-IPOKpi '결정 필요 충돌' $st.ConflictsToDecide 'red') +
        (New-IPOKpi '실제 대상에서 확인된 충돌 (P1)' $st.CriticalConflicts 'red') + '</div>'
    $strategy = @'
<ol>
<li><b>폐기 (Retire)</b> - 미할당/빈 정책, 다른 정책의 부분집합이면서 할당 범위도 포함되는 정책은 폐기</li>
<li><b>해소 (Resolve)</b> - 충돌 설정은 하나의 값으로 표준화 (권장값 = 최다 사용값, 동률 시 최근 수정 정책). Report B 에서 실제 대상에 발생한 충돌은 P1-Critical</li>
<li><b>통합 (Consolidate)</b> - 같은 유형·플랫폼·템플릿·할당 범위의 정책은 1개로 통합</li>
<li><b>상속 정리 (Hoist)</b> - 상위 범위(예: 전사 그룹/All devices, 중첩 그룹의 부모) 정책이 같은 값을 주는 설정은 하위 범위 정책에서 제거 → "기준(Baseline) + 예외(Delta)" 구조</li>
<li><b>현대화 (Modernize)</b> - 레거시(Templates/ADMX/Intents)는 통합 시 Settings Catalog 로 재구성</li>
</ol>
'@
    $propRows = foreach ($x in $bp.Proposed) {
        $jsonName = '-'; if ($x.JsonPath) { $jsonName = Split-Path $x.JsonPath -Leaf }
        [pscustomobject]@{ Action = $x.Action; ProposedName = $x.ProposedName; PolicyType = $x.PolicyType; Platform = $x.Platform; Scope = $x.Scope; SourcePolicies = $x.SourcePolicies
                           SettingsBefore = $x.SettingsBefore; SettingsAfter = $x.Settings.Count; ConflictsResolved = $x.ConflictsResolved; Hoisted = $x.Hoisted; Json = $jsonName }
    }
    $details = ''
    foreach ($x in $bp.Proposed) {
        $details += '<details><summary>' + (ConvertTo-IPOHtmlText ('{0}  -  설정 {1}개  -  할당 범위: {2}' -f $x.ProposedName, $x.Settings.Count, $x.Scope)) + '</summary>'
        $details += '<p class="note">' + (ConvertTo-IPOHtmlText ('원본 정책: ' + $x.SourcePolicies)) + '</p>'
        $details += ConvertTo-IPOHtmlTable -Rows @($x.Settings) -Columns @('Setting', 'Value', 'Sources', 'Note') -Id ('tP' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        if (@($x.HoistNotes).Count -gt 0) { $details += '<p class="note">상속 정리로 제거됨: ' + (ConvertTo-IPOHtmlText (($x.HoistNotes) -join "`n")) + '</p>' }
        $details += '</details>'
    }
    $runbook = @'
<ol>
<li><b>백업 (Backup)</b> - 현재 인벤토리(cache\inventory_*.json)와 본 보고서를 변경 전 기준선으로 보관</li>
<li><b>결정 (Decide)</b> - "충돌 결정 표" 의 P1 → P2 순으로 보안/업무 담당자 승인 (권장값은 출발점이며 정책 결정은 고객 소유)</li>
<li><b>구축 (Build)</b> - 메뉴 [7] 로 IPO-Proposed-* Settings Catalog 정책을 <b>미할당</b> 상태로 생성 (또는 JSON 파일을 Graph/Intune 로 가져오기). 그 외 유형은 설계표대로 재구성</li>
<li><b>파일럿 (Pilot)</b> - 파일럿 그룹에 제안 정책 할당 + 기존 정책에는 같은 파일럿 그룹을 Exclude 로 추가 (이중 적용 방지)</li>
<li><b>모니터링 (Monitor)</b> - Devices &gt; All devices &gt; (디바이스) &gt; Device configuration 에서 Conflict/Error 0 확인, 정책 Monitor 에서 Succeeded 확인</li>
<li><b>확대 및 폐기 (Expand &amp; Retire)</b> - 단계적으로 범위 확대 → 기존 정책 할당 해제 → 1~2주 관찰 → 삭제</li>
<li><b>재측정 (Re-measure)</b> - 본 스크립트 [2] → [6] 재실행하여 Before/After 비교 (중복/충돌 0 목표)</li>
</ol>
'@
    $body  = New-IPOSection '최적화 효과 요약' ($kpi + $strategy) ("인벤토리: {0} ({1}) | 설계안 폴더: {2}" -f $inv.CollectedAt, $inv.Scope, (ConvertTo-IPOHtmlText $bp.Folder))
    $body += New-IPOSection '1. 우선순위별 권고 사항' (ConvertTo-IPOHtmlTable -Rows $bp.Recommendations -Columns @('Priority', 'Category', 'Policies', 'Finding', 'Action', 'UiPath') -Id 'tRec')
    $body += New-IPOSection '2. 충돌 결정 표' (ConvertTo-IPOHtmlTable -Rows $bp.Conflicts -Columns @('Priority', 'Setting', 'Values', 'Recommended', 'ObservedOnTargets', 'PolicyType') -Id 'tConf') '실제 충돌 대상 = 보고서 B 에서 실제 사용자/그룹/디바이스에 동시 적용되어 충돌이 확인된 대상'
    $body += New-IPOSection '3. 제안 정책 설계' ((ConvertTo-IPOHtmlTable -Rows @($propRows) -Columns @('Action', 'ProposedName', 'PolicyType', 'Platform', 'Scope', 'SourcePolicies', 'SettingsBefore', 'SettingsAfter', 'ConflictsResolved', 'Hoisted', 'Json') -Id 'tProp') + '<h3>제안 정책별 설정</h3>' + $details) 'JSON 파일 = Graph POST 가능한 Settings Catalog 본문 (proposed 폴더). Endpoint security/Baseline JSON 은 templateReference 포함 - 검토 후 사용.'
    $body += New-IPOSection '4. 폐기 대상 목록' (ConvertTo-IPOHtmlTable -Rows $bp.Retire -Columns @('Policy', 'Type', 'Reason', 'Assignments', 'UiPath') -Id 'tRet')
    $body += New-IPOSection '5. 전환 절차 (Runbook)' $runbook
    $body += New-IPOSection '결과 확인 UI 경로' (Get-IPOUiVerifyHtml)
    Get-IPOHtmlPage -Title 'Intune 정책 최적화 - 보고서 C: 최적화 설계안 (Blueprint)' -Subtitle '보고서 A (전체 중복) + 보고서 B (대상별 실효 중복) 를 종합한 최적 정책 설계안' -Body $body | Set-Content -Path $file -Encoding UTF8

    # blueprint.json (기계 판독용) + 권고 CSV
    $bpJson = [pscustomobject]@{
        GeneratedAt = $bp.GeneratedAt; Stats = $bp.Stats; Recommendations = $bp.Recommendations; Conflicts = $bp.Conflicts; Retire = $bp.Retire
        Proposed = @(foreach ($x in $bp.Proposed) { [pscustomobject]@{ ProposedName = $x.ProposedName; Action = $x.Action; PolicyType = $x.PolicyType; Platform = $x.Platform; Scope = $x.Scope
            SourcePolicies = $x.SourcePolicies; SettingsAfter = $x.Settings.Count; Settings = @($x.Settings | Select-Object Setting, Value, Sources, Note); JsonPath = $x.JsonPath; Deployable = $x.Deployable } })
    }
    $bpFile = Join-Path $bp.Folder 'blueprint.json'
    $bpJson | ConvertTo-Json -Depth 8 | Set-Content -Path $bpFile -Encoding UTF8
    Export-IPOCsv -Rows $bp.Recommendations -Columns @('Priority', 'Category', 'Policies', 'Finding', 'Action', 'UiPath') -Path ($file -replace '\.html$', '_recommendations.csv')
    Set-IPOState -Name LastReportC -Value $file
    Set-IPOState -Name LastBlueprint -Value $bpFile
    Write-IPOLog ("보고서 C: 정책 {0} → {1}개 ({2}% 감소), 설정 인스턴스 {3} → {4}, 결정 필요 충돌 {5}건" -f $st.PoliciesBefore, $st.PoliciesAfter, $st.PolicyReductionPct, $st.SettingInstancesBefore, $st.SettingInstancesAfter, $st.ConflictsToDecide) OK
    Write-IPOLog "저장됨: $file" OK
    Add-IPOHistory '보고서 C' ("정책 {0} → {1}" -f $st.PoliciesBefore, $st.PoliciesAfter)
    if (-not $NoOpen) { Open-IPOPath $file }
}

function Invoke-IPODeployProposed {
    <# 제안 Settings Catalog 정책을 "미할당" 상태로 생성 (디바이스 영향 없음, state 에 기록 → Cleanup 가능) #>
    $bpPath = $script:State.LastBlueprint
    if (-not $bpPath -or -not (Test-Path $bpPath)) { Write-IPOLog '설계안(Blueprint)이 없습니다. 먼저 보고서 C 를 실행하세요.' WARN; return }
    $bp = Get-Content -Path $bpPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $items = @(@($bp.Proposed) | Where-Object { $_.Deployable -and $_.JsonPath -and (Test-Path $_.JsonPath) })
    if ($items.Count -eq 0) { Write-IPOLog '마지막 설계안에 배포 가능한 Settings Catalog 제안 정책이 없습니다.' WARN; return }
    $items | Select-Object @{ n = '제안 정책명'; e = { $_.ProposedName } }, @{ n = '설정 수'; e = { $_.SettingsAfter } }, @{ n = '원본 정책'; e = { $_.SourcePolicies } } | Format-Table -AutoSize -Wrap | Out-Host
    Write-IPOLog '정책은 할당 없이 생성되며(디바이스 영향 없음), 정리(Cleanup)를 위해 State 에 기록됩니다.' INFO
    if (-not (Read-IPOYesNo ("제안 정책 {0}개를 지금 테넌트에 생성할까요?" -f $items.Count) $false)) { return }
    Connect-IPOGraph -Mode Write
    foreach ($it in $items) {
        if (Find-IPOCreated -Kind 'ProposedPolicy' -Name $it.ProposedName) { Write-IPOLog "이미 생성됨 (State): $($it.ProposedName)" INFO; continue }
        try {
            $json = Get-Content -Path $it.JsonPath -Raw -Encoding UTF8
            $r = Invoke-Graph -Method POST -Uri 'deviceManagement/configurationPolicies' -Body $json
            Add-IPOCreatedObject -Kind 'ProposedPolicy' -Id ([string]$r.id) -Name $it.ProposedName -DeleteUri ('deviceManagement/configurationPolicies/' + $r.id) -Note '미할당 제안 정책'
            Write-IPOLog "생성됨 (미할당): $($it.ProposedName)" OK
        } catch { Write-IPOLog "실패: $($it.ProposedName) - $($_.Exception.Message)" ERROR }
    }
    Add-IPOHistory '제안 정책 배포' ("{0}개" -f $items.Count)
}
#endregion

#region ===== 11. Customer demo ===============================================
function Get-IPODefaultDomain {
    $d = @(Get-GraphAll -Uri 'domains') | Where-Object { $_.isDefault } | Select-Object -First 1
    if (-not $d) { throw '기본(Default) 확인된 도메인을 찾을 수 없습니다.' }
    return [string]$d.id
}

function New-IPOPassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $r = -join (1..14 | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] })
    return ('Ipo!{0}#9' -f $r)
}

function New-IPODemoSCSetting {
    <# Settings Catalog choice 설정 본문 생성 (alias → 정의 ID, 값 → <정의ID>_<값>) #>
    param([string]$Alias, [string]$Val)
    $def = $script:DemoSettings[$Alias]
    if (-not $def) { throw "알 수 없는 데모 설정 별칭: $Alias" }
    return @{
        '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
        settingInstance = @{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = $def
            choiceSettingValue  = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'; value = ('{0}_{1}' -f $def, $Val); children = @() }
        }
    }
}

function New-IPODemoObjects {
    <# DEMO 1/3 : 사용자 3, 그룹 3(중첩), Entra 디바이스 1 생성 - 모두 state 기록, 재실행 시 중복 생성 안 함 #>
    Write-IPOBanner '데모 1/3 - 샘플 사용자 · 그룹 · 디바이스 생성'
    Connect-IPOGraph -Mode Demo
    if (-not $script:State.DemoRunId) { Set-IPOState -Name DemoRunId -Value (-join ((48..57) + (97..122) | Get-Random -Count 5 | ForEach-Object { [char]$_ })) }
    $rid = $script:State.DemoRunId; $pf = $script:IPO.DemoPrefix
    $domain = Get-IPODefaultDomain
    $ids = @{}

    # --- Users (로그인 차단 상태로 생성 → 보안 영향 없음) ---
    $userPlan = @(
        [pscustomobject]@{ Key = 'User1'; Display = "${pf}User1-Sales" }
        [pscustomobject]@{ Key = 'User2'; Display = "${pf}User2-IT" }
        [pscustomobject]@{ Key = 'User3'; Display = "${pf}User3-Sales+IT" }
    )
    foreach ($u in $userPlan) {
        $ex = Find-IPOCreated -Kind 'User' -Name $u.Display
        if ($ex) { $ids[$u.Key] = $ex.Id; Write-IPOLog "이미 존재 (State): $($u.Display)" INFO; continue }
        $tex = Find-IPOTenantObject -Collection users -Name $u.Display
        if ($tex) {
            Add-IPOCreatedObject -Kind 'User' -Id ([string]$tex.id) -Name $u.Display -DeleteUri ('users/' + $tex.id) -Note '이전 실행에서 생성됨 (State 편입)'
            $ids[$u.Key] = [string]$tex.id
            Write-IPOLog "기존 객체 편입 (State 에 없던 사용자 → 추적 시작): $($u.Display)" WARN
            continue
        }
        $nick = 'ipodemo{0}{1}' -f $u.Key.ToLower(), $rid
        $upn = '{0}@{1}' -f $nick, $domain
        $body = @{ accountEnabled = $false; displayName = $u.Display; mailNickname = $nick; userPrincipalName = $upn; usageLocation = 'KR'
                   passwordProfile = @{ forceChangePasswordNextSignIn = $true; password = (New-IPOPassword) } }
        $r = Invoke-Graph -Method POST -Uri 'users' -Body $body
        Add-IPOCreatedObject -Kind 'User' -Id ([string]$r.id) -Name $u.Display -DeleteUri ('users/' + $r.id) -Note $upn
        $ids[$u.Key] = [string]$r.id
        Write-IPOLog "사용자 생성  : $($u.Display) ($upn, 로그인 차단)" OK
    }

    # --- Groups (Security, Assigned) ---
    foreach ($gk in @('Sales', 'IT', 'AllStaff')) {
        $gname = $pf + $gk
        $ex = Find-IPOCreated -Kind 'Group' -Name $gname
        if ($ex) { $ids[$gk] = $ex.Id; Write-IPOLog "이미 존재 (State): $gname" INFO; continue }
        $tex = Find-IPOTenantObject -Collection groups -Name $gname
        if ($tex) {
            Add-IPOCreatedObject -Kind 'Group' -Id ([string]$tex.id) -Name $gname -DeleteUri ('groups/' + $tex.id) -Note '이전 실행에서 생성됨 (State 편입)'
            $ids[$gk] = [string]$tex.id
            Write-IPOLog "기존 객체 편입 (State 에 없던 그룹 → 추적 시작): $gname" WARN
            continue
        }
        $body = @{ displayName = $gname; description = "Intune Policy Optimizer 데모 그룹 ($gk)"; mailEnabled = $false
                   mailNickname = ('ipodemo-{0}-{1}' -f $gk.ToLower(), $rid); securityEnabled = $true }
        $r = Invoke-Graph -Method POST -Uri 'groups' -Body $body
        Add-IPOCreatedObject -Kind 'Group' -Id ([string]$r.id) -Name $gname -DeleteUri ('groups/' + $r.id)
        $ids[$gk] = [string]$r.id
        Write-IPOLog "그룹 생성    : $gname" OK
    }

    # --- Entra device object (디바이스 기준 분석 시연용, Intune 미등록 Entra 객체) ---
    $dname = '{0}PC01-{1}' -f $pf, $rid
    $ex = Find-IPOCreated -Kind 'Device' -Name $dname
    if (-not $ex) {
        $tex = Find-IPOTenantObject -Collection devices -Name $dname
        if ($tex) {
            Add-IPOCreatedObject -Kind 'Device' -Id ([string]$tex.id) -Name $dname -DeleteUri ('devices/' + $tex.id) -Note '이전 실행에서 생성됨 (State 편입)'
            $ex = Find-IPOCreated -Kind 'Device' -Name $dname
            Write-IPOLog "기존 객체 편입 (State 에 없던 디바이스 → 추적 시작): $dname" WARN
        }
    }
    if ($ex) { $ids['PC01'] = $ex.Id }
    else {
        try {
            $body = @{ accountEnabled = $false; displayName = $dname; deviceId = [guid]::NewGuid().ToString(); operatingSystem = 'Windows'; operatingSystemVersion = '10.0.22631.0'
                       alternativeSecurityIds = @(@{ type = 2; key = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("IPODemo-$rid")) }) }
            $r = Invoke-Graph -Method POST -Uri 'devices' -Body $body
            Add-IPOCreatedObject -Kind 'Device' -Id ([string]$r.id) -Name $dname -DeleteUri ('devices/' + $r.id) -Note 'Entra 디바이스 객체 (데모)'
            $ids['PC01'] = [string]$r.id
            Write-IPOLog "Entra 디바이스 생성: $dname" OK
        } catch { Write-IPOLog "데모 디바이스 생성 실패 (Cloud Device Administrator 또는 Global Administrator 필요): $($_.Exception.Message). 디바이스 분석은 건너뜁니다." WARN }
    }

    # --- Membership: AllStaff ⊃ (Sales, IT) ---
    $members = @(
        @{ Group = 'Sales'; Member = 'User1' }, @{ Group = 'Sales'; Member = 'User3' },
        @{ Group = 'IT'; Member = 'User2' }, @{ Group = 'IT'; Member = 'User3' }, @{ Group = 'IT'; Member = 'PC01' },
        @{ Group = 'AllStaff'; Member = 'Sales' }, @{ Group = 'AllStaff'; Member = 'IT' }
    )
    foreach ($m in $members) {
        if (-not $ids[$m.Member] -or -not $ids[$m.Group]) { continue }
        try {
            Invoke-Graph -Method POST -Uri ('groups/{0}/members/$ref' -f $ids[$m.Group]) -Body @{ '@odata.id' = ('https://graph.microsoft.com/v1.0/directoryObjects/{0}' -f $ids[$m.Member]) } | Out-Null
            Write-IPOLog ("멤버 추가    : {0} → {1}" -f $m.Member, $m.Group) OK
        } catch {
            if ($_.Exception.Message -match 'already exist') { Write-IPOLog ("멤버 이미 존재: {0} → {1}" -f $m.Member, $m.Group) INFO }
            else { Write-IPOLog ("멤버 추가 실패: {0} → {1}: {2}" -f $m.Member, $m.Group, $_.Exception.Message) WARN }
        }
    }
    Set-IPOState -Name DemoStage -Value 'ObjectsCreated'
    Add-IPOHistory '데모 객체 생성' "실행 ID=$rid"
}

function New-IPODemoPolicies {
    <# DEMO 2/3 : 중복/충돌/부분집합/파편/미할당 시나리오의 Settings Catalog 6개 + Compliance 2개 생성 및 할당 #>
    Write-IPOBanner '데모 2/3 - 중복 · 충돌 Intune 정책 생성 및 할당'
    Connect-IPOGraph -Mode Demo
    $gid = @{}
    foreach ($g in (Get-IPOCreated -Kind 'Group')) { $gid[($g.Name -replace [regex]::Escape($script:IPO.DemoPrefix), '')] = $g.Id }
    if (-not $gid['AllStaff']) { Write-IPOLog 'State 에 데모 그룹이 없습니다. 데모 1단계를 먼저 실행하세요.' WARN; return }

    foreach ($pl in $script:DemoPolicyPlan) {
        $name = $script:IPO.DemoPrefix + $pl.Name
        if (Find-IPOCreated -Kind 'SCPolicy' -Name $name) { Write-IPOLog "이미 존재 (State): $name" INFO; continue }
        try {
            $settings = @(foreach ($pair in ($pl.Settings -split ',')) { $kv = $pair.Split('='); New-IPODemoSCSetting -Alias $kv[0].Trim() -Val $kv[1].Trim() })
            $body = @{ name = $name; description = ('IPO 데모: ' + $pl.Story); platforms = 'windows10'; technologies = 'mdm'; roleScopeTagIds = @('0'); settings = $settings }
            $r = Invoke-Graph -Method POST -Uri 'deviceManagement/configurationPolicies' -Body $body
            Add-IPOCreatedObject -Kind 'SCPolicy' -Id ([string]$r.id) -Name $name -DeleteUri ('deviceManagement/configurationPolicies/' + $r.id) -Note $pl.Story
            if ($pl.Assign) {
                $ab = @{ assignments = @(@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationPolicyAssignment'
                                             target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $gid[$pl.Assign] } }) }
                Invoke-Graph -Method POST -Uri ('deviceManagement/configurationPolicies/{0}/assign' -f $r.id) -Body $ab | Out-Null
            }
            $asgText = 'UNASSIGNED'; if ($pl.Assign) { $asgText = $script:IPO.DemoPrefix + $pl.Assign }
            Write-IPOLog ("SC 정책 생성: {0} [{1}] → {2}" -f $name, $pl.Settings, $asgText) OK
        } catch { Write-IPOLog "SC 정책 생성 실패: $name - $($_.Exception.Message)" ERROR }
    }

    foreach ($pl in $script:DemoCompliancePlan) {
        $name = $script:IPO.DemoPrefix + $pl.Name
        if (Find-IPOCreated -Kind 'CompliancePolicy' -Name $name) { Write-IPOLog "이미 존재 (State): $name" INFO; continue }
        try {
            $body = @{
                '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; displayName = $name; description = ('IPO 데모: ' + $pl.Story)
                passwordRequired = $true; bitLockerEnabled = $true; osMinimumVersion = $pl.OsMin
                scheduledActionsForRule = @(@{ ruleName = 'PasswordRequired'
                    scheduledActionConfigurations = @(@{ actionType = 'block'; gracePeriodHours = 0; notificationTemplateId = ''; notificationMessageCCList = @() }) })
            }
            $r = Invoke-Graph -Method POST -Uri 'deviceManagement/deviceCompliancePolicies' -Body $body
            Add-IPOCreatedObject -Kind 'CompliancePolicy' -Id ([string]$r.id) -Name $name -DeleteUri ('deviceManagement/deviceCompliancePolicies/' + $r.id) -Note $pl.Story
            $ab = @{ assignments = @(@{ '@odata.type' = '#microsoft.graph.deviceCompliancePolicyAssignment'
                                         target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $gid[$pl.Assign] } }) }
            Invoke-Graph -Method POST -Uri ('deviceManagement/deviceCompliancePolicies/{0}/assign' -f $r.id) -Body $ab | Out-Null
            Write-IPOLog ("Compliance 정책 생성: {0} (최소 OS {1}) → {2}{3}" -f $name, $pl.OsMin, $script:IPO.DemoPrefix, $pl.Assign) OK
        } catch { Write-IPOLog "Compliance 정책 생성 실패: $name - $($_.Exception.Message)" ERROR }
    }
    Set-IPOState -Name DemoStage -Value 'PoliciesCreated'
    Add-IPOHistory '데모 정책 생성' '완료'
}

function Invoke-IPODemoAnalysis {
    <# DEMO 3/3 : 데모 정책만 수집 → A → B(User3, User1, IT 그룹, PC01) → C → 보고서 열기 #>
    Write-IPOBanner '데모 3/3 - 중복 분석 및 최적 정책 설계안 도출'
    Wait-IPOReplication -Seconds 20 -Reason 'Intune / Entra 동기화'
    Invoke-IPOInventory -NamePrefix $script:IPO.DemoPrefix
    Invoke-IPOReportA -NoOpen
    $pf = $script:IPO.DemoPrefix
    $targets = @()
    foreach ($un in @("${pf}User3-Sales+IT", "${pf}User1-Sales")) { $o = Find-IPOCreated -Kind 'User' -Name $un; if ($o) { $targets += [pscustomobject]@{ Type = 'User'; Value = $o.Id } } }
    $o = Find-IPOCreated -Kind 'Group' -Name "${pf}IT"; if ($o) { $targets += [pscustomobject]@{ Type = 'Group'; Value = $o.Id } }
    $o = Get-IPOCreated -Kind 'Device' | Select-Object -First 1; if ($o) { $targets += [pscustomobject]@{ Type = 'Device'; Value = $o.Id } }
    Invoke-IPOReportB -Targets $targets -NoPrompt -NoOpen
    Invoke-IPOReportC -NoOpen
    Set-IPOState -Name DemoStage -Value 'Analyzed'
    Add-IPOHistory '데모 분석' '완료'
    foreach ($f in @($script:State.LastReportA, $script:State.LastReportB, $script:State.LastReportC)) { Open-IPOPath $f }
    Show-IPODemoGuide
}

function Invoke-IPODemoFull {
    <# State 기반 재개형 End-to-End 데모 #>
    Write-IPOLog "현재 데모 단계: $(Get-IPOStageKo $script:State.DemoStage)" INFO
    if ($script:State.DemoStage -eq 'None') { New-IPODemoObjects; Wait-IPOReplication -Seconds 30 }
    if ($script:State.DemoStage -eq 'ObjectsCreated') { New-IPODemoPolicies }
    if (@('PoliciesCreated', 'Analyzed') -contains $script:State.DemoStage) { Invoke-IPODemoAnalysis }
}

function Show-IPODemoGuide {
    <# 발표자용 데모 시나리오 & 기대 결과 #>
    Write-IPOBanner '데모 시나리오 / 발표자 가이드'
    Write-Host '  그룹 구성 : IPO-Demo-AllStaff 가 IPO-Demo-Sales, IPO-Demo-IT 를 포함 (중첩 그룹)'
    Write-Host '  멤버 구성 : User1=Sales, User2=IT, User3=Sales+IT, PC01(Entra 디바이스)=IT'
    $script:DemoPolicyPlan | Select-Object @{ n = '데모 정책'; e = { $_.Name } }, @{ n = '설정'; e = { $_.Settings } }, @{ n = '할당 그룹'; e = { $_.Assign } }, @{ n = '시나리오'; e = { $_.Story } } | Format-Table -AutoSize -Wrap | Out-Host
    $script:DemoCompliancePlan | Select-Object @{ n = '데모 Compliance 정책'; e = { $_.Name } }, @{ n = '최소 OS'; e = { $_.OsMin } }, @{ n = '할당 그룹'; e = { $_.Assign } }, @{ n = '시나리오'; e = { $_.Story } } | Format-Table -AutoSize -Wrap | Out-Host
    Write-Host '  기대 결과' -ForegroundColor Cyan
    Write-Host '   보고서 A : RTM/Cloud 설정이 3개 정책에 중복, Camera · Telemetry 충돌, Compliance 최소 OS 버전 충돌'
    Write-Host '   보고서 B : User3 → Camera 실제 충돌 (Sales=1 vs IT=0), IT 그룹 / PC01 → 중첩 AllStaff 경유 Telemetry 충돌'
    Write-Host '   보고서 C : Legacy-Defender-Copy(부분집합) · Unassigned-Old 폐기, Baseline + Cortana 병합,'
    Write-Host '              Sales 정책의 RTM/Cloud 는 상위 정책 상속으로 제거, 실제 대상 충돌은 P1-긴급'
    Write-Host '  UI 확인   : Intune admin center > Devices > Manage devices > Configuration (검색: IPO-Demo)' -ForegroundColor DarkGray
    Write-Host '              Entra admin center > Groups > All groups > IPO-Demo-AllStaff > Members' -ForegroundColor DarkGray
}
#endregion

#region ===== 12. Cleanup =====================================================
$script:CleanupOrder = @('ProposedPolicy', 'SCPolicy', 'CompliancePolicy', 'Device', 'Group', 'User')

function Remove-IPODeletedItem {
    <# Entra 휴지통(deletedItems)에서 영구 삭제 - 삭제 직후 반영 지연 대비 재시도 #>
    param([string]$Id, [string]$Name)
    for ($i = 1; $i -le 4; $i++) {
        try { Invoke-Graph -Method DELETE -Uri ('directory/deletedItems/{0}' -f $Id) -MaxRetry 1 | Out-Null; Write-IPOLog "휴지통에서 영구 삭제: $Name" OK; return }
        catch { if ($i -eq 4) { Write-IPOLog "영구 삭제 실패 (30일 후 자동 삭제됨): $Name - $($_.Exception.Message)" WARN } else { Start-Sleep -Seconds 5 } }
    }
}

function Remove-IPOTenantObjects {
    <# state 에 기록된 테넌트 객체 삭제 (정책 → 디바이스 → 그룹 → 사용자 순) #>
    param([string[]]$Kinds = $script:CleanupOrder, [switch]$PurgeUsers, [switch]$Force)
    $targets = @(Get-IPOCreated | Where-Object { $Kinds -contains $_.Kind } | Sort-Object { [array]::IndexOf($script:CleanupOrder, [string]$_.Kind) })
    if ($targets.Count -eq 0) { Write-IPOLog '선택한 종류의 추적 중인 테넌트 객체가 없습니다.' INFO; return }
    $targets | Select-Object @{ n = '종류'; e = { Get-IPOKindKo $_.Kind } }, @{ n = '이름'; e = { $_.Name } }, @{ n = 'ID'; e = { $_.Id } }, @{ n = '생성 시각'; e = { $_.CreatedAt } } | Format-Table -AutoSize | Out-Host
    if (-not $Force -and -not (Read-IPOYesNo ("이 객체 {0}개를 테넌트에서 삭제할까요?" -f $targets.Count) $false)) { return }
    if (@($targets | Where-Object { $_.Kind -ne 'ProposedPolicy' }).Count -gt 0) { Connect-IPOGraph -Mode Demo } else { Connect-IPOGraph -Mode Write }
    foreach ($o in $targets) {
        try {
            Invoke-Graph -Method DELETE -Uri $o.DeleteUri | Out-Null
            Remove-IPOCreatedObject -Id $o.Id
            Write-IPOLog "삭제됨 [$(Get-IPOKindKo $o.Kind)] $($o.Name)" OK
            if ($o.Kind -eq 'User' -and $PurgeUsers) { Remove-IPODeletedItem -Id $o.Id -Name $o.Name }
        } catch {
            if (Test-IPONotFound $_) { Remove-IPOCreatedObject -Id $o.Id; Write-IPOLog "이미 삭제됨: $($o.Name)" INFO }
            else { Write-IPOLog "삭제 실패 (State 에 유지): $($o.Name) - $($_.Exception.Message)" ERROR }
        }
    }
    if (@(Get-IPOCreated | Where-Object { $_.Kind -ne 'ProposedPolicy' }).Count -eq 0) { Set-IPOState -Name DemoStage -Value 'None'; Set-IPOState -Name DemoRunId -Value $null }
    Add-IPOHistory '테넌트 객체 정리' (($Kinds -join ',') + " / 남은 객체=" + @(Get-IPOCreated).Count)
}

function Find-IPOResidue {
    <# state 유실 대비: 접두사(IPO-Demo-*, IPO-Proposed-*) 기준 테넌트 전수 검색 #>
    Connect-IPOGraph -Mode Read
    $out = [System.Collections.Generic.List[object]]::new()
    $pf = $script:IPO.DemoPrefix; $pp = $script:IPO.ProposedPrefix
    $flt = [uri]::EscapeDataString("startswith(displayName,'$pf')")
    foreach ($spec in @(@{ Kind = 'User'; Uri = 'users' }, @{ Kind = 'Group'; Uri = 'groups' }, @{ Kind = 'Device'; Uri = 'devices' })) {
        try {
            foreach ($o in @(Get-GraphAll -Uri ('{0}?$select=id,displayName&$filter={1}' -f $spec.Uri, $flt))) {
                $out.Add([pscustomobject]@{ Kind = $spec.Kind; Id = [string]$o.id; Name = [string]$o.displayName; DeleteUri = ('{0}/{1}' -f $spec.Uri, $o.id) })
            }
        } catch { Write-IPOLog "잔여 객체 검색 실패 ($(Get-IPOKindKo $spec.Kind)): $($_.Exception.Message)" WARN }
    }
    try {
        foreach ($o in @(Get-GraphAll -Uri 'deviceManagement/configurationPolicies')) {
            $n = [string]$o.name
            if ($n.StartsWith($pf)) { $out.Add([pscustomobject]@{ Kind = 'SCPolicy'; Id = [string]$o.id; Name = $n; DeleteUri = ('deviceManagement/configurationPolicies/' + $o.id) }) }
            elseif ($n.StartsWith($pp)) { $out.Add([pscustomobject]@{ Kind = 'ProposedPolicy'; Id = [string]$o.id; Name = $n; DeleteUri = ('deviceManagement/configurationPolicies/' + $o.id) }) }
        }
        foreach ($o in @(Get-GraphAll -Uri 'deviceManagement/deviceCompliancePolicies')) {
            if (([string]$o.displayName).StartsWith($pf)) { $out.Add([pscustomobject]@{ Kind = 'CompliancePolicy'; Id = [string]$o.id; Name = [string]$o.displayName; DeleteUri = ('deviceManagement/deviceCompliancePolicies/' + $o.id) }) }
        }
    } catch { Write-IPOLog "잔여 정책 검색 실패: $($_.Exception.Message)" WARN }
    return $out.ToArray()
}

function Invoke-IPOResidueCleanup {
    param([switch]$PurgeUsers)
    Write-IPOBanner '잔여 객체 검색 (접두사 기준)'
    $res = @(Find-IPOResidue | Sort-Object { [array]::IndexOf($script:CleanupOrder, [string]$_.Kind) })
    if ($res.Count -eq 0) { Write-IPOLog '잔여 객체가 없습니다. 테넌트가 깨끗합니다.' OK; return }
    $res | Select-Object @{ n = '종류'; e = { Get-IPOKindKo $_.Kind } }, @{ n = '이름'; e = { $_.Name } }, @{ n = 'ID'; e = { $_.Id } } | Format-Table -AutoSize | Out-Host
    $confirm = Read-Host ("이 객체 {0}개를 삭제하려면 DELETE 를 입력하세요" -f $res.Count)
    if ($confirm -cne 'DELETE') { Write-IPOLog '취소되었습니다.' INFO; return }
    Connect-IPOGraph -Mode Demo
    foreach ($o in $res) {
        try {
            Invoke-Graph -Method DELETE -Uri $o.DeleteUri | Out-Null
            Remove-IPOCreatedObject -Id $o.Id
            Write-IPOLog "삭제됨 [$(Get-IPOKindKo $o.Kind)] $($o.Name)" OK
            if ($o.Kind -eq 'User' -and $PurgeUsers) { Remove-IPODeletedItem -Id $o.Id -Name $o.Name }
        } catch { if (Test-IPONotFound $_) { Remove-IPOCreatedObject -Id $o.Id } else { Write-IPOLog "삭제 실패: $($o.Name) - $($_.Exception.Message)" ERROR } }
    }
    Add-IPOHistory '잔여 객체 정리' ("{0}개" -f $res.Count)
}

function Invoke-IPOPurgeDeletedUsers {
    <# 휴지통에 남은 IPO-Demo-* 사용자 영구 삭제 #>
    Connect-IPOGraph -Mode Demo
    $pf = $script:IPO.DemoPrefix
    $items = @()
    try { $items = @(Get-GraphAll -Uri 'directory/deletedItems/microsoft.graph.user?$select=id,displayName' | Where-Object { ([string]$_.displayName).StartsWith($pf) }) }
    catch { Write-IPOLog "삭제된 사용자 목록을 조회할 수 없음: $($_.Exception.Message)" WARN; return }
    if ($items.Count -eq 0) { Write-IPOLog '휴지통에 남은 데모 사용자가 없습니다.' OK; return }
    $items | Select-Object @{ n = '이름'; e = { $_.displayName } }, @{ n = 'ID'; e = { $_.id } } | Format-Table -AutoSize | Out-Host
    if (-not (Read-IPOYesNo ("사용자 {0}명을 영구 삭제할까요?" -f $items.Count) $false)) { return }
    foreach ($u in $items) { Remove-IPODeletedItem -Id ([string]$u.id) -Name ([string]$u.displayName) }
}

function Remove-IPOLocalData {
    <# 로컬 작업 폴더 전체 삭제 (state/cache/reports/proposed/logs). 삭제 후 스크립트 종료 권장 #>
    param([switch]$Force)
    $left = @(Get-IPOCreated).Count
    if ($left -gt 0) {
        Write-IPOLog "State 가 아직 테넌트 객체 $left 개를 추적 중입니다. 로컬 State 를 삭제하면 추적 정보가 사라집니다 (잔여 객체 검색으로 접두사 기준 탐색은 가능)." WARN
        if (-not $Force -and -not (Read-IPOYesNo '그래도 계속할까요?' $false)) { return $false }
    }
    if (-not $Force -and -not (Read-IPOYesNo "로컬 작업 폴더 $($script:Paths.Root) 를 삭제할까요?" $false)) { return $false }
    $script:LogFile = $null
    try { Remove-Item -Path $script:Paths.Root -Recurse -Force; Write-Host "  로컬 작업 폴더 삭제됨: $($script:Paths.Root)" -ForegroundColor Green }
    catch { Write-Host "  삭제 실패: $($_.Exception.Message)" -ForegroundColor Red; return $false }
    $script:Inventory = $null
    return $true
}

function Disconnect-IPOGraph {
    try { if (Get-MgContext) { Disconnect-MgGraph | Out-Null; Write-IPOLog 'Graph 세션 연결 해제 (현재 세션의 토큰 캐시 삭제).' OK } } catch { }
    # 디바이스 코드 세션 토큰(메모리) 삭제
    $script:Auth.Token = $null; $script:Auth.Refresh = $null; $script:Auth.Scopes = @(); $script:Auth.Account = $null; $script:Auth.Method = $null
    # 이 스크립트가 끈 WAM 설정 복원 (Graph SDK 설정 파일에 영구 저장되는 값)
    if ($script:State.WamDisabledByIPO) {
        try { Import-IPOGraphModule; if (Set-IPOWamOption -UseWam $true) { Write-IPOLog 'WAM(Windows 계정 선택 창) 설정을 원래대로 복원했습니다.' OK } } catch { }
        Set-IPOState -Name WamDisabledByIPO -Value $false
    }
    Remove-Module -Name $script:IPO.GraphModule -ErrorAction SilentlyContinue
}

function Invoke-IPOFullCleanup {
    <# 완전 원복: state 객체 → 접두사 잔재 → 휴지통 영구삭제 → Graph 연결 해제 → 로컬 폴더 #>
    Write-IPOBanner '전체 정리 (FULL CLEANUP)'
    if (-not (Read-IPOYesNo '이 스크립트가 만든 모든 테넌트 객체, 잔여 객체, 로컬 파일, Graph 세션을 모두 제거할까요?' $false)) { return $false }
    Remove-IPOTenantObjects -PurgeUsers -Force
    Invoke-IPOResidueCleanup -PurgeUsers
    Invoke-IPOPurgeDeletedUsers
    Disconnect-IPOGraph
    $removed = Remove-IPOLocalData -Force
    return $removed
}
#endregion

#region ===== 13. Menus ========================================================
function Show-IPOHeader {
    Clear-Host
    $ctx = $null
    try { if (Get-Module -Name $script:IPO.GraphModule) { $ctx = Get-MgContext } } catch { }
    $conn = '연결 안 됨'; if ($ctx) { $ci = Get-IPOConnectedAccount; $conn = '{0} | 테넌트 {1}' -f $ci.Account, $ci.TenantId; if ($ci.Method) { $conn += (' | ' + (Get-IPOAuthLabel $ci.Method)) } }
    $inv = '없음'; if ($script:State.InventoryFile) { $inv = '{0} | 정책 {1}개 | {2}' -f $script:State.InventoryAt, $script:State.InventoryPolicyCount, $script:State.InventoryScope }
    $pre = '미실행'
    if ($script:State.PrereqCheckedAt) { $pf = '실패'; if ($script:State.PrereqPassed) { $pf = '통과' }; $pre = '{0} ({1})' -f $pf, $script:State.PrereqCheckedAt }
    $ed = if ($PSVersionTable.PSEdition) { $PSVersionTable.PSEdition } else { 'Desktop' }
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host ('  Intune 정책 최적화 도구 ({0}) v{1}  |  PowerShell {2} ({3})' -f $script:IPO.Name, $script:IPO.Version, $PSVersionTable.PSVersion, $ed) -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host ('  사전 점검  : {0}' -f $pre)
    Write-Host ('  Graph 연결 : {0}' -f $conn)
    Write-Host ('  인벤토리   : {0}' -f $inv)
    Write-Host ('  데모       : 단계={0} | 추적 중인 테넌트 객체={1}개' -f (Get-IPOStageKo $script:State.DemoStage), @(Get-IPOCreated).Count)
    Write-Host ('  작업 폴더  : {0}' -f $script:Paths.Root) -ForegroundColor DarkGray
    Write-Host ('-' * 78) -ForegroundColor DarkCyan
}

function Show-IPOState {
    Write-IPOBanner '상태 (State)'
    $script:State | Select-Object @{ n = '테넌트 ID'; e = { $_.TenantId } }, @{ n = '계정'; e = { $_.Account } }, @{ n = '사전 점검 통과'; e = { $_.PrereqPassed } }, @{ n = '사전 점검 시각'; e = { $_.PrereqCheckedAt } }, @{ n = '인벤토리 수집 시각'; e = { $_.InventoryAt } }, @{ n = '인벤토리 범위'; e = { $_.InventoryScope } }, @{ n = '인벤토리 정책 수'; e = { $_.InventoryPolicyCount } }, @{ n = '데모 실행 ID'; e = { $_.DemoRunId } }, @{ n = '데모 단계'; e = { Get-IPOStageKo $_.DemoStage } }, @{ n = '마지막 보고서 A'; e = { $_.LastReportA } }, @{ n = '마지막 보고서 B'; e = { $_.LastReportB } }, @{ n = '마지막 보고서 C'; e = { $_.LastReportC } }, @{ n = '마지막 설계안'; e = { $_.LastBlueprint } } | Format-List | Out-Host
    $c = @(Get-IPOCreated)
    Write-Host ("  추적 중인 테넌트 객체: {0}개" -f $c.Count) -ForegroundColor Cyan
    if ($c.Count) { $c | Select-Object @{ n = '종류'; e = { Get-IPOKindKo $_.Kind } }, @{ n = '이름'; e = { $_.Name } }, @{ n = 'ID'; e = { $_.Id } }, @{ n = '생성 시각'; e = { $_.CreatedAt } } | Format-Table -AutoSize | Out-Host }
    Write-Host '  최근 작업 이력' -ForegroundColor Cyan
    Write-IPOTable -Rows @(@($script:State.History) | Where-Object { $_ } | Select-Object -Last 10) -Columns @('At', 'Action', 'Result') -Headers @('시각', '작업', '결과') -MaxWidth 60
}

function Show-IPOUiPaths {
    Write-IPOBanner '결과 확인 UI 경로'
    $rows = @(
        [pscustomobject]@{ '확인 대상' = '구성 프로필 (Settings catalog / Templates / ADMX)'; '경로' = 'Intune admin center > Devices > Manage devices > Configuration > Policies' }
        [pscustomobject]@{ '확인 대상' = '규정 준수(Compliance) 정책'; '경로' = 'Intune admin center > Devices > Manage devices > Compliance' }
        [pscustomobject]@{ '확인 대상' = '엔드포인트 보안 / 보안 기준(Baseline)'; '경로' = 'Intune admin center > Endpoint security' }
        [pscustomobject]@{ '확인 대상' = '디바이스별 실제 충돌'; '경로' = 'Intune admin center > Devices > All devices > (디바이스) > Device configuration (상태 = Conflict)' }
        [pscustomobject]@{ '확인 대상' = '정책별 적용 상태'; '경로' = '(정책) > Monitor > Device and user check-in status / View report' }
        [pscustomobject]@{ '확인 대상' = '할당 필터'; '경로' = 'Intune admin center > Tenant administration > Filters' }
        [pscustomobject]@{ '확인 대상' = '데모 사용자'; '경로' = 'Entra admin center > Users > All users (검색: IPO-Demo)' }
        [pscustomobject]@{ '확인 대상' = '데모 그룹 및 중첩'; '경로' = 'Entra admin center > Groups > All groups > IPO-Demo-AllStaff > Members' }
        [pscustomobject]@{ '확인 대상' = '데모 디바이스'; '경로' = 'Entra admin center > Devices > All devices (검색: IPO-Demo)' }
        [pscustomobject]@{ '확인 대상' = '삭제된 사용자 (영구 삭제)'; '경로' = 'Entra admin center > Users > Deleted users' }
        [pscustomobject]@{ '확인 대상' = '로컬 결과 파일'; '경로' = $script:Paths.Root + ' (reports / proposed / cache / logs)' }
    )
    Write-IPOTable -Rows $rows -Columns @('확인 대상', '경로') -MaxWidth 90
}

function Show-IPODemoMenu {
    while ($true) {
        Show-IPOHeader
        Write-Host '  고객 데모 메뉴' -ForegroundColor Yellow
        Write-Host '   [1] 데모 사용자 / 그룹(중첩) / Entra 디바이스 생성'
        Write-Host '   [2] 중복 · 충돌 데모 정책 생성 + 할당'
        Write-Host '   [3] 데모 분석 (인벤토리 → 보고서 A → B → C, 보고서 3개 자동 열기)'
        Write-Host '   [4] 전체 데모 일괄 실행 (저장된 단계부터 이어서 실행)'
        Write-Host '   [5] 발표자 가이드 (시나리오 및 기대 결과)'
        Write-Host '   [6] 데모 객체만 삭제 (State 기준)'
        Write-Host '   [B] 뒤로'
        $c = (Read-Host '  선택').Trim().ToUpper()
        if ($c -eq 'B') { return }
        try {
            switch ($c) {
                '1' { New-IPODemoObjects }
                '2' { New-IPODemoPolicies }
                '3' { Invoke-IPODemoAnalysis }
                '4' { Invoke-IPODemoFull }
                '5' { Show-IPODemoGuide }
                '6' { Remove-IPOTenantObjects -Kinds @('SCPolicy', 'CompliancePolicy', 'Device', 'Group', 'User') -PurgeUsers }
                default { Write-IPOLog '잘못된 선택입니다.' WARN }
            }
        } catch { Write-IPOErrorRecord $_ }
        Suspend-IPO
    }
}

function Show-IPOCleanupMenu {
    while ($true) {
        Show-IPOHeader
        Write-Host '  정리(Cleanup) 메뉴' -ForegroundColor Yellow
        Write-Host '   [1] State 에 기록된 모든 테넌트 객체 삭제 (정책, 디바이스, 그룹, 사용자)'
        Write-Host '   [2] 제안 정책만 삭제 (IPO-Proposed-*)'
        Write-Host '   [3] 접두사 기준 잔여 객체 검색 후 삭제 (IPO-Demo-* / IPO-Proposed-*)'
        Write-Host '   [4] 삭제된 데모 사용자 영구 삭제 (Entra 휴지통)'
        Write-Host '   [5] 로컬 작업 폴더 삭제 (state / cache / reports / proposed / logs)'
        Write-Host '   [6] Graph 세션 연결 해제'
        Write-Host '   [9] 전체 정리 (1 + 3 + 4 + 6 + 5 수행 후 종료)'
        Write-Host '   [B] 뒤로'
        $c = (Read-Host '  선택').Trim().ToUpper()
        if ($c -eq 'B') { return }
        try {
            switch ($c) {
                '1' { Remove-IPOTenantObjects -PurgeUsers }
                '2' { Remove-IPOTenantObjects -Kinds @('ProposedPolicy') }
                '3' { Invoke-IPOResidueCleanup -PurgeUsers }
                '4' { Invoke-IPOPurgeDeletedUsers }
                '5' { if (Remove-IPOLocalData) { $script:ExitRequested = $true; return } }
                '6' { Disconnect-IPOGraph }
                '9' { if (Invoke-IPOFullCleanup) { $script:ExitRequested = $true; return } }
                default { Write-IPOLog '잘못된 선택입니다.' WARN }
            }
        } catch { Write-IPOErrorRecord $_ }
        Suspend-IPO
    }
}

function Start-IPOMenu {
    $script:ExitRequested = $false
    while (-not $script:ExitRequested) {
        Show-IPOHeader
        Write-Host '  --- 준비 ---' -ForegroundColor DarkGray
        Write-Host '   [0] 사전 점검 (Local PowerShell 환경 확인)'
        Write-Host '   [1] Microsoft Graph 연결 · 로그인 방식 선택 (브라우저 / 디바이스 코드 / 앱 인증)'
        Write-Host '   [2] Intune 정책 인벤토리 수집 / 새로 고침 (전체 정책)'
        Write-Host '  --- 분석 (HTML 보고서) ---' -ForegroundColor DarkGray
        Write-Host '   [3] 보고서 A : 전체 정책 간 중복 / 충돌 설정'
        Write-Host '   [4] 보고서 B : 사용자 / 그룹 / 디바이스 대상별 실효 중복 · 충돌'
        Write-Host '   [5] 보고서 C : 최적화 설계안 (A + B → 제안 정책 설계)'
        Write-Host '   [6] 전체 분석 일괄 실행 (A → B(선택) → C)'
        Write-Host '   [7] 제안 Settings Catalog 정책 배포 (미할당 상태, 검토용)'
        Write-Host '  --- 데모 / 운영 ---' -ForegroundColor DarkGray
        Write-Host '   [D] 고객 데모 메뉴  >'
        Write-Host '   [U] 결과 확인 UI 경로'
        Write-Host '   [S] 상태 / 추적 객체 보기'
        Write-Host '   [R] 보고서 폴더 열기'
        Write-Host '   [C] 정리(Cleanup) 메뉴  >'
        Write-Host '   [Q] 종료'
        $c = (Read-Host '  선택').Trim().ToUpper()
        if ($c -eq 'Q') { break }
        $pause = $true
        try {
            switch ($c) {
                '0' { Invoke-IPOPrereqCheck }
                '1' { Connect-IPOGraph -Mode Read -Force -ChooseMethod }
                '2' { $script:Inventory = $null; Invoke-IPOInventory }
                '3' { Invoke-IPOReportA }
                '4' { $t = @(Read-IPOTargets); if ($t.Count) { Invoke-IPOReportB -Targets $t } }
                '5' { Invoke-IPOReportC }
                '6' {
                    Invoke-IPOReportA -NoOpen
                    if (Read-IPOYesNo '  대상별 분석(보고서 B)도 함께 실행할까요?' $true) { $t = @(Read-IPOTargets); if ($t.Count) { Invoke-IPOReportB -Targets $t -NoOpen } }
                    Invoke-IPOReportC -NoOpen
                    foreach ($f in @($script:State.LastReportA, $script:State.LastReportB, $script:State.LastReportC)) { if ($f) { Open-IPOPath $f } }
                }
                '7' { Invoke-IPODeployProposed }
                'D' { Show-IPODemoMenu; $pause = $false }
                'U' { Show-IPOUiPaths }
                'S' { Show-IPOState }
                'R' { Open-IPOPath $script:Paths.Reports }
                'C' { Show-IPOCleanupMenu; $pause = $false }
                default { Write-IPOLog '잘못된 선택입니다.' WARN }
            }
        } catch { Write-IPOErrorRecord $_ }
        if ($pause -and -not $script:ExitRequested) { Suspend-IPO }
    }
    Write-Host ''
    Write-Host '  종료합니다. Graph 세션은 PowerShell 창을 닫거나 정리 메뉴 [6] Graph 세션 연결 해제 전까지 로그인 상태로 유지됩니다.' -ForegroundColor DarkGray
}
#endregion

#region ===== 14. Entry point ==================================================
Initialize-IPOFolders
$script:LogFile = Join-Path $script:Paths.Logs ('ipo_{0}.log' -f (Get-Date -Format 'yyyyMMdd'))
$script:State = Get-IPOState
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
if ($script:IsWin -and $PSVersionTable.PSVersion.Major -lt 6) {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
}
# dot-source(. .\script.ps1) 시에는 메뉴를 띄우지 않고 함수만 로드 (자동화/테스트용)
if ($MyInvocation.InvocationName -ne '.') { Start-IPOMenu }
#endregion
