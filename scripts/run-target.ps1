# 一键跑一个目标的 nutex 扫描（默认使用 example.com 占位目标）
#
# 用法：
#   pwsh -File scripts\run-target.ps1
#   pwsh -File scripts\run-target.ps1 -Target https://example.com/ -Rps 4 -MaxSteps 30
#   pwsh -File scripts\run-target.ps1 -Cookie "discuz_2132_auth=...; discuz_2132_saltkey=..."
#   pwsh -File scripts\run-target.ps1 -Resume          # 续测已有 workspace（不重新爬）
#
# 说明：cookie 只用于 /api/session 注入，脚本不会打印它；注入后引擎会先做一次
# 登录态探针（check_url 默认 /home.php?mod=spacecp），返回 logged_in 才算真登录。

param(
    [string]$Target = "https://example.com/",
    [int]$ApiPort = 8898,
    [double]$Rps = 6,
    [int]$MaxPages = 120,
    [int]$MaxDepth = 3,
    [int]$AgentWorkers = 3,
    [int]$MaxSteps = 24,
    [string]$Cookie = "",
    [string]$CheckUrl = "/home.php?mod=spacecp",
    [switch]$Resume,
    [int]$WaitMinutes = 45
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'bin'
$daemon = Join-Path $root 'daemon'
$exe = Join-Path $bin 'nutexd.exe'
$workdir = Join-Path $bin 'nutex-data'

function Say($msg) { Write-Host "[nutex] $msg" -ForegroundColor Cyan }

# ── 1) 需要时构建（源码比二进制新就重建）
if (-not (Test-Path $exe)) {
    Say "二进制不存在，开始构建…"
    Push-Location $daemon
    try { go build -o $exe ./cmd/nutexd } finally { Pop-Location }
} else {
    $newestSrc = Get-ChildItem $daemon -Recurse -Include *.go, *.html -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newestSrc -and $newestSrc.LastWriteTime -gt (Get-Item $exe).LastWriteTime) {
        Say "源码比二进制新，重新构建…"
        Push-Location $daemon
        try { go build -o $exe ./cmd/nutexd } finally { Pop-Location }
    }
}

# ── 2) 选一个空闲端口起控制台
while (Get-NetTCPConnection -State Listen -LocalPort $ApiPort -ErrorAction SilentlyContinue) {
    $ApiPort++
}
$base = "http://127.0.0.1:$ApiPort"
$outLog = Join-Path $bin 'console.out'
$errLog = Join-Path $bin 'console.err'
Say "启动控制台 $base（日志 bin\console.out）"
$proc = Start-Process -FilePath $exe `
    -ArgumentList @('-workdir', $workdir, '-api', "127.0.0.1:$ApiPort") `
    -RedirectStandardOutput $outLog -RedirectStandardError $errLog `
    -WindowStyle Hidden -PassThru

try {
    # 等 API 起来
    $ok = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        try { Invoke-RestMethod -Uri "$base/api/health" -TimeoutSec 2 | Out-Null; $ok = $true; break } catch {}
    }
    if (-not $ok) { throw "控制台没起来，看 bin\console.err" }

    # ── 3) （可选）注入会话并验证
    if ($Cookie) {
        $sbody = @{ role = 'operator1'; cookie = $Cookie; check_url = $CheckUrl } | ConvertTo-Json
        $sres = Invoke-RestMethod -Uri "$base/api/session" -Method Post -Body $sbody -ContentType 'application/json'
        $state = $sres.check.state
        Say "会话注入：$($sres.role)，探针 = $state（$($sres.check.note)）"
        if ($state -ne 'logged_in') {
            Say "⚠ 探针未确认登录态 —— 后续会按匿名视角测；Cookie 可能过期或缺配套项" -ForegroundColor Yellow
        }
    }

    # ── 4) 启动扫描
    $body = @{
        target       = $Target
        crawl        = -not $Resume
        resume       = [bool]$Resume
        agentic      = $true
        agent_workers = $AgentWorkers
        max_steps    = $MaxSteps
        auto_login   = $false
    } | ConvertTo-Json
    Invoke-RestMethod -Uri "$base/api/targets" -Method Post -Body $body -ContentType 'application/json' | Out-Null
    Say "已启动：$Target（rps 由控制台配置，agentic=$AgentWorkers workers，max_steps=$MaxSteps）"

    # ── 5) 轮询直到结束
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    $lastPhase = ""
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        try { $s = Invoke-RestMethod -Uri "$base/api/status" -TimeoutSec 5 } catch { continue }
        if ($s.phase -ne $lastPhase) {
            Say "阶段：$($s.phase)  流量=$($s.store.exchanges) 探测=$($s.store.probes) 结论=$($s.findings)"
            $lastPhase = $s.phase
        }
        if (-not $s.active -and ($s.phase -eq 'REPORTED' -or $s.phase -eq 'STOPPED')) { break }
    }

    # ── 6) 汇总
    $final = Invoke-RestMethod -Uri "$base/api/status"
    $findings = Invoke-RestMethod -Uri "$base/api/findings"
    $asset = Invoke-RestMethod -Uri "$base/api/asset"
    Say "结束：phase=$($final.phase) 结论=$(@($findings).Count) 目标=$($asset.summary)"
    if ($findings) {
        $findings | ForEach-Object { Write-Host ("  [{0}] {1}  {2}" -f $_.severity, $_.vuln_class, $_.url) }
    } else {
        Say "0 条确认结论（看控制台「资产信息」页确认打到了什么）"
    }
    Say "报告页：$base/#report   资产页：$base/#asset"
} finally {
    Say "控制台仍在后台运行（PID $($proc.Id)），关掉它用：Stop-Process -Id $($proc.Id)"
}
