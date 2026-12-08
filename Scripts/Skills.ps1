param(
    [string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = 'Stop'

# 权威层：`.agents/skills` 是跨代理标准位置（Codex 及其它读取该目录的代理原生支持）。
# 适配层：`.claude/skills` 只是 Claude Code 的入口壳，规则正文一律指向权威层。
$AuthoritativeRoot = Join-Path $RepositoryRoot '.agents\skills'
$AdapterRoot = Join-Path $RepositoryRoot '.claude\skills'

$ExpectedNames = @(
    'async-audit',
    'crypto-audit',
    'debug-cpp',
    'error-leak-audit',
    'map-config',
    'memory-audit',
    'parse-proxylog',
    'prism-coding-style',
    'prism-doxygen-style',
    'protocol-handler',
    'recognition-audit',
    'test-workflow',
    'transport-audit'
)

$RetiredSkillNames = @(
    'analyze-module',
    'audit-memory',
    'co-lifecycle-audit',
    'concurrency-audit',
    'coroutine-audit',
    'dpi-audit',
    'enforce-coding',
    'error-chain-audit',
    'leak-audit',
    'mux-audit',
    'pool-audit',
    'probe-audit',
    'replay-audit',
    'review-test',
    'traffic-audit',
    'tunnel-audit',
    'write-test'
)

$ForbiddenPatterns = @(
    'benchmarks/',
    'handshake/recognition',
    'session::diversion',
    'fault::code',
    'exception::deviant',
    'src/configuration\.json',
    'H:/wiki',
    'src/project',
    'pipeline/protocols',
    'forward_add_test',
    'scaffold_harness_docs\.py',
    'pre-exec-cleanup',
    'AddProductionTest',
    'AddPreviewTest',
    'AddContractTest',
    'Test/TestSupport/Preview/'
)

# 适配层允许的最大行数：壳只能是指路牌，不能把规则正文复制回来。
$AdapterMaxLines = 20

$Failures = [System.Collections.Generic.List[string]]::new()

function Get-FrontmatterField {
    param([Parameter(Mandatory)][string]$Content, [Parameter(Mandatory)][string]$Field)
    $Match = [regex]::Match($Content, "(?m)^$([regex]::Escape($Field)):\s*(.+?)\s*$")
    if ($Match.Success) { return $Match.Groups[1].Value }
    return $null
}

function Get-SkillNames {
    param([Parameter(Mandatory)][string]$Root)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Root -Directory | Where-Object {
        Test-Path -LiteralPath (Join-Path $_.FullName 'SKILL.md') -PathType Leaf
    } | ForEach-Object Name | Sort-Object)
}

function Test-PathReferences {
    param([Parameter(Mandatory)][string]$Content, [Parameter(Mandatory)][string]$SkillFile)
    $PathReferences = [regex]::Matches(
        $Content,
        '`((?:Include|Src|Test|Scripts|Docs|Web|logs)/[^`\r\n]+)`')
    foreach ($PathMatch in $PathReferences) {
        $Reference = $PathMatch.Groups[1].Value
        if ($Reference -match '[<>*?]' -or $Reference -match '\$\{') { continue }
        $RelativePath = $Reference -replace '#.*$', '' -replace ':\d+(?:-\d+)?$', ''
        $CandidatePath = Join-Path $RepositoryRoot $RelativePath
        if (-not (Test-Path -LiteralPath $CandidatePath)) {
            $Failures.Add("Missing skill path reference '$Reference': $SkillFile")
        }
    }
}

if (-not (Test-Path -LiteralPath $AuthoritativeRoot -PathType Container)) {
    $Failures.Add("Missing authoritative skill root: $AuthoritativeRoot")
}

$AuthoritativeNames = Get-SkillNames -Root $AuthoritativeRoot
$ExpectedSorted = @($ExpectedNames | Sort-Object)
foreach ($Name in $ExpectedSorted) {
    if ($Name -notin $AuthoritativeNames) {
        $Failures.Add("Missing authoritative skill directory: $Name")
    }
}
foreach ($Name in $AuthoritativeNames) {
    if ($Name -notin $ExpectedSorted) {
        $Failures.Add("Unexpected authoritative skill directory: $Name")
    }
}

foreach ($Directory in Get-ChildItem -LiteralPath $AuthoritativeRoot -Directory -ErrorAction SilentlyContinue) {
    $SkillFile = Join-Path $Directory.FullName 'SKILL.md'
    if (-not (Test-Path -LiteralPath $SkillFile -PathType Leaf)) {
        $Failures.Add("Missing SKILL.md: $($Directory.Name)")
        continue
    }

    $Content = Get-Content -LiteralPath $SkillFile -Raw
    if ($Content -notmatch '(?ms)^---\s*\r?\n.*?^---\s*\r?\n') {
        $Failures.Add("Missing frontmatter: $SkillFile")
    }

    $SkillName = Get-FrontmatterField -Content $Content -Field 'name'
    if (-not $SkillName) {
        $Failures.Add("Invalid or missing skill name: $SkillFile")
    }
    elseif ($SkillName -notmatch '^[a-z0-9]+(?:-[a-z0-9]+)*$') {
        $Failures.Add("Skill name must be lowercase kebab-case: $SkillFile")
    }
    elseif ($SkillName -ne $Directory.Name) {
        $Failures.Add("Directory/name mismatch: $SkillFile")
    }

    if ($Content -notmatch '(?m)^description:\s*\S+') {
        $Failures.Add("Missing description: $SkillFile")
    }

    foreach ($Pattern in $ForbiddenPatterns) {
        if ($Content -cmatch $Pattern) {
            $Failures.Add("Stale or forbidden reference '$Pattern': $SkillFile")
        }
    }
    foreach ($Retired in $RetiredSkillNames) {
        if ($Content -cmatch "(?<![a-z0-9-])$([regex]::Escape($Retired))(?![a-z0-9-])") {
            $Failures.Add("Retired skill reference '$Retired': $SkillFile")
        }
    }

    Test-PathReferences -Content $Content -SkillFile $SkillFile
}

foreach ($File in Get-ChildItem -LiteralPath $AuthoritativeRoot -Recurse -File -ErrorAction SilentlyContinue) {
    if ($File.Name -ne 'SKILL.md') {
        $Failures.Add("Untracked authoritative skill support file: $($File.FullName)")
    }
    if ($File.Extension -eq '.py') {
        $Failures.Add("Python skill file is not allowed: $($File.FullName)")
    }
}

# 适配层：目录集合必须与权威层一致；每个壳的 frontmatter 与权威副本逐字一致，正文只允许指路。
$AdapterNames = Get-SkillNames -Root $AdapterRoot
foreach ($Name in $AuthoritativeNames) {
    if ($Name -notin $AdapterNames) {
        $Failures.Add("Missing Claude adapter skill directory: $Name")
    }
}
foreach ($Name in $AdapterNames) {
    if ($Name -notin $AuthoritativeNames) {
        $Failures.Add("Unexpected Claude adapter skill directory: $Name")
    }
}

foreach ($Name in $AdapterNames) {
    $AdapterFile = Join-Path (Join-Path $AdapterRoot $Name) 'SKILL.md'
    $AuthoritativeFile = Join-Path (Join-Path $AuthoritativeRoot $Name) 'SKILL.md'
    if (-not (Test-Path -LiteralPath $AdapterFile -PathType Leaf)) { continue }
    if (-not (Test-Path -LiteralPath $AuthoritativeFile -PathType Leaf)) { continue }

    $AdapterContent = Get-Content -LiteralPath $AdapterFile -Raw
    $AuthoritativeContent = Get-Content -LiteralPath $AuthoritativeFile -Raw

    foreach ($Field in @('name', 'description')) {
        $AdapterValue = Get-FrontmatterField -Content $AdapterContent -Field $Field
        $AuthoritativeValue = Get-FrontmatterField -Content $AuthoritativeContent -Field $Field
        if ($AdapterValue -ne $AuthoritativeValue) {
            $Failures.Add("Claude adapter frontmatter '$Field' drifted from authoritative copy: $Name")
        }
    }

    $Pointer = ".agents/skills/$Name/SKILL.md"
    if (-not $AdapterContent.Contains($Pointer)) {
        $Failures.Add("Claude adapter does not point at the authoritative copy: $Name")
    }

    $AdapterLines = @(Get-Content -LiteralPath $AdapterFile).Count
    if ($AdapterLines -gt $AdapterMaxLines) {
        $Failures.Add("Claude adapter is too long ($AdapterLines > $AdapterMaxLines): $Name")
    }

    foreach ($Pattern in $ForbiddenPatterns) {
        if ($AdapterContent -cmatch $Pattern) {
            $Failures.Add("Stale or forbidden reference '$Pattern': $AdapterFile")
        }
    }

    Test-PathReferences -Content $AdapterContent -SkillFile $AdapterFile
}

foreach ($File in Get-ChildItem -LiteralPath $AdapterRoot -Recurse -File -ErrorAction SilentlyContinue) {
    if ($File.Name -ne 'SKILL.md') {
        $Failures.Add("Untracked Claude adapter support file: $($File.FullName)")
    }
}

foreach ($RulesFile in @(
    (Join-Path $RepositoryRoot 'AGENTS.md'),
    (Join-Path $RepositoryRoot 'CLAUDE.md')
)) {
    if (-not (Test-Path -LiteralPath $RulesFile -PathType Leaf)) { continue }
    $RulesContent = Get-Content -LiteralPath $RulesFile -Raw
    $References = @([regex]::Matches($RulesContent, '\.agents[\\/]skills[\\/]([a-z0-9-]+)') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    foreach ($Reference in $References) {
        if ($Reference -notin $ExpectedNames) {
            $Failures.Add("Unknown authoritative skill reference '$Reference': $RulesFile")
        }
    }
}

if ($Failures.Count -gt 0) {
    $Failures | ForEach-Object { "FAIL: $_" }
    exit 1
}

"OK: $($ExpectedNames.Count) authoritative skills + $($AdapterNames.Count) Claude adapters validated"
