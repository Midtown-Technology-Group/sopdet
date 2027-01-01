# Run just the single-file package's delivery phase with in-memory replies.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'powershell/Invoke-SopdetInventory.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $statement.Name -ne 'Invoke-IngestPost') {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}
$start = @($ast.EndBlock.Statements | Where-Object {
    $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$script:Summarized'
})
if ($start.Count -ne 1) { throw 'Cannot locate delivery phase' }
$deliver = [scriptblock]::Create($ast.Extent.Text.Substring($start[0].Extent.StartOffset))

function Invoke-IngestPost {
    $wire = $args[2] | ConvertFrom-Json
    $script:Posts += ($wire.payload | ConvertFrom-Json)
    if ($script:Posts.Count -eq 2) { throw 'Synthetic outage' }
    if ($script:Posts.Count -eq 4) { return [pscustomobject]@{ status = 'Failed' } }
    if ($script:Posts.Count -eq 7) {
        # This file arrives after Send-Ingest has already listed the queue.
        $scope = Get-SpoolScope $script:Endpoint ''
        Write-Utf8 -Path (Join-Path $root "Sopdet\spool\$scope\late.json") -Text $args[2]
    }
    return [pscustomobject]@{ status = 'Success' }
}

function Invoke-TestScan([string]$Version) {
    Add-Entity -Type software -Records @([ordered]@{ key = 'example'; version = $Version })
    return (& $deliver | ConvertFrom-Json)
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('sopdet-replay-' + [guid]::NewGuid())
$previous = $env:LOCALAPPDATA
try {
    $env:LOCALAPPDATA = $root
    $script:Endpoint = 'https://example.invalid/ingest'
    $script:StatePath = Join-Path $root 'state.json'
    $script:Delta = $true
    $script:CollectionProfile = 'full'
    [switch]$script:Compress = $false
    $script:MaxRetries = 1
    $script:ChunkBytes = 900000
    $script:Identity = @{ device_id = 'synthetic'; device_id_source = 'instance' }
    $script:agentInfo = @{ name = 'sopdet'; version = 'test'; os = 'windows' }
    $script:decorators = @{}
    $script:SchemaVersion = 2
    $script:EntityErrors = @{}
    $script:NowIso = '2026-01-01T00:00:00Z'
    $script:Truncated = New-Object System.Collections.Generic.List[string]
    $script:Entities = [ordered]@{}
    $script:Posts = @()

    if (-not (Invoke-TestScan 'A').posted) { throw 'Initial snapshot failed' }
    $outage = Invoke-TestScan 'B'
    if ($outage.posted -or $outage.spooled -ne 1) { throw 'Expected one spooled delta' }

    # A temporarily unreadable baseline must stop even a non-delta replay.
    $script:Delta = $false
    $savedPath = $script:StatePath
    $script:StatePath = $root
    $blocked = $false
    try { Invoke-TestScan 'A' | Out-Null } catch { $blocked = $_.Exception.Message -eq 'Cannot read delta state before replay.' }
    if (-not $blocked -or $script:Posts.Count -ne 2) { throw 'Replayed with unreadable state' }
    $script:StatePath = $savedPath
    $script:Delta = $true

    # Both actions can leave the old baseline in place if the spool appears after planning.
    foreach ($action in 'delta', 'snapshot') {
        $blocked = $false
        try {
            Send-Ingest -Header @{ action = $action } -Entities $script:Entities -Url $script:Endpoint `
                -SpoolDir (Join-Path $root 'Sopdet\spool') -MaxRetries 1 -ChunkBytes $script:ChunkBytes | Out-Null
        } catch { $blocked = $_.Exception.Message -eq 'Pending inventory requires a snapshot prepared for replay.' }
        if (-not $blocked -or $script:Posts.Count -ne 2) { throw "Unplanned replay before $action" }
    }

    $failed = Invoke-TestScan 'A'
    if ($failed.posted -or $failed.spooled -or $failed.unconfirmed.Count -ne 1 -or (Test-Path -LiteralPath $savedPath)) {
        throw 'Failed repair advanced or retained a baseline'
    }
    $repair = Invoke-TestScan 'A'
    $next = Invoke-TestScan 'A'
    if (-not $repair.posted -or -not $next.posted) { throw 'Recovery did not complete' }
    $expected = 'snapshot,delta,delta,snapshot,snapshot,delta'
    if (($script:Posts.action -join ',') -ne $expected) {
        throw "Expected $expected, got $($script:Posts.action -join ',')"
    }
    if ($script:Posts[2].scan_id -ne $outage.scan_id -or $script:Posts[2].entities.software.changed[0].version -ne 'B' -or
        $script:Posts[3].base_scan_id -or $script:Posts[3].entities.software.records[0].version -ne 'A' -or $script:Posts[4].base_scan_id -or
        $script:Posts[4].entities.software.records[0].version -ne 'A' -or
        $script:Posts[5].base_scan_id -ne $repair.scan_id) {
        throw 'Replay or repair sent the wrong inventory or baseline'
    }
    $late = Invoke-TestScan 'A'
    if ($late.posted -or $late.spooled -ne 1 -or (Read-JsonFile $savedPath $true).scan_id -ne $next.scan_id) {
        throw 'A late arrival allowed the baseline to advance'
    }
    Write-Output 'PowerShell same-target replay, failed snapshot recovery and late arrivals passed'
} finally {
    $env:LOCALAPPDATA = $previous
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Force -Recurse }
}
