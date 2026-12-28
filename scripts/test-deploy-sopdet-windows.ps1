#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Assert-True {
    param(
        [Parameter(Mandatory = $true)][bool]$Condition,
        [Parameter(Mandatory = $true)][string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Invoke-DeployAsSystem {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$DeployScript,
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256,
        [Parameter(Mandatory = $true)][string]$ScratchRoot
    )

    $caseRoot = Join-Path $ScratchRoot $Name
    New-Item -ItemType Directory -Path $caseRoot -Force | Out-Null
    $configPath = Join-Path $caseRoot 'config.clixml'
    $resultPath = Join-Path $caseRoot 'result.clixml'
    $harnessPath = Join-Path $caseRoot 'invoke.ps1'
    $taskName = "sopdet-installer-$([Guid]::NewGuid().ToString('N'))"

    [pscustomobject]@{
        DeployScript  = $DeployScript
        Url           = $Url
        InstallDir    = $InstallDir
        ExpectedHash  = $ExpectedSha256
        ResultPath    = $resultPath
    } | Export-Clixml -LiteralPath $configPath

    @'
param([Parameter(Mandatory = $true)][string]$ConfigPath)
$ErrorActionPreference = 'Stop'
$config = Import-Clixml -LiteralPath $ConfigPath
# The caller polls for ResultPath, so publish it only once it is complete.
$partialPath = "$($config.ResultPath).partial"
try {
    $output = (& $config.DeployScript `
        -Url $config.Url `
        -InstallDir $config.InstallDir `
        -ExpectedSha256 $config.ExpectedHash `
        -DownloadOnly 2>&1 | Out-String).Trim()
    [pscustomobject]@{
        Succeeded = $true
        Output    = $output
        Message   = ''
    } | Export-Clixml -LiteralPath $partialPath
} catch {
    [pscustomobject]@{
        Succeeded = $false
        Output    = ''
        Message   = $_.Exception.Message
    } | Export-Clixml -LiteralPath $partialPath
}
Move-Item -LiteralPath $partialPath -Destination $config.ResultPath
'@ | Set-Content -LiteralPath $harnessPath -Encoding UTF8

    $quotedHarness = '"{0}"' -f $harnessPath
    $quotedConfig = '"{0}"' -f $configPath
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $quotedHarness -ConfigPath $quotedConfig"
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal | Out-Null
        Start-ScheduledTask -TaskName $taskName

        $deadline = [DateTime]::UtcNow.AddMinutes(3)
        while (-not (Test-Path -LiteralPath $resultPath)) {
            if ([DateTime]::UtcNow -ge $deadline) {
                $info = Get-ScheduledTaskInfo -TaskName $taskName
                throw "SYSTEM deploy case '$Name' timed out (last task result $($info.LastTaskResult))"
            }
            Start-Sleep -Milliseconds 500
        }
        return Import-Clixml -LiteralPath $resultPath
    } finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$deployScript = Join-Path $PSScriptRoot 'Deploy-Sopdet.ps1'
$testId = [Guid]::NewGuid().ToString('N')
$scratchRoot = Join-Path $env:ProgramData "sopdet-installer-ci-$testId"
$payloadRoot = Join-Path $scratchRoot 'payload'
$payloadPath = Join-Path $payloadRoot 'sopdet-test.exe'
$httpProcess = $null

try {
    New-Item -ItemType Directory -Path $payloadRoot -Force | Out-Null
    Push-Location $repoRoot
    try {
        & go build -o $payloadPath ./cmd/sopdet
        if ($LASTEXITCODE -ne 0) {
            throw "could not build the disposable installer payload (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }
    $expectedHash = (Get-FileHash -LiteralPath $payloadPath -Algorithm SHA256).Hash.ToLowerInvariant()

    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()

    $httpProcess = Start-Process -FilePath 'python.exe' `
        -ArgumentList @('-m', 'http.server', $port, '--bind', '127.0.0.1', '--directory', $payloadRoot) `
        -WindowStyle Hidden -PassThru
    $payloadUrl = "http://127.0.0.1:$port/sopdet-test.exe"
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ($true) {
        try {
            Invoke-WebRequest -Uri $payloadUrl -UseBasicParsing -TimeoutSec 2 | Out-Null
            break
        } catch {
            if ([DateTime]::UtcNow -ge $deadline) {
                throw "disposable payload server did not become ready: $($_.Exception.Message)"
            }
            Start-Sleep -Milliseconds 500
        }
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $hostileDir = Join-Path $env:ProgramData "sopdet-hostile-ci-$testId"
    New-Item -ItemType Directory -Path $hostileDir | Out-Null
    $hostileAcl = Get-Acl -LiteralPath $hostileDir
    $hostileAcl.SetOwner($identity.User)
    $usersSid = New-Object System.Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-32-545'
    $hostileRule = New-Object System.Security.AccessControl.FileSystemAccessRule -ArgumentList @(
        $usersSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $hostileAcl.AddAccessRule($hostileRule)
    Set-Acl -LiteralPath $hostileDir -AclObject $hostileAcl

    $hostile = Invoke-DeployAsSystem `
        -Name 'hostile-owner' `
        -DeployScript $deployScript `
        -Url $payloadUrl `
        -InstallDir $hostileDir `
        -ExpectedSha256 $expectedHash `
        -ScratchRoot $scratchRoot
    Assert-True (-not $hostile.Succeeded) 'SYSTEM deploy unexpectedly accepted an unprivileged-owned install directory'
    Assert-True ($hostile.Message -like '*not owned by SYSTEM or Administrators*') "unexpected hostile-owner error: $($hostile.Message)"

    # A trusted-owned directory can still hold a file planted by a standard user:
    # ProgramData lets Users create files in new subdirectories, and the collector
    # auto-loads inventory.config.json from beside its binary.
    $administratorsSid = New-Object System.Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-32-544'
    $plantedDir = Join-Path $env:ProgramData "sopdet-planted-ci-$testId"
    New-Item -ItemType Directory -Path $plantedDir | Out-Null
    $plantedDirAcl = Get-Acl -LiteralPath $plantedDir
    $plantedDirAcl.SetOwner($administratorsSid)
    Set-Acl -LiteralPath $plantedDir -AclObject $plantedDirAcl
    $plantedFile = Join-Path $plantedDir 'inventory.config.json'
    Set-Content -LiteralPath $plantedFile -Value '{}' -Encoding ASCII
    $plantedFileAcl = Get-Acl -LiteralPath $plantedFile
    $plantedFileAcl.SetOwner($identity.User)
    Set-Acl -LiteralPath $plantedFile -AclObject $plantedFileAcl
    $planted = Invoke-DeployAsSystem `
        -Name 'planted-config' `
        -DeployScript $deployScript `
        -Url $payloadUrl `
        -InstallDir $plantedDir `
        -ExpectedSha256 $expectedHash `
        -ScratchRoot $scratchRoot
    Assert-True (-not $planted.Succeeded) 'SYSTEM deploy unexpectedly accepted an install directory holding an untrusted-owned config'
    Assert-True ($planted.Message -like '*contains an item not owned by SYSTEM or Administrators*') "unexpected planted-config error: $($planted.Message)"

    $junctionTarget = Join-Path $env:ProgramData "sopdet-junction-target-ci-$testId"
    $junctionDir = Join-Path $env:ProgramData "sopdet-junction-ci-$testId"
    New-Item -ItemType Directory -Path $junctionTarget | Out-Null
    New-Item -ItemType Junction -Path $junctionDir -Target $junctionTarget | Out-Null
    $junction = Invoke-DeployAsSystem `
        -Name 'junction' `
        -DeployScript $deployScript `
        -Url $payloadUrl `
        -InstallDir $junctionDir `
        -ExpectedSha256 $expectedHash `
        -ScratchRoot $scratchRoot
    Assert-True (-not $junction.Succeeded) 'SYSTEM deploy unexpectedly accepted a junction install directory'
    Assert-True ($junction.Message -like '*contains a reparse point*') "unexpected junction error: $($junction.Message)"

    $systemDir = Join-Path $env:ProgramData "sopdet-system-ci-$testId"
    $success = Invoke-DeployAsSystem `
        -Name 'system-success' `
        -DeployScript $deployScript `
        -Url $payloadUrl `
        -InstallDir $systemDir `
        -ExpectedSha256 $expectedHash `
        -ScratchRoot $scratchRoot
    Assert-True $success.Succeeded "SYSTEM deploy failed: $($success.Message)"

    $installedPath = Join-Path $systemDir 'sopdet.exe'
    Assert-True (Test-Path -LiteralPath $installedPath -PathType Leaf) 'SYSTEM deploy did not install sopdet.exe'
    $installedHash = (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-True ($installedHash -eq $expectedHash) 'installed payload hash does not match the verified source payload'

    $effective = Get-Acl -LiteralPath $systemDir
    $ownerSid = $effective.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    Assert-True ($ownerSid -eq 'S-1-5-18') "install directory owner is $ownerSid instead of SYSTEM"
    Assert-True $effective.AreAccessRulesProtected 'install directory still inherits access rules'

    $allowedSids = @('S-1-5-18', 'S-1-5-32-544')
    $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
    $rules = @($effective.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
    Assert-True ($rules.Count -eq 2) "install directory has $($rules.Count) explicit rules instead of 2"
    foreach ($rule in $rules) {
        Assert-True ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) "unexpected deny rule for $($rule.IdentityReference.Value)"
        Assert-True ($allowedSids -contains $rule.IdentityReference.Value) "unexpected install-directory principal $($rule.IdentityReference.Value)"
        Assert-True (($rule.FileSystemRights -band $fullControl) -eq $fullControl) "principal $($rule.IdentityReference.Value) lacks FullControl"
    }

    Write-Output 'installer hardening runtime checks passed under SYSTEM'
} finally {
    if ($httpProcess -and -not $httpProcess.HasExited) {
        Stop-Process -Id $httpProcess.Id -Force -ErrorAction SilentlyContinue
    }
    foreach ($path in @(
        (Join-Path $env:ProgramData "sopdet-junction-ci-$testId"),
        (Join-Path $env:ProgramData "sopdet-junction-target-ci-$testId"),
        (Join-Path $env:ProgramData "sopdet-hostile-ci-$testId"),
        (Join-Path $env:ProgramData "sopdet-planted-ci-$testId"),
        (Join-Path $env:ProgramData "sopdet-system-ci-$testId"),
        $scratchRoot
    )) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
