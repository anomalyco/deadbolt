# Installs the pinned Blood Windows x64 compiler (SHA-256 verified against
# scripts/blood-rev), stages gitignored pkg/{abi,ui,verify} from the pinned
# v0.0.23 win2 snapshot via real copy (no NTFS junctions), and fetches the
# locked `source: .Blood` dependencies (tls, zip) from package.lock.
#
# Compatible with Windows PowerShell 5.1 and PowerShell 7+. Pure ASCII.
# Prints the directory holding blood.exe on stdout.
[CmdletBinding()]
param(
    [string]$DestDir = '',
    [string]$BloodZip = '',
    [string]$BloodBin = '',
    [string]$PkgArchive = '',
    [switch]$SkipFetch
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Read-BloodRev {
    param([string]$Path)
    $map = @{}
    foreach ($raw in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
        $eq = $line.IndexOf('=')
        if ($eq -le 0) { continue }
        $k = $line.Substring(0, $eq).Trim()
        $v = $line.Substring($eq + 1).Trim()
        $map[$k] = $v
    }
    return $map
}

function Assert-Sha256 {
    param([string]$Path, [string]$Expected, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing ${Label}: $Path"
    }
    $got = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $want = $Expected.Trim().ToLowerInvariant()
    if ($got -ne $want) {
        throw "SHA-256 mismatch for $Label ($Path): expected $want, got $got"
    }
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments, [string]$Label)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($rc -ne 0) {
        $text = ($out | ForEach-Object { $_.ToString() }) -join "`n"
        throw "$Label failed (exit $rc):`n$text"
    }
    return $out
}

function Remove-TreeSafe {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        [System.IO.Directory]::Delete($Path, $false)
        return
    }
    Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if (($_.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            $_.Attributes = $_.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
    }
    Remove-Item -LiteralPath $Path -Recurse -Force
}

$rootDir = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$rev = Read-BloodRev -Path (Join-Path (Join-Path $rootDir 'scripts') 'blood-rev')

foreach ($req in @('BLOOD_REPO', 'BLOOD_TAG', 'TOOLCHAIN_WINDOWS_X86_64_SHA256', 'PKG_WIN2_REPO', 'PKG_WIN2_TAG', 'PKG_WIN2_ASSET', 'PKG_WIN2_SHA256')) {
    if (-not $rev.ContainsKey($req) -or [string]::IsNullOrWhiteSpace($rev[$req])) {
        throw "Missing $req in scripts/blood-rev"
    }
}

$tarExe = Join-Path (Join-Path $env:WINDIR 'System32') 'tar.exe'
if (-not (Test-Path -LiteralPath $tarExe -PathType Leaf)) {
    throw "Missing Windows tar.exe at $tarExe"
}

if ([string]::IsNullOrWhiteSpace($DestDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
        $DestDir = Join-Path $env:RUNNER_TEMP 'blood-toolchain'
    } else {
        $DestDir = Join-Path (Join-Path $rootDir '.build') 'blood-toolchain'
    }
}
New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
$DestDir = (Resolve-Path -LiteralPath $DestDir).Path

$tmpDir = Join-Path $DestDir ('.tmp.' + [System.Guid]::NewGuid().ToString('N').Substring(0, 12))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $tag = $rev['BLOOD_TAG']
    $ver = if ($tag.StartsWith('v')) { $tag.Substring(1) } else { $tag }
    $resolvedBin = ''
    $binDir = ''

    if (-not [string]::IsNullOrWhiteSpace($BloodBin)) {
        if (-not (Test-Path -LiteralPath $BloodBin -PathType Leaf)) {
            throw "Provided -BloodBin does not exist: $BloodBin"
        }
        $resolvedBin = (Resolve-Path -LiteralPath $BloodBin).Path
        $binDir = Split-Path -Parent $resolvedBin
    } else {
        $zipName = "blood-$ver-windows-x86_64.zip"
        $zipPath = $BloodZip
        if ([string]::IsNullOrWhiteSpace($zipPath)) {
            $zipPath = Join-Path $tmpDir $zipName
            $url = "https://github.com/$($rev['BLOOD_REPO'])/releases/download/$tag/$zipName"
            [Console]::Error.WriteLine("Downloading $url")
            $curlExe = Join-Path (Join-Path $env:WINDIR 'System32') 'curl.exe'
            if (Test-Path -LiteralPath $curlExe -PathType Leaf) {
                $null = Invoke-Native -Exe $curlExe -Arguments @('-fsSL', '--retry', '3', '--retry-delay', '2', '-o', $zipPath, $url) -Label 'curl blood zip'
            } else {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing
            }
        }
        Assert-Sha256 -Path $zipPath -Expected $rev['TOOLCHAIN_WINDOWS_X86_64_SHA256'] -Label $zipName

        $stageInstall = Join-Path $tmpDir 'install'
        New-Item -ItemType Directory -Force -Path $stageInstall | Out-Null
        $null = Invoke-Native -Exe $tarExe -Arguments @('-xf', $zipPath, '-C', $stageInstall) -Label 'extract blood zip'

        $checkExe = Join-Path (Join-Path $stageInstall 'bin') 'blood.exe'
        $checkSys = Join-Path (Join-Path (Join-Path (Join-Path $stageInstall 'share') 'blood') 'std-store') 'sysroot.k2'
        if (-not (Test-Path -LiteralPath $checkExe -PathType Leaf) -or -not (Test-Path -LiteralPath $checkSys -PathType Leaf)) {
            throw "Expected bin\blood.exe and share\blood\std-store\sysroot.k2 in $zipName"
        }

        $finalDest = Join-Path $DestDir "$tag-windows-x86_64"
        Remove-TreeSafe -Path $finalDest
        Move-Item -LiteralPath $stageInstall -Destination $finalDest
        $binDir = Join-Path $finalDest 'bin'
        $resolvedBin = Join-Path $binDir 'blood.exe'
    }

    # Stage pkg/{abi,ui,verify} via real copy (Blood 0.0.23 rejects NTFS junctions for pkg/*).
    $pkgAsset = $rev['PKG_WIN2_ASSET']
    $pkgPath = $PkgArchive
    if ([string]::IsNullOrWhiteSpace($pkgPath) -and -not [string]::IsNullOrWhiteSpace($env:PKG_WIN2_ARCHIVE)) {
        $pkgPath = $env:PKG_WIN2_ARCHIVE
    }
    if ([string]::IsNullOrWhiteSpace($pkgPath)) {
        $ghCmd = Get-Command 'gh' -ErrorAction SilentlyContinue
        if ($null -eq $ghCmd) {
            throw "gh CLI is required to download $pkgAsset from $($rev['PKG_WIN2_REPO']) (or pass -PkgArchive)"
        }
        [Console]::Error.WriteLine("Downloading $pkgAsset from $($rev['PKG_WIN2_REPO']) ($($rev['PKG_WIN2_TAG']))")
        $null = Invoke-Native -Exe $ghCmd.Source -Arguments @(
            'release', 'download', $rev['PKG_WIN2_TAG'],
            '--repo', $rev['PKG_WIN2_REPO'],
            '--pattern', $pkgAsset,
            '--dir', $tmpDir
        ) -Label 'gh release download pkg-win2'
        $pkgPath = Join-Path $tmpDir $pkgAsset
    }
    Assert-Sha256 -Path $pkgPath -Expected $rev['PKG_WIN2_SHA256'] -Label $pkgAsset

    $pkgStage = Join-Path $tmpDir 'pkg-stage'
    New-Item -ItemType Directory -Force -Path $pkgStage | Out-Null
    $null = Invoke-Native -Exe $tarExe -Arguments @('-xzf', $pkgPath, '-C', $pkgStage, 'pkg/abi', 'pkg/ui', 'pkg/verify') -Label 'extract pkg-win2'

    $repoPkg = Join-Path $rootDir 'pkg'
    foreach ($sub in @('abi', 'ui', 'verify')) {
        $srcSub = Join-Path (Join-Path $pkgStage 'pkg') $sub
        $srcManifest = Join-Path $srcSub 'package.blood'
        if (-not (Test-Path -LiteralPath $srcManifest -PathType Leaf)) {
            throw "Staged pkg\$sub\package.blood missing from $pkgAsset"
        }
        $dstSub = Join-Path $repoPkg $sub
        Remove-TreeSafe -Path $dstSub
        Copy-Item -LiteralPath $srcSub -Destination $dstSub -Recurse -Force
    }

    if (-not $SkipFetch) {
        if ([string]::IsNullOrWhiteSpace($env:BLOOD_CACHE_DIR) -and -not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
            $env:BLOOD_CACHE_DIR = Join-Path $env:RUNNER_TEMP 'blood-cache'
            New-Item -ItemType Directory -Force -Path $env:BLOOD_CACHE_DIR | Out-Null
        }
        Push-Location -LiteralPath $rootDir
        try {
            $null = Invoke-Native -Exe $resolvedBin -Arguments @('--no-color', 'pkg', 'fetch') -Label 'blood pkg fetch'
            $null = Invoke-Native -Exe $resolvedBin -Arguments @('--no-color', '--frozen', 'pkg', 'lock') -Label 'blood --frozen pkg lock'
        } finally {
            Pop-Location
        }
    }

    [Console]::Error.WriteLine("Ready: Blood $tag (windows-x86_64) at $binDir; staged pkg/{abi,ui,verify}")
    Write-Output $binDir
} finally {
    Remove-TreeSafe -Path $tmpDir
}
