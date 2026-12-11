# Self-contained Windows installer & npm launcher verification suite.
# Runs cleanly on BOTH PowerShell 7 (pwsh) and Windows PowerShell 5.1 (powershell.exe).
# Uses isolated temp directories, an isolated Start Menu .lnk path, and an isolated
# HKCU registry test subkey — never touches user PATH, real Start Menu, or real vault data.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$RepoRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..'))
$InstallerScript = [System.IO.Path]::Combine($RepoRoot, 'site\public\install.ps1')
$RunId = [System.Guid]::NewGuid().ToString('N').Substring(0, 12)
$TestRoot = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "deadbolt-win-test-$RunId")
$RegSubKey = "Software\DeadboltInstallerTest\$RunId"
$RegParentKey = "Software\DeadboltInstallerTest"

$script:Passed = 0
$script:Failed = 0
$script:HoldProcs = New-Object 'System.Collections.Generic.List[System.Diagnostics.Process]'

function Assert-True {
    param(
        [Parameter(Mandatory = $true)][bool]$Condition,
        [Parameter(Mandatory = $true)][string]$Message
    )
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
}

function Invoke-TestCase {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        & $Body
        $script:Passed++
        Write-Output "[PASS] $Name"
    } catch {
        $script:Failed++
        Write-Output "[FAIL] $Name :: $($_.Exception.Message)"
    }
}

function Find-CscExe {
    $candidates = @(
        [System.IO.Path]::Combine($env:SystemRoot, 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        [System.IO.Path]::Combine($env:SystemRoot, 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )
    foreach ($c in $candidates) {
        if ([System.IO.File]::Exists($c)) { return $c }
    }
    throw "csc.exe not found under $env:SystemRoot\Microsoft.NET"
}

function Build-DummyExe {
    param(
        [Parameter(Mandatory = $true)][string]$OutExe,
        [Parameter(Mandatory = $true)][string]$VersionString
    )
    $csc = Find-CscExe
    $srcPath = "$OutExe.cs"
    $escaped = $VersionString.Replace('\', '\\').Replace('"', '\"')
    $code = @"
using System;
using System.Threading;

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length >= 1 && args[0] == "--version")
        {
            Console.WriteLine("$escaped");
            return 0;
        }
        if (args.Length >= 3 && args[0] == "debug" && args[1] == "daemon" && args[2] == "stop")
        {
            return 0;
        }
        if (args.Length >= 1 && args[0] == "--hold")
        {
            Thread.Sleep(60000);
            return 0;
        }
        Console.WriteLine("$escaped");
        return 0;
    }
}
"@
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllBytes($srcPath, $utf8NoBom.GetBytes($code))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $csc
    $psi.Arguments = "/nologo /optimize+ /target:exe /out:`"$OutExe`" `"$srcPath`""
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
        throw "csc.exe failed compiling $OutExe (exit $($proc.ExitCode)): $stdout $stderr"
    }
    [System.IO.File]::Delete($srcPath)
}

function New-ZipFromEntries {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][hashtable[]]$Entries
    )
    if ([System.IO.File]::Exists($ZipPath)) {
        [System.IO.File]::Delete($ZipPath)
    }
    $fs = New-Object System.IO.FileStream($ZipPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($spec in $Entries) {
                $entry = $zip.CreateEntry([string]$spec.Name)
                if ($spec.ContainsKey('ExternalAttributes')) {
                    $entry.ExternalAttributes = [int]$spec.ExternalAttributes
                }
                $es = $entry.Open()
                try {
                    if ($spec.ContainsKey('FilePath')) {
                        $bytes = [System.IO.File]::ReadAllBytes([string]$spec.FilePath)
                        $es.Write($bytes, 0, $bytes.Length)
                    } elseif ($spec.ContainsKey('Bytes')) {
                        [byte[]]$bytes = $spec.Bytes
                        $es.Write($bytes, 0, $bytes.Length)
                    }
                } finally {
                    $es.Dispose()
                }
            }
        } finally {
            $zip.Dispose()
        }
    } finally {
        $fs.Dispose()
    }
}

function Initialize-ShortcutReader {
    if ('DeadboltTest.ShortcutInspector' -as [type]) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace DeadboltTest
{
    public sealed class ShortcutInfo
    {
        public string TargetPath;
        public string WorkingDirectory;
        public string AppUserModelId;
    }

    public static class ShortcutInspector
    {
        [DllImport("ole32.dll")]
        private static extern int PropVariantClear(ref PropVariant pvar);

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct PropertyKey
        {
            public Guid fmtid;
            public uint pid;
        }

        [StructLayout(LayoutKind.Explicit, Size = 24)]
        private struct PropVariant
        {
            [FieldOffset(0)]
            public ushort vt;
            [FieldOffset(8)]
            public IntPtr ptr;
        }

        [ComImport]
        [Guid("00021401-0000-0000-C000-000000000046")]
        private class ShellLink
        {
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
            void Resolve(IntPtr hwnd, uint fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
        private interface IPropertyStore
        {
            void GetCount(out uint cProps);
            void GetAt(uint iProp, out PropertyKey pkey);
            void GetValue(ref PropertyKey key, out PropVariant pv);
            void SetValue(ref PropertyKey key, ref PropVariant pv);
            void Commit();
        }

        public static ShortcutInfo Read(string shortcutPath)
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            try
            {
                IPersistFile persist = (IPersistFile)link;
                persist.Load(shortcutPath, 0);

                StringBuilder target = new StringBuilder(1024);
                link.GetPath(target, target.Capacity, IntPtr.Zero, 0);

                StringBuilder workDir = new StringBuilder(1024);
                link.GetWorkingDirectory(workDir, workDir.Capacity);

                IPropertyStore store = (IPropertyStore)link;
                PropertyKey key = new PropertyKey();
                key.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
                key.pid = 5;

                PropVariant pv;
                store.GetValue(ref key, out pv);
                string aumid = null;
                try
                {
                    if (pv.vt == 31 && pv.ptr != IntPtr.Zero)
                    {
                        aumid = Marshal.PtrToStringUni(pv.ptr);
                    }
                }
                finally
                {
                    PropVariantClear(ref pv);
                }

                ShortcutInfo info = new ShortcutInfo();
                info.TargetPath = target.ToString();
                info.WorkingDirectory = workDir.ToString();
                info.AppUserModelId = aumid;
                return info;
            }
            finally
            {
                if (Marshal.IsComObject(link))
                {
                    Marshal.ReleaseComObject(link);
                }
            }
        }
    }
}
'@
}

Write-Output "Running Windows installer tests on PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

try {
    [System.IO.Directory]::CreateDirectory($TestRoot) | Out-Null
    Initialize-ShortcutReader

    # Build v1 and v2 dummy executables once for all tests.
    $binsDir = [System.IO.Path]::Combine($TestRoot, 'bins')
    [System.IO.Directory]::CreateDirectory($binsDir) | Out-Null
    $cliV1 = [System.IO.Path]::Combine($binsDir, 'deadbolt-v1.exe')
    $helloV1 = [System.IO.Path]::Combine($binsDir, 'deadbolt-hello-v1.exe')
    $uiV1 = [System.IO.Path]::Combine($binsDir, 'deadbolt-ui-v1.exe')
    $cliV2 = [System.IO.Path]::Combine($binsDir, 'deadbolt-v2.exe')
    $helloV2 = [System.IO.Path]::Combine($binsDir, 'deadbolt-hello-v2.exe')
    $uiV2 = [System.IO.Path]::Combine($binsDir, 'deadbolt-ui-v2.exe')

    Build-DummyExe -OutExe $cliV1 -VersionString 'deadbolt 1.0.0-test'
    Build-DummyExe -OutExe $helloV1 -VersionString 'deadbolt-hello 1.0.0-test'
    Build-DummyExe -OutExe $uiV1 -VersionString 'deadbolt-ui 1.0.0-test'
    Build-DummyExe -OutExe $cliV2 -VersionString 'deadbolt 2.0.0-test'
    Build-DummyExe -OutExe $helloV2 -VersionString 'deadbolt-hello 2.0.0-test'
    Build-DummyExe -OutExe $uiV2 -VersionString 'deadbolt-ui 2.0.0-test'

    $zipV1 = [System.IO.Path]::Combine($TestRoot, 'deadbolt-v1.zip')
    New-ZipFromEntries -ZipPath $zipV1 -Entries @(
        @{ Name = 'deadbolt.exe'; FilePath = $cliV1 },
        @{ Name = 'deadbolt-hello.exe'; FilePath = $helloV1 },
        @{ Name = 'deadbolt-ui.exe'; FilePath = $uiV1 }
    )
    $shaV1 = (Get-FileHash -LiteralPath $zipV1 -Algorithm SHA256).Hash.ToLowerInvariant()
    $sizeV1 = (New-Object System.IO.FileInfo($zipV1)).Length

    $zipV2 = [System.IO.Path]::Combine($TestRoot, 'deadbolt-v2.zip')
    New-ZipFromEntries -ZipPath $zipV2 -Entries @(
        @{ Name = 'deadbolt.exe'; FilePath = $cliV2 },
        @{ Name = 'deadbolt-hello.exe'; FilePath = $helloV2 },
        @{ Name = 'deadbolt-ui.exe'; FilePath = $uiV2 }
    )
    $shaV2 = (Get-FileHash -LiteralPath $zipV2 -Algorithm SHA256).Hash.ToLowerInvariant()
    $sizeV2 = (New-Object System.IO.FileInfo($zipV2)).Length

    # Install dir with spaces, square brackets (PowerShell wildcard trap), and Unicode characters.
    $unicodeLeaf = "My [Deadbolt] $([char]0x65E5)$([char]0x672C)$([char]0x8A9E) App"
    $installDir = [System.IO.Path]::Combine([System.IO.Path]::Combine($TestRoot, $unicodeLeaf), 'bin')
    $shortcutPath = [System.IO.Path]::Combine($TestRoot, 'StartMenu\Deadbolt.lnk')

    # Seed isolated registry subkey with REG_EXPAND_SZ containing unexpanded %VAR% tokens.
    $seedRawPath = '%USERPROFILE%\bin;%LOCALAPPDATA%\CustomTool'
    $seedKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($RegSubKey)
    try {
        $seedKey.SetValue('Path', $seedRawPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
        $seedKey.Dispose()
    }

    Invoke-TestCase -Name 'Install into spaces + [brackets] + Unicode dir, receipt UTF-8 no-BOM, shortcut AUMID, REG_EXPAND_SZ preserved' -Body {
        $origPath = $env:PATH
        try {
            $output = & $InstallerScript `
                -ArchivePath $zipV1 `
                -ExpectedSha256 $shaV1 `
                -ExpectedSize $sizeV1 `
                -InstallDir $installDir `
                -EnvRegistrySubKey $RegSubKey `
                -ShortcutPath $shortcutPath `
                -Version '1.0.0-test'

            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt.exe'))) 'deadbolt.exe missing'
            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt-hello.exe'))) 'deadbolt-hello.exe missing'
            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt-ui.exe'))) 'deadbolt-ui.exe missing'
            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'uninstall.ps1'))) 'uninstall.ps1 missing'

            # Verify installed CLI executes cleanly.
            $verOut = (& ([System.IO.Path]::Combine($installDir, 'deadbolt.exe')) --version | Out-String).Trim()
            Assert-True ($verOut -eq 'deadbolt 1.0.0-test') "unexpected CLI version output: '$verOut'"

            # Verify install.json has NO UTF-8 BOM and valid JSON schema.
            $receiptPath = [System.IO.Path]::Combine($installDir, 'install.json')
            Assert-True ([System.IO.File]::Exists($receiptPath)) 'install.json missing'
            $receiptBytes = [System.IO.File]::ReadAllBytes($receiptPath)
            Assert-True ($receiptBytes.Length -ge 3) 'install.json unexpectedly short'
            $hasBom = ($receiptBytes[0] -eq 0xEF -and $receiptBytes[1] -eq 0xBB -and $receiptBytes[2] -eq 0xBF)
            Assert-True (-not $hasBom) 'install.json contains UTF-8 BOM (breaks serde_json!)'

            $receiptJson = [System.Text.Encoding]::UTF8.GetString($receiptBytes) | ConvertFrom-Json
            Assert-True ($receiptJson.app -eq 'deadbolt') "receipt.app mismatch: $($receiptJson.app)"
            Assert-True ($receiptJson.artifact -eq 'cli') "receipt.artifact mismatch: $($receiptJson.artifact)"
            Assert-True ($receiptJson.channel -eq 'stable') "receipt.channel mismatch: $($receiptJson.channel)"
            Assert-True ($receiptJson.method -eq 'direct') "receipt.method mismatch: $($receiptJson.method)"
            Assert-True ($receiptJson.root -eq [System.IO.Path]::GetFullPath($installDir)) "receipt.root mismatch: $($receiptJson.root)"

            # Verify Start Menu shortcut target, WorkingDirectory, and System.AppUserModel.ID.
            Assert-True ([System.IO.File]::Exists($shortcutPath)) 'Deadbolt.lnk missing'
            $lnk = [DeadboltTest.ShortcutInspector]::Read($shortcutPath)
            Assert-True (
                [string]::Equals($lnk.TargetPath, [System.IO.Path]::Combine($installDir, 'deadbolt-ui.exe'), [System.StringComparison]::OrdinalIgnoreCase)
            ) "shortcut target mismatch: '$($lnk.TargetPath)'"
            Assert-True (
                [string]::Equals($lnk.WorkingDirectory, $env:USERPROFILE, [System.StringComparison]::OrdinalIgnoreCase)
            ) "shortcut WorkingDirectory must be USERPROFILE, got '$($lnk.WorkingDirectory)'"
            Assert-True ($lnk.AppUserModelId -eq 'anomaly.deadbolt') "shortcut AppUserModelId mismatch: '$($lnk.AppUserModelId)'"

            # Verify isolated registry PATH preserved REG_EXPAND_SZ and unexpanded %VAR% tokens.
            $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegSubKey, $false)
            try {
                $kind = $regKey.GetValueKind('Path')
                Assert-True ($kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) "expected ExpandString, got $kind"
                $rawAfter = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                Assert-True ($rawAfter.Contains('%USERPROFILE%\bin')) "lost unexpanded %USERPROFILE% token: '$rawAfter'"
                Assert-True ($rawAfter.Contains('%LOCALAPPDATA%\CustomTool')) "lost unexpanded %LOCALAPPDATA% token: '$rawAfter'"
                Assert-True ($rawAfter.Contains($installDir)) "install dir not appended to PATH: '$rawAfter'"
            } finally {
                $regKey.Dispose()
            }

            # Verify session PATH was updated.
            Assert-True ($env:PATH.Contains($installDir)) 'current session $env:PATH was not updated'
        } finally {
            $env:PATH = $origPath
        }
    }

    Invoke-TestCase -Name 'Reject SHA-256 mismatch without touching install dir' -Body {
        $badDir = [System.IO.Path]::Combine($TestRoot, 'bad-sha')
        $wrongSha = '0' * 64
        $threw = $false
        try {
            & $InstallerScript -ArchivePath $zipV1 -ExpectedSha256 $wrongSha -ExpectedSize $sizeV1 -InstallDir $badDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'checksum mismatch')
        }
        Assert-True $threw 'expected checksum mismatch error'
        Assert-True (-not [System.IO.Directory]::Exists($badDir)) 'failed install should not create install dir'
    }

    Invoke-TestCase -Name 'Reject exact byte-size mismatch' -Body {
        $badDir = [System.IO.Path]::Combine($TestRoot, 'bad-size')
        $threw = $false
        try {
            & $InstallerScript -ArchivePath $zipV1 -ExpectedSha256 $shaV1 -ExpectedSize ($sizeV1 + 1) -InstallDir $badDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'size mismatch')
        }
        Assert-True $threw 'expected size mismatch error'
        Assert-True (-not [System.IO.Directory]::Exists($badDir)) 'failed install should not create install dir'
    }

    Invoke-TestCase -Name 'Reject non-HTTPS release URL' -Body {
        $badDir = [System.IO.Path]::Combine($TestRoot, 'bad-url')
        $threw = $false
        try {
            & $InstallerScript -ReleaseUrl 'http://anoma.ly/release' -InstallDir $badDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'non-HTTPS')
        }
        Assert-True $threw 'expected non-HTTPS rejection error'
    }

    Invoke-TestCase -Name 'Reject zip-slip traversal entry (../escape.exe)' -Body {
        $slipZip = [System.IO.Path]::Combine($TestRoot, 'zip-slip.zip')
        New-ZipFromEntries -ZipPath $slipZip -Entries @(
            @{ Name = 'deadbolt.exe'; FilePath = $cliV1 },
            @{ Name = '../escaped.txt'; Bytes = ([System.Text.Encoding]::UTF8.GetBytes('pwned')) }
        )
        $slipSha = (Get-FileHash -LiteralPath $slipZip -Algorithm SHA256).Hash.ToLowerInvariant()
        $slipSize = (New-Object System.IO.FileInfo($slipZip)).Length
        $slipDir = [System.IO.Path]::Combine($TestRoot, 'slip-target\bin')
        $threw = $false
        try {
            & $InstallerScript -ArchivePath $slipZip -ExpectedSha256 $slipSha -ExpectedSize $slipSize -InstallDir $slipDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'zip-slip')
        }
        Assert-True $threw 'expected zip-slip rejection error'
        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($TestRoot, 'slip-target\escaped.txt'))) 'escaped file must not exist'
    }

    Invoke-TestCase -Name 'Reject duplicate normalized zip entries (case-insensitive collision)' -Body {
        $dupZip = [System.IO.Path]::Combine($TestRoot, 'dup-entry.zip')
        New-ZipFromEntries -ZipPath $dupZip -Entries @(
            @{ Name = 'deadbolt.exe'; FilePath = $cliV1 },
            @{ Name = './DEADBOLT.EXE'; FilePath = $cliV2 }
        )
        $dupSha = (Get-FileHash -LiteralPath $dupZip -Algorithm SHA256).Hash.ToLowerInvariant()
        $dupSize = (New-Object System.IO.FileInfo($dupZip)).Length
        $dupDir = [System.IO.Path]::Combine($TestRoot, 'dup-target')
        $threw = $false
        try {
            & $InstallerScript -ArchivePath $dupZip -ExpectedSha256 $dupSha -ExpectedSize $dupSize -InstallDir $dupDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'duplicate normalized entry')
        }
        Assert-True $threw 'expected duplicate entry rejection error'
    }

    Invoke-TestCase -Name 'Reject symlink entry and absolute path entry in zip' -Body {
        $symZip = [System.IO.Path]::Combine($TestRoot, 'symlink-entry.zip')
        New-ZipFromEntries -ZipPath $symZip -Entries @(
            @{ Name = 'deadbolt.exe'; FilePath = $cliV1 },
            @{ Name = 'link.exe'; Bytes = ([System.Text.Encoding]::UTF8.GetBytes('deadbolt.exe')); ExternalAttributes = ([int]([System.BitConverter]::ToInt32([byte[]]@(0x00, 0x00, 0xFF, 0xA1), 0))) }
        )
        $symSha = (Get-FileHash -LiteralPath $symZip -Algorithm SHA256).Hash.ToLowerInvariant()
        $symSize = (New-Object System.IO.FileInfo($symZip)).Length
        $symDir = [System.IO.Path]::Combine($TestRoot, 'sym-target')
        $threw = $false
        try {
            & $InstallerScript -ArchivePath $symZip -ExpectedSha256 $symSha -ExpectedSize $symSize -InstallDir $symDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threw = ($_.Exception.Message -match 'symlink')
        }
        Assert-True $threw 'expected symlink entry rejection error'

        $absZip = [System.IO.Path]::Combine($TestRoot, 'abs-entry.zip')
        New-ZipFromEntries -ZipPath $absZip -Entries @(
            @{ Name = 'deadbolt.exe'; FilePath = $cliV1 },
            @{ Name = 'C:WindowsTempevil.exe'; Bytes = ([System.Text.Encoding]::UTF8.GetBytes('bad')) }
        )
        $absSha = (Get-FileHash -LiteralPath $absZip -Algorithm SHA256).Hash.ToLowerInvariant()
        $absSize = (New-Object System.IO.FileInfo($absZip)).Length
        $absDir = [System.IO.Path]::Combine($TestRoot, 'abs-target')
        $threwAbs = $false
        try {
            & $InstallerScript -ArchivePath $absZip -ExpectedSha256 $absSha -ExpectedSize $absSize -InstallDir $absDir -NoPathUpdate -NoShortcut | Out-Null
        } catch {
            $threwAbs = ($_.Exception.Message -match 'absolute path')
        }
        Assert-True $threwAbs 'expected absolute path zip-slip rejection error'
    }

    Invoke-TestCase -Name 'install.ps1 executes cleanly under Invoke-Expression (irm | iex compatibility)' -Body {
        $origRel = $env:DEADBOLT_RELEASE_URL
        $origVer = $env:DEADBOLT_VERSION
        $origCh = $env:DEADBOLT_CHANNEL
        $origInst = $env:DEADBOLT_INSTALL
        try {
            $env:DEADBOLT_RELEASE_URL = 'http://example.invalid/release'
            $env:DEADBOLT_VERSION = ''
            $env:DEADBOLT_CHANNEL = ''
            $env:DEADBOLT_INSTALL = [System.IO.Path]::Combine($TestRoot, 'iex-target')
            $scriptText = [System.IO.File]::ReadAllText($InstallerScript, [System.Text.Encoding]::UTF8)
            $threw = $false
            try {
                Invoke-Expression $scriptText | Out-Null
            } catch {
                $threw = ($_.Exception.Message -match 'non-HTTPS')
            }
            Assert-True $threw 'expected install.ps1 under Invoke-Expression to parse and enforce HTTPS'
        } finally {
            $env:DEADBOLT_RELEASE_URL = $origRel
            $env:DEADBOLT_VERSION = $origVer
            $env:DEADBOLT_CHANNEL = $origCh
            $env:DEADBOLT_INSTALL = $origInst
        }
    }

    Invoke-TestCase -Name 'Rename-aside atomic pair upgrade while deadbolt.exe & deadbolt-ui.exe are running' -Body {
        $origPath = $env:PATH
        $installedCli = [System.IO.Path]::Combine($installDir, 'deadbolt.exe')
        $installedUi = [System.IO.Path]::Combine($installDir, 'deadbolt-ui.exe')

        # Start BOTH v1 binaries with WorkingDirectory outside $installDir so files are image-locked on NTFS.
        foreach ($exe in @($installedCli, $installedUi)) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $exe
            $psi.Arguments = '--hold'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.WorkingDirectory = $env:USERPROFILE
            $p = [System.Diagnostics.Process]::Start($psi)
            $script:HoldProcs.Add($p)
        }
        Start-Sleep -Milliseconds 300

        try {
            & $InstallerScript `
                -ArchivePath $zipV2 `
                -ExpectedSha256 $shaV2 `
                -ExpectedSize $sizeV2 `
                -InstallDir $installDir `
                -EnvRegistrySubKey $RegSubKey `
                -ShortcutPath $shortcutPath `
                -Version '2.0.0-test' | Out-Null

            # Both old locked binaries must be renamed aside to *.old.exe.
            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt.old.exe'))) 'deadbolt.old.exe should exist while v1 is locked'
            Assert-True ([System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt-ui.old.exe'))) 'deadbolt-ui.old.exe should exist while v1 is locked'

            # Both new binaries must be v2 (no mixed-version pair).
            $cliVer = (& $installedCli --version | Out-String).Trim()
            $helloVer = (& ([System.IO.Path]::Combine($installDir, 'deadbolt-hello.exe')) --version | Out-String).Trim()
            $uiVer = (& $installedUi --version | Out-String).Trim()
            Assert-True ($cliVer -eq 'deadbolt 2.0.0-test') "expected v2 CLI, got '$cliVer'"
            Assert-True ($helloVer -eq 'deadbolt-hello 2.0.0-test') "expected v2 Hello helper, got '$helloVer'"
            Assert-True ($uiVer -eq 'deadbolt-ui 2.0.0-test') "expected v2 UI, got '$uiVer'"

            # Re-running install must NOT duplicate PATH entry.
            $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegSubKey, $false)
            try {
                $rawAfter = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $matchesCount = @($rawAfter.Split(';') | Where-Object { $_ -eq $installDir }).Count
                Assert-True ($matchesCount -eq 1) "PATH entry duplicated ($matchesCount times): '$rawAfter'"
            } finally {
                $regKey.Dispose()
            }
        } finally {
            $env:PATH = $origPath
            foreach ($p in $script:HoldProcs) {
                if (-not $p.HasExited) {
                    try { $p.Kill(); $p.WaitForExit(2000) | Out-Null } catch {}
                }
                $p.Dispose()
            }
            $script:HoldProcs.Clear()
        }
    }

    Invoke-TestCase -Name 'uninstall.ps1 removes owned files, shortcut, and PATH while preserving %VAR% tokens and vault data' -Body {
        # Create simulated vault data sentinel beside a fake LocalAppData\Deadbolt dir and verify it is untouched.
        $vaultDir = [System.IO.Path]::Combine($TestRoot, 'UserVaultData\Deadbolt')
        [System.IO.Directory]::CreateDirectory($vaultDir) | Out-Null
        $vaultSentinel = [System.IO.Path]::Combine($vaultDir, 'vault.db')
        [System.IO.File]::WriteAllText($vaultSentinel, 'encrypted-vault-sentinel')

        $uninstallScript = [System.IO.Path]::Combine($installDir, 'uninstall.ps1')
        Assert-True ([System.IO.File]::Exists($uninstallScript)) 'uninstall.ps1 missing before uninstall test'

        & $uninstallScript -EnvRegistrySubKey $RegSubKey -ShortcutPath $shortcutPath | Out-Null

        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt.exe'))) 'deadbolt.exe still exists after uninstall'
        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt-hello.exe'))) 'deadbolt-hello.exe still exists after uninstall'
        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt-ui.exe'))) 'deadbolt-ui.exe still exists after uninstall'
        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'deadbolt.old.exe'))) 'deadbolt.old.exe still exists after uninstall'
        Assert-True (-not [System.IO.File]::Exists([System.IO.Path]::Combine($installDir, 'install.json'))) 'install.json still exists after uninstall'
        Assert-True (-not [System.IO.File]::Exists($uninstallScript)) 'uninstall.ps1 still exists after uninstall'
        Assert-True (-not [System.IO.Directory]::Exists($installDir)) 'empty install dir was not cleaned up'
        Assert-True (-not [System.IO.File]::Exists($shortcutPath)) 'Start Menu shortcut still exists after uninstall'
        Assert-True ([System.IO.File]::Exists($vaultSentinel)) 'vault sentinel must NEVER be deleted by uninstall'

        # Verify PATH removal preserved REG_EXPAND_SZ and unexpanded %VAR% tokens.
        $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegSubKey, $false)
        try {
            $kind = $regKey.GetValueKind('Path')
            Assert-True ($kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) "expected ExpandString after uninstall, got $kind"
            $rawFinal = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            Assert-True ($rawFinal -eq $seedRawPath) "expected restored PATH '$seedRawPath', got '$rawFinal'"
        } finally {
            $regKey.Dispose()
        }
    }

    Invoke-TestCase -Name 'npm postinstall.mjs + deadbolt.mjs launcher shim works without symlinks on Windows' -Body {
        $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
        if ($null -eq $nodeCmd) {
            Write-Output "  (skipped: node not installed on PATH)"
            return
        }
        $archStr = (& node -e "process.stdout.write(process.arch)" | Out-String).Trim()
        $npmRoot = [System.IO.Path]::Combine($TestRoot, 'npm-mock\node_modules\@deadbolt')
        $cliPkgDir = [System.IO.Path]::Combine($npmRoot, 'cli')
        $platPkgName = "cli-win32-$archStr"
        $platPkgDir = [System.IO.Path]::Combine($npmRoot, $platPkgName)

        [System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($cliPkgDir, 'bin')) | Out-Null
        [System.IO.Directory]::CreateDirectory([System.IO.Path]::Combine($platPkgDir, 'bin')) | Out-Null

        [System.IO.File]::Copy([System.IO.Path]::Combine($RepoRoot, 'packaging\npm\postinstall.mjs'), [System.IO.Path]::Combine($cliPkgDir, 'postinstall.mjs'))
        [System.IO.File]::Copy([System.IO.Path]::Combine($RepoRoot, 'packaging\npm\deadbolt.mjs'), [System.IO.Path]::Combine($cliPkgDir, 'bin\deadbolt.mjs'))
        [System.IO.File]::Copy($cliV2, [System.IO.Path]::Combine($platPkgDir, 'bin\deadbolt.exe'))
        [System.IO.File]::Copy($uiV2, [System.IO.Path]::Combine($platPkgDir, 'bin\deadbolt-ui.exe'))

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $cliPkgJson = "{`"name`":`"@deadbolt/cli`",`"version`":`"2.0.0-test`",`"optionalDependencies`":{`"@deadbolt/$platPkgName`":`"2.0.0-test`"}}"
        $platPkgJson = "{`"name`":`"@deadbolt/$platPkgName`",`"version`":`"2.0.0-test`"}"
        [System.IO.File]::WriteAllBytes([System.IO.Path]::Combine($cliPkgDir, 'package.json'), $utf8NoBom.GetBytes($cliPkgJson))
        [System.IO.File]::WriteAllBytes([System.IO.Path]::Combine($platPkgDir, 'package.json'), $utf8NoBom.GetBytes($platPkgJson))

        # 1. postinstall.mjs writes bin/deadbolt.target without fs.symlinkSync.
        $postOut = (& node ([System.IO.Path]::Combine($cliPkgDir, 'postinstall.mjs')) 2>&1 | Out-String).Trim()
        Assert-True ($LASTEXITCODE -eq 0) "postinstall.mjs failed: $postOut"
        $ptrFile = [System.IO.Path]::Combine($cliPkgDir, 'bin\deadbolt.target')
        Assert-True ([System.IO.File]::Exists($ptrFile)) 'bin/deadbolt.target was not written'
        $ptrText = [System.IO.File]::ReadAllText($ptrFile).Trim()
        Assert-True ($ptrText.EndsWith('deadbolt.exe')) "unexpected pointer target: '$ptrText'"

        # 2. deadbolt.mjs launches the in-place deadbolt.exe right beside deadbolt-ui.exe.
        $launcherOut = (& node ([System.IO.Path]::Combine($cliPkgDir, 'bin\deadbolt.mjs')) --version | Out-String).Trim()
        Assert-True ($LASTEXITCODE -eq 0 -and $launcherOut -eq 'deadbolt 2.0.0-test') "launcher failed: '$launcherOut'"

        # 3. First-run fallback when package manager skipped postinstall (--ignore-scripts).
        [System.IO.File]::Delete($ptrFile)
        $fallbackOut = (& node ([System.IO.Path]::Combine($cliPkgDir, 'bin\deadbolt.mjs')) --version | Out-String).Trim()
        Assert-True ($LASTEXITCODE -eq 0 -and $fallbackOut -eq 'deadbolt 2.0.0-test') "launcher fallback failed: '$fallbackOut'"
        Assert-True ([System.IO.File]::Exists($ptrFile)) 'fallback did not regenerate bin/deadbolt.target'
    }
} finally {
    foreach ($p in $script:HoldProcs) {
        if (-not $p.HasExited) {
            try { $p.Kill(); $p.WaitForExit(2000) | Out-Null } catch {}
        }
        $p.Dispose()
    }
    try {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($RegSubKey, $false)
    } catch {}
    try {
        $parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($RegParentKey, $false)
        if ($null -ne $parent) {
            $subCount = $parent.SubKeyCount
            $valCount = $parent.ValueCount
            $parent.Dispose()
            if ($subCount -eq 0 -and $valCount -eq 0) {
                [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($RegParentKey, $false)
            }
        }
    } catch {}
    if ([System.IO.Directory]::Exists($TestRoot)) {
        try { [System.IO.Directory]::Delete($TestRoot, $true) } catch {}
    }
}

Write-Output ""
Write-Output "Summary: $($script:Passed) passed, $($script:Failed) failed (PowerShell $($PSVersionTable.PSVersion))"
if ($script:Failed -gt 0) {
    exit 1
}
exit 0