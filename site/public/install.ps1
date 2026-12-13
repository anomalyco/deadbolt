# Installs Deadbolt on Windows without UAC: the CLI/daemon (`deadbolt.exe`) and
# desktop app (`deadbolt-ui.exe`) into `%LOCALAPPDATA%\Programs\deadbolt\bin`.
#
#   irm https://deadbolt.pw/install.ps1 | iex
#
# Environment variables (overridden by explicit parameters):
#   DEADBOLT_CHANNEL      release channel: stable (default) or dev
#   DEADBOLT_VERSION      pinned stable version from GitHub releases
#   DEADBOLT_INSTALL      install directory (default: %LOCALAPPDATA%\Programs\deadbolt\bin)
#   DEADBOLT_RELEASE_URL  release service base URL (default: https://anoma.ly/release)
[CmdletBinding()]
param(
    [string]$Channel = $env:DEADBOLT_CHANNEL,
    [string]$Version = $env:DEADBOLT_VERSION,
    [string]$InstallDir = $env:DEADBOLT_INSTALL,
    [string]$ReleaseUrl = $env:DEADBOLT_RELEASE_URL,
    [string]$ArchivePath = '',
    [string]$ExpectedSha256 = '',
    [Nullable[long]]$ExpectedSize = $null,
    [string]$EnvRegistrySubKey = 'Environment',
    [string]$ShortcutPath = '',
    [switch]$NoPathUpdate,
    [switch]$NoShortcut
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = 'anomalyco/deadbolt'
$AppUserModelId = 'anomaly.deadbolt'
$MaxArchiveEntries = 256
$MaxUncompressedBytes = [long]1073741824 # 1 GiB

function Fail {
    param([Parameter(Mandatory = $true)][string]$Message)
    throw "deadbolt: $Message"
}

function Enable-ModernTls {
    try {
        $protocols = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        if ([System.Enum]::IsDefined([System.Net.SecurityProtocolType], 'Tls13')) {
            $protocols = $protocols -bor [System.Net.SecurityProtocolType]::Tls13
        }
        [System.Net.ServicePointManager]::SecurityProtocol = $protocols
    } catch {
        # Modern .NET runtimes delegate TLS 1.2/1.3 negotiation to the OS SChannel stack.
    }
}

function Assert-HttpsUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [string]$ExpectedHost = ''
    )
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) {
        Fail "invalid URL: $Url"
    }
    if ($uri.Scheme -ne 'https') {
        Fail "refusing non-HTTPS URL: $Url"
    }
    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        Fail "URL has no host: $Url"
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        Fail "refusing URL with embedded credentials: $Url"
    }
    if (-not [string]::IsNullOrEmpty($ExpectedHost) -and
        -not [string]::Equals($uri.Host, $ExpectedHost, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "refusing unexpected download host '$($uri.Host)' (expected '$ExpectedHost')"
    }
    return $uri
}

function Initialize-NativeHelpers {
    if ('DeadboltInstaller.NativeMethods' -as [type]) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace DeadboltInstaller
{
    public static class NativeMethods
    {
        private const uint SMTO_ABORTIFHUNG = 0x0002;
        private const uint WM_SETTINGCHANGE = 0x001A;
        private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool IsWow64Process2Delegate(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SendMessageTimeoutW(
            IntPtr hWnd,
            uint Msg,
            UIntPtr wParam,
            string lParam,
            uint fuFlags,
            uint uTimeout,
            out UIntPtr lpdwResult
        );

        [DllImport("ole32.dll")]
        private static extern int PropVariantClear(ref PropVariant pvar);

        public static ushort GetNativeMachine()
        {
            IntPtr kernel32 = GetModuleHandleW("kernel32.dll");
            if (kernel32 == IntPtr.Zero)
            {
                return 0;
            }
            IntPtr proc = GetProcAddress(kernel32, "IsWow64Process2");
            if (proc == IntPtr.Zero)
            {
                return 0;
            }
            IsWow64Process2Delegate fn = (IsWow64Process2Delegate)Marshal.GetDelegateForFunctionPointer(
                proc,
                typeof(IsWow64Process2Delegate)
            );
            ushort processMachine = 0;
            ushort nativeMachine = 0;
            if (!fn(GetCurrentProcess(), out processMachine, out nativeMachine))
            {
                return 0;
            }
            return nativeMachine;
        }

        public static void BroadcastEnvironmentChange(uint timeoutMs)
        {
            UIntPtr result;
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                UIntPtr.Zero,
                "Environment",
                SMTO_ABORTIFHUNG,
                timeoutMs,
                out result
            );
        }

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

        public static void CreateShortcut(
            string shortcutPath,
            string targetPath,
            string workingDirectory,
            string description,
            string iconLocation,
            string appUserModelId
        )
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            try
            {
                link.SetPath(targetPath);
                if (!string.IsNullOrEmpty(workingDirectory))
                {
                    link.SetWorkingDirectory(workingDirectory);
                }
                if (!string.IsNullOrEmpty(description))
                {
                    link.SetDescription(description);
                }
                if (!string.IsNullOrEmpty(iconLocation))
                {
                    link.SetIconLocation(iconLocation, 0);
                }

                if (!string.IsNullOrEmpty(appUserModelId))
                {
                    IPropertyStore store = (IPropertyStore)link;
                    PropertyKey key = new PropertyKey();
                    key.fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
                    key.pid = 5;

                    PropVariant pv = new PropVariant();
                    pv.vt = 31; // VT_LPWSTR
                    pv.ptr = Marshal.StringToCoTaskMemUni(appUserModelId);
                    try
                    {
                        store.SetValue(ref key, ref pv);
                        store.Commit();
                    }
                    finally
                    {
                        PropVariantClear(ref pv);
                    }
                }

                IPersistFile persist = (IPersistFile)link;
                persist.Save(shortcutPath, true);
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

function Get-NativeWindowsArch {
    # 1. IsWow64Process2 reports true native machine even under ARM64 Prism x64 emulation
    #    or WoW64 32-bit emulation (both PowerShell 5.1 and PowerShell 7).
    $machine = [DeadboltInstaller.NativeMethods]::GetNativeMachine()
    if ($machine -eq 0xAA64) { return 'arm64' }
    if ($machine -eq 0x8664) { return 'x64' }

    # 2. Check PROCESSOR_ARCHITEW6432 before PROCESSOR_ARCHITECTURE (WoW64 / Prism).
    $wowArch = $env:PROCESSOR_ARCHITEW6432
    if (-not [string]::IsNullOrWhiteSpace($wowArch)) {
        switch ($wowArch.Trim().ToUpperInvariant()) {
            'ARM64' { return 'arm64' }
            'AMD64' { return 'x64' }
        }
    }

    # 3. RuntimeInformation.OSArchitecture before PROCESSOR_ARCHITECTURE.
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        switch ($osArch.ToUpperInvariant()) {
            'ARM64' { return 'arm64' }
            'X64'   { return 'x64' }
        }
    } catch {
        # RuntimeInformation may not be available on older .NET Framework installs.
    }

    # 4. Fallback to PROCESSOR_ARCHITECTURE.
    $procArch = $env:PROCESSOR_ARCHITECTURE
    if (-not [string]::IsNullOrWhiteSpace($procArch)) {
        switch ($procArch.Trim().ToUpperInvariant()) {
            'ARM64' { return 'arm64' }
            'AMD64' { return 'x64' }
        }
    }

    Fail "unsupported Windows architecture (machine=0x$($machine.ToString('X4')), arch=$procArch)"
}

function Invoke-HttpsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$ExpectedHost = ''
    )
    $null = Assert-HttpsUrl -Url $Url -ExpectedHost $ExpectedHost
    $params = @{
        Uri             = $Url
        OutFile         = $OutFile
        UseBasicParsing = $true
    }
    try {
        Invoke-WebRequest @params
    } catch {
        Fail "failed to download $Url ($($_.Exception.Message))"
    }
}

function Write-Utf8NoBomAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = [System.IO.Path]::GetDirectoryName($Path)
    if (-not [string]::IsNullOrEmpty($parent)) {
        [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($Content)
    $tmp = "$Path.tmp.$([System.Guid]::NewGuid().ToString('N'))"
    try {
        $fs = New-Object System.IO.FileStream(
            $tmp,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        if ([System.IO.File]::Exists($Path)) {
            [System.IO.File]::Delete($Path)
        }
        [System.IO.File]::Move($tmp, $Path)
    } finally {
        if ([System.IO.File]::Exists($tmp)) {
            try { [System.IO.File]::Delete($tmp) } catch {}
        }
    }
}

function Flush-FileToDisk {
    param([Parameter(Mandatory = $true)][string]$Path)
    $fs = New-Object System.IO.FileStream(
        $Path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::ReadWrite
    )
    try {
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
}

function Test-Sha256Hex {
    param([string]$Value)
    return (-not [string]::IsNullOrWhiteSpace($Value)) -and ($Value -match '^[0-9a-fA-F]{64}$')
}

function Assert-ArchiveIntegrity {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$Sha256Expected,
        [Nullable[long]]$SizeExpected
    )
    if (-not (Test-Sha256Hex -Value $Sha256Expected)) {
        Fail "invalid expected SHA-256 checksum: '$Sha256Expected'"
    }
    $info = New-Object System.IO.FileInfo($FilePath)
    if (-not $info.Exists) {
        Fail "archive not found: $FilePath"
    }
    if ($null -ne $SizeExpected -and $info.Length -ne [long]$SizeExpected) {
        Fail "size mismatch for $($info.Name) (expected $([long]$SizeExpected) bytes, got $($info.Length) bytes)"
    }
    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $expectedNorm = $Sha256Expected.ToLowerInvariant()
    if ($actualHash -ne $expectedNorm) {
        Fail "checksum mismatch for $($info.Name) (expected $expectedNorm, got $actualHash)"
    }
}

function Expand-SafeZipToStage {
    param(
        [Parameter(Mandatory = $true)][string]$ZipFilePath,
        [Parameter(Mandatory = $true)][string]$StageDir
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $stageRoot = [System.IO.Path]::GetFullPath($StageDir)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $stageRootWithSep = if ($stageRoot.EndsWith($sep.ToString())) { $stageRoot } else { "$stageRoot$sep" }

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipFilePath)
    try {
        $entries = $archive.Entries
        if ($entries.Count -eq 0) {
            Fail "archive is empty"
        }
        if ($entries.Count -gt $MaxArchiveEntries) {
            Fail "archive has too many entries ($($entries.Count) > $MaxArchiveEntries)"
        }

        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $plan = New-Object 'System.Collections.Generic.List[object]'
        [long]$declaredTotal = 0

        # Pass 1: validate EVERY entry before writing a single byte to disk.
        foreach ($entry in $entries) {
            $rawName = $entry.FullName
            if ([string]::IsNullOrWhiteSpace($rawName)) {
                Fail "archive contains an empty entry name"
            }
            if ($rawName -match '[\x00-\x1F]') {
                Fail "archive entry contains control characters: $rawName"
            }

            $normalized = $rawName.Replace('\', '/')
            if ($normalized.StartsWith('/') -or $normalized -match '^[A-Za-z]:') {
                Fail "archive entry uses an absolute path (zip-slip rejected): $rawName"
            }

            # Reject Unix symlinks (S_IFLNK = 0xA000 in upper 16 bits) and Windows reparse points (0x0400).
            $unixMode = (($entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixMode -eq 0xA000) {
                Fail "archive entry is a symlink (rejected): $rawName"
            }
            if (($entry.ExternalAttributes -band 0x0400) -ne 0) {
                Fail "archive entry is a reparse point (rejected): $rawName"
            }

            $isDir = $normalized.EndsWith('/')
            $trimmed = $normalized.TrimEnd('/')
            $segments = New-Object 'System.Collections.Generic.List[string]'
            foreach ($seg in $trimmed.Split('/')) {
                if ($seg -eq '' -or $seg -eq '.') {
                    continue
                }
                if ($seg -eq '..') {
                    Fail "archive entry escapes destination directory (zip-slip rejected): $rawName"
                }
                if ($seg.Contains(':')) {
                    Fail "archive entry contains invalid colon character (rejected): $rawName"
                }
                $segments.Add($seg)
            }

            if ($segments.Count -eq 0) {
                if ($isDir) { continue }
                Fail "archive entry resolves to empty path: $rawName"
            }

            $canonicalRel = [string]::Join('/', $segments.ToArray())
            if (-not $seen.Add($canonicalRel)) {
                Fail "archive contains duplicate normalized entry: $canonicalRel"
            }

            if ($isDir) {
                continue
            }

            if ($entry.Length -lt 0) {
                Fail "archive entry has negative size: $rawName"
            }
            $declaredTotal += [long]$entry.Length
            if ($declaredTotal -gt $MaxUncompressedBytes) {
                Fail "archive exceeds maximum uncompressed size ($MaxUncompressedBytes bytes)"
            }

            $winRel = [string]::Join($sep.ToString(), $segments.ToArray())
            $destFull = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($stageRoot, $winRel))
            if (-not $destFull.StartsWith($stageRootWithSep, [System.StringComparison]::OrdinalIgnoreCase)) {
                Fail "archive entry escapes staging directory (zip-slip rejected): $rawName"
            }

            $plan.Add([PSCustomObject]@{
                Entry    = $entry
                RelPath  = $canonicalRel
                DestPath = $destFull
            })
        }

        if (-not $seen.Contains('deadbolt.exe')) {
            Fail "archive does not contain deadbolt.exe at root"
        }

        # Pass 2: all entries validated; now create staging dir and stream files with live size cap + NTFS flush.
        [System.IO.Directory]::CreateDirectory($stageRoot) | Out-Null
        [long]$writtenTotal = 0
        $buffer = New-Object byte[] 65536
        foreach ($item in $plan) {
            $parentDir = [System.IO.Path]::GetDirectoryName($item.DestPath)
            if (-not [string]::IsNullOrEmpty($parentDir)) {
                [System.IO.Directory]::CreateDirectory($parentDir) | Out-Null
            }

            $srcStream = $item.Entry.Open()
            try {
                $dstStream = New-Object System.IO.FileStream(
                    $item.DestPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                try {
                    while ($true) {
                        $read = $srcStream.Read($buffer, 0, $buffer.Length)
                        if ($read -le 0) { break }
                        $writtenTotal += $read
                        if ($writtenTotal -gt $MaxUncompressedBytes) {
                            Fail "archive exceeded uncompressed size limit during extraction"
                        }
                        $dstStream.Write($buffer, 0, $read)
                    }
                    # Flush dirty NTFS cache pages so first launch does not stall image mapping.
                    $dstStream.Flush($true)
                } finally {
                    $dstStream.Dispose()
                }
            } finally {
                $srcStream.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Invoke-BoundedCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$Arguments,
        [int]$TimeoutMs = 3000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # Keep helper working directory outside the install dir so directory handles never block swaps.
    $safeCwd = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE) -and [System.IO.Directory]::Exists($env:USERPROFILE)) {
        $env:USERPROFILE
    } else {
        [System.IO.Path]::GetTempPath()
    }
    $psi.WorkingDirectory = $safeCwd

    # Strip installer-only __COMPAT_LAYER token (DetectorsAppHealth) while preserving user layers.
    if (-not [string]::IsNullOrEmpty($env:__COMPAT_LAYER)) {
        $kept = @($env:__COMPAT_LAYER -split '\s+' | Where-Object { $_ -and ($_ -ne 'DetectorsAppHealth') })
        if ($kept.Count -gt 0) {
            $psi.EnvironmentVariables['__COMPAT_LAYER'] = ($kept -join ' ')
        } else {
            $psi.EnvironmentVariables.Remove('__COMPAT_LAYER')
        }
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            return [PSCustomObject]@{ Exited = $false; ExitCode = -1; StdOut = ''; StdErr = '' }
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch {}
            return [PSCustomObject]@{ Exited = $false; ExitCode = -1; StdOut = ''; StdErr = '' }
        }
        $stdout = if ($stdoutTask.Wait(500)) { $stdoutTask.Result } else { '' }
        $stderr = if ($stderrTask.Wait(500)) { $stderrTask.Result } else { '' }
        return [PSCustomObject]@{
            Exited   = $true
            ExitCode = $proc.ExitCode
            StdOut   = $stdout.Trim()
            StdErr   = $stderr.Trim()
        }
    } catch {
        return [PSCustomObject]@{ Exited = $false; ExitCode = -1; StdOut = ''; StdErr = '' }
    } finally {
        $proc.Dispose()
    }
}

function Stop-DeadboltDaemonCleanly {
    param([Parameter(Mandatory = $true)][string]$InstallRoot)
    $existingCli = [System.IO.Path]::Combine($InstallRoot, 'deadbolt.exe')
    if (-not [System.IO.File]::Exists($existingCli)) {
        return
    }
    $null = Invoke-BoundedCommand -FilePath $existingCli -Arguments 'debug daemon stop' -TimeoutMs 2500
}

function Get-BackupExePath {
    param(
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [Parameter(Mandatory = $true)][string]$FileName
    )
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
    $primary = [System.IO.Path]::Combine($InstallRoot, "$stem.old.exe")
    if ([System.IO.File]::Exists($primary)) {
        try {
            [System.IO.File]::Delete($primary)
            return $primary
        } catch {
            # Previous .old.exe is still held open by a long-running process; pick a unique .old.exe name.
            $stamp = [System.DateTime]::UtcNow.Ticks
            return [System.IO.Path]::Combine($InstallRoot, "$stem.$stamp.old.exe")
        }
    }
    return $primary
}

function Install-StagedBinariesAtomically {
    param(
        [Parameter(Mandatory = $true)][string]$StageDir,
        [Parameter(Mandatory = $true)][string]$InstallRoot
    )
    # Sweep any stale *.old.exe files left over from prior upgrades that have since exited.
    foreach ($old in [System.IO.Directory]::GetFiles($InstallRoot, '*.old.exe')) {
        try { [System.IO.File]::Delete($old) } catch {}
    }

    $managedNames = @('deadbolt-hello.exe', 'deadbolt.exe', 'deadbolt-ui.exe')
    $toInstall = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in $managedNames) {
        $stagedPath = [System.IO.Path]::Combine($StageDir, $name)
        if ([System.IO.File]::Exists($stagedPath)) {
            $toInstall.Add($name)
        }
    }
    if (-not $toInstall.Contains('deadbolt.exe')) {
        Fail "staged archive is missing deadbolt.exe"
    }

    $movedAside = New-Object 'System.Collections.Generic.List[object]'
    $movedNew = New-Object 'System.Collections.Generic.List[object]'

    try {
        # Phase 1: move every existing managed binary aside to *.old.exe (safe even while running on NTFS).
        foreach ($name in $managedNames) {
            $destPath = [System.IO.Path]::Combine($InstallRoot, $name)
            if ([System.IO.File]::Exists($destPath)) {
                $backupPath = Get-BackupExePath -InstallRoot $InstallRoot -FileName $name
                [System.IO.File]::Move($destPath, $backupPath)
                $movedAside.Add([PSCustomObject]@{
                    Original = $destPath
                    Backup   = $backupPath
                })
            }
        }

        # Phase 2: move the entire new binary pair into place together.
        foreach ($name in $toInstall) {
            $stagedPath = [System.IO.Path]::Combine($StageDir, $name)
            $destPath = [System.IO.Path]::Combine($InstallRoot, $name)
            [System.IO.File]::Move($stagedPath, $destPath)
            $movedNew.Add([PSCustomObject]@{
                Staged = $stagedPath
                Dest   = $destPath
            })
        }
    } catch {
        # Roll back so no mixed-version pair is ever left behind.
        for ($i = $movedNew.Count - 1; $i -ge 0; $i--) {
            try { [System.IO.File]::Move($movedNew[$i].Dest, $movedNew[$i].Staged) } catch {}
        }
        for ($i = $movedAside.Count - 1; $i -ge 0; $i--) {
            try { [System.IO.File]::Move($movedAside[$i].Backup, $movedAside[$i].Original) } catch {}
        }
        throw
    }

    # Explicit NTFS buffer flush on installed binaries so immediate launch skips dirty-page flush stalls.
    foreach ($name in $toInstall) {
        $destPath = [System.IO.Path]::Combine($InstallRoot, $name)
        Flush-FileToDisk -Path $destPath
    }

    # Phase 3: best-effort cleanup of renamed-aside binaries (leaves locked ones for next upgrade/uninstall).
    foreach ($entry in $movedAside) {
        try { [System.IO.File]::Delete($entry.Backup) } catch {}
    }

    return $toInstall.ToArray()
}

function Normalize-PathEntry {
    param([string]$Entry)
    if ([string]::IsNullOrWhiteSpace($Entry)) { return '' }
    $trimmed = $Entry.Trim().Trim('"')
    if ($trimmed.Length -gt 3) {
        $trimmed = $trimmed.TrimEnd('\', '/')
    }
    return $trimmed
}

function Update-UserPathNonDestructive {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$RegistrySubKey
    )
    if ($Directory.Contains(';')) {
        Fail "install directory cannot contain ';' when updating PATH: $Directory"
    }
    $targetNorm = Normalize-PathEntry -Entry $Directory
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($RegistrySubKey)
    if ($null -eq $key) {
        Fail "failed to open HKCU:\$RegistrySubKey"
    }
    $updated = $false
    try {
        # Read without expanding %VAR% tokens so REG_EXPAND_SZ entries remain intact.
        $rawPath = [string]$key.GetValue(
            'Path',
            '',
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        $parts = New-Object 'System.Collections.Generic.List[string]'
        $alreadyPresent = $false
        if (-not [string]::IsNullOrEmpty($rawPath)) {
            foreach ($segment in $rawPath.Split(';')) {
                if ([string]::IsNullOrWhiteSpace($segment)) { continue }
                $parts.Add($segment)
                $rawNorm = Normalize-PathEntry -Entry $segment
                $expNorm = Normalize-PathEntry -Entry ([System.Environment]::ExpandEnvironmentVariables($segment))
                if ([string]::Equals($rawNorm, $targetNorm, [System.StringComparison]::OrdinalIgnoreCase) -or
                    [string]::Equals($expNorm, $targetNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $alreadyPresent = $true
                }
            }
        }
        if (-not $alreadyPresent) {
            $parts.Add($Directory)
            $newRawPath = [string]::Join(';', $parts.ToArray())
            $key.SetValue('Path', $newRawPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            $updated = $true
        }
    } finally {
        $key.Dispose()
    }

    if ($updated) {
        [DeadboltInstaller.NativeMethods]::BroadcastEnvironmentChange(200)
    }

    # Update current PowerShell session PATH so `deadbolt` works immediately.
    $sessionParts = if ([string]::IsNullOrEmpty($env:PATH)) { @() } else { $env:PATH.Split(';') }
    $inSession = $false
    foreach ($seg in $sessionParts) {
        if ([string]::Equals((Normalize-PathEntry -Entry $seg), $targetNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:PATH = if ([string]::IsNullOrEmpty($env:PATH)) { $Directory } else { "$Directory;$env:PATH" }
    }
    return $updated
}

function Get-DefaultShortcutPath {
    if (-not [string]::IsNullOrWhiteSpace($ShortcutPath)) {
        return [System.IO.Path]::GetFullPath($ShortcutPath)
    }
    $programsDir = if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
        [System.IO.Path]::Combine($env:APPDATA, 'Microsoft\Windows\Start Menu\Programs')
    } else {
        [System.Environment]::GetFolderPath('Programs')
    }
    return [System.IO.Path]::Combine($programsDir, 'Deadbolt.lnk')
}

function Write-UninstallScript {
    param(
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [Parameter(Mandatory = $true)][string]$DefaultShortcut
    )
    $uninstallPath = [System.IO.Path]::Combine($InstallRoot, 'uninstall.ps1')
    $escapedShortcut = $DefaultShortcut.Replace("'", "''")
    $scriptBody = @"
# Uninstalls Deadbolt program files, Start Menu shortcut, and User PATH entry.
# Never touches user vault data under %LOCALAPPDATA%\Deadbolt.
[CmdletBinding()]
param(
    [string]`$EnvRegistrySubKey = 'Environment',
    [string]`$ShortcutPath = '$escapedShortcut',
    [switch]`$NoPathUpdate,
    [switch]`$NoShortcut
)

Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'

`$InstallDir = [System.IO.Path]::GetFullPath(`$PSScriptRoot)

function Normalize-PathEntry {
    param([string]`$Entry)
    if ([string]::IsNullOrWhiteSpace(`$Entry)) { return '' }
    `$trimmed = `$Entry.Trim().Trim('"')
    if (`$trimmed.Length -gt 3) {
        `$trimmed = `$trimmed.TrimEnd('\', '/')
    }
    return `$trimmed
}

if (-not ('DeadboltUninstaller.NativeMethods' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace DeadboltUninstaller
{
    public static class NativeMethods
    {
        private const uint SMTO_ABORTIFHUNG = 0x0002;
        private const uint WM_SETTINGCHANGE = 0x001A;
        private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SendMessageTimeoutW(
            IntPtr hWnd,
            uint Msg,
            UIntPtr wParam,
            string lParam,
            uint fuFlags,
            uint uTimeout,
            out UIntPtr lpdwResult
        );

        public static void BroadcastEnvironmentChange(uint timeoutMs)
        {
            UIntPtr result;
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                UIntPtr.Zero,
                "Environment",
                SMTO_ABORTIFHUNG,
                timeoutMs,
                out result
            );
        }
    }
}
'@
}

# 1. Ask a running daemon to stop cleanly before removing binaries.
`$cliPath = [System.IO.Path]::Combine(`$InstallDir, 'deadbolt.exe')
if ([System.IO.File]::Exists(`$cliPath)) {
    `$psi = New-Object System.Diagnostics.ProcessStartInfo
    `$psi.FileName = `$cliPath
    `$psi.Arguments = 'debug daemon stop'
    `$psi.UseShellExecute = `$false
    `$psi.CreateNoWindow = `$true
    `$psi.RedirectStandardOutput = `$true
    `$psi.RedirectStandardError = `$true
    `$psi.WorkingDirectory = if (-not [string]::IsNullOrWhiteSpace(`$env:USERPROFILE) -and [System.IO.Directory]::Exists(`$env:USERPROFILE)) {
        `$env:USERPROFILE
    } else {
        [System.IO.Path]::GetTempPath()
    }
    `$proc = New-Object System.Diagnostics.Process
    `$proc.StartInfo = `$psi
    try {
        if (`$proc.Start()) {
            if (-not `$proc.WaitForExit(2500)) {
                try { `$proc.Kill() } catch {}
            }
        }
    } catch {
        # Best effort if daemon is not running.
    } finally {
        `$proc.Dispose()
    }
}

# 2. Remove ONLY Deadbolt-owned program files (never user vault data).
`$ownedFiles = @(
    'deadbolt.exe',
    'deadbolt-hello.exe',
    'deadbolt-ui.exe',
    'install.json',
    'uninstall.ps1'
)
foreach (`$name in `$ownedFiles) {
    `$target = [System.IO.Path]::Combine(`$InstallDir, `$name)
    if ([System.IO.File]::Exists(`$target)) {
        [System.IO.File]::Delete(`$target)
    }
}
foreach (`$old in [System.IO.Directory]::GetFiles(`$InstallDir, '*.old.exe')) {
    try { [System.IO.File]::Delete(`$old) } catch {}
}
foreach (`$stage in [System.IO.Directory]::GetDirectories(`$InstallDir, '.deadbolt-stage-*')) {
    try { [System.IO.Directory]::Delete(`$stage, `$true) } catch {}
}

# Remove install directory (and empty parent `Programs\deadbolt`) only if empty.
if ([System.IO.Directory]::Exists(`$InstallDir) -and
    @([System.IO.Directory]::GetFileSystemEntries(`$InstallDir)).Count -eq 0) {
    try { [System.IO.Directory]::Delete(`$InstallDir, `$false) } catch {}
    `$parentDir = [System.IO.Path]::GetDirectoryName(`$InstallDir)
    if (-not [string]::IsNullOrEmpty(`$parentDir) -and
        [string]::Equals([System.IO.Path]::GetFileName(`$parentDir), 'deadbolt', [System.StringComparison]::OrdinalIgnoreCase) -and
        [System.IO.Directory]::Exists(`$parentDir) -and
        @([System.IO.Directory]::GetFileSystemEntries(`$parentDir)).Count -eq 0) {
        try { [System.IO.Directory]::Delete(`$parentDir, `$false) } catch {}
    }
}

# 3. Remove Start Menu shortcut.
if (-not `$NoShortcut -and -not [string]::IsNullOrWhiteSpace(`$ShortcutPath) -and [System.IO.File]::Exists(`$ShortcutPath)) {
    [System.IO.File]::Delete(`$ShortcutPath)
}

# 4. Remove install dir from User PATH without expanding %VAR% tokens.
if (-not `$NoPathUpdate) {
    `$targetNorm = Normalize-PathEntry -Entry `$InstallDir
    `$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(`$EnvRegistrySubKey, `$true)
    if (`$null -ne `$key) {
        `$changed = `$false
        try {
            `$rawPath = [string]`$key.GetValue(
                'Path',
                '',
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
            )
            if (-not [string]::IsNullOrEmpty(`$rawPath)) {
                `$kept = New-Object 'System.Collections.Generic.List[string]'
                foreach (`$segment in `$rawPath.Split(';')) {
                    if ([string]::IsNullOrWhiteSpace(`$segment)) { continue }
                    `$rawNorm = Normalize-PathEntry -Entry `$segment
                    `$expNorm = Normalize-PathEntry -Entry ([System.Environment]::ExpandEnvironmentVariables(`$segment))
                    if ([string]::Equals(`$rawNorm, `$targetNorm, [System.StringComparison]::OrdinalIgnoreCase) -or
                        [string]::Equals(`$expNorm, `$targetNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
                        `$changed = `$true
                        continue
                    }
                    `$kept.Add(`$segment)
                }
                if (`$changed) {
                    `$key.SetValue('Path', [string]::Join(';', `$kept.ToArray()), [Microsoft.Win32.RegistryValueKind]::ExpandString)
                }
            }
        } finally {
            `$key.Dispose()
        }
        if (`$changed) {
            [DeadboltUninstaller.NativeMethods]::BroadcastEnvironmentChange(200)
        }
    }
}

Write-Output "Uninstalled Deadbolt from `$InstallDir."
Write-Output "User vault data under %LOCALAPPDATA%\Deadbolt was preserved."
"@

    Write-Utf8NoBomAtomic -Path $uninstallPath -Content ($scriptBody + "`n")
    return $uninstallPath
}

# --- Main installation flow ---
Enable-ModernTls
Initialize-NativeHelpers

if ([string]::IsNullOrWhiteSpace($Channel)) {
    $Channel = 'stable'
}
if ($Channel -notmatch '^[a-z][a-z0-9-]{0,31}$') {
    Fail "invalid channel '$Channel'"
}
if ([string]::IsNullOrWhiteSpace($ReleaseUrl)) {
    $ReleaseUrl = 'https://anoma.ly/release'
}
$ReleaseUrl = $ReleaseUrl.TrimEnd('/')

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        Fail "LOCALAPPDATA is not set; specify -InstallDir or DEADBOLT_INSTALL"
    }
    $InstallDir = [System.IO.Path]::Combine($env:LOCALAPPDATA, 'Programs\deadbolt\bin')
}
$resolvedInstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$arch = Get-NativeWindowsArch
$targetName = "windows-$arch"

$tempDownloadDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "deadbolt-dl-$([System.Guid]::NewGuid().ToString('N'))")
$stageDir = [System.IO.Path]::Combine($resolvedInstallDir, ".deadbolt-stage-$([System.Guid]::NewGuid().ToString('N'))")

try {
    [System.IO.Directory]::CreateDirectory($tempDownloadDir) | Out-Null

    $zipPath = ''
    $shaExpected = ''
    [Nullable[long]]$sizeExpected = $null
    $resolvedVersion = ''

    if (-not [string]::IsNullOrWhiteSpace($ArchivePath)) {
        # Offline / test verification mode: verify local zip against caller-provided SHA-256 (+ optional size).
        $zipPath = [System.IO.Path]::GetFullPath($ArchivePath)
        if (-not [System.IO.File]::Exists($zipPath)) {
            Fail "archive not found: $zipPath"
        }
        if ([string]::IsNullOrWhiteSpace($ExpectedSha256)) {
            Fail "-ExpectedSha256 is required when using -ArchivePath"
        }
        $shaExpected = $ExpectedSha256
        $sizeExpected = $ExpectedSize
        $resolvedVersion = if (-not [string]::IsNullOrWhiteSpace($Version)) { $Version -replace '^v', '' } else { 'local' }
    } elseif (-not [string]::IsNullOrWhiteSpace($Version)) {
        # Pinned stable version from GitHub Releases + SHA256SUMS.
        $Channel = 'stable'
        $resolvedVersion = $Version -replace '^v', ''
        if ($resolvedVersion -notmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,127}$' -or $resolvedVersion.Contains('..')) {
            Fail "invalid version '$Version'"
        }
        $fileName = "deadbolt-$resolvedVersion-$targetName.zip"
        $baseUrl = "https://github.com/$Repo/releases/download/v$resolvedVersion"
        $zipPath = [System.IO.Path]::Combine($tempDownloadDir, $fileName)
        $sumsPath = [System.IO.Path]::Combine($tempDownloadDir, 'SHA256SUMS')

        Write-Output "Downloading deadbolt $resolvedVersion for $targetName..."
        Invoke-HttpsDownload -Url "$baseUrl/$fileName" -OutFile $zipPath -ExpectedHost 'github.com'
        Invoke-HttpsDownload -Url "$baseUrl/SHA256SUMS" -OutFile $sumsPath -ExpectedHost 'github.com'

        $sumLines = [System.IO.File]::ReadAllLines($sumsPath)
        foreach ($line in $sumLines) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ([string]::Equals($Matches[2].Trim(), $fileName, [System.StringComparison]::Ordinal)) {
                    $shaExpected = $Matches[1]
                    break
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($shaExpected)) {
            Fail "SHA256SUMS has no entry for $fileName"
        }
    } else {
        # Channel release manifest from Anomaly release service.
        $releaseUri = Assert-HttpsUrl -Url $ReleaseUrl
        $manifestUrl = "$ReleaseUrl/deadbolt/cli/$Channel.json"
        $manifestPath = [System.IO.Path]::Combine($tempDownloadDir, 'manifest.json')
        Invoke-HttpsDownload -Url $manifestUrl -OutFile $manifestPath -ExpectedHost $releaseUri.Host

        $manifestRaw = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
        $manifest = $manifestRaw | ConvertFrom-Json

        if ($null -eq $manifest -or
            $null -eq $manifest.PSObject.Properties['app'] -or $manifest.app -ne 'deadbolt' -or
            $null -eq $manifest.PSObject.Properties['artifact'] -or $manifest.artifact -ne 'cli' -or
            $null -eq $manifest.PSObject.Properties['channel'] -or $manifest.channel -ne $Channel) {
            Fail "$manifestUrl is not deadbolt's $Channel CLI manifest"
        }

        if ($null -eq $manifest.PSObject.Properties['release'] -or $null -eq $manifest.release) {
            Fail "$manifestUrl has no release payload"
        }
        $releaseObj = $manifest.release
        $resolvedVersion = [string]$releaseObj.version
        if ($null -eq $releaseObj.PSObject.Properties['targets'] -or $null -eq $releaseObj.targets) {
            Fail "the $Channel release has no targets"
        }
        $targetProp = $releaseObj.targets.PSObject.Properties[$targetName]
        if ($null -eq $targetProp -or $null -eq $targetProp.Value) {
            Fail "the $Channel release has no $targetName build"
        }
        $targetObj = $targetProp.Value

        $relUrl = [string]$targetObj.url
        if ([string]::IsNullOrWhiteSpace($relUrl) -or -not $relUrl.StartsWith('/') -or $relUrl.StartsWith('//')) {
            Fail "unexpected download URL '$relUrl'"
        }
        $originBase = $ReleaseUrl -replace '/release$', ''
        $downloadUrl = "$originBase$relUrl"
        $null = Assert-HttpsUrl -Url $downloadUrl -ExpectedHost $releaseUri.Host

        $shaExpected = [string]$targetObj.sha256
        if ($null -eq $targetObj.PSObject.Properties['size'] -or $null -eq $targetObj.size) {
            Fail "manifest target $targetName is missing size"
        }
        $sizeExpected = [long]$targetObj.size

        $leafName = $relUrl.Substring($relUrl.LastIndexOf('/') + 1)
        if ([string]::IsNullOrWhiteSpace($leafName) -or $leafName.Contains('..')) {
            $leafName = "deadbolt-$resolvedVersion-$targetName.zip"
        }
        $zipPath = [System.IO.Path]::Combine($tempDownloadDir, $leafName)
        Write-Output "Downloading deadbolt $resolvedVersion ($Channel) for $targetName..."
        Invoke-HttpsDownload -Url $downloadUrl -OutFile $zipPath -ExpectedHost $releaseUri.Host
    }

    # Verify BOTH SHA-256 and exact byte size before touching the archive or install directory.
    Assert-ArchiveIntegrity -FilePath $zipPath -Sha256Expected $shaExpected -SizeExpected $sizeExpected

    # Validate zip entries (zip-slip, symlinks, duplicates, size) and unpack into same-volume staging dir.
    Expand-SafeZipToStage -ZipFilePath $zipPath -StageDir $stageDir
    [System.IO.Directory]::CreateDirectory($resolvedInstallDir) | Out-Null

    # Stop any running daemon cleanly before swapping binaries.
    Stop-DeadboltDaemonCleanly -InstallRoot $resolvedInstallDir

    # Atomic paired upgrade (rename-aside *.old.exe if running, rollback on any error, flush NTFS buffers).
    $installedFiles = Install-StagedBinariesAtomically -StageDir $stageDir -InstallRoot $resolvedInstallDir

    # Write install.json receipt in UTF-8 WITHOUT BOM so serde_json parses it cleanly.
    $receiptObj = [ordered]@{
        app      = 'deadbolt'
        artifact = 'cli'
        channel  = $Channel
        method   = 'direct'
        root     = $resolvedInstallDir
    }
    $receiptJson = ($receiptObj | ConvertTo-Json -Depth 4) + "`n"
    $receiptPath = [System.IO.Path]::Combine($resolvedInstallDir, 'install.json')
    Write-Utf8NoBomAtomic -Path $receiptPath -Content $receiptJson

    # Create zero-UAC Start Menu shortcut for deadbolt-ui.exe with AppUserModelID.
    $resolvedShortcut = Get-DefaultShortcutPath
    $uiExe = [System.IO.Path]::Combine($resolvedInstallDir, 'deadbolt-ui.exe')
    if (-not $NoShortcut -and [System.IO.File]::Exists($uiExe)) {
        $shortcutParent = [System.IO.Path]::GetDirectoryName($resolvedShortcut)
        if (-not [string]::IsNullOrEmpty($shortcutParent)) {
            [System.IO.Directory]::CreateDirectory($shortcutParent) | Out-Null
        }
        $workDir = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE } else { [System.IO.Path]::GetTempPath() }
        [DeadboltInstaller.NativeMethods]::CreateShortcut(
            $resolvedShortcut,
            $uiExe,
            $workDir,
            'Deadbolt',
            $uiExe,
            $AppUserModelId
        )
    }

    # Generate uninstall.ps1 beside the binaries.
    $null = Write-UninstallScript -InstallRoot $resolvedInstallDir -DefaultShortcut $resolvedShortcut

    # Non-destructive User PATH update (preserves REG_EXPAND_SZ %VAR% tokens + WM_SETTINGCHANGE).
    if (-not $NoPathUpdate) {
        $null = Update-UserPathNonDestructive -Directory $resolvedInstallDir -RegistrySubKey $EnvRegistrySubKey
    }

    $cliExe = [System.IO.Path]::Combine($resolvedInstallDir, 'deadbolt.exe')
    $verCheck = Invoke-BoundedCommand -FilePath $cliExe -Arguments '--version' -TimeoutMs 5000
    $verText = if ($verCheck.Exited -and $verCheck.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($verCheck.StdOut)) {
        $verCheck.StdOut
    } else {
        "deadbolt $resolvedVersion"
    }

    Write-Output "Installed $verText to $cliExe"
    Write-Output "Get started: deadbolt init"
    if ([System.IO.File]::Exists($uiExe)) {
        Write-Output "Open the app: deadbolt app"
    }
} finally {
    if ([System.IO.Directory]::Exists($stageDir)) {
        try { [System.IO.Directory]::Delete($stageDir, $true) } catch {}
    }
    if ([System.IO.Directory]::Exists($tempDownloadDir)) {
        try { [System.IO.Directory]::Delete($tempDownloadDir, $true) } catch {}
    }
}