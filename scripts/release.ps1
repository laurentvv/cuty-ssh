# Cuty-SSH release automation - the mechanical part of the AGENTS.md release
# checklist, with the documented pitfalls encoded as hard guards:
#   * InstallerSha256 = SHA-256 of the MSI FILE (never of the packaged exe).
#   * winget validate runs STANDALONE and its exit code is enforced before
#     any commit (a pipe would mask failures).
#   * The static-CRT README notes ("since vX.Y.Z" / "depuis vX.Y.Z") are never
#     version-bumped - they reference the historical introduction release.
#   * WinGet uses quoted release notes and verifies the published MSI.
#   * `publish` refuses to run without -SmokeOk (checklist step 4 gate).
#   * After publication, verify each expected asset by name and upload state.
#
# Human gates stay human: branch/PR/review/merge before `tag`, and the
# owner's smoke-test OK before `publish`.
#
# Usage (PowerShell 5.1+):
#   .\scripts\release.ps1 -Version 0.11.7 -PrevVersion 0.11.6 -Phase bump
#   .\scripts\release.ps1 -Version 0.11.7 -Phase build
#   .\scripts\release.ps1 -Version 0.11.7 -Phase tag
#   .\scripts\release.ps1 -Version 0.11.7 -Phase publish -SmokeOk
#   .\scripts\release.ps1 -Version 0.11.7 -WingetWorktree <fork-checkout> -Phase winget `
#       [-ReleaseNotesText "one-line EN summary"] [-DryRun]
#
# Prereqs on PATH: git, gh, cargo, wix, winget, and dumpbin from MSVC.
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory = $true)][ValidateSet('bump', 'build', 'tag', 'publish', 'winget')][string]$Phase,
    [string]$PrevVersion,
    [string[]]$Changes,
    [string]$ReleaseNotesText,
    [string]$WingetWorktree = $env:CUTY_WINGET_WORKTREE,
    [switch]$SmokeOk,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Repo = (Resolve-Path "$PSScriptRoot\..").Path
$Dist = Join-Path $Repo "dist\v$Version"
$Exe = Join-Path $Repo 'target\release\cuty-ssh.exe'
$Msi = Join-Path $Dist "cuty-ssh-v$Version-windows-x64.msi"
$Zip = Join-Path $Dist "cuty-ssh-v$Version-windows-x64.zip"

function Assert-NotDry([string]$what) {
    if ($DryRun) { Write-Host "[dry-run] would: $what"; return $false }
    return $true
}

function Run-Checked([string]$exePath, [string[]]$argList, [string]$label, [string]$logFile) {
    Write-Host ">> $label"
    if ($DryRun) { return }
    $errLog = "$logFile.err"
    $p = Start-Process -FilePath $exePath -ArgumentList $argList -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $logFile -RedirectStandardError $errLog
    if ($p.ExitCode -ne 0) {
        if (Test-Path $errLog) { Get-Content $errLog | Select-Object -First 30 | Write-Host }
        throw "$label failed (exit $($p.ExitCode)), log: $logFile"
    }
}

function Get-FileSha256([string]$path) {
    return (Get-FileHash $path -Algorithm SHA256).Hash
}

function Get-MsiProperty([string]$msiPath, [string]$property) {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $wi.OpenDatabase($msiPath, 0)
    $view = $db.OpenView("SELECT Property, Value FROM Property")
    $null = $view.Execute()
    while ($r = $view.Fetch()) {
        if ($r.StringData(1) -eq $property) { return $r.StringData(2) }
    }
    throw "Property $property not found in $msiPath"
}

function Ensure-TrailingNewline([string]$path) {
    if (-not (Get-Content $path -Raw).EndsWith("`n")) { Add-Content $path '' -NoNewline }
}

switch ($Phase) {

    # ------------------------------------------------------------------ bump
    'bump' {
        Push-Location $Repo
        try {
            $branch = git branch --show-current
            if ($branch -ne "chore/release-v$Version") { throw "Must be on chore/release-v$Version (current: '$branch')" }
            $dirty = git status --porcelain
            if ($dirty) { throw "Working tree is dirty; commit or stash first" }

            $current = (Select-String -Path 'Cargo.toml' -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
            if (!$PrevVersion) { $PrevVersion = $current }
            if ($current -ne $PrevVersion -or [version]$Version -le [version]$current) {
                throw 'Expected the current Cargo version and a higher target version'
            }

            # Cargo.toml + Cargo.lock (cargo check regenerates the lock).
            if (Assert-NotDry "bump Cargo.toml $PrevVersion -> $Version") {
                (Get-Content 'Cargo.toml' -Raw) -replace '(?m)^version = "[^"]+"', "version = `"$Version`"" |
                    Set-Content 'Cargo.toml' -NoNewline -Encoding utf8
                cargo check
                if ($LASTEXITCODE -ne 0) { throw 'cargo check failed after version bump' }
            }

            # READMEs: replace Prev -> New everywhere EXCEPT the static-CRT
            # notes, which reference the historical introduction release.
            foreach ($readme in @('README.md', 'README.fr.md')) {
                if (-not (Test-Path $readme)) { continue }
                if (Assert-NotDry "bump $readme ($PrevVersion -> $Version)") {
                    $out = foreach ($line in (Get-Content $readme)) {
                        if ($line -match 'statically linked|statiquement') {
                            $line  # historical note: never version-bumped
                        } else {
                            $line -replace [regex]::Escape($PrevVersion), $Version
                        }
                    }
                    $out | Set-Content $readme -Encoding utf8
                }
            }

            # Release notes scaffold (fill the body by hand before the PR).
            $notes = "RELEASE_NOTES_v$Version.md"
            if ((-not (Test-Path $notes)) -and (Assert-NotDry "create $notes scaffold")) {
                $prevTag = if ($PrevVersion) { "v$PrevVersion" } else { 'PREVIOUS_TAG' }
                $scaffold = @"
# Cuty-SSH v$Version - <one-line summary>

## Why Update

<bullets - what changed and why>

## Changes since $prevTag

$($Changes -join "`n")

### - Quality Gate
* <record the actual results and any ignored tests>

---

## - Downloads & Verification

| Asset | Format | Description |
| :--- | :--- | :--- |
| **``cuty-ssh-v$Version-windows-x64.msi``** | MSI Installer | WiX Windows 64-bit installer with Start Menu shortcut |
| **``cuty-ssh-v$Version-windows-x64.zip``** | Portable ZIP | Zero-install archive with ``cuty-ssh.exe``, license and documentation |
| **``cuty-ssh.exe``** | Standalone EXE | Single standalone binary, ready to run anywhere |

**Full Changelog**: https://github.com/laurentvv/cuty-ssh/compare/$prevTag...v$Version
"@
                $scaffold | Set-Content $notes -Encoding utf8
            }

            # Version scan: only the historical v0.6 mentions are allowed.
            $scan = git grep -nE 'v0\.[0-9]+' -- src/ | Where-Object { $_ -notmatch 'v0\.6' }
            if ($scan) { throw "Versioned strings found in src/: $scan" }

            # Gates - each checked standalone (never pipe-mask an exit code).
            New-Item -ItemType Directory -Force -Path $Dist | Out-Null
            Run-Checked 'cargo' @('fmt', '--check') 'gate fmt' (Join-Path $Dist 'gate-fmt.log')
            Run-Checked 'cargo' @('clippy', '--all-targets') 'gate clippy' (Join-Path $Dist 'gate-clippy.log')
            Run-Checked 'cargo' @('build') 'build CLI for integration tests' (Join-Path $Dist 'gate-build.log')
            Run-Checked 'cargo' @('test') 'gate test' (Join-Path $Dist 'gate-test.log')
            Write-Host 'bump phase done. Fill the release notes, commit, open the PR, review, merge.'
        } finally { Pop-Location }
    }

    # ----------------------------------------------------------------- build
    'build' {
        Push-Location $Repo
        try {
            New-Item -ItemType Directory -Force -Path $Dist | Out-Null
            Run-Checked 'cargo' @('build', '--release') 'cargo build --release' (Join-Path $Dist 'build.log')

            # Static-CRT regression guard (a clean machine must not need the
            # VC++ Redistributable - winget validation depends on it).
            $dumpbin = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio' -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like '*Hostx64\x64*' } |
                Sort-Object FullName -Descending | Select-Object -First 1
            if (-not $dumpbin) { throw 'dumpbin.exe not found under Visual Studio' }
            $depLog = Join-Path $Dist 'dependents.txt'
            & $dumpbin.FullName /DEPENDENTS $Exe 2>$null | Out-File $depLog
            if ($LASTEXITCODE) { throw 'dumpbin dependency check failed' }
            if (Select-String -Path $depLog -Pattern 'VCRUNTIME|MSVCP' -Quiet) {
                throw 'Static-CRT regression: VCRUNTIME/MSVCP import found in the release exe'
            }
            Write-Host 'Static CRT confirmed: no VCRUNTIME/MSVCP imports.'

            # Portable ZIP: exe + LICENSE + both READMEs, flat.
            $stage = Join-Path $Dist 'zip-stage'
            New-Item -ItemType Directory -Force -Path $stage | Out-Null
            Copy-Item $Exe (Join-Path $stage 'cuty-ssh.exe') -Force
            Copy-Item (Join-Path $Repo 'LICENSE'), (Join-Path $Repo 'README.md'), (Join-Path $Repo 'README.fr.md') $stage -Force
            if (Assert-NotDry "build $Zip") {
                Compress-Archive -Path "$stage\*" -DestinationPath $Zip -Force
            }

            # WiX MSI + administrative-extraction verification.
            if (Assert-NotDry "build $Msi") {
                wix build (Join-Path $Repo 'installer\cuty-ssh.wxs') -arch x64 `
                    -d "Version=$Version" -d 'CutySshExe=target/release/cuty-ssh.exe' -o $Msi
                if ($LASTEXITCODE -ne 0) { throw 'wix build failed' }
            }

            $verify = Join-Path $Dist ('msi-verify-' + [guid]::NewGuid().ToString('N'))
            if (Assert-NotDry "msiexec /a extract to $verify") {
                $extract = Start-Process msiexec.exe -ArgumentList "/a `"$Msi`" /qn TARGETDIR=`"$verify`"" -Wait -PassThru -WindowStyle Hidden
                if ($extract.ExitCode) { throw "MSI extraction failed ($($extract.ExitCode))" }
                $extracted = Get-ChildItem $verify -Recurse -Filter 'cuty-ssh.exe' | Select-Object -First 1
                if (-not $extracted) { throw 'MSI extraction produced no exe' }
                $fv = (Get-Item $extracted.FullName).VersionInfo.FileVersion
                if ($fv -ne $Version) { throw "Extracted FileVersion $fv != $Version" }
                if ((Get-FileSha256 $extracted.FullName) -ne (Get-FileSha256 $Exe)) {
                    throw 'Extracted exe SHA-256 differs from the release exe'
                }
            }

            Write-Host ''
            Write-Host '=== winget values (InstallerSha256 = the MSI FILE hash, never the exe) ==='
            Write-Host "InstallerSha256: $(Get-FileSha256 $Msi)"
            Write-Host "ProductCode:     $(Get-MsiProperty $Msi 'ProductCode')"
            Write-Host "ReleaseDate:     $(Get-Date -Format 'yyyy-MM-dd')"
            Write-Host "exe SHA-256:     $(Get-FileSha256 $Exe)"
        } finally { Pop-Location }
    }

    # ------------------------------------------------------------------- tag
    'tag' {
        Push-Location $Repo
        try {
            $branch = git branch --show-current
            if ($branch -ne 'main') { throw "tag phase runs on main (current: '$branch')" }
            $remote = git ls-remote origin refs/heads/main
            if ($LASTEXITCODE -or ($remote -split '\s+')[0] -ne (git rev-parse HEAD)) { throw 'Update main before tagging' }
            $current = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
            if ($current -ne $Version -or (git status --porcelain)) { throw 'Expected a clean release commit for this version' }
            if (Assert-NotDry "tag v$Version on $(git rev-parse --short HEAD) + push") {
                git tag "v$Version"
                if ($LASTEXITCODE) { throw 'Cannot create tag' }
                git show "v$Version^{}" --no-patch --oneline
                git push origin "v$Version"
                if ($LASTEXITCODE -ne 0) { throw 'tag push failed' }
            }
        } finally { Pop-Location }
    }

    # --------------------------------------------------------------- publish
    'publish' {
        if (-not $SmokeOk) {
            throw 'Checklist step 4: the owner smoke-test OK is required before publishing. Re-run with -SmokeOk once the owner approved (About dialog, guide title, main flows).'
        }
        Push-Location $Repo
        try {
            $notes = Join-Path $Repo "RELEASE_NOTES_v$Version.md"
            if (Select-String -Path $notes -Pattern '<one-line summary>|<bullets|<record the actual results' -Quiet) {
                throw 'Finish the release notes before publishing'
            }
            $tagCommit = git rev-parse "v$Version^{commit}"
            if ($LASTEXITCODE -or $tagCommit -ne (git rev-parse HEAD)) { throw 'Expected the tagged release checkout' }
            $bare = Join-Path $Repo 'cuty-ssh.exe'
            if (Assert-NotDry "gh release create v$Version (msi + zip + bare exe)") {
                Copy-Item $Exe $bare -Force
                gh release create "v$Version" $Msi $Zip $bare --verify-tag `
                    --title "Cuty-SSH v$Version" `
                    --notes-file (Join-Path $Repo "RELEASE_NOTES_v$Version.md")
                if ($LASTEXITCODE -ne 0) { throw 'gh release create failed' }
                $result = gh release view "v$Version" --json assets
                if ($LASTEXITCODE -ne 0) { throw 'gh release view failed' }
                $assets = ($result | ConvertFrom-Json).assets
                foreach ($name in @((Split-Path $Msi -Leaf), (Split-Path $Zip -Leaf), 'cuty-ssh.exe')) {
                    $found = @($assets | Where-Object { $_.name -ceq $name })
                    if ($found.Count -ne 1 -or $found[0].state -cne 'uploaded') {
                        throw "Expected one uploaded release asset named $name"
                    }
                }
                foreach ($asset in $assets) {
                    if ($asset.state -cne 'uploaded') { throw "Asset not uploaded: $($asset.name)" }
                    Write-Host "$($asset.name) $($asset.state)"
                }
            }
        } finally { Pop-Location }
    }

    # ---------------------------------------------------------------- winget
    'winget' {
        if (!$ReleaseNotesText) { throw 'Supply -ReleaseNotesText' }
        & "$PSScriptRoot/submit-winget.ps1" -Version $Version -Msi $Msi `
            -ReleaseNotesText $ReleaseNotesText -WingetWorktree $WingetWorktree -DryRun:$DryRun
    }
}
