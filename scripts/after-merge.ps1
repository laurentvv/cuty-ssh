# Called after a merged product PR, from the updated main branch.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$PullRequest,
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $project = 'laurentvv/cuty-ssh'
    $raw = gh pr view $PullRequest --repo $project --json state,baseRefName,headRefName,mergeCommit,title
    if ($LASTEXITCODE) { throw 'Cannot read the merged PR' }
    $pr = $raw | ConvertFrom-Json
    if ($pr.state -ne 'MERGED' -or $pr.baseRefName -ne 'main') { throw 'Expected a merged PR targeting main' }
    if ($pr.headRefName -like 'chore/release-v*') {
        Write-Host 'Release PR merged. Continue with tag and build, without another bump.'
        return
    }
    $tag = gh release view --repo $project --json tagName --jq .tagName
    if ($LASTEXITCODE -or $tag -notmatch '^v(\d+\.\d+\.\d+)$') { throw 'Cannot determine latest stable release' }
    $previous = $Matches[1]
    $current = [version]$previous
    if (!$Version) { $Version = "$($current.Major).$($current.Minor).$($current.Build + 1)" }
    if ([version]$Version -le $current) { throw 'Version must increase' }
    $head = git rev-parse HEAD
    if ($LASTEXITCODE -or !$head) { throw 'Cannot resolve HEAD' }
    $merge = $pr.mergeCommit.oid
    git merge-base --is-ancestor $merge $head
    if ($LASTEXITCODE) { throw 'Update main to include this PR first' }
    git merge-base --is-ancestor $tag $head
    if ($LASTEXITCODE) { throw 'Fetch the latest release tag first' }
    git merge-base --is-ancestor $merge $tag
    if ($LASTEXITCODE -eq 0) { Write-Host "PR #$PullRequest already released"; return }
    if ($LASTEXITCODE -ne 1) { throw 'Cannot check release ancestry' }
    $cargo = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
    if ($cargo -ne $previous) { throw "Cargo version $cargo differs from $tag. Resume the pending release." }
    $branch = "chore/release-v$Version"
    Write-Host "$tag -> v$Version from $head (PR #$PullRequest)"
    $commits = git rev-list --first-parent "$tag..$head"
    if ($LASTEXITCODE) { throw 'Cannot list changes' }
    $changes = foreach ($commit in $commits) {
        $message = git show -s --format=%B $commit
        if ($LASTEXITCODE) { throw 'Cannot read commit message' }
        $lines = @($message | Where-Object { $_.Trim() })
        if ($lines.Count -gt 1 -and $lines[0] -match '^Merge pull request #(\d+) ') {
            "- $($lines[1]) (#$($Matches[1]))"
        } else {
            "- $($lines[0])"
        }
    }
    $changes | Write-Host
    if ($DryRun) { return }
    if ((git branch --show-current) -ne 'main' -or (git status --porcelain)) { throw 'Start on clean main' }
    $remote = git ls-remote origin refs/heads/main
    if ($LASTEXITCODE -or ($remote -split '\s+')[0] -ne $head) { throw 'Update main first' }
    $pending = gh pr list --repo $project --base main --state open --json headRefName --jq '.[].headRefName'
    if ($LASTEXITCODE -or ($pending -like 'chore/release-v*')) { throw 'Check for an existing release PR before continuing' }
    git switch -c $branch
    if ($LASTEXITCODE) { throw "Cannot create $branch" }
    & "$PSScriptRoot/release.ps1" -Phase bump -Version $Version -PrevVersion $previous -Changes $changes
} finally { Pop-Location }
