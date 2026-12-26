# Generate a new version alongside existing manifests. Never edit a merged PR.
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$ReleaseNotesText,
    [Parameter(Mandatory)][string]$Msi,
    [string]$WingetWorktree,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
$project = 'laurentvv/cuty-ssh'
$upstream = 'microsoft/winget-pkgs'
$id = 'LaurentVolff.Cuty-SSH'
$package = 'manifests/l/LaurentVolff/Cuty-SSH'
$branch = "$id-$Version"
if ($ReleaseNotesText -match '[\r\n]' -or !$ReleaseNotesText.Trim()) { throw 'Supply a one-line English release summary' }
$dir = Join-Path (Split-Path $Msi) ("winget-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$leaf = Split-Path $Msi -Leaf
$release = gh release view "v$Version" --repo $project --json publishedAt,isDraft,isPrerelease
if ($LASTEXITCODE) { throw 'GitHub release unavailable' }
$info = $release | ConvertFrom-Json
if ($info.isDraft -or $info.isPrerelease -or !$info.publishedAt) { throw 'Expected a published stable release' }
$date = ([datetimeoffset]$info.publishedAt).UtcDateTime.ToString('yyyy-MM-dd')
gh release download "v$Version" --repo $project --pattern $leaf --dir $dir
if ($LASTEXITCODE) { throw 'Cannot download published MSI' }
$hash = Get-FileSha256 (Join-Path $dir $leaf)
if ($hash -ne (Get-FileSha256 $Msi)) { throw 'Published MSI differs from local installer' }
$code = Get-MsiProperty $Msi 'ProductCode'
if ($code -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw 'Invalid MSI ProductCode' }
if ((Get-MsiProperty $Msi 'ProductVersion') -ne $Version) { throw 'MSI version mismatch' }
$base = gh api "repos/$upstream/git/ref/heads/master" --jq .object.sha
if ($LASTEXITCODE -or $base -notmatch '^[a-f0-9]{40}$') { throw 'Cannot resolve WinGet master' }
$versions = gh api "repos/$upstream/contents/${package}?ref=$base" --jq '.[].name'
if ($LASTEXITCODE) { throw 'Cannot list upstream package versions' }
$prev = $versions | Where-Object { $_ -match '^\d+\.\d+\.\d+$' } | Sort-Object { [version]$_ } -Descending | Select-Object -First 1
if (!$prev -or [version]$prev -ge [version]$Version) { throw "No older template or version already published (latest $prev)" }
Write-Host "WinGet $prev -> $Version at $base"
$target = Join-Path $dir $Version
New-Item -ItemType Directory -Path $target | Out-Null
function Set-ManifestField([string]$Text, [string]$Field, [string]$Value) {
    $rx = [regex]"(?m)^( *)${Field}: [^\r\n]*"
    if ($rx.Matches($Text).Count -ne 1) { throw "Expected one $Field in the upstream manifest" }
    return $rx.Replace($Text, {param($match) $match.Groups[1].Value + $Field + ': ' + $Value})
}
foreach ($suffix in '.installer.yaml', '.locale.en-US.yaml', '.yaml') {
    $name = "$id$suffix"
    $encoded = gh api "repos/$upstream/contents/$package/$prev/${name}?ref=$base" --jq .content
    if ($LASTEXITCODE) { throw "Cannot fetch $name" }
    $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($encoded -join '')))
    $text = Set-ManifestField $text PackageVersion $Version
    if ($suffix -eq '.installer.yaml') {
        $text = Set-ManifestField $text InstallerUrl "https://github.com/$project/releases/download/v$Version/$leaf"
        $text = Set-ManifestField $text InstallerSha256 $hash
        $text = Set-ManifestField $text ProductCode "'$code'"
        $text = Set-ManifestField $text ReleaseDate $date
    } elseif ($suffix -eq '.locale.en-US.yaml') {
        $text = Set-ManifestField $text ReleaseNotesUrl "https://github.com/$project/releases/tag/v$Version"
        $text = Set-ManifestField $text ReleaseNotes ("'" + $ReleaseNotesText.Replace("'","''") + "'")
    }
    [IO.File]::WriteAllText((Join-Path $target $name), $text.TrimEnd() + "`n", [Text.UTF8Encoding]::new($false))
}
winget validate $target
if ($LASTEXITCODE) { throw 'winget validate failed' }
Write-Host "Validated $target (MSI SHA-256 $hash)"
if ($DryRun) { return }
if (!$WingetWorktree) { throw 'Supply -WingetWorktree with a clean checkout of your winget-pkgs fork' }
Push-Location -LiteralPath $WingetWorktree
try {
    $fork = git remote get-url origin
    if ($LASTEXITCODE -or $fork -notmatch 'github\.com[:/]([A-Za-z0-9-]+)/winget-pkgs(\.git)?$') { throw 'Invalid fork remote' }
    $owner = $Matches[1]
    if ($owner -eq 'microsoft') { throw 'Use your fork' }
    $dirty = git status --porcelain
    if ($LASTEXITCODE -or $dirty) { throw 'Expected a clean WinGet checkout' }
    $existing = gh api "repos/$upstream/pulls?state=open&head=${owner}:$branch" --jq '.[].html_url'
    if ($LASTEXITCODE) { throw 'Cannot check open PRs' }
    if ($existing) { Write-Host "Already submitted: $existing"; return }
    git fetch https://github.com/microsoft/winget-pkgs.git master
    if ($LASTEXITCODE) { throw 'Cannot update upstream' }
    git switch -c $branch $base
    if ($LASTEXITCODE) { throw 'Cannot create update branch' }
    $dest = "$package/$Version"
    if (Test-Path $dest) { throw 'Target version already exists' }
    Copy-Item -LiteralPath $target -Destination $dest -Recurse
    git add -- $dest
    if ($LASTEXITCODE) { throw 'Cannot stage manifests' }
    git commit -m "New version: $id version $Version" -- $dest
    if ($LASTEXITCODE) { throw 'Cannot commit manifests' }
    git push -u origin $branch
    if ($LASTEXITCODE) { throw 'Cannot push manifests' }
    gh pr create --repo $upstream --base master --head "$owner`:$branch" --title "New version: $id version $Version" --body "$ReleaseNotesText`n`nhttps://github.com/$project/releases/tag/v$Version"
    if ($LASTEXITCODE) { throw 'Cannot submit WinGet PR' }
} finally { Pop-Location }
