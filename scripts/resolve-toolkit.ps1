# Resolve an optional prebuilt Windows toolkit. The caller pins the source and
# artifact independently of the revision containing this composite action.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Revision,
    [string]$ArtifactId,
    [string]$Digest
)
$ErrorActionPreference = 'Stop'
$repo = 'AUTO-MAS-Project/AUTO-MAS-Setup'
$api = "https://api.github.com/repos/$repo/actions"
$work = [IO.Directory]::CreateTempSubdirectory('mas-setup-').FullName

function Expand-ToolkitMember([string]$Archive, [string]$Name) {
    # Extract named files only. Neither archive supplies a destination path.
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $entry = $zip.GetEntry($Name)
        if (-not $entry -or $entry.Length -le 0) { throw "Missing $Name" }
        $target = Join-Path $work $Name
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target)
        return $target
    } finally {
        $zip.Dispose()
    }
}

function Get-VerifiedToolkit {
    if ($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64') { throw 'Platform mismatch' }
    if ($ArtifactId -notmatch '^[0-9]+$' -or $Digest -notmatch '^sha256:[0-9a-f]{64}$') { throw 'Invalid pin' }
    $request = @{
        Headers = @{ Authorization = "Bearer $env:GH_TOKEN" }
        TimeoutSec = 20
    }
    $artifact = Invoke-RestMethod @request -Uri "$api/artifacts/$ArtifactId"
    if ($artifact.expired -ne $false -or "$($artifact.id)" -ne $ArtifactId -or
        $artifact.name -cne 'AUTO-MAS-Setup-Toolkit-windows-x64' -or $artifact.digest -cne $Digest -or
        $artifact.workflow_run.head_sha -cne $Revision -or "$($artifact.workflow_run.id)" -notmatch '^[0-9]+$') {
        throw 'Artifact metadata mismatch'
    }
    $run = Invoke-RestMethod @request -Uri "$api/runs/$($artifact.workflow_run.id)"
    if ($run.repository.full_name -cne $repo -or $run.head_repository.full_name -cne $repo -or
        $run.path -cne '.github/workflows/windows.yml' -or $run.event -cne 'push' -or
        $run.head_branch -cne 'main' -or $run.head_sha -cne $Revision -or $run.conclusion -cne 'success') {
        throw 'Untrusted build'
    }
    $download = Join-Path $work 'artifact.zip'
    Invoke-WebRequest @request -Uri "$api/artifacts/$ArtifactId/zip" -OutFile $download
    if ("sha256:$((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash)" -ne $Digest) {
        throw 'Archive digest mismatch'
    }
    $zip = Expand-ToolkitMember $download 'AUTO-MAS-Setup-Toolkit-windows-x64.zip'
    $null = Expand-ToolkitMember $zip 'mas-pack.exe'
    $null = Expand-ToolkitMember $zip 'auto-mas-setup.exe'
}

try {
    Get-VerifiedToolkit
    Write-Host "Using verified Setup toolkit $ArtifactId from $Revision"
    "toolkit=$work" >> $env:GITHUB_OUTPUT
} catch {
    # API errors can include signed URLs. Keep the diagnostic free of request details.
    Write-Warning "Setup toolkit unavailable or unverified. Building pinned source $Revision."
    $source = Join-Path $work 'source'
    git init --quiet $source
    if ($LASTEXITCODE) { throw 'Setup source initialization failed' }
    git -C $source fetch --quiet --no-tags --depth=1 "https://github.com/$repo.git" $Revision
    if ($LASTEXITCODE) { throw 'Pinned Setup source fetch failed' }
    git -C $source checkout --quiet --detach $Revision
    if ($LASTEXITCODE) { throw 'Pinned Setup source checkout failed' }
    "source=$source" >> $env:GITHUB_OUTPUT
}
