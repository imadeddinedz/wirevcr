$ErrorActionPreference = "Stop"

$Repo = if ($env:WIREVCR_REPO) { $env:WIREVCR_REPO } else { "imadeddinedz/wirevcr" }
$Version = if ($env:WIREVCR_VERSION) { $env:WIREVCR_VERSION } else { "latest" }
$InstallDir = if ($env:WIREVCR_INSTALL_DIR) { $env:WIREVCR_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\wirevcr\bin" }

$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) { "amd64" } else { "amd64" }

if ($Version -eq "latest") {
  $resp = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "wirevcr-installer" }
  $Tag = $resp.tag_name
} elseif ($Version.StartsWith("v")) {
  $Tag = $Version
} else {
  $Tag = "v$Version"
}

if (-not $Tag) {
  throw "Could not resolve release tag for $Repo"
}

$VerNoV = $Tag.TrimStart("v")
$Archive = "wirevcr_${VerNoV}_windows_${arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wirevcr-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Archive
  $SumPath = Join-Path $TmpDir "checksums.txt"
  Write-Host "Downloading wirevcr $Tag (windows/$arch)..."
  Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath
  Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $SumPath

  $Expected = $null
  foreach ($line in Get-Content $SumPath) {
    $parts = $line -split "\s+"
    if ($parts.Length -ge 2 -and $parts[1].Trim() -eq $Archive) {
      $Expected = $parts[0].Trim().ToLowerInvariant()
      break
    }
  }
  if (-not $Expected) {
    throw "Checksum entry missing for $Archive"
  }

  $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($Actual -ne $Expected) {
    throw "SHA-256 mismatch for $Archive (expected $Expected, got $Actual)"
  }

  Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
  Copy-Item -Path (Join-Path $TmpDir "wirevcr.exe") -Destination (Join-Path $InstallDir "wirevcr.exe") -Force
  Write-Host "Installed wirevcr $Tag -> $(Join-Path $InstallDir 'wirevcr.exe')"

  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($UserPath -notlike "*$InstallDir*") {
    Write-Host "Add to PATH with: `$env:Path = `"$InstallDir;`$env:Path`""
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
