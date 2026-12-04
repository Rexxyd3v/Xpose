<#
.SYNOPSIS
    Install Xpose CLI to %LOCALAPPDATA%\Xpose\bin and add it to the User PATH.
#>
[CmdletBinding()]
param(
    [string]$Repo = "Rexxyd3v/Xpose",
    [string]$Version = "latest"
)

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Xpose\bin"
$ExePath = Join-Path $InstallDir "xpose.exe"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$LocalExe = Join-Path $PSScriptRoot "xpose.exe"
if (Test-Path $LocalExe) {
    Write-Host "Installing Xpose from local package..."
    Copy-Item -Path $LocalExe -Destination $ExePath -Force
} else {
    $DownloadUrl = if ($Version -eq "latest") {
        "https://github.com/$Repo/releases/latest/download/xpose.exe"
    } else {
        "https://github.com/$Repo/releases/download/$Version/xpose.exe"
    }
    Write-Host "Downloading Xpose from $DownloadUrl ..."
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $ExePath -UseBasicParsing
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$Entries = @()
if ($UserPath) {
    $Entries = $UserPath -split ";" | Where-Object { $_ -and $_.Trim() -ne "" }
}

$AlreadyInPath = $Entries | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") }
if (-not $AlreadyInPath) {
    $NewUserPath = (($Entries + $InstallDir) -join ";")
    [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    Write-Host "Added $InstallDir to User PATH."
} else {
    Write-Host "$InstallDir is already in User PATH."
}

if (-not (($env:Path -split ";") | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") })) {
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host ""
Write-Host "Xpose installed at: $ExePath"
Write-Host "Open a new CMD/PowerShell window and run: xpose"
