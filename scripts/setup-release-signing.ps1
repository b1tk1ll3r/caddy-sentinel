# Richtet die Release-Signatur von Caddy Sentinel unter Windows ein (einmalig).
#
# Aufruf im Wurzelverzeichnis des Repositorys:
#   powershell -ExecutionPolicy Bypass -File scripts\setup-release-signing.ps1
#
# Voraussetzungen: OpenSSH-Client (ssh-keygen, in Windows 10/11 enthalten) und
# Git. Die GitHub CLI (gh) ist optional: Ohne sie legt das Skript den privaten
# Schlüssel in die Zwischenablage und öffnet die Secret-Seite im Browser.
#
# Das Skript
#   1. erzeugt ein ed25519-Schlüsselpaar ohne Passphrase,
#   2. hinterlegt den privaten Schlüssel als Actions-Secret RELEASE_SIGNING_KEY,
#   3. trägt den öffentlichen Schlüssel in scripts/install.sh, scripts/update.sh
#      und scripts/release-signing.pub ein (Zeilenenden bleiben, wie sie sind),
#   4. löscht den privaten Schlüssel, nachdem du ihn gesichert hast,
#   5. committet die drei Dateien (pushen musst du selbst).

param([string]$Repo = 'b1tk1ll3r/caddy-sentinel')
$ErrorActionPreference = 'Stop'

if (-not (Test-Path 'scripts/install.sh') -or -not (Test-Path 'scripts/update.sh')) {
    throw 'Bitte im Wurzelverzeichnis des Repositorys ausführen (dort, wo der Ordner scripts liegt).'
}
foreach ($c in 'ssh-keygen', 'git') {
    if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { throw "$c fehlt – siehe Voraussetzungen oben im Skript." }
}
$useGh = $false
if (Get-Command gh -ErrorAction SilentlyContinue) {
    & gh auth status *> $null
    $useGh = ($LASTEXITCODE -eq 0)
    if (-not $useGh) { Write-Host 'gh ist nicht angemeldet – das Secret wird über den Browser hinterlegt.' -ForegroundColor Yellow }
}

$utf8 = New-Object System.Text.UTF8Encoding $false
$dir = Join-Path $env:TEMP ('caddy-sentinel-signing-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$key = Join-Path $dir 'caddy-sentinel-release'

# 1. Schlüsselpaar. Start-Process gibt die Befehlszeile unverändert weiter –
#    direkt aufgerufen verschluckt PowerShell das leere Argument (-N "") je
#    nach Version oder gibt es falsch weiter.
$kg = (Get-Command ssh-keygen).Source
$p = Start-Process -FilePath $kg -ArgumentList "-q -t ed25519 -N `"`" -C caddy-sentinel-release -f `"$key`"" -NoNewWindow -Wait -PassThru
if ($p.ExitCode -ne 0 -or -not (Test-Path $key) -or -not (Test-Path "$key.pub")) { throw 'ssh-keygen ist fehlgeschlagen.' }

# 2. privater Schlüssel als Secret – mit LF-Zeilenenden, wie OpenSSH unter Linux
#    sie erwartet (die Release-Action entfernt CR zusätzlich selbst)
$private = ([IO.File]::ReadAllText($key)) -replace "`r`n", "`n"
if ($useGh) {
    & gh secret set RELEASE_SIGNING_KEY --repo $Repo --body $private
    if ($LASTEXITCODE -ne 0) { throw 'gh secret set ist fehlgeschlagen.' }
} else {
    Set-Clipboard -Value $private
    $url = "https://github.com/$Repo/settings/secrets/actions/new"
    Write-Host ''
    Write-Host 'Der private Schlüssel ist jetzt in der Zwischenablage.' -ForegroundColor Yellow
    Write-Host "Im Browser öffnet sich: $url"
    Write-Host '  Name:   RELEASE_SIGNING_KEY'
    Write-Host '  Secret: mit Strg+V einfügen (der ganze Block von -----BEGIN bis -----END)'
    Write-Host '  dann auf "Add secret" klicken.'
    Start-Process $url
    Read-Host 'Secret gespeichert? Weiter mit Enter'
    Set-Clipboard -Value ' '
}
Write-Host 'Secret RELEASE_SIGNING_KEY ist hinterlegt.' -ForegroundColor Green

# 3. öffentlicher Schlüssel in beide Skripte und nach scripts/release-signing.pub
$pub = ([IO.File]::ReadAllText("$key.pub")).Trim()
if ($pub -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+ caddy-sentinel-release$') { throw "Unerwarteter öffentlicher Schlüssel: $pub" }
foreach ($f in 'scripts/install.sh', 'scripts/update.sh') {
    $p = (Resolve-Path $f).Path
    $text = [IO.File]::ReadAllText($p, $utf8)
    $new = [regex]::Replace($text, '(?m)^RELEASE_SIGNING_PUBKEY=[^\r\n]*', { param($m) "RELEASE_SIGNING_PUBKEY='$pub'" })
    if ($new -eq $text -and $text -notmatch [regex]::Escape("RELEASE_SIGNING_PUBKEY='$pub'")) {
        throw "RELEASE_SIGNING_PUBKEY in $f nicht gefunden."
    }
    [IO.File]::WriteAllText($p, $new, $utf8)
}
[IO.File]::WriteAllText((Join-Path (Get-Location) 'scripts/release-signing.pub'), "$pub`n", $utf8)
Write-Host 'Öffentlicher Schlüssel eingetragen: scripts/install.sh, scripts/update.sh, scripts/release-signing.pub' -ForegroundColor Green

# 4. privaten Schlüssel sichern, dann löschen
Write-Host ''
Write-Host 'WICHTIG: Sichere jetzt den privaten Schlüssel (z. B. als Anhang oder Notiz in Vaultwarden).' -ForegroundColor Yellow
Write-Host "Er liegt in: $key"
Write-Host 'Ohne ihn kannst du keine Updates mehr signieren, die installierte Systeme annehmen.'
Start-Process explorer.exe $dir
Read-Host 'Gesichert? Enter löscht ihn hier'
Remove-Item -Recurse -Force $dir

# 5. Commit
& git add scripts/release-signing.pub scripts/install.sh scripts/update.sh
& git commit -m 'Release-Signaturschlüssel'
if ($LASTEXITCODE -ne 0) { throw 'git commit ist fehlgeschlagen.' }
Write-Host ''
Write-Host 'Fertig. Jetzt pushen: git push origin main' -ForegroundColor Green
