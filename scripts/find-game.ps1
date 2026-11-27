# Dot-sourced by install-proxy.ps1 and restore-proxy.ps1: finds the Dune: Awakening install
# from Steam's library list, so -GameDir is only needed for unusual setups.
function Find-DuneGameDir {
    $steam = $null
    try { $steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction Stop).SteamPath } catch {}
    if (-not $steam) { $steam = "${env:ProgramFiles(x86)}\Steam" }
    $libraries = @($steam)
    $vdf = Join-Path $steam 'steamapps\libraryfolders.vdf'
    if (Test-Path $vdf) {
        $libraries += Select-String -Path $vdf -Pattern '"path"\s+"([^"]+)"' |
            ForEach-Object { $_.Matches[0].Groups[1].Value -replace '\\\\', '\' }
    }
    foreach ($lib in $libraries | Select-Object -Unique) {
        $dir = Join-Path $lib 'steamapps\common\DuneAwakening'
        if (Test-Path (Join-Path $dir 'DuneSandbox')) { return $dir }
    }
    throw 'Dune: Awakening not found in any Steam library; pass -GameDir <install folder>.'
}
