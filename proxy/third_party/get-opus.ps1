<#
.SYNOPSIS
  Fetch, verify and build libopus 1.5.2 as a static library for the proxy (x64, MSVC, /MT).
.DESCRIPTION
  Downloads opus-1.5.2.tar.gz from downloads.xiph.org (or uses -Archive), checks its SHA256
  against the value Xiph publishes, unpacks it under third_party\opus-1.5.2 and builds
  third_party\opus\lib\opus.lib plus third_party\opus\include. build.cmd links that library.
  The source and build output are gitignored; run this once per checkout.
#>
param(
    [string]$Archive = ''
)
$ErrorActionPreference = 'Stop'
$version = '1.5.2'
$sha256 = '65C1D2F78B9F2FB20082C38CBE47C951AD5839345876E46941612EE87F9A7CE1'
$url = "https://downloads.xiph.org/releases/opus/opus-$version.tar.gz"
$here = $PSScriptRoot
$src = Join-Path $here "opus-$version"
$out = Join-Path $here 'opus'

if (-not $Archive) {
    $Archive = Join-Path $here "opus-$version.tar.gz"
    if (-not (Test-Path $Archive)) {
        Write-Host "Downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $Archive -UseBasicParsing
    }
}
$got = (Get-FileHash $Archive -Algorithm SHA256).Hash
if ($got -ne $sha256) { throw "opus-$version.tar.gz SHA256 is $got, expected $sha256. Not building." }

if (Test-Path $src) { Remove-Item $src -Recurse -Force }
tar -xzf $Archive -C $here
if (-not (Test-Path (Join-Path $src 'CMakeLists.txt'))) { throw "Unpacking failed: $src has no CMakeLists.txt" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$cmake = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
if (-not (Test-Path $cmake)) { $cmake = 'cmake' }

$build = Join-Path $src 'build'
# Opus's hardening checks embed __FILE__; /d1trimfile strips the local build path (which
# contains the builder's user name) so the shipped DLL only shows paths like celt\bands.c.
$trim = "/d1trimfile:$src\"
& $cmake -S $src -B $build -A x64 `
    -DOPUS_STATIC_RUNTIME=ON "-DCMAKE_C_FLAGS=$trim" `
    -DBUILD_SHARED_LIBS=OFF -DOPUS_BUILD_TESTING=OFF -DOPUS_BUILD_PROGRAMS=OFF `
    -DCMAKE_INSTALL_PREFIX="$out"
if ($LASTEXITCODE -ne 0) { throw 'cmake configure failed' }
& $cmake --build $build --config Release --target install
if ($LASTEXITCODE -ne 0) { throw 'cmake build failed' }
$lib = Join-Path $out 'lib\opus.lib'
if (-not (Test-Path $lib)) { throw 'opus.lib was not produced' }
# The proxy links the static CRT (/MT); a /MD library would pull in MSVCRT.
if (Select-String -Path $lib -Pattern 'DEFAULTLIB:"MSVCRT"' -SimpleMatch -Quiet) { throw 'opus.lib was built with /MD, not /MT' }
# __FILE__ strings point into the source folders (the lib's own object index under build\ never
# reaches the DLL).
foreach ($dir in 'celt', 'silk', 'src') {
    if (Select-String -Path $lib -Pattern "$src\$dir\" -SimpleMatch -Quiet) { throw "opus.lib still embeds source paths under $src" }
}
Write-Host "Built $(Join-Path $out 'lib\opus.lib')"
