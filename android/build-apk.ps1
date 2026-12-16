# Builds both flavors with the Android SDK build-tools, a JDK and bundletool. No Gradle.
# Both are free to download with a 14-day trial; after it the app is locked until bought.
#   play: dist\FlowLink.aab       Google Play app, bought through Google Play Billing (src + src-play;
#                                 play-libs.lock, fetched once into android\libs)
#   site: dist\FlowLink-site.apk  website download, unlocked with a license key (src + src-site), no libraries
# The site build needs FLOWLINK_DODO_PRODUCT_ID (pdt_...) or it refuses every key.
# FLOWLINK_DODO_REMOTE_PRODUCT_IDS (comma separated, monthly first, then yearly: the buy buttons use that order): Remote subscription keys, which include Lifetime.
# FLOWLINK_LICENSE_PUBKEY: the license server's public key (docs/LICENSING.md). Without it no license is accepted.
# FLOWLINK_DODO_MODE=test talks to Dodo's test mode.
# The "Remote sync" card (both flavors) is on since the relay went live (2026-12-12). FLOWLINK_REMOTE_UI=0 hides it.
# FLOWLINK_RELAY_URL: the relay both flavors use. None of these values is a secret.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
$bt = Get-ChildItem "$sdk\build-tools" | Sort-Object { [version]$_.Name } | Select-Object -Last 1 -ExpandProperty FullName
$platform = "$sdk\platforms\android-36"   # matches targetSdkVersion
if (-not (Test-Path $platform)) { throw "Install the Android 36 platform: $platform is missing" }
$androidJar = "$platform\android.jar"
Write-Host "build-tools: $bt"
Write-Host "platform:    $platform"

$out = "$here\build"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force "$out\res", "$out\play\libres", "$here\..\dist" | Out-Null
# never leave a stale file to upload
Remove-Item -Force -ErrorAction SilentlyContinue "$here\..\dist\FlowLink.aab", "$here\..\dist\FlowLink-site.apk", "$here\..\dist\FlowLink.apk"

function Run($exe, [string[]]$argList) {
    # Native tools write notes to stderr; judge success by exit code only.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = -1   # a command that cannot even start must not pass
    & $exe @argList 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^Note:' }
    if ($LASTEXITCODE -ne 0) { throw "$exe failed with exit code $LASTEXITCODE" }
}

# This key signs sideloaded APKs (phones refuse updates signed with another key) and is the Google Play
# upload key (alias flowlink). Back it up.
$ks = "$here\flowlink.keystore"
if (-not (Test-Path $ks)) {
    Run 'keytool' @('-genkeypair', '-keystore', $ks, '-alias', 'flowlink', '-keyalg', 'RSA', '-keysize', '2048',
        '-validity', '10000', '-storepass', 'changeit', '-keypass', 'changeit', '-dname', 'CN=FlowLink')
}

# 1. libraries (play only) and resources
python -I "$here\play-libs.py" $here "$out\play"
if ($LASTEXITCODE -ne 0) { throw 'preparing the Play libraries failed' }
$jars = @(Get-Content "$out\play\jars.txt" | Where-Object { $_ })
$extraPackages = @(Get-Content "$out\play\packages.txt" | Where-Object { $_ }) -join ':'

Run "$bt\aapt2.exe" @('compile', '--dir', "$here\res", '-o', "$out\res\res.zip")
$libRes = @()
foreach ($d in @(Get-Content "$out\play\resdirs.txt" | Where-Object { $_ })) {
    $zip = "$out\play\libres\$(Split-Path $d -Leaf).zip"
    Run "$bt\aapt2.exe" @('compile', '--dir', $d, '-o', $zip)
    $libRes += @('-R', $zip)
}
$playManifest = [System.IO.File]::ReadAllText("$out\play\AndroidManifest.xml", [System.Text.Encoding]::UTF8)
if ($playManifest -match 'REQUEST_INSTALL_PACKAGES|UpdateStatusReceiver') {
    throw 'Play manifest must not contain REQUEST_INSTALL_PACKAGES or UpdateStatusReceiver'
}

New-Item -ItemType Directory -Force "$out\site" | Out-Null
$baseManifest = [System.IO.File]::ReadAllText("$here\AndroidManifest.xml", [System.Text.Encoding]::UTF8)
$nl = if ($baseManifest.Contains("`r`n")) { "`r`n" } else { "`n" }
$siteManifest = [regex]::Replace(
    $baseManifest,
    '(?s)^(.*<uses-permission\b[^>]*/>)',
    ('${1}' + $nl + '    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />')
)
$siteManifest = [regex]::Replace(
    $siteManifest,
    '([ \t]*)</application>',
    ('        <receiver android:name=".UpdateStatusReceiver" android:exported="false" />' + $nl + '${1}</application>')
)
if ($siteManifest -notmatch 'android\.permission\.REQUEST_INSTALL_PACKAGES' -or $siteManifest -notmatch '\.UpdateStatusReceiver') {
    throw 'site AndroidManifest.xml is missing updater entries'
}
[System.IO.File]::WriteAllText("$out\site\AndroidManifest.xml", $siteManifest, (New-Object System.Text.UTF8Encoding($false)))

$siteLink = @('-I', $androidJar, '--manifest', "$out\site\AndroidManifest.xml", '--auto-add-overlay', "$out\res\res.zip")
$playLink = @('-I', $androidJar, '--manifest', "$out\play\AndroidManifest.xml", '--auto-add-overlay') + $libRes +
    @('-R', "$out\res\res.zip")

$remoteUi = if ($env:FLOWLINK_REMOTE_UI -eq '0') { 'false' } else { 'true' }
$relay = if ($env:FLOWLINK_RELAY_URL) { $env:FLOWLINK_RELAY_URL } else { 'https://flowlink-relay.harshal.dev' }
if ($relay -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?$') { throw 'FLOWLINK_RELAY_URL must be https://host' }

$pubkey = "$env:FLOWLINK_LICENSE_PUBKEY".Trim()
if ($pubkey -and $pubkey -notmatch '^[A-Za-z0-9_-]+$') { throw 'FLOWLINK_LICENSE_PUBKEY must be base64url' }
if (-not $pubkey) { Write-Warning 'build without FLOWLINK_LICENSE_PUBKEY: the trial works, but no license will be accepted.' }

# 2-4. java -> class files -> dex, then a signed APK for one flavor
function Build-Apk($flavor, $apk) {
    $dir = "$out\$flavor"
    New-Item -ItemType Directory -Force "$dir\classes", "$dir\dex", "$dir\gen" | Out-Null
    if ($flavor -eq 'site') {
        $ids = @("$env:FLOWLINK_DODO_PRODUCT_ID,$env:FLOWLINK_DODO_REMOTE_PRODUCT_IDS" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($ids | Where-Object { $_ -notmatch '^[A-Za-z0-9_-]+$' }) { throw 'A Dodo product id has unexpected characters' }
        $products = $ids -join ','
        $remoteProducts = @("$env:FLOWLINK_DODO_REMOTE_PRODUCT_IDS" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ','
        if (-not $env:FLOWLINK_DODO_PRODUCT_ID) { Write-Warning 'site build without FLOWLINK_DODO_PRODUCT_ID: the trial works, but no license key will be accepted.' }
        $mode = if ($env:FLOWLINK_DODO_MODE -eq 'test') { 'test' } else { 'live' }
        $remoteIds = @("$env:FLOWLINK_DODO_REMOTE_PRODUCT_IDS" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $monthly = "$($remoteIds[0])"
        $yearly = "$($remoteIds[1])"
        $checkout = if ($mode -eq 'test') { 'https://test.checkout.dodopayments.com' } else { 'https://checkout.dodopayments.com' }
        Set-Content -Encoding ascii "$dir\gen\LicenseConfig.java" @"
package dev.harshal.flowlink;
final class LicenseConfig {
    static final String LICENSE_PUBKEY = "$pubkey";
    static final String PRODUCT_IDS = "$products";
    static final String REMOTE_PRODUCT_IDS = "$remoteProducts";
    static final boolean REMOTE_UI = $remoteUi;
    static final String RELAY_URL = "$relay";
    static final String BASE_URL = "https://$mode.dodopayments.com";
    static final String CHECKOUT_URL = "$checkout";
    static final String REMOTE_MONTHLY_ID = "$monthly";
    static final String REMOTE_YEARLY_ID = "$yearly";
}
"@
        Run "$bt\aapt2.exe" (@('link', '-o', "$dir\resources.apk", '--java', "$dir\gen") + $siteLink)
        $classpath = @()
    } else {
        Set-Content -Encoding ascii "$dir\gen\PlayConfig.java" @"
package dev.harshal.flowlink;
final class PlayConfig {
    static final String LICENSE_PUBKEY = "$pubkey";
    static final boolean REMOTE_UI = $remoteUi;
    static final String RELAY_URL = "$relay";
}
"@
        Run "$bt\aapt2.exe" (@('link', '-o', "$dir\resources.apk", '--java', "$dir\gen", '--extra-packages', $extraPackages,
            '--proguard', "$dir\app-rules.pro") + $playLink)
        $classpath = @('-classpath', ($jars -join ';'))
    }

    # Java 8 language level; d8/R8 desugar lambdas
    $sources = @(Get-ChildItem -Recurse "$here\src", "$here\src-$flavor", "$dir\gen" -Filter *.java | ForEach-Object FullName)
    Run 'javac' (@('-source', '8', '-target', '8', '-encoding', 'UTF-8', '-nowarn', '-Xlint:-options',
        '-bootclasspath', "$androidJar;$bt\core-lambda-stubs.jar", '-d', "$dir\classes") + $classpath + $sources)
    # One jar: hundreds of class file names would not fit on a Windows command line.
    Run 'jar' @('--create', '--file', "$dir\app.jar", '-C', "$dir\classes", '.')
    if ($flavor -eq 'site') {
        Run "$bt\d8.bat" (@('--release', '--min-api', '29', '--lib', $androidJar, '--output', "$dir\dex", "$dir\app.jar"))
    } else {
        # R8 (inside d8.jar) drops the unused parts of the libraries, so the app stays small.
        Run 'java' (@('-cp', "$bt\lib\d8.jar", 'com.android.tools.r8.R8', '--release', '--min-api', '29', '--lib', $androidJar,
            '--output', "$dir\dex", '--pg-map-output', "$dir\mapping.txt",
            '--pg-conf', "$dir\library-rules.pro", '--pg-conf', "$dir\app-rules.pro", "$dir\app.jar") + $jars)
    }

    if (-not (Test-Path "$dir\dex\classes.dex")) { throw "$flavor build produced no code" }
    Copy-Item "$dir\resources.apk" "$dir\unsigned.apk"
    python -I -c "import zipfile,sys,glob,os; z=zipfile.ZipFile(sys.argv[1],'a',zipfile.ZIP_DEFLATED); [z.write(f,os.path.basename(f)) for f in sorted(glob.glob(sys.argv[2]+'/*.dex'))]; z.close()" "$dir\unsigned.apk" "$dir\dex"
    if ($LASTEXITCODE -ne 0) { throw 'adding the dex files failed' }
    Run "$bt\zipalign.exe" @('-p', '-f', '4', "$dir\unsigned.apk", "$dir\aligned.apk")
    Run "$bt\apksigner.bat" @('sign', '--ks', $ks, '--ks-pass', 'pass:changeit', '--key-pass', 'pass:changeit',
        '--out', $apk, "$dir\aligned.apk")
    Run "$bt\apksigner.bat" @('verify', $apk)
    Write-Host "APK: $((Resolve-Path $apk).Path)"
}

Build-Apk 'site' "$here\..\dist\FlowLink-site.apk"
# The play APK is only for testing on a device; Google Play gets the bundle below.
Build-Apk 'play' "$out\FlowLink-play.apk"

# 5. app bundle for Google Play: resources in protobuf form, rearranged into one "base" module
$bundletool = $env:BUNDLETOOL
if (-not $bundletool) {
    $bundletool = @(Get-ChildItem "$here\tools\bundletool*.jar" -ErrorAction SilentlyContinue) +
        @(Get-ChildItem "C:\Program Files\Unity\Hub\Editor\*\Editor\Data\PlaybackEngines\AndroidPlayer\Tools\bundletool-all-*.jar" -ErrorAction SilentlyContinue) |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $bundletool) {
    Write-Warning "AAB skipped: no bundletool. Put bundletool-all.jar in android\tools or set BUNDLETOOL to its path."
    return
}
Write-Host "bundletool:  $bundletool"
Run "$bt\aapt2.exe" (@('link', '--proto-format', '-o', "$out\proto.apk") + $playLink)
$module = @"
import sys, zipfile, glob, os
src, dst, dex = sys.argv[1:]
with zipfile.ZipFile(src) as i, zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as o:
    for n in i.namelist():
        o.writestr('manifest/' + n if n == 'AndroidManifest.xml' else n, i.read(n))
    for f in sorted(glob.glob(dex + '/*.dex')):
        o.write(f, 'dex/' + os.path.basename(f))
"@
$module | python -I - "$out\proto.apk" "$out\base.zip" "$out\play\dex"
if ($LASTEXITCODE -ne 0) { throw 'building the base module failed' }
# The R8 mapping goes inside the bundle, so Play Console shows readable crash reports.
Run 'java' @('-jar', $bundletool, 'build-bundle', "--modules=$out\base.zip", "--output=$out\FlowLink.aab",
    "--metadata-file=com.android.tools.build.obfuscation/proguard.map:$out\play\mapping.txt")
$aab = "$here\..\dist\FlowLink.aab"
Run 'jarsigner' @('-keystore', $ks, '-storepass', 'changeit', '-keypass', 'changeit', '-sigalg', 'SHA256withRSA',
    '-digestalg', 'SHA-256', '-signedjar', $aab, "$out\FlowLink.aab", 'flowlink') | Out-Null
Run 'jarsigner' @('-verify', $aab) | Out-Null
Run 'java' @('-jar', $bundletool, 'validate', "--bundle=$aab") | Out-Null
Write-Host "AAB: $((Resolve-Path $aab).Path)"
