# Transfer tests between the Windows code and the phone code. Needs a JDK and the .NET SDK.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = "$PSScriptRoot\build"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
$app = "$root\android\src\dev\harshal\flowlink"
javac -nowarn -encoding UTF-8 -d $out "$app\Proto.java" "$app\Crypto.java" "$app\Peer.java" "$app\ReplayCache.java" `
    "$PSScriptRoot\java\org\json\JSONObject.java" "$PSScriptRoot\java\org\json\JSONException.java" "$PSScriptRoot\java\org\json\JSONArray.java" "$PSScriptRoot\java\dev\harshal\flowlink\InteropTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
# website build only: the trial arithmetic
javac -nowarn -encoding UTF-8 -d "$out\license" "$root\android\src\dev\harshal\flowlink\License.java" "$PSScriptRoot\java\dev\harshal\flowlink\LicenseTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\license" dev.harshal.flowlink.LicenseTest
if ($LASTEXITCODE -ne 0) { throw 'license test failed' }
# signed license receipts
javac -nowarn -encoding UTF-8 -d "$out\receipt" "$app\Receipt.java" "$PSScriptRoot\java\org\json\JSONObject.java" `
    "$PSScriptRoot\java\org\json\JSONException.java" "$PSScriptRoot\java\org\json\JSONArray.java" "$PSScriptRoot\java\dev\harshal\flowlink\ReceiptTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\receipt" dev.harshal.flowlink.ReceiptTest "$PSScriptRoot\vectors\license-receipt.json"
if ($LASTEXITCODE -ne 0) { throw 'receipt test failed' }
javac -nowarn -encoding UTF-8 -d "$out\analytics" "$app\AnalyticsRules.java" "$PSScriptRoot\java\dev\harshal\flowlink\AnalyticsRulesTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\analytics" dev.harshal.flowlink.AnalyticsRulesTest
if ($LASTEXITCODE -ne 0) { throw 'analytics test failed' }
# receiving: save failures and the shared memory/disk budgets
javac -nowarn -encoding UTF-8 -d "$out\proto" "$app\Proto.java" "$app\Crypto.java" "$app\Peer.java" "$app\ReplayCache.java" `
    "$PSScriptRoot\java\org\json\JSONObject.java" "$PSScriptRoot\java\org\json\JSONException.java" "$PSScriptRoot\java\org\json\JSONArray.java" "$PSScriptRoot\java\dev\harshal\flowlink\ProtoTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\proto" dev.harshal.flowlink.ProtoTest
if ($LASTEXITCODE -ne 0) { throw 'proto test failed' }
# FlowLink Remote client. Set FLOWLINK_TEST_RELAY to a `wrangler dev` URL to add the end-to-end part.
javac -nowarn -encoding UTF-8 -d "$out\relay" "$app\Proto.java" "$app\Crypto.java" "$app\Peer.java" "$app\ReplayCache.java" `
    "$app\Seal.java" "$app\Ws.java" "$app\RelayClient.java" "$PSScriptRoot\java\org\json\JSONObject.java" `
    "$PSScriptRoot\java\org\json\JSONArray.java" "$PSScriptRoot\java\org\json\JSONException.java" "$PSScriptRoot\java\dev\harshal\flowlink\RelayTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\relay" dev.harshal.flowlink.RelayTest @(if ($env:FLOWLINK_TEST_RELAY) { $env:FLOWLINK_TEST_RELAY })
if ($LASTEXITCODE -ne 0) { throw 'relay test failed' }
$env:FLOWLINK_VECTORS = "$PSScriptRoot\vectors\flowlink-v1.json"
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    cargo build --manifest-path "$root\desktop\Cargo.toml" -p flowlink-core --bin flowlink-interop
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$root\desktop\target" }
    $env:FLOWLINK_RUST = "$target\debug\flowlink-interop.exe"
}
# background battery policy
javac -nowarn -encoding UTF-8 -d "$out\power" "$app\Power.java" "$PSScriptRoot\java\dev\harshal\flowlink\PowerTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\power" dev.harshal.flowlink.PowerTest
if ($LASTEXITCODE -ne 0) { throw 'power test failed' }
# website build only: Android in-app updater rules
javac -nowarn -encoding UTF-8 -d "$out\updater" "$root\android\src-site\dev\harshal\flowlink\UpdateRules.java" `
    "$PSScriptRoot\java\org\json\JSONObject.java" "$PSScriptRoot\java\org\json\JSONException.java" "$PSScriptRoot\java\org\json\JSONArray.java" `
    "$PSScriptRoot\java\dev\harshal\flowlink\UpdateRulesTest.java"
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
java -cp "$out\updater" dev.harshal.flowlink.UpdateRulesTest
if ($LASTEXITCODE -ne 0) { throw 'update rules test failed' }
dotnet run --project "$PSScriptRoot\Interop" -c Release -- $out
exit $LASTEXITCODE
