#!/bin/bash
# Fetch the Cafe Bazaar updater SDK (com.github.cafebazaar:bazaarUpdater:1.2.0)
# and every runtime dependency it needs, so the manual (no-Gradle) build chain
# can dex them into the Bazaar flavor APK:
#   bazaarUpdater AAR (JitPack)          -> Bazaar service-bind update check
#   kotlin-stdlib 1.8.20                 -> SDK is Kotlin
#   kotlinx-coroutines-core-jvm 1.6.4    -> SDK coroutines (GlobalScope fallback ok)
#   androidx.core 1.8.0                  -> PackageInfoCompat (VersionParser)
#   androidx.core-ktx 1.8.0              -> Uri.toUri() extension (updateApplication)
#   androidx.lifecycle-runtime[-ktx] 2.5.0 + lifecycle-common 2.5.0
#                                        -> retrieveScope() lifecycleScope path
#   androidx.arch.core-common 2.1.0      -> lifecycle runtime deps
#   androidx.annotation 1.2.0            -> annotations kept by dex
set -e
DEST="$(dirname "$0")/../bazaar-sdk"
mkdir -p "$DEST"
cd "$DEST"

GM=https://dl.google.com/dl/android/maven2
MV=https://maven.aliyun.com/repository/public
JP=https://jitpack.io/com/github/cafebazaar/bazaarUpdater/1.2.0

dl() { [ -f "$2" ] || { echo "== $2 =="; curl -sSL -o "$2" "$1"; }; }

echo "== BazaarUpdater AAR =="
dl "$JP/bazaarUpdater-1.2.0.aar" bazaarUpdater.aar
dl "$JP/bazaarUpdater-1.2.0.pom" bazaarUpdater.pom
rm -rf aarwork && mkdir aarwork && (cd aarwork && unzip -o -q ../bazaarUpdater.aar classes.jar)
[ -f aarwork/classes.jar ] || { echo "AAR EXTRACT FAILED"; exit 1; }

echo "== kotlin + coroutines =="
dl "$MV/org/jetbrains/kotlin/kotlin-stdlib/1.8.20/kotlin-stdlib-1.8.20.jar" kotlin-stdlib.jar
dl "$MV/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.6.4/kotlinx-coroutines-core-jvm-1.6.4.jar" coroutines.jar

echo "== androidx aars =="
dl "$GM/androidx/core/core/1.8.0/core-1.8.0.aar" core.aar
dl "$GM/androidx/core/core-ktx/1.8.0/core-ktx-1.8.0.aar" core-ktx.aar
dl "$GM/androidx/lifecycle/lifecycle-runtime/2.5.0/lifecycle-runtime-2.5.0.aar" lifecycle-runtime.aar
dl "$GM/androidx/lifecycle/lifecycle-runtime-ktx/2.5.0/lifecycle-runtime-ktx-2.5.0.aar" lifecycle-runtime-ktx.aar
for a in core core-ktx lifecycle-runtime lifecycle-runtime-ktx; do
  rm -rf "$a-x" && mkdir "$a-x" && (cd "$a-x" && unzip -o -q "../$a.aar" classes.jar && mv classes.jar "../$a.jar")
done

echo "== androidx jars =="
dl "$GM/androidx/lifecycle/lifecycle-common/2.5.0/lifecycle-common-2.5.0.jar" lifecycle-common.jar
dl "$GM/androidx/arch/core/core-common/2.1.0/core-common-2.1.0.jar" arch-core-common.jar
dl "$GM/androidx/annotation/annotation/1.2.0/annotation-1.2.0.jar" annotation.jar

echo "== verify jar sizes =="
for j in aarwork/classes.jar kotlin-stdlib.jar coroutines.jar core.jar core-ktx.jar lifecycle-runtime.jar lifecycle-runtime-ktx.jar lifecycle-common.jar arch-core-common.jar annotation.jar; do
  s=$(stat -c%s "$j" 2>/dev/null || echo 0)
  [ "$s" -gt 1000 ] || { echo "TOO SMALL: $j ($s bytes)"; exit 1; }
  echo "  $j  $s"
done
echo "BAZAAR SDK READY: $DEST"
