#!/bin/bash
# Build iromeet.apk without Gradle:
# aapt2 (app + Myket SDK resources) -> ecj -> d8 (app classes + Myket billing SDK 2.3 + Kotlin/OkHttp deps)
# -> zipalign -> apksigner
#
# Paths below are sandbox-specific: edit SDK / APP / KS / LIB to match your machine,
# and run scripts/fetch_myket_sdk.sh once to download the Myket billing SDK + deps.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SDK=/home/z/my-project/scripts/android-sdk
BT=$SDK/build-tools/34.0.0
PLAT=$SDK/platforms/android-34/android.jar
APP=$HERE/../app
OUT=$HERE/../build
KS=/home/z/my-project/scripts/iromeet.keystore

# Myket billing client SDK 2.3 (ir.myket:billing) + runtime dependencies
# (run scripts/fetch_myket_sdk.sh once to populate this directory)
LIB=$HERE/../myket-sdk
LIBJAR=$LIB/classes-patched.jar           # SDK classes.jar minus Security.class (we ship our own safe override)
LIBCP=$LIB/libs/kotlin-stdlib.jar:$LIB/libs/coroutines.jar:$LIB/libs/okhttp.jar:$LIB/libs/logging-interceptor.jar:$LIB/libs/okio-jvm.jar:$LIB/libs/annotations.jar

mkdir -p "$OUT" "$APP/gen" "$APP/classes" "$APP/dexout"
cd "$APP"

echo "== aapt2 compile (app resources) =="
"$BT/aapt2" compile --dir res -o "$OUT/res.zip"

echo "== aapt2 compile (myket sdk resources) =="
"$BT/aapt2" compile --dir "$LIB/res" -o "$OUT/libres.zip"

echo "== aapt2 link =="
"$BT/aapt2" link -o "$OUT/base.apk" -I "$PLAT" \
  --manifest AndroidManifest.xml -R "$OUT/res.zip" -R "$OUT/libres.zip" \
  --java gen --extra-packages ir.myket.billingclient \
  --auto-add-overlay

[ -f gen/ir/irovan/meet/R.java ] || { echo "AAPT2 LINK FAILED"; exit 1; }
[ -f gen/ir/myket/billingclient/R.java ] || { echo "AAPT2 LINK FAILED (sdk R)"; exit 1; }

echo "== javac (ecj) =="
java -jar /home/z/my-project/scripts/ecj.jar -nowarn \
  -source 1.8 -target 1.8 \
  -bootclasspath "$PLAT" \
  -classpath "$PLAT:$LIBJAR:$LIBCP" \
  -d classes \
  gen/ir/irovan/meet/R.java \
  gen/ir/myket/billingclient/R.java \
  java/ir/irovan/meet/MainActivity.java \
  java/ir/irovan/meet/MeetingService.java \
  java/ir/irovan/meet/IncomingCallActivity.java \
  java/ir/irovan/meet/CallService.java \
  java/ir/irovan/meet/CallLogger.java \
  java/ir/myket/billingclient/util/Security.java
[ -f classes/ir/irovan/meet/MainActivity.class ] || { echo "JAVAC FAILED"; exit 1; }

echo "== d8 (app + myket sdk + deps, native multidex, minApi 24) =="
rm -rf "$OUT/dexdir"; mkdir -p "$OUT/dexdir"
"$BT/d8" --release --lib "$PLAT" --min-api 24 --output "$OUT/dexdir" \
  $(find classes -name '*.class') \
  "$LIBJAR" \
  "$LIB/libs/kotlin-stdlib.jar" \
  "$LIB/libs/coroutines.jar" \
  "$LIB/libs/okhttp.jar" \
  "$LIB/libs/logging-interceptor.jar" \
  "$LIB/libs/okio-jvm.jar"
ls "$OUT/dexdir"/*.dex >/dev/null || { echo "D8 FAILED"; exit 1; }

echo "== package =="
cp "$OUT/base.apk" "$OUT/unsigned.apk"
cd "$OUT/dexdir" && zip -q "$OUT/unsigned.apk" *.dex && cd "$APP"

echo "== zipalign =="
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

echo "== keystore =="
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias iromeet \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass iromeet2026 -keypass iromeet2026 \
    -dname "CN=iromeet, O=Irovan, C=IR"
fi

echo "== sign =="
"$BT/apksigner" sign --ks "$KS" --ks-key-alias iromeet \
  --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
  --out "$OUT/iromeet.apk" "$OUT/aligned.apk"

"$BT/apksigner" verify --print-certs "$OUT/iromeet.apk" | head -5
echo "BUILD_OK: $OUT/iromeet.apk"
