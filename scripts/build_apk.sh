#!/bin/bash
# Build iromeet.apk without Gradle: aapt2 -> javac -> d8 -> zipalign -> apksigner
set -e
SDK=/home/z/my-project/scripts/android-sdk
BT=$SDK/build-tools/34.0.0
PLAT=$SDK/platforms/android-34/android.jar
APP=/home/z/my-project/scripts/iromeet-app
OUT=/home/z/my-project/scripts/iromeet-app/build
KS=/home/z/my-project/scripts/iromeet.keystore

mkdir -p "$OUT" "$APP/gen" "$APP/classes" "$APP/dexout"
cd "$APP"

echo "== aapt2 compile =="
"$BT/aapt2" compile --dir res -o "$OUT/res.zip"

echo "== aapt2 link =="
"$BT/aapt2" link -o "$OUT/base.apk" -I "$PLAT" \
  --manifest AndroidManifest.xml -R "$OUT/res.zip" \
  --auto-add-overlay --java gen

echo "== javac (ecj) =="
java -jar /home/z/my-project/scripts/ecj.jar -nowarn \
  -source 1.8 -target 1.8 \
  -bootclasspath "$PLAT" -classpath "$PLAT" \
  -d classes \
  gen/ir/irovan/meet/R.java \
  java/ir/irovan/meet/MainActivity.java \
  java/ir/irovan/meet/MeetingService.java \
  java/ir/irovan/meet/IncomingCallActivity.java \
  java/ir/irovan/meet/CallService.java \
  java/ir/irovan/meet/CallLogger.java
[ -f classes/ir/irovan/meet/MainActivity.class ] || { echo "JAVAC FAILED"; exit 1; }

echo "== d8 =="
mkdir -p "$OUT/dexdir"
"$BT/d8" --release --lib "$PLAT" --output "$OUT/dexdir" \
  $(find classes -name '*.class')
[ -f "$OUT/dexdir/classes.dex" ] || { echo "D8 FAILED"; exit 1; }

echo "== package =="
cp "$OUT/base.apk" "$OUT/unsigned.apk"
cd "$OUT/dexdir" && zip -q "$OUT/unsigned.apk" classes.dex && cd "$APP"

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
