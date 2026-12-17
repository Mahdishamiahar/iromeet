#!/bin/bash
# Build iromeet.apk without Gradle:
# aapt2 (compile + link) -> ecj (javac) -> d8 (dex) -> zipalign -> apksigner
#
# STORE FLAVORS (publish on both markets — each store rejects APKs that carry
# the rival store's SDK, so one APK per store is the only clean solution):
#   ./build_apk.sh bazaar   -> build/iromeet-v3.8-bazaar.apk
#                              ships the official bazaarUpdater SDK 1.2.0
#                              (+ kotlin-stdlib, coroutines, androidx core/
#                              lifecycle runtime deps) and a <queries> entry
#                              for com.farsitel.bazaar
#   ./build_apk.sh myket    -> build/iromeet-v3.8-myket.apk
#                              no store SDK at all (Myket detects updates by
#                              itself); opens myket:// deep links
#   ./build_apk.sh          -> both, one after the other
#
# Both flavors share MainActivity; each flavor ships its own
# ir.irovan.meet.StoreUpdateHelper (onAppReady hook + openStorePage bridge).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SDK=${SDK:-/home/z/my-project/scripts/android-sdk}
BT=$SDK/build-tools/34.0.0
PLAT=$SDK/platforms/android-34/android.jar
APP=$HERE/../app
KS=${KS:-/home/z/my-project/scripts/iromeet.keystore}
ECJ=${ECJ:-/home/z/my-project/scripts/ecj.jar}
STORE_DIR=$HERE/../bazaar-sdk

STORES="$1"
if [ -z "$STORES" ]; then STORES="bazaar myket"; fi

COMMON_SRCS="java/ir/irovan/meet/MainActivity.java \
  java/ir/irovan/meet/MeetingService.java \
  java/ir/irovan/meet/IncomingCallActivity.java \
  java/ir/irovan/meet/CallService.java \
  java/ir/irovan/meet/CallLogger.java \
  java/ir/irovan/meet/CallContacts.java"

build_one() {
  STORE="$1"
  VER=3.8
  VCODE=21
  OUT=$HERE/../build/$STORE
  FLAVOR=$APP/java-$STORE
  echo ""
  echo "=================================================="
  echo "== FLAVOR: $STORE  (v$VER / $VCODE)"
  echo "=================================================="
  mkdir -p "$OUT" "$APP/gen" "$APP/classes" "$APP/dexout"
  cd "$APP"
  rm -rf classes/* gen/ir gen/com "$OUT/dexdir"
  mkdir -p "$OUT/dexdir"

  # ---- manifest: same base for both flavors, plus <queries> for Bazaar ----
  MAN=gen/AndroidManifest-$STORE.xml
  if [ "$STORE" = "bazaar" ]; then
    sed 's|</manifest>|  <queries><package android:name="com.farsitel.bazaar"/></queries>\n</manifest>|' \
      AndroidManifest.xml > "$MAN"
  else
    cp AndroidManifest.xml "$MAN"
  fi

  echo "== aapt2 compile (app resources) =="
  "$BT/aapt2" compile --dir res -o "$OUT/res.zip"

  echo "== aapt2 link =="
  "$BT/aapt2" link -o "$OUT/base.apk" -I "$PLAT" \
    --manifest "$MAN" -R "$OUT/res.zip" \
    --java gen --auto-add-overlay

  [ -f gen/ir/irovan/meet/R.java ] || { echo "AAPT2 LINK FAILED"; exit 1; }

  echo "== javac (ecj) =="
  CP_ARGS="-classpath $PLAT:$BT/core-lambda-stubs.jar"
  if [ "$STORE" = "bazaar" ]; then
    # compile against the SDK classes so MainActivity/StoreUpdateHelper link
    CP_ARGS="-classpath $PLAT:$BT/core-lambda-stubs.jar:$STORE_DIR/aarwork/classes.jar:$STORE_DIR/core.jar:$STORE_DIR/core-ktx.jar:$STORE_DIR/lifecycle-runtime.jar:$STORE_DIR/lifecycle-runtime-ktx.jar:$STORE_DIR/lifecycle-common.jar:$STORE_DIR/coroutines.jar:$STORE_DIR/kotlin-stdlib.jar:$STORE_DIR/annotation.jar"
  fi
  java -jar "$ECJ" -nowarn \
    -source 1.8 -target 1.8 \
    -bootclasspath "$PLAT" \
    $CP_ARGS \
    -d classes \
    gen/ir/irovan/meet/R.java \
    $COMMON_SRCS \
    $FLAVOR/ir/irovan/meet/StoreUpdateHelper.java
  [ -f classes/ir/irovan/meet/MainActivity.class ] || { echo "JAVAC FAILED"; exit 1; }
  [ -f classes/ir/irovan/meet/StoreUpdateHelper.class ] || { echo "FLAVOR SRC MISSING"; exit 1; }

  echo "== d8 (dex, minApi 24) =="
  D8_INPUTS=$(find classes -name '*.class')
  if [ "$STORE" = "bazaar" ]; then
    # app classes + SDK + runtime deps, all dexed into the APK
    D8_CP="--lib $PLAT --classpath $STORE_DIR/core.jar --classpath $STORE_DIR/core-ktx.jar --classpath $STORE_DIR/lifecycle-runtime.jar --classpath $STORE_DIR/lifecycle-runtime-ktx.jar --classpath $STORE_DIR/lifecycle-common.jar --classpath $STORE_DIR/arch-core-common.jar --classpath $STORE_DIR/annotation.jar --classpath $STORE_DIR/coroutines.jar --classpath $STORE_DIR/kotlin-stdlib.jar"
    D8_INPUTS="$D8_INPUTS \
      $STORE_DIR/aarwork/classes.jar \
      $STORE_DIR/kotlin-stdlib.jar \
      $STORE_DIR/coroutines.jar \
      $STORE_DIR/core.jar \
      $STORE_DIR/core-ktx.jar \
      $STORE_DIR/lifecycle-runtime.jar \
      $STORE_DIR/lifecycle-runtime-ktx.jar \
      $STORE_DIR/lifecycle-common.jar \
      $STORE_DIR/arch-core-common.jar \
      $STORE_DIR/annotation.jar"
    "$BT/d8" --release $D8_CP --min-api 24 --output "$OUT/dexdir" $D8_INPUTS
  else
    "$BT/d8" --release --lib "$PLAT" --min-api 24 --output "$OUT/dexdir" $D8_INPUTS
  fi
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
  APK_OUT=$HERE/../build/iromeet-v$VER-$STORE.apk
  "$BT/apksigner" sign --ks "$KS" --ks-key-alias iromeet \
    --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
    --out "$APK_OUT" "$OUT/aligned.apk"

  "$BT/apksigner" verify --print-certs "$APK_OUT" | head -5
  echo "BUILD_OK($STORE): $APK_OUT"
}

for S in $STORES; do
  case "$S" in
    bazaar|myket) build_one "$S" ;;
    *) echo "unknown store '$S' (use: bazaar | myket)"; exit 1 ;;
  esac
done
echo ""
echo "ALL DONE"
