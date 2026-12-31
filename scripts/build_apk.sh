#!/bin/bash
# Build iromeet.apk without Gradle:
# aapt2 (compile + link) -> ecj (javac) -> d8 (dex) -> zipalign -> apksigner
#
# STORE FLAVORS (publish on both markets — each store rejects APKs that carry
# the rival store's SDK, so one APK per store is the only clean solution):
#   ./build_apk.sh bazaar   -> build/iromeet-v3.9-bazaar.apk
#                              bazaarUpdater SDK 1.2.0 (+ androidx core/
#                              lifecycle runtime deps) + <queries> for
#                              com.farsitel.bazaar
#   ./build_apk.sh myket    -> build/iromeet-v3.9-myket.apk
#                              no store SDK at all (Myket detects updates by
#                              itself); opens myket:// deep links
#   ./build_apk.sh          -> both, one after the other
#
# BOTH flavors also ship the Google Credential Manager stack
# (androidx.credentials 1.3.0 + googleid 1.1.1 + play-services-auth 21.1.1 and
# friends) for native Sign in with Google: GoogleNativeSignIn gets a Google ID
# token, the Worker verifies it (JWKS) and returns the same session the browser
# OAuth flow issues. Library manifests are merged by hand (manifest-libs.xml)
# and library resources are linked through extra aapt2 -R zips, because there
# is no Gradle manifest/resource merger in this build.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SDK=${SDK:-/home/z/my-project/scripts/android-sdk}
BT=$SDK/build-tools/34.0.0
PLAT=$SDK/platforms/android-34/android.jar

# v3.33.1: the REAL keystore lives IN THE REPO (signing/) so every build —
# local or CI — always signs with the same key as v3.13/v3.32. Never let the
# script silently generate a throwaway key again: that is what happened once
# (a sandbox reset deleted the local copy and users got an un-installable APK).
KS=${KS:-$HERE/../signing/iromeet-signing.keystore}
if [ ! -f "$KS" ]; then
  KS=/home/z/my-project/scripts/iromeet.keystore
fi
APP=$HERE/../app
ECJ=${ECJ:-/home/z/my-project/scripts/ecj.jar}
STORE_DIR=$HERE/../bazaar-sdk   # bazaarUpdater + androidx core/lifecycle
GDIR=$HERE/../google-sdk        # Credential Manager / GMS stack

STORES="$1"
if [ -z "$STORES" ]; then STORES="bazaar myket"; fi

# the Kotlin stdlib lives in bazaar-sdk; google-sdk needs it too (d8 input)
[ -f "$GDIR/kotlin-stdlib.jar" ] || cp "$STORE_DIR/kotlin-stdlib.jar" "$GDIR/kotlin-stdlib.jar"

COMMON_SRCS="java/ir/irovan/meet/MainActivity.java \
  java/ir/irovan/meet/UploadProvider.java \
  java/ir/irovan/meet/ScreenShareService.java \
  java/ir/irovan/meet/GoogleNativeSignIn.java \
  java/ir/irovan/meet/MeetingService.java \
  java/ir/irovan/meet/IncomingCallActivity.java \
  java/ir/irovan/meet/CallService.java \
  java/ir/irovan/meet/CallLogger.java \
  java/ir/irovan/meet/CallContacts.java \
  java/ir/irovan/meet/LivePollReceiver.java \
  java/ir/irovan/meet/AdPushService.java \
  java/ir/irovan/meet/WsClient.java \
  java/ir/irovan/meet/BootReceiver.java"

# google-sdk jars: dex inputs (both flavors)
GOOGLE_JARS="$GDIR/credentials.jar \
  $GDIR/credentials-psa.jar \
  $GDIR/googleid.jar \
  $GDIR/ps-auth.jar \
  $GDIR/ps-auth-api-phone.jar \
  $GDIR/ps-auth-base.jar \
  $GDIR/ps-base.jar \
  $GDIR/ps-basement.jar \
  $GDIR/ps-fido.jar \
  $GDIR/ps-tasks.jar \
  $GDIR/fragment.jar \
  $GDIR/loader.jar \
  $GDIR/activity.jar \
  $GDIR/savedstate.jar \
  $GDIR/lifecycle-viewmodel.jar \
  $GDIR/collection.jar \
  $GDIR/annotation.jar \
  $GDIR/coroutines.jar \
  $GDIR/kotlin-stdlib.jar"

# google-sdk jars kept on the classpath only (already supplied via other jars)
# NOTE: core/core-ktx/lifecycle jars live in bazaar-sdk (fetched for BazaarUpdater)
GOOGLE_CP="$STORE_DIR/core.jar:$STORE_DIR/core-ktx.jar:$STORE_DIR/lifecycle-runtime.jar:$STORE_DIR/lifecycle-runtime-ktx.jar:$STORE_DIR/lifecycle-common.jar:$STORE_DIR/arch-core-common.jar:$STORE_DIR/annotation.jar"

# library res dirs linked as extra -R files
LIB_RES=""
for a in credentials credentials-psa ps-auth ps-base ps-basement; do
  [ -d "$GDIR/$a-res/res" ] && LIB_RES="$LIB_RES $GDIR/$a-res/res"
done

build_one() {
  STORE="$1"
  VER=3.37
  VCODE=43
  OUT=$HERE/../build/$STORE
  FLAVOR=$APP/java-$STORE
  echo ""
  echo "=================================================="
  echo "== FLAVOR: $STORE  (v$VER / $VCODE)"
  echo "=================================================="
  mkdir -p "$OUT" "$APP/gen" "$APP/classes" "$OUT/dexdir"
  cd "$APP"
  rm -rf classes/* gen/ir gen/com "$OUT/dexdir"
  mkdir -p "$OUT/dexdir"

  # ---- manifest: base + library application entries (+ Bazaar queries) ----
  # merge the library <application> children first, then the <queries> block
  MAN=gen/AndroidManifest-$STORE.xml
  python3 - "$APP/AndroidManifest.xml" "$APP/manifest-libs.xml" "$MAN" "$STORE" <<'PYEOF'
import sys
base, libs, out, store = sys.argv[1:5]
xml = open(base, encoding="utf-8").read()
lib = open(libs, encoding="utf-8").read()
xml = xml.replace("</application>", lib.strip() + "\n</application>")
if store == "bazaar":
    xml = xml.replace("</manifest>",
        '  <queries><package android:name="com.farsitel.bazaar"/></queries>\n</manifest>')
open(out, "w", encoding="utf-8").write(xml)
PYEOF

  echo "== aapt2 compile (app resources) =="
  "$BT/aapt2" compile --dir res -o "$OUT/res.zip"

  echo "== aapt2 compile (library resources) =="
  LIB_RES_ZIPS=""
  i=0
  for d in $LIB_RES; do
    i=$((i+1))
    "$BT/aapt2" compile --dir "$d" -o "$OUT/libres$i.zip"
    LIB_RES_ZIPS="$LIB_RES_ZIPS -R $OUT/libres$i.zip"
  done

  echo "== aapt2 link =="
  "$BT/aapt2" link -o "$OUT/base.apk" -I "$PLAT" \
    --manifest "$MAN" -R "$OUT/res.zip" $LIB_RES_ZIPS \
    --java gen --auto-add-overlay

  [ -f gen/ir/irovan/meet/R.java ] || { echo "AAPT2 LINK FAILED"; exit 1; }

  echo "== javac (ecj) =="
  CP="$PLAT:$BT/core-lambda-stubs.jar:$GOOGLE_CP"
  if [ "$STORE" = "bazaar" ]; then
    CP="$CP:$STORE_DIR/aarwork/classes.jar:$STORE_DIR/core.jar:$STORE_DIR/core-ktx.jar:$STORE_DIR/lifecycle-runtime.jar:$STORE_DIR/lifecycle-runtime-ktx.jar:$STORE_DIR/lifecycle-common.jar:$STORE_DIR/coroutines.jar:$STORE_DIR/kotlin-stdlib.jar:$STORE_DIR/annotation.jar:$STORE_DIR/arch-core-common.jar"
  fi
  for j in $GOOGLE_JARS; do CP="$CP:$j"; done
  java -jar "$ECJ" -nowarn \
    -source 1.8 -target 1.8 \
    -bootclasspath "$PLAT" \
    -classpath "$CP" \
    -d classes \
    gen/ir/irovan/meet/R.java \
    $COMMON_SRCS \
    $FLAVOR/ir/irovan/meet/StoreUpdateHelper.java
  [ -f classes/ir/irovan/meet/MainActivity.class ] || { echo "JAVAC FAILED"; exit 1; }
  [ -f classes/ir/irovan/meet/StoreUpdateHelper.class ] || { echo "FLAVOR SRC MISSING"; exit 1; }

  echo "== d8 (dex, minApi 24) =="
  D8_INPUTS=$(find classes -name '*.class')
  # one --classpath flag per jar (r8 does not split colon-joined paths)
  D8_CP_ARGS=""
  for c in ${GOOGLE_CP//:/ }; do D8_CP_ARGS="$D8_CP_ARGS --classpath $c"; done
  if [ "$STORE" = "bazaar" ]; then
    D8_CP_ARGS="$D8_CP_ARGS --classpath $STORE_DIR/aarwork/classes.jar --classpath $STORE_DIR/coroutines.jar --classpath $STORE_DIR/kotlin-stdlib.jar"
    BAZAAR_JARS="$STORE_DIR/aarwork/classes.jar \
      $STORE_DIR/core.jar \
      $STORE_DIR/core-ktx.jar \
      $STORE_DIR/lifecycle-runtime.jar \
      $STORE_DIR/lifecycle-runtime-ktx.jar \
      $STORE_DIR/lifecycle-common.jar \
      $STORE_DIR/arch-core-common.jar"
    # kotlin-stdlib / coroutines / annotation already come from google-sdk
    "$BT/d8" --release --lib "$PLAT" $D8_CP_ARGS --min-api 24 --output "$OUT/dexdir" \
      $D8_INPUTS $GOOGLE_JARS $BAZAAR_JARS
  else
    "$BT/d8" --release --lib "$PLAT" $D8_CP_ARGS --min-api 24 --output "$OUT/dexdir" \
      $D8_INPUTS $GOOGLE_JARS
  fi
  ls "$OUT/dexdir"/*.dex >/dev/null || { echo "D8 FAILED"; exit 1; }

  echo "== package =="
  cp "$OUT/base.apk" "$OUT/unsigned.apk"
  cd "$OUT/dexdir" && zip -q "$OUT/unsigned.apk" *.dex && cd "$APP"

  echo "== zipalign =="
  "$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

  echo "== keystore (fingerprint check) =="
  if [ ! -f "$KS" ]; then
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    echo "!! WARNING: real keystore missing — generating a THROWAWAY key."
    echo "!! The APK will NOT install over existing releases."
    echo "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
    keytool -genkeypair -keystore "$KS" -alias iromeet \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -storepass iromeet2026 -keypass iromeet2026 \
      -dname "CN=iromeet, O=Irovan, C=IR"
  fi
  keytool -list -v -keystore "$KS" -storepass iromeet2026 -alias iromeet 2>/dev/null | grep "SHA256:" | head -1

  # Key rotation lineage: Myket's published build (v3.35) was signed with an
  # earlier key. With that key available we build the old->current lineage and
  # sign with it, so stores (and Android 9+) accept the update. Without the old
  # key the APK is signed with the current key only.
  OLD_KS=${OLD_KS:-$HERE/../signing/iromeet-signing-old.keystore}
  LINEAGE=$HERE/../signing/iromeet-lineage.bin
  if [ -f "$OLD_KS" ]; then
    echo "== key rotation lineage (old key -> current key) =="
    keytool -list -v -keystore "$OLD_KS" -storepass iromeet2026 -alias iromeet 2>/dev/null | grep "SHA256:" | head -1
    "$BT/apksigner" rotate --out "$LINEAGE" \
      --old-signer --ks "$OLD_KS" --ks-key-alias iromeet \
        --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
      --new-signer --ks "$KS" --ks-key-alias iromeet \
        --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026
    LINEAGE_OK=1
  else
    LINEAGE_OK=0
  fi

  echo "== sign =="
  APK_OUT=$HERE/../build/iromeet-v$VER-$STORE.apk
  if [ "$LINEAGE_OK" = "1" ]; then
    # Two signers, oldest first: v1 (JAR) is signed with the old key so the
    # store's stored certificate still matches; v2/v3 use the current key with
    # the lineage attached.
    "$BT/apksigner" sign --lineage "$LINEAGE" --v1-signing-enabled true \
      --ks "$OLD_KS" --ks-key-alias iromeet \
        --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
      --next-signer --ks "$KS" --ks-key-alias iromeet \
        --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
      --out "$APK_OUT" "$OUT/aligned.apk"
  else
    "$BT/apksigner" sign --ks "$KS" --ks-key-alias iromeet \
      --ks-pass pass:iromeet2026 --key-pass pass:iromeet2026 \
      --out "$APK_OUT" "$OUT/aligned.apk"
  fi

  "$BT/apksigner" verify --verbose --print-certs "$APK_OUT" | head -24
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
