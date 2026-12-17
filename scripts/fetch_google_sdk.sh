#!/bin/bash
# Fetch the Android Credential Manager "Sign in with Google" stack for the
# no-Gradle build (aapt2/ecj/d8). Every AAR is unpacked into classes.jar and
# its AndroidManifest.xml / res/ are kept so the build script can merge them
# manually.
#
#   androidx.credentials:credentials:1.3.0              core CredentialManager
#   androidx.credentials:credentials-play-services-auth:1.3.0
#                                                       GMS credential provider
#   com.google.android.libraries.identity.googleid:googleid:1.1.1
#                                                       GetGoogleIdOption +
#                                                       GoogleIdTokenCredential
#   play-services-auth 21.1.1 (+auth-base/-api-phone, base, basement, fido,
#   tasks)                                              GMS plumbing
#   androidx fragment 1.5.7 / loader 1.1.0 / activity 1.6.0 / savedstate 1.2.0
#   androidx collection 1.2.0 / annotation 1.6.0
#   kotlinx-coroutines-core-jvm 1.7.3
set -e
DEST="$(dirname "$0")/../google-sdk"
mkdir -p "$DEST"
cd "$DEST"

GM=https://dl.google.com/dl/android/maven2
MV=https://maven.aliyun.com/repository/public

aar() { # aar <local-name> <url-path>
  [ -f "$1.jar" ] || {
    echo "== $1 =="
    curl -sSL -o "$1.aar" "$GM/$2"
    rm -rf "$1-x" && mkdir "$1-x"
    (cd "$1-x" && unzip -o -q "../$1.aar" classes.jar AndroidManifest.xml res 2>/dev/null || true)
    [ -f "$1-x/classes.jar" ] || { echo "NO classes.jar in $1"; exit 1; }
    cp "$1-x/classes.jar" "$1.jar"
  }
}

jar() { # jar <local-name> <full-url>
  [ -f "$1.jar" ] || { echo "== $1 =="; curl -sSL -o "$1.jar" "$2"; }
}

echo "== androidx + gms AARs =="
aar credentials                "androidx/credentials/credentials/1.3.0/credentials-1.3.0.aar"
aar credentials-psa            "androidx/credentials/credentials-play-services-auth/1.3.0/credentials-play-services-auth-1.3.0.aar"
aar googleid                   "com/google/android/libraries/identity/googleid/googleid/1.1.1/googleid-1.1.1.aar"
aar ps-auth                    "com/google/android/gms/play-services-auth/21.1.1/play-services-auth-21.1.1.aar"
aar ps-auth-api-phone          "com/google/android/gms/play-services-auth-api-phone/18.0.2/play-services-auth-api-phone-18.0.2.aar"
aar ps-auth-base               "com/google/android/gms/play-services-auth-base/18.0.10/play-services-auth-base-18.0.10.aar"
aar ps-base                    "com/google/android/gms/play-services-base/18.3.0/play-services-base-18.3.0.aar"
aar ps-basement                "com/google/android/gms/play-services-basement/18.3.0/play-services-basement-18.3.0.aar"
aar ps-fido                    "com/google/android/gms/play-services-fido/21.0.0/play-services-fido-21.0.0.aar"
aar ps-tasks                   "com/google/android/gms/play-services-tasks/18.1.0/play-services-tasks-18.1.0.aar"
aar fragment                   "androidx/fragment/fragment/1.5.7/fragment-1.5.7.aar"
aar loader                     "androidx/loader/loader/1.1.0/loader-1.1.0.aar"
aar activity                   "androidx/activity/activity/1.6.0/activity-1.6.0.aar"
aar savedstate                 "androidx/savedstate/savedstate/1.2.0/savedstate-1.2.0.aar"
aar lifecycle-viewmodel        "androidx/lifecycle/lifecycle-viewmodel/2.5.1/lifecycle-viewmodel-2.5.1.aar"

echo "== real annotation jar (1.6.0 on google maven is an empty KMP stub) =="
[ -f annotation.jar ] || cp ../bazaar-sdk/annotation.jar annotation.jar

echo "== plain jars =="
jar collection   "$GM/androidx/collection/collection/1.2.0/collection-1.2.0.jar"
jar coroutines   "$MV/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.7.3/kotlinx-coroutines-core-jvm-1.7.3.jar"

echo "== verify sizes =="
for j in *.jar; do
  s=$(stat -c%s "$j"); [ "$s" -gt 500 ] || { echo "TOO SMALL: $j ($s)"; exit 1; }
  echo "  $j  $s"
done

echo ""
echo "== extract library res (for aapt2 link) =="
for a in credentials credentials-psa ps-auth ps-base ps-basement fragment activity savedstate; do
  rm -rf "$a-res" && mkdir "$a-res"
  (cd "$a-res" && unzip -o -q "../$a.aar" 'res/*' 2>/dev/null || true)
  # aapt2 needs a dir containing the values/... tree directly
  if [ -d "$a-res/res" ]; then echo "  $a: $(find $a-res/res -type f | wc -l) res files"; else echo "  $a: no res"; rm -rf "$a-res"; fi
done

echo ""
echo "== library manifests (for manual merge) =="
for m in credentials credentials-psa googleid ps-auth ps-basement fragment loader; do
  echo "--- $m ---"
  cat "$m-x/AndroidManifest.xml" 2>/dev/null | tr -s ' \n' ' ' | head -c 700
  echo ""
done

echo ""
echo "== library res dirs =="
for d in credentials credentials-psa googleid ps-auth ps-basement fragment loader activity; do
  if [ -d "$d-x/res" ]; then echo "$d: $(find $d-x/res -type f | wc -l) files"; else echo "$d: no res"; fi
done
echo "GOOGLE SIGN-IN SDK READY: $DEST"
