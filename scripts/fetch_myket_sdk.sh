#!/bin/bash
# Fetch the Myket billing client SDK 2.3 (ir.myket:billing) and its runtime
# dependencies, and patch classes.jar to remove Security.class (the project
# ships its own safe override: java/ir/myket/billingclient/util/Security.java
# — local signature check is skipped because purchases are verified
# server-side against Myket's verify API).
set -e
DEST="$(dirname "$0")/../myket-sdk"
mkdir -p "$DEST/libs"
cd "$DEST"

echo "== myket billing aar =="
curl -s -o billing.aar https://maven.myket.ir/ir/myket/billing/2.3/billing-2.3.aar
rm -rf aarwork classes.jar res classes-patched.jar
mkdir aarwork && cd aarwork && unzip -o -q ../billing.aar && cd ..
cp -r aarwork/classes.jar .
cp -r aarwork/res .
cp -r aarwork/res . 2>/dev/null || true

echo "== patch classes.jar (remove Security) =="
mkdir -p jarwork && cd jarwork
unzip -o -q ../classes.jar
rm -f ir/myket/billingclient/util/Security.class
zip -qr ../classes-patched.jar ir META-INF *.kotlin_module 2>/dev/null || zip -qr ../classes-patched.jar ir META-INF
cd ..

echo "== runtime deps =="
base=https://repo1.maven.org/maven2
cd libs
[ -f kotlin-stdlib.jar ] || curl -s -o kotlin-stdlib.jar $base/org/jetbrains/kotlin/kotlin-stdlib/2.2.0/kotlin-stdlib-2.2.0.jar
[ -f coroutines.jar ] || curl -s -o coroutines.jar $base/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.10.2/kotlinx-coroutines-core-jvm-1.10.2.jar
[ -f okhttp.jar ] || curl -s -o okhttp.jar $base/com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar
[ -f logging-interceptor.jar ] || curl -s -o logging-interceptor.jar $base/com/squareup/okhttp3/logging-interceptor/4.12.0/logging-interceptor-4.12.0.jar
[ -f okio-jvm.jar ] || curl -s -o okio-jvm.jar $base/com/squareup/okio/okio-jvm/3.10.2/okio-jvm-3.10.2.jar
[ -f annotations.jar ] || curl -s -o annotations.jar $base/org/jetbrains/annotations/13.0/annotations-13.0.jar
ls -la .
echo "MYKET SDK READY: $DEST"
