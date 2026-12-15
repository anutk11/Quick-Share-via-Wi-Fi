#!/bin/bash
# מריץ את הבדיקות באמולטור ושומר צילומי מסך ולוג, גם אם נכשלו
set -u
gradle :app:assembleDebug :app:assembleDebugAndroidTest --no-daemon -q || exit 1
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
PKG=com.yeshivaconnect.quickshare
adb logcat -c
adb shell am instrument -w $PKG.test/androidx.test.runner.AndroidJUnitRunner | tee result.txt
mkdir -p shots
for n in 1-home 2-approve 3-chat 4-share; do for e in png jpg; do adb exec-out run-as $PKG cat files/$n.$e > shots/$n.$e 2>/dev/null; done; done
adb logcat -d | grep -E "AndroidRuntime|TestRunner|FATAL|System.err|com.example" | tail -300 > shots/log.txt
cat shots/log.txt | grep -A25 "FATAL" | head -60
grep -q "^OK (" result.txt
status=$?
# עותק קטן של הצילומים ביומן, לבדיקה מהירה בלי להוריד קבצים
for f in shots/*.jpg; do echo "SHOT $(basename "$f" .jpg) $(base64 -w0 "$f")"; done
exit $status
