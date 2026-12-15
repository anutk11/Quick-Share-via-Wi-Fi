#!/bin/bash
# מריץ את הבדיקות באמולטור ושומר צילומי מסך ולוג, גם אם נכשלו
set -u
gradle :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease --no-daemon -q || exit 1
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

# ה-APK שמתפרסם עובר כיווץ (R8): מוודאים שגם הוא נפתח ונשאר פועל
adb uninstall $PKG.test >/dev/null; adb uninstall $PKG >/dev/null
adb install app/build/outputs/apk/release/app-release.apk
adb logcat -c
adb shell am start -W -n $PKG/com.example.MainActivity
sleep 8
adb shell pidof $PKG || { echo "release APK is not running"; status=1; }
adb shell dumpsys activity services $PKG | grep -q "isForeground=true" && echo "background service: on" || { echo "background service: off"; status=1; }
adb logcat -d | grep -A15 "FATAL EXCEPTION" | head -40
exit $status
