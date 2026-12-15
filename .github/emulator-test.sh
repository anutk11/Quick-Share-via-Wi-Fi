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
for n in 1-home 2-approve 3-chat 4-share; do adb exec-out run-as $PKG cat files/$n.png > shots/$n.png 2>/dev/null; done
adb logcat -d | grep -E "AndroidRuntime|TestRunner|FATAL|System.err|com.example" | tail -300 > shots/log.txt
cat shots/log.txt | grep -A25 "FATAL" | head -60
grep -q "^OK (" result.txt
status=$?
# עותק קטן של הצילומים ביומן, לבדיקה מהירה בלי להוריד קבצים
for f in shots/*.png; do
  [ -s "$f" ] && convert "$f" -resize 360x -quality 60 jpg:- 2>/dev/null | base64 -w0 | sed "s#^#SHOT $(basename "$f" .png) #" && echo
done
exit $status
