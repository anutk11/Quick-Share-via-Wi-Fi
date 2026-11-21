# NanoHTTPD and ZXing use reflection-free APIs; keep their public classes to be safe.
-keep class fi.iki.elonen.** { *; }
-keep class com.journeyapps.barcodescanner.** { *; }
-dontwarn fi.iki.elonen.**
